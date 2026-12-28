"""Settlement discovery is scoped to the exact current Branch approver."""

from datetime import timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, delete, func, select
from sqlalchemy.orm import Session
from test_finance_welfare_contributions import record_synthetic_welfare_contribution
from test_finance_welfare_contributions import welfare_pin_settings as welfare_pin_settings
from test_finance_welfare_uses import _admin, _custodied_body, _open, _read_evidence
from test_signup_http import Setup, _fund_synthetic_personal_wallet
from test_signup_http import setup as setup

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.welfare.settlement_models import WELFARE_SETTLEMENT_SOURCE
from uvse_api.domains.finance.welfare.use_models import WelfareUseDecision
from uvse_api.domains.iam.persons.models import (
    IdentityLinkRequest,
    IdentityPersonBinding,
    IdentityPersonEvent,
    VerifiedPerson,
)
from uvse_api.domains.organizations.models import AdminAssignment

pytestmark = [pytest.mark.postgres, pytest.mark.usefixtures("welfare_pin_settings")]

QUEUE = "/api/v1/admin/finance/welfare/settlement-queue"


def _key(actor: dict[str, str]) -> dict[str, str]:
    return {**actor, "Idempotency-Key": token_urlsafe(24)}


def _case(
    setup: Setup,
    path: str,
    leader: dict[str, str],
    amount: int,
) -> tuple[str, dict[str, str]]:
    response = setup.client.post(
        f"{path}/use-cases", headers=_key(leader), json=_custodied_body(setup, path, leader, amount)
    )
    assert response.status_code == 201, response.text
    body = {"case_sha256": response.json()["case_sha256"]}
    return f"{path}/use-cases/{response.json()['case_id']}", body


def _approve(setup: Setup, case: str, body: dict[str, str], actor: dict[str, str]) -> None:
    _read_evidence(setup, case, actor)
    result = setup.client.put(
        f"{case}/decision", json={**body, "decision": "approved"}, headers=actor
    )
    assert result.status_code == 200, result.text


def _fund_wallet(engine: Engine, beneficiary: UUID) -> None:
    with Session(engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=beneficiary, amount_minor=100)


def test_settlement_queue_returns_only_dual_approved_cases_for_exact_branch_approver(
    setup: Setup, pg_engine: Engine
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    cbo, _ = _admin(pg_engine, "cbo_admin", setup.cbo_id, "cbo")
    branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    other_branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    path, fund_id, _, beneficiary = _open(setup, pg_engine, leader, target=1000)
    _fund_wallet(pg_engine, beneficiary)
    record_synthetic_welfare_contribution(setup, pg_engine, fund_id, 1000)

    ready, ready_body = _case(setup, path, leader, 400)
    _approve(setup, ready, ready_body, cbo)
    _approve(setup, ready, ready_body, branch)
    also_ready, also_ready_body = _case(setup, path, leader, 300)
    _approve(setup, also_ready, also_ready_body, cbo)
    _approve(setup, also_ready, also_ready_body, branch)
    incomplete, incomplete_body = _case(setup, path, leader, 200)
    _approve(setup, incomplete, incomplete_body, cbo)

    with Session(pg_engine) as session:
        settlements_before = session.scalar(
            select(func.count())
            .select_from(FinanceJournalBatch)
            .where(FinanceJournalBatch.source_type == WELFARE_SETTLEMENT_SOURCE)
        )
    assert settlements_before is not None

    response = setup.client.get(QUEUE, params={"limit": 1}, headers=branch)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    payload = response.json()
    assert payload["has_more"] is True
    assert payload["next_before_case_id"] == also_ready.rsplit("/", 1)[-1]
    assert len(payload["items"]) == 1
    item = payload["items"][0]
    assert item == {
        "case_id": also_ready.rsplit("/", 1)[-1],
        "proposal_id": str(fund_id),
        "group_id": str(setup.group_id),
        "kind": "payout",
        "amount_minor": "300",
        "case_sha256": also_ready_body["case_sha256"],
        "requested_at": item["requested_at"],
    }
    assert not {"beneficiary_id", "evidence_id", "evidence_sha256"}.intersection(item)

    older_page = setup.client.get(
        QUEUE,
        params={"limit": 1, "before_case_id": payload["next_before_case_id"]},
        headers=branch,
    )
    assert older_page.status_code == 200, older_page.text
    assert older_page.json()["items"][0]["case_id"] == ready.rsplit("/", 1)[-1]
    assert older_page.json()["has_more"] is False

    wrong_approver = setup.client.get(QUEUE, headers=other_branch)
    assert wrong_approver.status_code == 200, wrong_approver.text
    assert wrong_approver.json()["items"] == []
    wrong_side = setup.client.get(QUEUE, headers=cbo)
    assert wrong_side.status_code == 403
    with Session(pg_engine) as session:
        settlements_after_reads = session.scalar(
            select(func.count())
            .select_from(FinanceJournalBatch)
            .where(FinanceJournalBatch.source_type == WELFARE_SETTLEMENT_SOURCE)
        )
    assert settlements_after_reads == settlements_before

    settlements = (
        setup.client.post(f"{ready}/settlement", json=ready_body, headers=_key(branch)),
        setup.client.post(f"{also_ready}/settlement", json=also_ready_body, headers=_key(branch)),
    )
    assert all(item.status_code == 200 for item in settlements), [item.text for item in settlements]
    assert setup.client.get(QUEUE, headers=branch).json()["items"] == []
    with Session(pg_engine) as session:
        settlements_after = session.scalar(
            select(func.count())
            .select_from(FinanceJournalBatch)
            .where(FinanceJournalBatch.source_type == WELFARE_SETTLEMENT_SOURCE)
        )
    assert settlements_after is not None
    assert settlements_after == settlements_before + 2


def test_settlement_queue_fails_closed_on_historical_person_conflict(
    setup: Setup, pg_engine: Engine
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    cbo, _ = _admin(pg_engine, "cbo_admin", setup.cbo_id, "cbo")
    branch, branch_assignment = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    path, fund_id, _, beneficiary = _open(setup, pg_engine, leader, target=1000)
    _fund_wallet(pg_engine, beneficiary)
    record_synthetic_welfare_contribution(setup, pg_engine, fund_id, 1000)
    case, body = _case(setup, path, leader, 400)
    _approve(setup, case, body, cbo)
    _approve(setup, case, body, branch)

    case_id = UUID(case.rsplit("/", 1)[-1])
    with Session(pg_engine) as session, session.begin():
        branch_id = session.scalar(
            select(AdminAssignment.user_id).where(AdminAssignment.id == branch_assignment)
        )
        assert branch_id is not None
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        person_id = person.id
        branch_row = session.scalar(
            select(WelfareUseDecision).where(
                WelfareUseDecision.case_id == case_id,
                WelfareUseDecision.side == "branch",
            )
        )
        assert branch_row is not None
        assert branch_row.reviewer_assignment_id == branch_assignment
        session.add_all(
            IdentityPersonBinding(identity_id=identity_id, person_id=person_id)
            for identity_id in (branch_id, beneficiary)
        )

    current_conflict = setup.client.get(QUEUE, headers=branch)
    assert current_conflict.status_code == 200, current_conflict.text
    assert current_conflict.json()["items"] == []

    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        link_id = uuid4()
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=branch_id,
            action="identity.link.accepted",
            resource_type="identity_link_request",
            resource_id=link_id,
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            IdentityLinkRequest(
                id=link_id,
                kind="link",
                state="accepted",
                requester_id=beneficiary,
                target_id=branch_id,
                requester_audience="client",
                target_audience="admin",
                person_id=person_id,
                audit_record_id=audit.id,
                created_at=now - timedelta(minutes=1),
                expires_at=now + timedelta(minutes=9),
                accepted_at=now,
            )
        )
        session.flush()
        session.add_all(
            IdentityPersonEvent(
                person_id=person_id,
                identity_id=identity_id,
                request_id=link_id,
                event_type="linked",
                actor_id=branch_id,
                audience=audience,
                audit_record_id=audit.id,
            )
            for identity_id, audience in ((beneficiary, "client"), (branch_id, "admin"))
        )
        session.execute(
            delete(IdentityPersonBinding).where(IdentityPersonBinding.person_id == person_id)
        )

    historical_conflict = setup.client.get(QUEUE, headers=branch)
    assert historical_conflict.status_code == 200, historical_conflict.text
    assert historical_conflict.json()["items"] == []
