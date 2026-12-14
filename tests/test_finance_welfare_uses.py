"""Private welfare approval is bound to both authorities and existing custody."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from httpx2 import Response
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_merry_go_round_wallet_collection import _wait_for_backend_lock
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.welfare.custody import close_expired_welfare_funds
from uvse_api.domains.finance.welfare.models import WelfareFund
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.organizations.models import AdminAssignment, Organization


def _admin(engine: Engine, role: str, organization: UUID, kind: str) -> tuple[dict[str, str], UUID]:
    headers, assignment_id = kyc_reviewer(
        engine, role=role, organization_id=organization, kind=kind
    )
    assert assignment_id is not None
    _add_recent_totp_proof(engine, headers)
    return headers, assignment_id


def _open(
    setup: Setup,
    engine: Engine,
    leader: dict[str, str],
    *,
    target: int,
    partial: bool = False,
    residual: bool = False,
    deadline_seconds: int = 300,
) -> tuple[str, UUID, datetime, UUID]:
    _, beneficiary_id, membership_id = _seed_contribution_client_member(
        setup, engine, email=f"welfare-uses-{uuid4()}@example.test", group_id=setup.group_id
    )
    with Session(engine) as session:
        deadline = session.execute(select(func.clock_timestamp())).scalar_one() + timedelta(
            seconds=deadline_seconds
        )
    base = f"/api/v1/admin/finance/groups/{setup.group_id}/welfare-fund-proposals"
    proposal = setup.client.post(
        base,
        headers={**leader, "Idempotency-Key": token_urlsafe(24)},
        json={
            "beneficiary_id": str(beneficiary_id),
            "beneficiary_membership_id": str(membership_id),
            "purpose": "disaster",
            "target_minor": str(target),
            "closes_at": deadline.isoformat(),
            "allow_partial_before_target": partial,
            "allow_residual_beneficiary_payout": residual,
            "evidence_id": str(uuid4()),
            "evidence_sha256": "c" * 64,
        },
    )
    assert proposal.status_code == 201, proposal.text
    assert (proposal.json()["residual_terms_sha256"] is not None) is residual
    proposal_id = UUID(proposal.json()["proposal_id"])
    path = f"{base}/{proposal_id}/fund"
    opened = setup.client.put(path, headers=leader)
    assert opened.status_code == 200, opened.text
    return path, proposal_id, deadline, beneficiary_id


def _credit(engine: Engine, fund_id: UUID, amount: int) -> None:
    with Session(engine) as session, session.begin():
        fund = session.get_one(WelfareFund, fund_id)
        source = ensure_account(
            session,
            code="test:welfare:uses",
            name="Synthetic welfare deposit",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.welfare_custody",
            resource_type="finance_welfare_fund",
            resource_id=fund_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.welfare.custody",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(source, "debit", amount),
                JournalLine(fund.ledger_account_id, "credit", amount),
            ),
        )


def _body(amount: int, *, kind: str = "payout") -> dict[str, str]:
    return {
        "kind": kind,
        "amount_minor": str(amount),
        "evidence_id": str(uuid4()),
        "evidence_sha256": "b" * 64,
    }


@pytest.mark.postgres
@pytest.mark.parametrize(("target", "partial"), [(1000, False), (2000, True)])
def test_welfare_every_payout_requires_two_independent_exact_approvals(
    setup: Setup, pg_engine: Engine, target: int, partial: bool
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    cbo, _ = _admin(pg_engine, "cbo_admin", setup.cbo_id, "cbo")
    branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    path, fund_id, _, _ = _open(setup, pg_engine, leader, target=target, partial=partial)
    _credit(pg_engine, fund_id, 1000)
    cases = f"{path}/use-cases"
    key = {**leader, "Idempotency-Key": token_urlsafe(24)}
    body = _body(800)
    created = setup.client.post(cases, json=body, headers=key)
    assert created.status_code == 201, created.text
    case = created.json()
    assert setup.client.post(cases, json=body, headers=key).json() == case
    assert (
        setup.client.post(cases, json={**body, "amount_minor": "700"}, headers=key).status_code
        == 409
    )
    denied = setup.client.post(
        cases, json=_body(201), headers={**leader, "Idempotency-Key": token_urlsafe(24)}
    )
    assert denied.status_code == 409
    case_path = f"{cases}/{case['case_id']}"
    decision = f"{case_path}/decision"
    approve = {"case_sha256": case["case_sha256"], "decision": "approved"}
    assert setup.client.put(decision, json=approve, headers=leader).status_code == 403
    assert (
        setup.client.put(
            decision, json={**approve, "case_sha256": "0" * 64}, headers=cbo
        ).status_code
        == 409
    )
    first = setup.client.put(decision, json=approve, headers=cbo)
    assert first.status_code == 200, first.text
    assert first.json()["state"] == "pending"
    assert first.json()["cbo_decision"] == "approved"
    assert first.json()["branch_decision"] is None
    second = setup.client.put(decision, json=approve, headers=branch)
    assert second.status_code == 200, second.text
    assert second.json()["state"] == "approved"
    assert setup.client.put(decision, json=approve, headers=branch).json() == second.json()
    assert setup.client.get(case_path, headers=leader).json() == second.json()
    audit = setup.client.get(
        f"/api/v1/admin/audit?organization_id={setup.branch_id}", headers=branch
    )
    assert audit.status_code == 200, audit.text
    assert all(row["resource_type"] != "finance_welfare_use_case" for row in audit.json()["events"])
    assert setup.client.get(path, headers=leader).json()["restricted_balance_minor"] == "1000"
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(FinanceJournalBatch.source_type == "test.welfare.custody")
            )
            == 1
        )
    with (
        pytest.raises(DBAPIError, match="Welfare use evidence is immutable"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        session.execute(
            text("DELETE FROM uvse_finance_welfare_use_decision WHERE case_id = :case"),
            {"case": UUID(case["case_id"])},
        )


@pytest.mark.postgres
def test_welfare_reservation_serializes_and_linked_reviewers_cannot_fill_both_roles(
    setup: Setup, pg_engine: Engine
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    cbo, cbo_grant = _admin(pg_engine, "cbo_admin", setup.cbo_id, "cbo")
    branch, branch_grant = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    path, fund_id, _, _ = _open(setup, pg_engine, leader, target=1000)
    _credit(pg_engine, fund_id, 900)
    base = f"{path}/use-cases"
    attempted = setup.client.post(
        base, json=_body(800), headers={**leader, "Idempotency-Key": token_urlsafe(24)}
    )
    assert attempted.status_code == 409
    assert attempted.json()["error"]["code"] == "finance_welfare_partial_not_disclosed"
    _credit(pg_engine, fund_id, 100)

    def reserve() -> tuple[int, dict[str, str]]:
        result = setup.client.post(
            base, json=_body(800), headers={**leader, "Idempotency-Key": token_urlsafe(24)}
        )
        return result.status_code, result.json()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [pool.submit(reserve), pool.submit(reserve)]
        completed = [result.result(timeout=10) for result in results]
    assert sorted(status for status, _ in completed) == [201, 409]
    case = next(payload for status, payload in completed if status == 201)
    decision = f"{base}/{case['case_id']}/decision"
    approve = {"case_sha256": case["case_sha256"], "decision": "approved"}
    assert setup.client.put(decision, json=approve, headers=cbo).status_code == 200
    with Session(pg_engine) as session, session.begin():
        shared = VerifiedPerson(verification_method="manual_photo_id")
        session.add(shared)
        session.flush()
        for grant_id in (cbo_grant, branch_grant):
            assignment = session.get_one(AdminAssignment, grant_id)
            session.add(IdentityPersonBinding(identity_id=assignment.user_id, person_id=shared.id))
    rejected = setup.client.put(decision, json=approve, headers=branch)
    assert rejected.status_code == 403, rejected.text
    assert rejected.json()["error"]["code"] == "finance_welfare_review_independence_required"


@pytest.mark.postgres
def test_welfare_retry_waits_for_fund_before_identity_and_rechecks_active_hierarchy(
    setup: Setup, pg_engine: Engine
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    cbo, cbo_grant = _admin(pg_engine, "cbo_admin", setup.cbo_id, "cbo")
    branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    path, fund_id, _, _ = _open(setup, pg_engine, leader, target=1000)
    _credit(pg_engine, fund_id, 1000)
    created = setup.client.post(
        f"{path}/use-cases",
        json=_body(800),
        headers={**leader, "Idempotency-Key": token_urlsafe(24)},
    )
    assert created.status_code == 201, created.text
    case = created.json()
    case_path = f"{path}/use-cases/{case['case_id']}"
    decision = f"{case_path}/decision"
    approve = {"case_sha256": case["case_sha256"], "decision": "approved"}
    assert setup.client.put(decision, json=approve, headers=cbo).status_code == 200
    with ThreadPoolExecutor(max_workers=1) as pool:
        with Session(pg_engine) as session, session.begin():
            session.get_one(WelfareFund, fund_id, with_for_update=True)
            blocker = session.execute(select(func.pg_backend_pid())).scalar_one()
            pending = pool.submit(setup.client.put, decision, json=approve, headers=cbo)
            _wait_for_backend_lock(pg_engine, blocker)
            cbo_id = session.get_one(AdminAssignment, cbo_grant).user_id
            session.get_one(Identity, cbo_id, with_for_update={"nowait": True})
        assert pending.result(timeout=10).status_code == 200
    assert setup.client.put(decision, json=approve, headers=branch).status_code == 200
    with Session(pg_engine) as session, session.begin():
        session.get_one(Organization, setup.group_id).state = "inactive"
    assert setup.client.get(case_path, headers=branch).status_code == 403
    assert setup.client.put(decision, json=approve, headers=branch).status_code == 403


@pytest.mark.postgres
def test_welfare_closed_balance_requires_disclosed_residual_case_and_both_decisions(
    setup: Setup, pg_engine: Engine
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    cbo, _ = _admin(pg_engine, "cbo_admin", setup.cbo_id, "cbo")
    branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    allowed, fund_id, deadline, _ = _open(
        setup, pg_engine, leader, target=900, residual=True, deadline_seconds=20
    )
    declined, other_id, other_deadline, _ = _open(
        setup, pg_engine, leader, target=900, deadline_seconds=20
    )
    _credit(pg_engine, fund_id, 1000)
    _credit(pg_engine, other_id, 1000)

    def residual_case(path: str) -> Response:
        return setup.client.post(
            f"{path}/use-cases",
            json=_body(1000, kind="residual_beneficiary"),
            headers={**leader, "Idempotency-Key": token_urlsafe(24)},
        )

    earlier = setup.client.post(
        f"{allowed}/use-cases",
        json=_body(1000),
        headers={**leader, "Idempotency-Key": token_urlsafe(24)},
    )
    assert earlier.status_code == 201, earlier.text
    with pg_engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        timeout = monotonic() + 24
        while connection.execute(select(func.clock_timestamp())).scalar_one() < max(
            deadline, other_deadline
        ):
            assert monotonic() < timeout
            sleep(0.05)
    assert close_expired_welfare_funds(pg_engine, environment="test") == 2
    assert residual_case(declined).status_code == 409
    requested = residual_case(allowed)
    assert requested.status_code == 201, requested.text
    case = requested.json()
    decision = f"{allowed}/use-cases/{case['case_id']}/decision"
    approve = {"case_sha256": case["case_sha256"], "decision": "approved"}
    assert setup.client.put(decision, json=approve, headers=branch).json()["state"] == "pending"
    final = setup.client.put(decision, json=approve, headers=cbo)
    assert final.status_code == 200, final.text
    assert final.json()["state"] == "approved"
    assert setup.client.get(allowed, headers=leader).json()["restricted_balance_minor"] == "1000"
    assert setup.client.get(declined, headers=leader).json()["restricted_balance_minor"] == "1000"
