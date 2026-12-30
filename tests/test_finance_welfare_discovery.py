"""Welfare discovery is scoped, private, and read-only."""

from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from test_finance_welfare_contributions import (
    prepare_welfare_payer,
    record_synthetic_welfare_contribution,
)
from test_finance_welfare_contributions import welfare_pin_settings as welfare_pin_settings
from test_finance_welfare_funds import proposal_with_evidence
from test_finance_welfare_uses import _admin, _custodied_body, _open, _read_evidence
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.finance.welfare.models import WelfareFund
from uvse_api.domains.finance.welfare.settlement_models import WelfareSettlement
from uvse_api.domains.finance.welfare.use_models import WelfareUseCase, WelfareUseDecision
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.organizations.models import AdminAssignment

pytestmark = pytest.mark.usefixtures("welfare_pin_settings")


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


def _propose_only(setup: Setup, engine, leader: dict[str, str]) -> tuple[UUID, UUID]:
    _, beneficiary_id, membership_id = _seed_contribution_client_member(
        setup,
        engine,
        email=f"welfare-discovery-{uuid4()}@example.test",
        group_id=setup.group_id,
    )
    path = f"/api/v1/admin/finance/groups/{setup.group_id}/welfare-fund-proposals"
    response = setup.client.post(
        path,
        headers=_key(leader),
        json=proposal_with_evidence(
            setup,
            path,
            leader,
            {
                "beneficiary_id": str(beneficiary_id),
                "beneficiary_membership_id": str(membership_id),
                "purpose": "medical",
                "target_minor": "2500",
                "closes_at": (datetime.now(UTC) + timedelta(days=3)).isoformat(),
                "allow_partial_before_target": False,
            },
        ),
    )
    assert response.status_code == 201, response.text
    return UUID(response.json()["proposal_id"]), beneficiary_id


@pytest.mark.postgres
def test_group_leader_discovers_only_scoped_private_fund_projections_without_opening_funds(
    setup: Setup, pg_engine
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    proposal_id, beneficiary_id = _propose_only(setup, pg_engine, leader)
    path = f"/api/v1/admin/finance/groups/{setup.group_id}/welfare-fund-proposals"

    page = setup.client.get(path, headers=leader)
    assert page.status_code == 200, page.text
    assert page.headers["cache-control"] == "no-store"
    assert page.json()["has_more"] is False
    item = page.json()["items"][0]
    assert item["proposal_id"] == str(proposal_id)
    assert item["state"] == "proposed"
    assert item["recognized_funding_minor"] == "0"
    assert item["restricted_balance_minor"] == "0"
    assert item["beneficiary_verified"] is True
    assert "beneficiary_id" not in item
    assert "beneficiary_membership_id" not in item
    assert "evidence_id" not in item
    assert "evidence_sha256" not in item
    assert str(beneficiary_id) not in page.text

    branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    denied = setup.client.get(path, headers=branch)
    assert denied.status_code == 403
    invalid_cursor = setup.client.get(
        path, headers=leader, params={"before_proposal_id": str(uuid4())}
    )
    assert invalid_cursor.status_code == 404
    with Session(pg_engine) as session:
        assert session.get(WelfareFund, proposal_id) is None
        assert session.scalar(select(func.count()).select_from(WelfareUseCase)) == 0


@pytest.mark.postgres
def test_client_fund_discovery_uses_only_current_membership_and_matches_scoped_detail(
    setup: Setup, pg_engine
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    _, fund_id, _, _ = _open(setup, pg_engine, leader, target=1000)
    payer, _ = prepare_welfare_payer(setup, pg_engine, amount_minor=1500)
    outside, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="welfare-discovery-outside@example.test"
    )
    path = "/api/v1/client/finance/welfare-funds"

    page = setup.client.get(path, headers=payer)
    assert page.status_code == 200, page.text
    assert page.headers["cache-control"] == "no-store"
    assert len(page.json()["items"]) == 1
    item = page.json()["items"][0]
    assert item["fund_id"] == str(fund_id)
    assert item["state"] == "open"
    assert item["restricted_balance_minor"] == "0"
    assert item["beneficiary_verified"] is True
    assert "beneficiary_id" not in item
    assert "evidence_id" not in item
    detail = setup.client.get(f"/api/v1/client/finance/welfare-funds/{fund_id}", headers=payer)
    assert detail.status_code == 200, detail.text
    assert item["purpose"] == detail.json()["purpose"] == "disaster"
    assert item["disclosure_sha256"] == detail.json()["disclosure_sha256"]
    assert "beneficiary_id" not in detail.json()
    assert "evidence_id" not in detail.json()
    hidden = setup.client.get(path, headers=outside)
    assert hidden.status_code == 200, hidden.text
    assert hidden.json()["items"] == []
    assert hidden.json()["has_more"] is False


@pytest.mark.postgres
def test_reviewer_queue_is_selected_side_scoped_read_only_and_tracks_exact_pending_case(
    setup: Setup, pg_engine
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    cbo, cbo_grant = _admin(pg_engine, "cbo_admin", setup.cbo_id, "cbo")
    branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    fund_path, fund_id, _, _ = _open(setup, pg_engine, leader, target=1000)
    record_synthetic_welfare_contribution(setup, pg_engine, fund_id, 1000)
    requested = setup.client.post(
        f"{fund_path}/use-cases",
        headers=_key(leader),
        json=_custodied_body(setup, fund_path, leader, 1000),
    )
    assert requested.status_code == 201, requested.text
    case_id = UUID(requested.json()["case_id"])
    queue_path = "/api/v1/admin/finance/welfare/review-queue"

    with Session(pg_engine) as session:
        before_decisions = session.scalar(select(func.count()).select_from(WelfareUseDecision))
        before_settlements = session.scalar(select(func.count()).select_from(WelfareSettlement))
    cbo_page = setup.client.get(queue_path, headers=cbo)
    branch_page = setup.client.get(queue_path, headers=branch)
    assert cbo_page.status_code == 200, cbo_page.text
    assert branch_page.status_code == 200, branch_page.text
    assert cbo_page.headers["cache-control"] == "no-store"
    cbo_item = cbo_page.json()["items"][0]
    branch_item = branch_page.json()["items"][0]
    assert cbo_page.json()["review_side"] == "cbo"
    assert branch_page.json()["review_side"] == "branch"
    assert cbo_item["case_id"] == str(case_id)
    assert cbo_item["proposal_id"] == str(fund_id)
    assert cbo_item["group_id"] == str(setup.group_id)
    assert cbo_item["kind"] == "payout"
    assert cbo_item["amount_minor"] == "1000"
    assert cbo_item["case_sha256"] == requested.json()["case_sha256"]
    assert cbo_item["restricted_balance_minor"] == "1000"
    assert cbo_item["target_met"] is True
    assert cbo_item["beneficiary_verified"] is True
    assert cbo_item["cbo_decision"] is None
    assert cbo_item["branch_decision"] is None
    assert "evidence_id" not in cbo_item
    assert "evidence_sha256" not in cbo_item
    assert "beneficiary_id" not in cbo_item
    assert branch_item["case_id"] == str(case_id)
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(WelfareUseDecision)) == before_decisions
        )
        assert (
            session.scalar(select(func.count()).select_from(WelfareSettlement))
            == before_settlements
        )

    decision = {
        "case_sha256": cbo_item["case_sha256"],
        "decision": "approved",
    }
    case_path = f"{fund_path}/use-cases/{case_id}"
    _read_evidence(setup, case_path, cbo)
    _read_evidence(setup, case_path, branch)
    recorded = setup.client.put(f"{case_path}/decision", headers=cbo, json=decision)
    assert recorded.status_code == 200, recorded.text
    cbo_after = setup.client.get(queue_path, headers=cbo)
    branch_after = setup.client.get(queue_path, headers=branch)
    assert cbo_after.status_code == 200, cbo_after.text
    assert cbo_after.json()["items"] == []
    assert len(branch_after.json()["items"]) == 1
    assert branch_after.json()["items"][0]["cbo_decision"] == "approved"

    with Session(pg_engine) as session, session.begin():
        prior = session.get_one(AdminAssignment, cbo_grant)
        prior.state = "revoked"
        prior.revoked_at = datetime.now(UTC)
        prior.version += 1
    stale = setup.client.get(queue_path, headers=branch)
    assert stale.status_code == 200, stale.text
    assert stale.json()["items"] == []
    stale_cursor = setup.client.get(
        queue_path, headers=branch, params={"before_case_id": str(case_id)}
    )
    assert stale_cursor.status_code == 404, stale_cursor.text
    branch_decision = setup.client.put(f"{case_path}/decision", headers=branch, json=decision)
    assert branch_decision.status_code == 409, branch_decision.text
    assert branch_decision.json()["error"]["code"] == "finance_welfare_review_stale"

    without_recent_mfa, _ = kyc_reviewer(
        pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo"
    )
    no_proof = setup.client.get(queue_path, headers=without_recent_mfa)
    assert no_proof.status_code == 403
    assert no_proof.json()["error"]["code"] == "mfa_recent_proof_required"
    assert setup.client.get(queue_path, headers=leader).status_code == 403


@pytest.mark.postgres
def test_welfare_review_paginates_only_visible_cases_and_rejects_hidden_cursor(
    setup: Setup, pg_engine
) -> None:
    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    cbo, cbo_grant = _admin(pg_engine, "cbo_admin", setup.cbo_id, "cbo")

    def create_case() -> tuple[str, UUID]:
        path, fund_id, _, beneficiary = _open(setup, pg_engine, leader, target=1000)
        record_synthetic_welfare_contribution(setup, pg_engine, fund_id, 1000)
        created = setup.client.post(
            f"{path}/use-cases",
            headers=_key(leader),
            json=_custodied_body(setup, path, leader, 1000),
        )
        assert created.status_code == 201, created.text
        return created.json()["case_id"], beneficiary

    oldest, _ = create_case()
    hidden, conflicted_beneficiary = create_case()
    newest, _ = create_case()
    with Session(pg_engine) as session, session.begin():
        linked = VerifiedPerson(verification_method="manual_photo_id")
        session.add(linked)
        session.flush()
        reviewer = session.get_one(AdminAssignment, cbo_grant)
        session.add_all(
            (
                IdentityPersonBinding(identity_id=reviewer.user_id, person_id=linked.id),
                IdentityPersonBinding(identity_id=conflicted_beneficiary, person_id=linked.id),
            )
        )

    queue_path = "/api/v1/admin/finance/welfare/review-queue"
    first = setup.client.get(queue_path, headers=cbo, params={"limit": 1})
    assert first.status_code == 200, first.text
    assert [item["case_id"] for item in first.json()["items"]] == [newest]
    assert first.json()["has_more"] is True
    assert first.json()["next_before_case_id"] == newest
    second = setup.client.get(
        queue_path, headers=cbo, params={"limit": 1, "before_case_id": newest}
    )
    assert second.status_code == 200, second.text
    assert [item["case_id"] for item in second.json()["items"]] == [oldest]
    assert second.json()["has_more"] is False
    assert second.json()["next_before_case_id"] is None
    denied = setup.client.get(queue_path, headers=cbo, params={"before_case_id": hidden})
    unknown = setup.client.get(queue_path, headers=cbo, params={"before_case_id": str(uuid4())})
    assert denied.status_code == unknown.status_code == 404
    assert denied.json()["error"]["code"] == unknown.json()["error"]["code"]
