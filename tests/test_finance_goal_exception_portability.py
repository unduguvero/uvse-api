"""Keep an in-flight goal exception under its original Branch after a member move."""

import hashlib
from datetime import timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_goal_exceptions import Goal, _ordinary, _propose
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_share_capital_issuer_terms import _key
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import Membership, Organization

pytest_plugins = ("test_finance_goal_exceptions",)

_CLIENT_TRANSFERS = "/api/v1/client/community/membership-transfers"
_ADMIN_TRANSFERS = "/api/v1/admin/community/membership-transfers"
_EXCEPTIONS = "/api/v1/admin/grow/goal-withdrawal-exceptions"


@pytest.mark.postgres
def test_pending_exception_stays_with_original_branch_after_approved_move(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    _ordinary(setup, goal)
    case = _propose(setup, pg_engine, goal, kind="withdrawal", amount=2_000)

    with Session(pg_engine) as session, session.begin():
        destination_branch = Organization(
            id=uuid4(),
            kind="branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
            name="Synthetic goal portability Branch",
        )
        session.add(destination_branch)
        session.flush()
        destination_cbo = Organization(
            id=uuid4(),
            kind="cbo",
            parent_id=destination_branch.id,
            parent_kind="branch",
            name="Synthetic goal portability CBO",
        )
        session.add(destination_cbo)
        session.flush()
        destination_branch_id = destination_branch.id
        destination_cbo_id = destination_cbo.id

    destination_admin, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=destination_branch_id,
        kind="branch",
    )
    _add_recent_totp_proof(pg_engine, destination_admin)
    opened = setup.client.post(
        _CLIENT_TRANSFERS,
        headers=_key(goal.owner),
        json={
            "destination_cbo_id": str(destination_cbo_id),
            "expected_source_version": 1,
            "confirm_existing_ownership": True,
        },
    )
    assert opened.status_code == 201, opened.text
    transfer = opened.json()
    review_path = f"{_ADMIN_TRANSFERS}/{transfer['transfer_id']}/review"
    terms = {"terms_sha256": transfer["terms_sha256"], "decision": "approved"}
    source_review = setup.client.post(review_path, headers=_key(goal.branch), json=terms)
    assert source_review.status_code == 200, source_review.text
    assert source_review.json()["state"] == "pending"
    completed = setup.client.post(review_path, headers=_key(destination_admin), json=terms)
    assert completed.status_code == 200, completed.text
    assert completed.json()["state"] == "approved"

    stale_owner_read = setup.client.get(
        f"/api/v1/client/grow/goal-withdrawal-exceptions/{case['case_id']}",
        headers=goal.owner,
    )
    assert stale_owner_read.status_code == 403
    current_token = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        current_membership_id = UUID(completed.json()["destination_membership_id"])
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        session.add(
            IdentitySession(
                user_id=goal.owner_id,
                token_digest=hashlib.sha256(current_token.encode()).hexdigest(),
                audience="client",
                purpose="business",
                security_version=1,
                membership_id=current_membership_id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
    current_owner = {"Authorization": f"Bearer {current_token}"}
    owner_read = setup.client.get(
        f"/api/v1/client/grow/goal-withdrawal-exceptions/{case['case_id']}",
        headers=current_owner,
    )
    assert owner_read.status_code == 200, owner_read.text
    assert owner_read.json()["state"] == "pending"

    original_branch_page = setup.client.get(_EXCEPTIONS, headers=goal.branch)
    assert original_branch_page.status_code == 200, original_branch_page.text
    assert [item["case_id"] for item in original_branch_page.json()["items"]] == [case["case_id"]]
    assert setup.client.get(_EXCEPTIONS, headers=destination_admin).json()["items"] == []
    assert (
        setup.client.get(f"{_EXCEPTIONS}/{case['case_id']}", headers=destination_admin).status_code
        == 404
    )

    decision_path = f"{_EXCEPTIONS}/{case['case_id']}/decision"
    decision = setup.client.post(
        decision_path,
        headers=_key(goal.branch),
        json={"terms_digest": case["terms_digest"], "decision": "approve"},
    )
    assert decision.status_code == 200, decision.text
    assert decision.json()["state"] == "approved"
    assert decision.json()["withdrawal_id"] is not None

    with Session(pg_engine) as session:
        source_membership = session.get_one(Membership, goal.membership_id)
        destination_membership_id = UUID(completed.json()["destination_membership_id"])
        destination_membership = session.get_one(Membership, destination_membership_id)
        assert source_membership.state == "revoked"
        assert destination_membership.state == "active"
        assert destination_membership.user_id == goal.owner_id
        assert destination_membership.cbo_id == destination_cbo_id
        assert (
            session.scalar(
                select(Membership.id).where(
                    Membership.id == destination_membership_id,
                    Membership.user_id == goal.owner_id,
                )
            )
            is not None
        )
