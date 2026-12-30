"""A funded personal goal keeps its original escrow after an approved Branch move."""

from hashlib import sha256
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_goal_continuation import _complete_target
from test_finance_goal_exceptions import Goal, _key
from test_finance_goal_exceptions import goal as goal
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.finance.contribution_programs.models import ContributionCycle
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import Organization


@pytest.mark.postgres
def test_personal_goal_owner_keeps_funding_withdrawal_and_continuation_after_branch_move(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    revision, deadline = _complete_target(setup, pg_engine, goal)
    with Session(pg_engine) as session, session.begin():
        branch = Organization(
            kind="branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
            name="Synthetic new goal owner Branch",
        )
        session.add(branch)
        session.flush()
        branch_id = branch.id
        cbo = Organization(
            kind="cbo", parent_id=branch_id, parent_kind="branch", name="Synthetic move destination"
        )
        session.add(cbo)
        session.flush()
        cbo_id = cbo.id
        cycle = session.get_one(ContributionCycle, goal.cycle_id)
        escrow_id = cycle.escrow_account_id
        owner_balance = session.get_one(FinanceWalletBalance, goal.wallet_id).posted_minor
        journal_count = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
    destination, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=branch_id, kind="branch"
    )
    _add_recent_totp_proof(pg_engine, destination)
    opened = setup.client.post(
        "/api/v1/client/community/membership-transfers",
        headers=_key(goal.owner),
        json={
            "destination_cbo_id": str(cbo_id),
            "expected_source_version": 1,
            "confirm_existing_ownership": True,
        },
    )
    assert opened.status_code == 201, opened.text
    case = opened.json()
    review = f"/api/v1/admin/community/membership-transfers/{case['transfer_id']}/review"
    body = {"terms_sha256": case["terms_sha256"], "decision": "approved"}
    assert setup.client.post(review, headers=goal.branch, json=body).status_code == 200
    moved = setup.client.post(review, headers=destination, json=body)
    assert moved.status_code == 200 and moved.json()["state"] == "approved", moved.text
    replacement = UUID(moved.json()["destination_membership_id"])

    secret = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        original = session.scalars(
            select(IdentitySession).where(IdentitySession.user_id == goal.owner_id)
        ).one()
        proof = session.get_one(MfaSessionProof, original.id)
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        session_id = uuid4()
        session.add(
            IdentitySession(
                id=session_id,
                user_id=goal.owner_id,
                audience="client",
                purpose="business",
                membership_id=replacement,
                security_version=original.security_version,
                token_digest=sha256(secret.encode()).hexdigest(),
                created_at=now,
                expires_at=original.expires_at,
            )
        )
        session.flush()
        session.add(
            MfaSessionProof(
                session_id=session_id,
                user_id=goal.owner_id,
                factor_id=proof.factor_id,
                factor_revision=proof.factor_revision,
                security_version=original.security_version,
                audience="client",
                method="totp",
                verified_at=now,
            )
        )
    current = {"Authorization": f"Bearer {secret}"}
    foreign, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="other-goal-owner@example.test"
    )
    denied = setup.client.get(f"{goal.cycle_path}/withdrawals", headers=foreign)
    assert denied.status_code == 404, denied.text
    listed = setup.client.get("/api/v1/client/grow/contribution-programs", headers=current)
    assert listed.status_code == 200, listed.text
    assert [entry["program_id"] for entry in listed.json()["items"]] == [str(goal.program_id)]
    renewed = setup.client.post(
        f"{goal.cycle_path}/goal-continuation",
        headers=_key(current),
        json={
            "action": "rollover",
            "expected_version": revision,
            "due_at": deadline,
            "target_minor": "25000",
            "wallet_pin": "123456",
        },
    )
    assert renewed.status_code == 201, renewed.text
    withdrawn = setup.client.post(
        f"{goal.cycle_path}/withdrawals",
        headers=_key(current),
        json={"amount_minor": "1000", "wallet_pin": "123456"},
    )
    assert withdrawn.status_code == 201, withdrawn.text
    assert withdrawn.json()["balance_minor"] == "19000"
    paid = setup.client.post(
        f"{goal.cycle_path}/payments",
        headers=_key(current),
        json={
            "participation_id": str(goal.participation_id),
            "amount_minor": "500",
            "wallet_pin": "123456",
        },
    )
    assert paid.status_code == 201, paid.text
    assert paid.json()["collected_minor"] == "19500"
    with Session(pg_engine) as session:
        assert session.get_one(ContributionCycle, goal.cycle_id).escrow_account_id == escrow_id
        assert (
            session.get_one(FinanceWalletBalance, goal.wallet_id).posted_minor
            == owner_balance + 500
        )
        assert journal_count is not None
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == journal_count + 2
        )
