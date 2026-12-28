"""Keep an in-flight goal exception under its original Branch after a member move."""

import hashlib
from datetime import timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from conftest import downgrade_migration_step
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_goal_exceptions import Goal, _ordinary, _propose, _propose_body
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_share_capital_issuer_terms import _key
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.finance.contribution_programs.models import (
    ContributionEscrowAccount,
    ContributionGoalException,
    ContributionGoalWithdrawal,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import Membership, Organization

pytest_plugins = ("test_finance_goal_exceptions",)

_CLIENT_TRANSFERS = "/api/v1/client/community/membership-transfers"
_ADMIN_TRANSFERS = "/api/v1/admin/community/membership-transfers"
_EXCEPTIONS = "/api/v1/admin/grow/goal-withdrawal-exceptions"


def _destination_scope(setup: Setup, pg_engine: Engine, *, label: str) -> tuple[UUID, UUID]:
    with Session(pg_engine) as session, session.begin():
        branch = Organization(
            id=uuid4(),
            kind="branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
            name=f"Synthetic {label} Branch",
        )
        session.add(branch)
        session.flush()
        cbo = Organization(
            id=uuid4(),
            kind="cbo",
            parent_id=branch.id,
            parent_kind="branch",
            name=f"Synthetic {label} CBO",
        )
        session.add(cbo)
        session.flush()
        return branch.id, cbo.id


def _move_member(
    setup: Setup,
    *,
    owner: dict[str, str],
    source_admin: dict[str, str],
    destination_admin: dict[str, str],
    destination_cbo_id: UUID,
    source_version: int,
) -> dict[str, object]:
    opened = setup.client.post(
        _CLIENT_TRANSFERS,
        headers=_key(owner),
        json={
            "destination_cbo_id": str(destination_cbo_id),
            "expected_source_version": source_version,
            "confirm_existing_ownership": True,
        },
    )
    assert opened.status_code == 201, opened.text
    transfer = opened.json()
    review_path = f"{_ADMIN_TRANSFERS}/{transfer['transfer_id']}/review"
    terms = {"terms_sha256": transfer["terms_sha256"], "decision": "approved"}
    source_review = setup.client.post(review_path, headers=_key(source_admin), json=terms)
    assert source_review.status_code == 200, source_review.text
    assert source_review.json()["state"] == "pending"
    completed = setup.client.post(review_path, headers=_key(destination_admin), json=terms)
    assert completed.status_code == 200, completed.text
    assert completed.json()["state"] == "approved"
    return completed.json()


def _current_member_session(
    pg_engine: Engine, *, owner_id: UUID, membership_id: UUID
) -> dict[str, str]:
    token = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        factor = session.scalar(select(MfaFactor).where(MfaFactor.user_id == owner_id))
        assert now is not None and factor is not None
        record = IdentitySession(
            user_id=owner_id,
            token_digest=hashlib.sha256(token.encode()).hexdigest(),
            audience="client",
            purpose="business",
            security_version=1,
            membership_id=membership_id,
            created_at=now,
            expires_at=now + timedelta(hours=1),
        )
        session.add(record)
        session.flush()
        session.add(
            MfaSessionProof(
                session_id=record.id,
                user_id=owner_id,
                factor_id=factor.id,
                factor_revision=factor.revision,
                security_version=1,
                audience="client",
                method="totp",
                verified_at=now,
            )
        )
    return {"Authorization": f"Bearer {token}"}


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
    current_owner = _current_member_session(
        pg_engine,
        owner_id=goal.owner_id,
        membership_id=UUID(str(completed.json()["destination_membership_id"])),
    )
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
        destination_membership_id = UUID(str(completed.json()["destination_membership_id"]))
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


@pytest.mark.postgres
def test_new_moved_goal_exception_uses_current_branch_and_original_escrow_after_further_move(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    _ordinary(setup, goal)
    reviewer_branch_id, reviewer_cbo_id = _destination_scope(
        setup, pg_engine, label="Goal reviewer"
    )
    reviewer_admin, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=reviewer_branch_id,
        kind="branch",
    )
    _add_recent_totp_proof(pg_engine, reviewer_admin)
    first_move = _move_member(
        setup,
        owner=goal.owner,
        source_admin=goal.branch,
        destination_admin=reviewer_admin,
        destination_cbo_id=reviewer_cbo_id,
        source_version=1,
    )
    reviewer_member = _current_member_session(
        pg_engine,
        owner_id=goal.owner_id,
        membership_id=UUID(str(first_move["destination_membership_id"])),
    )

    request_body = _propose_body(pg_engine, goal, kind="withdrawal", amount=2_000)
    request = setup.client.post(
        f"{goal.cycle_path}/withdrawal-exceptions",
        headers=_key(reviewer_member),
        json=request_body,
    )
    assert request.status_code == 201, request.text
    case = request.json()
    with Session(pg_engine) as session:
        record = session.get_one(ContributionGoalException, UUID(case["case_id"]))
        escrow = session.get_one(ContributionEscrowAccount, record.escrow_id)
        assert record.branch_id == reviewer_branch_id
        assert record.member_scope_id == reviewer_cbo_id
        assert record.membership_id == UUID(str(first_move["destination_membership_id"]))
        assert escrow.branch_organization_id == setup.branch_id

    with pg_engine.connect() as connection, connection.begin():
        with pytest.raises(RuntimeError, match="separate reviewer and custody Branches"):
            downgrade_migration_step(connection, "0160_goal_exc_branch_review")

    later_branch_id, later_cbo_id = _destination_scope(setup, pg_engine, label="Later move")
    later_admin, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=later_branch_id,
        kind="branch",
    )
    _add_recent_totp_proof(pg_engine, later_admin)
    second_move = _move_member(
        setup,
        owner=reviewer_member,
        source_admin=reviewer_admin,
        destination_admin=later_admin,
        destination_cbo_id=later_cbo_id,
        source_version=1,
    )
    later_member = _current_member_session(
        pg_engine,
        owner_id=goal.owner_id,
        membership_id=UUID(str(second_move["destination_membership_id"])),
    )
    owner_read = setup.client.get(
        f"/api/v1/client/grow/goal-withdrawal-exceptions/{case['case_id']}",
        headers=later_member,
    )
    assert owner_read.status_code == 200, owner_read.text

    reviewer_page = setup.client.get(_EXCEPTIONS, headers=reviewer_admin)
    assert reviewer_page.status_code == 200, reviewer_page.text
    assert [item["case_id"] for item in reviewer_page.json()["items"]] == [case["case_id"]]
    for wrong_branch_admin in (goal.branch, later_admin):
        page = setup.client.get(_EXCEPTIONS, headers=wrong_branch_admin)
        assert page.status_code == 200, page.text
        assert page.json()["items"] == []
        assert (
            setup.client.get(
                f"{_EXCEPTIONS}/{case['case_id']}", headers=wrong_branch_admin
            ).status_code
            == 404
        )

    decision = setup.client.post(
        f"{_EXCEPTIONS}/{case['case_id']}/decision",
        headers=_key(reviewer_admin),
        json={"terms_digest": case["terms_digest"], "decision": "approve"},
    )
    assert decision.status_code == 200, decision.text
    assert decision.json()["state"] == "approved"
    assert decision.json()["withdrawal_id"] is not None

    with Session(pg_engine) as session:
        record = session.get_one(ContributionGoalException, UUID(case["case_id"]))
        escrow = session.get_one(ContributionEscrowAccount, record.escrow_id)
        receipt = session.get_one(
            ContributionGoalWithdrawal,
            UUID(decision.json()["withdrawal_id"]),
        )
        wallet = session.get_one(FinanceWallet, goal.wallet_id)
        batch = session.get_one(FinanceJournalBatch, receipt.journal_batch_id)
        entries = session.scalars(
            select(FinanceJournalEntry).where(FinanceJournalEntry.journal_batch_id == batch.id)
        )
        assert record.branch_id == reviewer_branch_id
        assert escrow.branch_organization_id == setup.branch_id
        assert receipt.exception_id == record.id
        assert receipt.amount_minor == 2_000 and receipt.destination_wallet_id == wallet.id
        assert {(line.account_id, line.direction, line.amount_minor) for line in entries} == {
            (escrow.ledger_account_id, "debit", 2_000),
            (wallet.ledger_account_id, "credit", 2_000),
        }
