"""Exercise personal-goal payment authority through its normal HTTP entry point."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from uuid import UUID

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_fixed_deposits import _publish_kyc_requirement
from test_finance_goal_exceptions import Goal, _key, _session_record
from test_finance_goal_exceptions import goal as goal
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _prepare_synthetic_goal_payment,
    _publish_synthetic_goal_debit_limits,
    _seed_contribution_client_member,
)
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_contribution_programs
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.models import Membership, Organization

pytestmark = pytest.mark.postgres


def _payment_rows(session: Session, goal: Goal) -> tuple[int | None, int | None, int | None]:
    return (
        session.scalar(
            select(func.count())
            .select_from(ContributionPaymentCommand)
            .where(ContributionPaymentCommand.cycle_id == goal.cycle_id)
        ),
        session.scalar(select(func.count()).select_from(FinanceJournalBatch)),
        session.scalar(select(func.count()).select_from(NotificationInboxItem)),
    )


def test_goal_payment_requires_pin_totp_and_debit_capacity_and_replays_exactly(
    setup: Setup,
    pg_engine: Engine,
    goal: Goal,
) -> None:
    path = f"{goal.cycle_path}/payments"
    request = {"participation_id": str(goal.participation_id), "amount_minor": "600"}
    exact = request | {"wallet_pin": "123456"}
    with Session(pg_engine) as session, session.begin():
        policy = _publish_synthetic_goal_debit_limits(
            session, transaction_minor=1_000, daily_minor=11_000, monthly_minor=12_500
        )
        before = _payment_rows(session, goal)
        login = _session_record(session, goal.owner)
        proof = session.get_one(MfaSessionProof, login.id)
        proof.verified_at -= timedelta(seconds=301)
        login_id = login.id
    missing = setup.client.post(path, headers=_key(goal.owner), json=request)
    assert missing.status_code == 422 and missing.json()["error"]["code"] == "wallet_pin_required"
    stale = setup.client.post(path, headers=_key(goal.owner), json=exact)
    assert stale.status_code == 403 and stale.json()["error"]["code"] == "mfa_recent_proof_required"
    with Session(pg_engine) as session, session.begin():
        assert _payment_rows(session, goal) == before
        proof = session.get_one(MfaSessionProof, login_id)
        proof.verified_at = session.execute(select(func.clock_timestamp())).scalar_one()
    wrong = setup.client.post(
        path, headers=_key(goal.owner), json=request | {"wallet_pin": "321654"}
    )
    assert wrong.status_code == 422 and wrong.json()["error"]["code"] == "wallet_pin_invalid"

    keys = [_key(goal.owner), _key(goal.owner)]
    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(
            executor.map(lambda key: setup.client.post(path, headers=key, json=exact), keys)
        )
    assert sorted(response.status_code for response in outcomes) == [201, 409]
    winning = next(index for index, response in enumerate(outcomes) if response.status_code == 201)
    assert outcomes[winning].json()["collected_minor"] == "10600"
    capped = setup.client.post(path, headers=_key(goal.owner), json=exact | {"amount_minor": "500"})
    assert (
        capped.status_code == 409
        and capped.json()["error"]["code"] == "finance_debit_daily_limit_exceeded"
    )
    with Session(pg_engine) as session, session.begin():
        paid = session.scalars(
            select(ContributionPaymentCommand).where(
                ContributionPaymentCommand.cycle_id == goal.cycle_id,
                ContributionPaymentCommand.amount_minor == 600,
            )
        ).one()
        audit = session.get_one(AuditRecord, paid.audit_record_id)
        assert audit.details["debit_limit_policy_id"] == str(policy)
        assert audit.details["purpose"] == "personal_goal_funding"
        assert session.get_one(FinanceWalletBalance, goal.wallet_id).posted_minor == 1_400
        proof = session.get_one(MfaSessionProof, login_id)
        proof.verified_at -= timedelta(seconds=301)
        after = _payment_rows(session, goal)
    replay = setup.client.post(path, headers=keys[winning], json=request)
    assert replay.status_code == 201 and replay.json() == outcomes[winning].json()
    conflict = setup.client.post(
        path, headers=keys[winning], json=request | {"amount_minor": "601"}
    )
    assert (
        conflict.status_code == 409
        and conflict.json()["error"]["code"] == "contribution_payment_idempotency_conflict"
    )
    with Session(pg_engine) as session:
        assert _payment_rows(session, goal) == after


def test_goal_payment_rechecks_branch_eligibility_after_journal_and_notification(
    setup: Setup, pg_engine: Engine, goal: Goal, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = finance_contribution_programs._notify
    staged: list[UUID] = []

    def notify_and_restrict(workflow: RequestWorkflow, **notice) -> None:
        original(workflow, **notice)
        staged.append(notice["audit_id"])
        now = workflow.session.execute(select(func.clock_timestamp())).scalar_one()
        _publish_kyc_requirement(
            workflow.session,
            setup,
            published_at=now - timedelta(days=2),
            notice_effective_at=now - timedelta(days=1),
        )

    path = f"{goal.cycle_path}/payments"
    request = {
        "participation_id": str(goal.participation_id),
        "amount_minor": "600",
        "wallet_pin": "123456",
    }
    request_key = _key(goal.owner)
    with Session(pg_engine) as session:
        before = _payment_rows(session, goal)
    with monkeypatch.context() as late:
        late.setattr(finance_contribution_programs, "_notify", notify_and_restrict)
        denied = setup.client.post(path, headers=request_key, json=request)
    assert (
        denied.status_code == 403 and denied.json()["error"]["code"] == "finance_member_restricted"
    )
    (rolled_back,) = staged
    with Session(pg_engine) as session:
        assert _payment_rows(session, goal) == before
        assert session.get(AuditRecord, rolled_back) is None
        assert session.get_one(ContributionCycle, goal.cycle_id).collected_minor == 10_000
        assert session.get_one(FinanceWalletBalance, goal.wallet_id).posted_minor == 2_000
    retried = setup.client.post(path, headers=request_key, json=request)
    assert retried.status_code == 201 and retried.json()["collected_minor"] == "10600"


def test_cosaver_funds_only_own_assignment_in_selected_goal_scope(
    setup: Setup,
    pg_engine: Engine,
    goal: Goal,
) -> None:
    cosaver, identity_id, own_membership = _seed_contribution_client_member(
        setup, pg_engine, email="scoped-synthetic-cosaver@example.test"
    )
    _prepare_synthetic_goal_payment(pg_engine, cosaver, identity_id)
    with Session(pg_engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=identity_id, amount_minor=2_000
        )
        program_participant = ContributionParticipation(
            program_id=goal.program_id,
            target_type="member",
            identity_id=identity_id,
            state="approved",
            assigned_minor=1_000,
        )
        other_cbo = Organization(
            kind="cbo",
            name="Synthetic other co-saver scope",
            parent_id=setup.branch_id,
            parent_kind="branch",
        )
        session.add_all((program_participant, other_cbo))
        session.flush()
        participant_id = program_participant.id
        owner_assignment = session.scalars(
            select(ContributionCycleParticipation).where(
                ContributionCycleParticipation.cycle_id == goal.cycle_id,
                ContributionCycleParticipation.participation_id == goal.participation_id,
            )
        ).one()
        owner_assignment.assigned_minor = 19_000
        session.get_one(ContributionParticipation, goal.participation_id).assigned_minor = 19_000
        other_membership = Membership(
            user_id=identity_id,
            cbo_id=other_cbo.id,
            state="active",
            starts_at=session.execute(select(func.clock_timestamp())).scalar_one(),
        )
        session.add_all(
            (
                ContributionCycleParticipation(
                    cycle_id=goal.cycle_id, participation_id=participant_id, assigned_minor=1_000
                ),
                other_membership,
            )
        )
        session.flush()
        login = _session_record(session, cosaver)
        login.membership_id = other_membership.id
        login_id = login.id
    path = f"{goal.cycle_path}/payments"
    request = {
        "participation_id": str(participant_id),
        "amount_minor": "700",
        "wallet_pin": "123456",
    }
    outside = setup.client.post(path, headers=_key(cosaver), json=request)
    assert outside.status_code == 404, outside.text
    unrelated = setup.client.post(path, headers=_key(goal.owner), json=request)
    assert unrelated.status_code == 404, unrelated.text

    with Session(pg_engine) as session, session.begin():
        session.get_one(type(login), login_id).membership_id = own_membership
    paid = setup.client.post(path, headers=_key(cosaver), json=request)
    assert paid.status_code == 201, paid.text
    with Session(pg_engine) as session:
        allocation = session.scalars(
            select(ContributionPaymentAllocation).where(
                ContributionPaymentAllocation.participation_id == participant_id
            )
        ).one()
        assert (
            allocation.payer_identity_id == identity_id and allocation.source_wallet_id == wallet_id
        )
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 1_300
        assert session.get_one(FinanceWalletBalance, goal.wallet_id).posted_minor == 2_000
