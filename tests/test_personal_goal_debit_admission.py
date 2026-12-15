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
from uvse_api.domains.finance.contribution_programs import service as contribution_service
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCloseoutRequest,
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionGoalWithdrawal,
    ContributionGoalWithdrawalQuota,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionRefund,
)
from uvse_api.domains.finance.contribution_programs.service import (
    PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.sessions.models import IdentitySession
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


def _assigned_cosaver(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> tuple[dict[str, str], UUID, UUID, UUID, UUID]:
    cosaver, identity_id, own_membership = _seed_contribution_client_member(
        setup, pg_engine, email="scoped-synthetic-cosaver@example.com"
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
        session.add(program_participant)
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
        session.add(
            ContributionCycleParticipation(
                cycle_id=goal.cycle_id, participation_id=participant_id, assigned_minor=1_000
            )
        )
    return cosaver, identity_id, own_membership, participant_id, wallet_id


def test_cosaver_funds_only_own_assignment_in_selected_goal_scope(
    setup: Setup,
    pg_engine: Engine,
    goal: Goal,
) -> None:
    cosaver, identity_id, own_membership, participant_id, wallet_id = _assigned_cosaver(
        setup, pg_engine, goal
    )
    with Session(pg_engine) as session, session.begin():
        other_cbo = Organization(
            kind="cbo",
            name="Synthetic other co-saver scope",
            parent_id=setup.branch_id,
            parent_kind="branch",
        )
        session.add(other_cbo)
        session.flush()
        other_membership = Membership(
            user_id=identity_id,
            cbo_id=other_cbo.id,
            state="active",
            starts_at=session.execute(select(func.clock_timestamp())).scalar_one(),
        )
        session.add(other_membership)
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
        session.get_one(IdentitySession, login_id).membership_id = own_membership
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
        journal_count = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
        cycle_version = session.get_one(ContributionCycle, goal.cycle_id).version

    denied = setup.client.post(
        f"{goal.cycle_path}/withdrawals",
        headers=_key(goal.owner),
        json={"amount_minor": "100", "wallet_pin": "123456"},
    )
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journal_count
        )
        assert session.scalar(select(func.count()).select_from(ContributionGoalWithdrawal)) == 0
        assert (
            session.scalar(select(func.count()).select_from(ContributionGoalWithdrawalQuota)) == 0
        )
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 1_300
        assert session.get_one(FinanceWalletBalance, goal.wallet_id).posted_minor == 2_000
        assert session.get_one(ContributionCycle, goal.cycle_id).collected_minor == 10_700

    closeout = setup.client.post(
        f"{goal.cycle_path}/closeout",
        headers=_key(goal.owner),
        json={
            "request_type": "end",
            "expected_cycle_version": cycle_version,
            "reason": "Return each contribution to its original payer.",
        },
    )
    assert closeout.status_code == 201, closeout.text
    decision = setup.client.post(
        f"/api/v1/admin/grow/contribution-closeouts/{closeout.json()['closeout_id']}/decision",
        headers=_key(goal.cbo),
        json={"decision": "approve", "expected_cycle_version": closeout.json()["cycle_version"]},
    )
    assert decision.status_code == 200 and decision.json()["resolution_type"] == "refund", (
        decision.text
    )
    with Session(pg_engine) as session:
        refunds = session.scalars(
            select(ContributionRefund)
            .join(ContributionPaymentAllocation)
            .where(ContributionPaymentAllocation.cycle_id == goal.cycle_id)
        ).all()
        assert {row.destination_wallet_id: row.amount_minor for row in refunds} == {
            goal.wallet_id: 10_000,
            wallet_id: 700,
        }
        refund_ids = [row.id for row in refunds]
    for refund_id in refund_ids:
        for authority, admin in (("branch_custodian", goal.branch), ("owner_admin", goal.cbo)):
            approved = setup.client.post(
                f"/api/v1/admin/grow/contribution-refunds/{refund_id}/approve/{authority}",
                headers=_key(admin),
            )
            assert approved.status_code == 200, approved.text
        assert approved.json()["state"] == "posted"
    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 2_000
        assert session.get_one(FinanceWalletBalance, goal.wallet_id).posted_minor == 12_000
        assert session.get_one(ContributionCycle, goal.cycle_id).state == "cancelled"


def test_cosaver_cannot_add_funds_after_owner_withdrawal(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    cosaver, _, _, participant_id, wallet_id = _assigned_cosaver(setup, pg_engine, goal)
    withdrawal = setup.client.post(
        f"{goal.cycle_path}/withdrawals",
        headers=_key(goal.owner),
        json={"amount_minor": "1000", "wallet_pin": "123456"},
    )
    assert withdrawal.status_code == 201, withdrawal.text
    with Session(pg_engine) as session:
        before = _payment_rows(session, goal)
        cycle_version = session.get_one(ContributionCycle, goal.cycle_id).version

    denied = setup.client.post(
        f"{goal.cycle_path}/payments",
        headers=_key(cosaver),
        json={
            "participation_id": str(participant_id),
            "amount_minor": "500",
            "wallet_pin": "123456",
        },
    )
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED
    with Session(pg_engine) as session:
        assert _payment_rows(session, goal) == before
        assert session.get_one(FinanceWalletBalance, goal.wallet_id).posted_minor == 3_000
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 2_000
        cycle = session.get_one(ContributionCycle, goal.cycle_id)
        assert cycle.collected_minor == 9_000 and cycle.version == cycle_version
        quota = session.scalars(select(ContributionGoalWithdrawalQuota)).one()
        assert quota.member_identity_id == goal.owner_id and quota.withdrawal_count == 1

    owner_payment = setup.client.post(
        f"{goal.cycle_path}/payments",
        headers=_key(goal.owner),
        json={
            "participation_id": str(goal.participation_id),
            "amount_minor": "500",
            "wallet_pin": "123456",
        },
    )
    assert owner_payment.status_code == 201, owner_payment.text
    assert owner_payment.json()["collected_minor"] == "9500"


def test_owner_cannot_top_up_legacy_mixed_goal_after_withdrawal(
    setup: Setup, pg_engine: Engine, goal: Goal, monkeypatch: pytest.MonkeyPatch
) -> None:
    cosaver, _, _, participant_id, wallet_id = _assigned_cosaver(setup, pg_engine, goal)
    path = f"{goal.cycle_path}/payments"
    funded = setup.client.post(
        path,
        headers=_key(cosaver),
        json={
            "participation_id": str(participant_id),
            "amount_minor": "700",
            "wallet_pin": "123456",
        },
    )
    assert funded.status_code == 201, funded.text
    # Produce the retained ledger and quota history from before mixed withdrawals were held.
    with monkeypatch.context() as legacy:
        legacy.setattr(
            contribution_service,
            "_require_personal_goal_owner_funding",
            lambda _session, *, program, cycle: None,
        )
        withdrawal = setup.client.post(
            f"{goal.cycle_path}/withdrawals",
            headers=_key(goal.owner),
            json={"amount_minor": "1000", "wallet_pin": "123456"},
        )
    assert withdrawal.status_code == 201, withdrawal.text
    with Session(pg_engine) as session:
        before = _payment_rows(session, goal)
        cycle_version = session.get_one(ContributionCycle, goal.cycle_id).version

    denied = setup.client.post(
        path,
        headers=_key(goal.owner),
        json={
            "participation_id": str(goal.participation_id),
            "amount_minor": "500",
            "wallet_pin": "123456",
        },
    )
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED
    with Session(pg_engine) as session:
        assert _payment_rows(session, goal) == before
        assert session.get_one(FinanceWalletBalance, goal.wallet_id).posted_minor == 3_000
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 1_300
        cycle = session.get_one(ContributionCycle, goal.cycle_id)
        assert cycle.collected_minor == 9_700 and cycle.version == cycle_version
        quota = session.scalars(select(ContributionGoalWithdrawalQuota)).one()
        assert quota.member_identity_id == goal.owner_id and quota.withdrawal_count == 1


def test_mixed_goal_blocks_new_target_funding_and_holds_legacy_payout(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    cosaver, _, _, participant_id, wallet_id = _assigned_cosaver(setup, pg_engine, goal)
    with Session(pg_engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=goal.owner_id, amount_minor=8_000)
    path = f"{goal.cycle_path}/payments"
    owner_payment = {"participation_id": str(goal.participation_id), "wallet_pin": "123456"}
    cosaver_payment = {"participation_id": str(participant_id), "wallet_pin": "123456"}
    funded = setup.client.post(
        path, headers=_key(goal.owner), json={**owner_payment, "amount_minor": "9000"}
    )
    assert funded.status_code == 201, funded.text
    assert funded.json()["collected_minor"] == "19000"
    with Session(pg_engine) as session:
        before = _payment_rows(session, goal)

    denied = setup.client.post(
        path, headers=_key(cosaver), json={**cosaver_payment, "amount_minor": "1000"}
    )
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED
    with Session(pg_engine) as session:
        assert _payment_rows(session, goal) == before
        assert session.get_one(FinanceWalletBalance, goal.wallet_id).posted_minor == 1_000
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 2_000
        assert session.get_one(ContributionCycle, goal.cycle_id).collected_minor == 19_000

    cosaver_key = _key(cosaver)
    funded = setup.client.post(
        path, headers=cosaver_key, json={**cosaver_payment, "amount_minor": "700"}
    )
    assert funded.status_code == 201, funded.text
    assert funded.json()["collected_minor"] == "19700"
    with Session(pg_engine) as session, session.begin():
        owner_assignment = session.scalars(
            select(ContributionCycleParticipation).where(
                ContributionCycleParticipation.cycle_id == goal.cycle_id,
                ContributionCycleParticipation.participation_id == goal.participation_id,
            )
        ).one()
        owner_assignment.assigned_minor = 20_000
        session.get_one(ContributionParticipation, goal.participation_id).assigned_minor = 20_000
        before = _payment_rows(session, goal)

    denied = setup.client.post(
        path, headers=_key(goal.owner), json={**owner_payment, "amount_minor": "300"}
    )
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED
    with Session(pg_engine) as session, session.begin():
        assert _payment_rows(session, goal) == before
        assert session.get_one(FinanceWalletBalance, goal.wallet_id).posted_minor == 1_000
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 1_300
        cycle = session.get_one(ContributionCycle, goal.cycle_id)
        assert cycle.collected_minor == 19_700
        # Model a legacy at-target cycle using the actual posted contributions.
        cycle.target_minor = cycle.collected_minor
        cycle_version = cycle.version
        journal_count = session.scalar(select(func.count()).select_from(FinanceJournalBatch))

    replay = setup.client.post(
        path,
        headers=cosaver_key,
        json={"participation_id": str(participant_id), "amount_minor": "700"},
    )
    assert replay.status_code == 201, replay.text
    with Session(pg_engine) as session:
        assert _payment_rows(session, goal) == before

    closeout = setup.client.post(
        f"{goal.cycle_path}/closeout",
        headers=_key(goal.owner),
        json={
            "request_type": "completion",
            "expected_cycle_version": cycle_version,
            "reason": "Submit the fully funded goal for review.",
        },
    )
    assert closeout.status_code == 201, closeout.text
    closeout_id = UUID(closeout.json()["closeout_id"])
    denied = setup.client.post(
        f"/api/v1/admin/grow/contribution-closeouts/{closeout_id}/decision",
        headers=_key(goal.cbo),
        json={"decision": "approve", "expected_cycle_version": closeout.json()["cycle_version"]},
    )
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED
    with Session(pg_engine) as session, session.begin():
        assert session.get_one(ContributionCloseoutRequest, closeout_id).state == "pending"
        assert (
            session.scalar(
                select(ContributionPayout.id).where(ContributionPayout.cycle_id == goal.cycle_id)
            )
            is None
        )
        cycle = session.get_one(ContributionCycle, goal.cycle_id)
        assert cycle.collected_minor == 19_700
        cycle.state = "release_pending"
        legacy = ContributionPayout(
            cycle_id=goal.cycle_id,
            beneficiary_identity_id=goal.owner_id,
            destination_wallet_id=goal.wallet_id,
            amount_minor=19_700,
            state="pending_approval",
        )
        session.add(legacy)
        session.flush()
        payout_id = legacy.id
    hold = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{payout_id}/approve/branch_custodian",
        headers=_key(goal.branch),
    )
    assert hold.status_code == 409, hold.text
    assert hold.json()["error"]["code"] == PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED
    with Session(pg_engine) as session:
        pending = session.get_one(ContributionPayout, payout_id)
        assert pending.state == "pending_approval" and pending.branch_approved_by is None
        assert pending.journal_batch_id is None
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journal_count
        )
        assert session.get_one(FinanceWalletBalance, goal.wallet_id).posted_minor == 1_000
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 1_300
