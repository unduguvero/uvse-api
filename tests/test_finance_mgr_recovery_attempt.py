"""PostgreSQL proof for sandbox recovery, one strike and retained payout rights."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from time import sleep
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_finance_group_penalty_policy import _close_turn, _turn
from test_finance_group_penalty_waivers import GroupFixture, Member, _key
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_mgr_recovery import RecoveryFixture, _authorize
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_merry_go_round_wallet_collection import _wait_for_backend_lock
from test_signup_http import Setup, _fund_synthetic_personal_wallet
from test_signup_http import setup as setup

from uvse_api.api.journeys.finance_group_penalties import run_group_penalty_assessments
from uvse_api.api.journeys.finance_mgr_recovery_notice_worker import run_mgr_recovery_notices
from uvse_api.api.journeys.finance_mgr_wallet_recovery_worker import (
    _enqueue_due,
    dispatch_mgr_wallet_recovery,
)
from uvse_api.core.config import Settings
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionProgram,
    MerryGoRoundObligationAllocation,
)
from uvse_api.domains.finance.contribution_programs.service import (
    approve_contribution_payout,
    auto_post_merry_go_round_payout,
    ensure_branch_escrow,
    post_contribution_payment,
    request_contribution_payout,
)
from uvse_api.domains.finance.holds.service import create_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRound
from uvse_api.domains.finance.merry_go_round.recovery import recovery_clock
from uvse_api.domains.finance.merry_go_round.recovery_attempt import (
    RECOVERY_JOB,
    current_rotation_strikes,
)
from uvse_api.domains.finance.merry_go_round.recovery_attempt_models import (
    MerryGoRoundRecoveryAttempt,
)
from uvse_api.domains.finance.merry_go_round.recovery_models import MerryGoRoundRecoveryNotice
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.jobs.models import DurableJob

_TEST = Settings(environment="test")


def _dispatch(engine: Engine) -> int:
    return dispatch_mgr_wallet_recovery(engine, _TEST)


def _synthetic_committed_grace(engine: Engine, obligation_id: UUID) -> None:
    """Age only these persisted synthetic rows and re-enable both history guards."""
    with Session(engine) as session, session.begin():
        notice = session.get(MerryGoRoundRecoveryNotice, obligation_id)
        assert notice is not None
        observed = notice.due_at + timedelta(microseconds=2)
        assert observed + timedelta(hours=24) < datetime.now(UTC)
        rows = (
            (
                "uvse_notification_inbox",
                "trg_mgr_recovery_inbox_immutable",
                "created_at",
                "id",
                notice.inbox_id,
            ),
            (
                "uvse_finance_mgr_recovery_notice",
                "trg_mgr_recovery_immutable",
                "inbox_created_at",
                "obligation_id",
                obligation_id,
            ),
            (
                "uvse_finance_mgr_recovery_visibility",
                "trg_mgr_recovery_immutable",
                "observed_at",
                "obligation_id",
                obligation_id,
            ),
        )
        for table, trigger, column, key, target in rows:
            session.execute(text(f"ALTER TABLE {table} DISABLE TRIGGER {trigger}"))
            session.execute(
                text(f"UPDATE {table} SET {column} = :observed WHERE {key} = :target"),
                {"observed": observed, "target": target},
            )
            session.execute(text(f"ALTER TABLE {table} ENABLE TRIGGER {trigger}"))


def _grant(
    setup: Setup,
    *,
    member: Member,
    obligation_id: UUID,
    maximum_minor: int,
    expires_at: datetime | None = None,
) -> UUID:
    path = f"/api/v1/client/grow/merry-go-round/obligations/{obligation_id}/recovery"
    payload = {
        "maximum_minor": maximum_minor,
        "expires_at": (expires_at or (datetime.now(UTC) + timedelta(days=1))).isoformat(),
    }
    quote = setup.client.post(f"{path}/quote", headers=member[0], json=payload)
    assert quote.status_code == 200, quote.text
    mandate = setup.client.post(
        f"{path}/mandate",
        headers=_key(member),
        json={
            **payload,
            "accept_terms": True,
            "wallet_pin": "123456",
            "terms_digest": quote.json()["terms_digest"],
        },
    )
    assert mandate.status_code == 201, mandate.text
    return UUID(mandate.json()["mandate_id"])


def _attempt(session: Session, obligation_id: UUID) -> MerryGoRoundRecoveryAttempt:
    proof = session.get(MerryGoRoundRecoveryAttempt, obligation_id)
    assert proof is not None
    return proof


def _wallet_balance(session: Session, wallet_id: UUID) -> FinanceWalletBalance:
    balance = session.get(FinanceWalletBalance, wallet_id)
    assert balance is not None
    return balance


@pytest.mark.postgres
def test_recovery_grace_and_invalid_mandate_do_not_count_as_attempts(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
) -> None:
    case = recovery_case
    run_mgr_recovery_notices(pg_engine, environment="test")
    mandate_id, digest, _ = _authorize(setup, case)
    assert _dispatch(pg_engine) == 0
    revoked = setup.client.post(
        f"{case.path}/mandates/{mandate_id}/revoke",
        headers=_key(case.actor),
        json={"wallet_pin": "123456", "terms_digest": digest},
    )
    assert revoked.status_code == 200, revoked.text
    _synthetic_committed_grace(pg_engine, case.obligation_id)
    assert _dispatch(pg_engine) == 0
    # No new authority exists after the revoked mandate, even though grace has elapsed.
    with Session(pg_engine) as session:
        assert session.get(MerryGoRoundRecoveryAttempt, case.obligation_id) is None
        assert _wallet_balance(session, case.wallet_id).posted_minor == 25_000
        assert (
            current_rotation_strikes(session, program_id=case.program_id, member_id=case.actor[1])
            == 0
        )
    _grant(setup, member=case.actor, obligation_id=case.obligation_id, maximum_minor=1000)
    with Session(pg_engine) as session, session.begin():
        program = session.get(ContributionProgram, case.program_id)
        assert program is not None
        program.state = "paused"
    assert _dispatch(pg_engine) == 0
    with Session(pg_engine) as session:
        assert session.get(MerryGoRoundRecoveryAttempt, case.obligation_id) is None


@pytest.mark.postgres
def test_verified_zero_unheld_funds_counts_one_strike_for_two_workers(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
) -> None:
    case = recovery_case
    run_mgr_recovery_notices(pg_engine, environment="test")
    _synthetic_committed_grace(pg_engine, case.obligation_id)
    _authorize(setup, case)
    with Session(pg_engine) as session, session.begin():
        create_hold(
            session,
            wallet_id=case.wallet_id,
            amount_minor=25_000,
            source_type="test",
            source_id=uuid4(),
        )
    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sum(executor.map(_dispatch, (pg_engine, pg_engine))) == 1
    assert _dispatch(pg_engine) == 0
    with Session(pg_engine) as session:
        proof = _attempt(session, case.obligation_id)
        assert proof.reason == "no_available_funds"
        assert (
            proof.submitted_minor,
            proof.eligible_minor,
            proof.applied_minor,
            proof.remaining_minor,
        ) == (12_345, 0, 0, 50_000)
        assert proof.allocation_id is None and proof.rotation_number == 1
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == case.journal_count
        )
        assert _wallet_balance(session, case.wallet_id).held_minor == 25_000
        assert (
            current_rotation_strikes(session, program_id=case.program_id, member_id=case.actor[1])
            == 1
        )
    with pytest.raises(IntegrityError, match="history is immutable"):
        with Session(pg_engine) as session, session.begin():
            _attempt(session, case.obligation_id).reason = "wallet_frozen"


@pytest.mark.postgres
def test_recovery_expiry_while_receipt_waits_rolls_back_payment_and_strike(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
) -> None:
    case = recovery_case
    run_mgr_recovery_notices(pg_engine, environment="test")
    _synthetic_committed_grace(pg_engine, case.obligation_id)
    lock_key = 438_170_209
    with Session(pg_engine) as setup_session, setup_session.begin():
        setup_session.execute(
            text(f"""
            CREATE FUNCTION uvse_test_mgr_recovery_receipt_wait() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.notice_kind = 'finance.contribution.paid' THEN
                    PERFORM pg_advisory_xact_lock({lock_key});
                END IF;
                RETURN NEW;
            END;
            $$
        """)
        )
        setup_session.execute(
            text("""
            CREATE TRIGGER uvse_test_mgr_recovery_receipt_wait BEFORE INSERT ON uvse_notification_inbox
            FOR EACH ROW EXECUTE FUNCTION uvse_test_mgr_recovery_receipt_wait()
        """)
        )
    expires_at = datetime.now(UTC) + timedelta(seconds=4)
    _grant(
        setup,
        member=case.actor,
        obligation_id=case.obligation_id,
        maximum_minor=1000,
        expires_at=expires_at,
    )
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            blocker.execute(select(func.pg_advisory_xact_lock(lock_key)))
            worker = executor.submit(_dispatch, pg_engine)
            _wait_for_backend_lock(pg_engine, pid)
            delay = (expires_at - datetime.now(UTC)).total_seconds()
            if delay > 0:
                sleep(delay + 0.05)
        assert worker.result(timeout=10) == 1
    assert _dispatch(pg_engine) == 0
    with Session(pg_engine) as session:
        assert session.get(MerryGoRoundRecoveryAttempt, case.obligation_id) is None
        assert _wallet_balance(session, case.wallet_id).posted_minor == 25_000
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == case.journal_count
        )
        assert (
            session.scalar(
                select(NotificationInboxItem.id).where(
                    NotificationInboxItem.recipient_id == case.actor[1],
                    NotificationInboxItem.notice_kind == "finance.contribution.paid",
                )
            )
            is None
        )


@pytest.mark.postgres
def test_partial_recovery_uses_old_active_cycle_and_resets_current_rotation_count(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    group_waiver: GroupFixture,
) -> None:
    case = recovery_case
    run_mgr_recovery_notices(pg_engine, environment="test")
    _synthetic_committed_grace(pg_engine, case.obligation_id)
    _authorize(setup, case)
    with Session(pg_engine) as session, session.begin():
        current_plan = session.get(ContributionProgram, case.program_id)
        assert current_plan is not None
        current_plan.version += 1
    assert _dispatch(pg_engine) == 1
    with Session(pg_engine) as session:
        proof = _attempt(session, case.obligation_id)
        assert proof.cycle_id == case.cycle_id and proof.program_id == case.program_id
        assert (
            proof.submitted_minor,
            proof.eligible_minor,
            proof.applied_minor,
            proof.remaining_minor,
        ) == (12_345, 12_345, 12_345, 37_655)
        assert proof.reason == "collected" and proof.allocation_id is not None
        allocation = session.get(ContributionPaymentAllocation, proof.allocation_id)
        assert allocation is not None
        payment = session.get(ContributionPaymentCommand, allocation.payment_command_id)
        assert payment is not None and payment.funding_basis == "overdue_wallet_recovery"
        assert _wallet_balance(session, case.wallet_id).posted_minor == 12_655
        assert (
            session.scalar(select(func.count()).select_from(MerryGoRoundObligationAllocation)) == 0
        )
        assert (
            current_rotation_strikes(session, program_id=case.program_id, member_id=case.actor[1])
            == 1
        )
        assert (
            session.scalar(
                select(NotificationInboxItem.id).where(
                    NotificationInboxItem.recipient_id == case.actor[1],
                    NotificationInboxItem.resource_id == case.cycle_id,
                    NotificationInboxItem.notice_kind == "finance.contribution.paid",
                )
            )
            is not None
        )
    assert _dispatch(pg_engine) == 0
    with pytest.raises(IntegrityError, match="recovery payment basis is immutable"):
        with Session(pg_engine) as session, session.begin():
            proof = _attempt(session, case.obligation_id)
            assert proof.allocation_id is not None
            allocation = session.get(ContributionPaymentAllocation, proof.allocation_id)
            assert allocation is not None
            payment = session.get(ContributionPaymentCommand, allocation.payment_command_id)
            assert payment is not None
            payment.funding_basis = "owner_wallet"
    with Session(pg_engine) as session, session.begin():
        cycle = session.get(ContributionCycle, case.cycle_id)
        turn = session.scalars(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == case.cycle_id)
        ).one()
        assert cycle is not None
        # A fixture-only governed terminal state allows a new rotation to open.
        turn.state = "completed"
        turn.completed_at = datetime.now(UTC)
        cycle.state = "completed"
        other_old = _turn(session, group_waiver, case.program_id, rotation=1, position=2)
        _close_turn(session, other_old)
        _turn(session, group_waiver, case.program_id, rotation=2, position=1)
        assert (
            current_rotation_strikes(session, program_id=case.program_id, member_id=case.actor[1])
            == 0
        )
        assert _attempt(session, case.obligation_id).rotation_number == 1


@pytest.mark.postgres
def test_older_recovery_retry_keeps_precedence_for_the_same_wallet(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    group_waiver: GroupFixture,
) -> None:
    case = recovery_case
    with Session(pg_engine) as session, session.begin():
        second = _turn(session, group_waiver, case.program_id, rotation=1, position=2)
        cycle = session.get(ContributionCycle, second.cycle_id)
        assert cycle is not None
        cycle.escrow_account_id = ensure_branch_escrow(
            session,
            authority=SqlOrganizationAuthority(session),
            branch_organization_id=setup.branch_id,
        ).id
        second_obligation = session.scalars(
            select(ContributionCycleParticipation.id)
            .join(
                ContributionParticipation,
                ContributionParticipation.id == ContributionCycleParticipation.participation_id,
            )
            .where(
                ContributionCycleParticipation.cycle_id == second.cycle_id,
                ContributionParticipation.identity_id == case.actor[1],
            )
        ).one()
    assert run_group_penalty_assessments(pg_engine, limit=10) == 2
    run_mgr_recovery_notices(pg_engine, environment="test")
    _synthetic_committed_grace(pg_engine, case.obligation_id)
    _synthetic_committed_grace(pg_engine, second_obligation)
    first_mandate, _, _ = _authorize(setup, case)
    _grant(setup, member=case.actor, obligation_id=second_obligation, maximum_minor=18_000)
    with Session(pg_engine) as session, session.begin():
        _enqueue_due(session, now=recovery_clock(session), limit=1)
        retrying = session.scalars(
            select(DurableJob).where(
                DurableJob.subject_id == first_mandate, DurableJob.job_type == RECOVERY_JOB
            )
        ).one()
        retrying.next_attempt_at = recovery_clock(session) + timedelta(minutes=10)
    assert _dispatch(pg_engine) == 0
    with Session(pg_engine) as session, session.begin():
        assert session.get(MerryGoRoundRecoveryAttempt, second_obligation) is None
        retrying = session.scalars(
            select(DurableJob).where(DurableJob.subject_id == first_mandate)
        ).one()
        retrying.next_attempt_at = recovery_clock(session)
    assert _dispatch(pg_engine) == 2
    with Session(pg_engine) as session:
        assert _attempt(session, case.obligation_id).applied_minor == 12_345
        assert _attempt(session, second_obligation).applied_minor == 12_655
        assert (
            current_rotation_strikes(session, program_id=case.program_id, member_id=case.actor[1])
            == 2
        )


@pytest.mark.postgres
@pytest.mark.parametrize("recipient_recovered", [False, True])
def test_recovery_only_blocks_payout_when_applied_to_the_recipient(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    group_waiver: GroupFixture,
    recipient_recovered: bool,
) -> None:
    case = recovery_case
    with Session(pg_engine) as session, session.begin():
        target_cycle_id = (
            _turn(session, group_waiver, case.program_id, rotation=1, position=2).cycle_id
            if recipient_recovered
            else case.cycle_id
        )
        second_cycle = session.get(ContributionCycle, target_cycle_id)
        assert second_cycle is not None
        authority = SqlOrganizationAuthority(session)
        second_cycle.escrow_account_id = ensure_branch_escrow(
            session, authority=authority, branch_organization_id=setup.branch_id
        ).id
        old_due = second_cycle.due_at
        second_cycle.due_at = datetime.now(UTC) + timedelta(minutes=10)
        session.flush()
        observer = group_waiver.observer
        observer_wallet = _fund_synthetic_personal_wallet(
            session, identity_id=observer[1], amount_minor=50_000
        )
        observer_participation = session.scalars(
            select(ContributionParticipation).where(
                ContributionParticipation.program_id == case.program_id,
                ContributionParticipation.identity_id == observer[1],
            )
        ).one()
        post_contribution_payment(
            session,
            payer_identity_id=observer[1],
            source_wallet_id=observer_wallet,
            participation_id=observer_participation.id,
            cycle_id=target_cycle_id,
            amount_minor=50_000,
            idempotency_key=uuid4(),
            request_id=uuid4(),
            authority=authority,
        )
        second_cycle.due_at = old_due
        _fund_synthetic_personal_wallet(session, identity_id=case.actor[1], amount_minor=30_000)
        obligation = session.scalars(
            select(ContributionCycleParticipation.id)
            .join(
                ContributionParticipation,
                ContributionParticipation.id == ContributionCycleParticipation.participation_id,
            )
            .where(
                ContributionCycleParticipation.cycle_id == target_cycle_id,
                ContributionParticipation.identity_id == case.actor[1],
            )
        ).one()
    if recipient_recovered:
        assert run_group_penalty_assessments(pg_engine, limit=10) >= 1
    run_mgr_recovery_notices(pg_engine, environment="test")
    _synthetic_committed_grace(pg_engine, obligation)
    _grant(setup, member=case.actor, obligation_id=obligation, maximum_minor=50_000)
    assert _dispatch(pg_engine) == 1
    assert _dispatch(pg_engine) == 0
    with Session(pg_engine) as session, session.begin():
        proof = _attempt(session, obligation)
        assert proof.applied_minor == 50_000 and proof.remaining_minor == 0
        split = session.scalars(
            select(MerryGoRoundObligationAllocation).where(
                MerryGoRoundObligationAllocation.cycle_id == target_cycle_id,
                MerryGoRoundObligationAllocation.member_identity_id == case.actor[1],
            )
        ).one()
        assert (split.share_capital_minor, split.cbo_savings_minor, split.cycle_pot_minor) == (
            25_000,
            12_500,
            12_500,
        )
        authority = SqlOrganizationAuthority(session)
        if recipient_recovered:
            with pytest.raises(ValueError, match="recipient_obligation_unsettled"):
                request_contribution_payout(
                    session,
                    cycle_id=target_cycle_id,
                    actor_id=group_waiver.observer[1],
                    request_id=uuid4(),
                    authority=authority,
                    recipient_is_active=lambda *_: True,
                )
        payout = auto_post_merry_go_round_payout(
            session,
            cycle_id=target_cycle_id,
            request_id=uuid4(),
            authority=authority,
            recipient_is_active=lambda *_: True,
        )
        if not recipient_recovered:
            assert payout.state == "posted" and payout.journal_batch_id is not None
            assert payout.beneficiary_identity_id == group_waiver.observer[1]
            return
        assert payout.state == "held_for_review" and payout.journal_batch_id is None
        hold = session.scalars(
            select(AuditRecord).where(
                AuditRecord.resource_id == target_cycle_id,
                AuditRecord.action == "finance.contribution.payout_held_for_review",
            )
        ).one()
        assert hold.details["reason_code"] == "recipient_recovery_funding"
        payout_id = payout.id
        # Retain an existing first-side approval and prove the final path checks the same evidence.
        payout.owner_approved_by = group_waiver.observer[1]
    with pytest.raises(ValueError, match="recipient_obligation_unsettled"):
        with Session(pg_engine) as session, session.begin():
            approve_contribution_payout(
                session,
                payout_id=payout_id,
                approver_id=group_waiver.replacement_two[1],
                approval_side="branch_custodian",
                authority=SqlOrganizationAuthority(session),
                authorize=lambda *_: True,
                request_id=uuid4(),
            )
    with Session(pg_engine) as session:
        payout = session.get(ContributionPayout, payout_id)
        assert (
            payout is not None
            and payout.state == "held_for_review"
            and payout.journal_batch_id is None
        )
