"""PostgreSQL proof for sandbox recovery, one strike and retained payout rights."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_finance_fixed_deposits import _publish_kyc_requirement
from test_finance_group_penalty_policy import _close_turn, _program, _turn
from test_finance_group_penalty_waivers import GroupFixture, Member, _key
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_mgr_recovery import RecoveryFixture, _authorize
from test_finance_mgr_recovery import recovery_case as recovery_case
from test_merry_go_round_reversal import _unattributed_debit
from test_merry_go_round_wallet_collection import _consent, _publish_cap, _wait_for_backend_lock
from test_signup_http import Setup, _fund_synthetic_personal_wallet, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys.finance_group_penalties import run_group_penalty_assessments
from uvse_api.api.journeys.finance_merry_go_round_collection_worker import (
    dispatch_wallet_collection_jobs,
)
from uvse_api.api.journeys.finance_mgr_recovery_notice_worker import run_mgr_recovery_notices
from uvse_api.api.journeys.finance_mgr_wallet_recovery_worker import (
    _enqueue_due,
    dispatch_mgr_wallet_recovery,
)
from uvse_api.core.config import Settings
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionProgram,
    ContributionRefund,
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
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.merry_go_round.collection_models import MerryGoRoundWalletMandate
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
from uvse_api.domains.finance.merry_go_round.recovery_priority import (
    has_eligible_overdue_wallet_recovery,
)
from uvse_api.domains.finance.policies.debit_limits import lock_debit_limit_policy_publication
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.jobs.models import DurableJob
from uvse_api.infrastructure.jobs.service import claim_jobs, retry_job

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
    quote_data = {
        "maximum_minor": 1000,
        "expires_at": (datetime.now(UTC) + timedelta(days=1)).isoformat(),
    }
    offer = setup.client.post(f"{case.path}/quote", json=quote_data, headers=case.actor[0])
    assert offer.status_code == 200, offer.text
    signed = {
        **quote_data,
        "wallet_pin": "123456",
        "accept_terms": True,
        "terms_digest": offer.json()["terms_digest"],
    }
    key = _key(case.actor)
    grant = setup.client.post(f"{case.path}/mandate", json=signed, headers=key)
    assert grant.status_code == 201, grant.text
    with Session(pg_engine) as session, session.begin():
        program = session.get(ContributionProgram, case.program_id)
        assert program is not None
        program.state = "paused"
    assert _dispatch(pg_engine) == 0
    with Session(pg_engine) as session:
        assert session.get(MerryGoRoundRecoveryAttempt, case.obligation_id) is None

    with Session(pg_engine) as session, session.begin():
        program = session.get(ContributionProgram, case.program_id)
        assert program is not None
        program.state = "active"
    assert _dispatch(pg_engine) == 1
    assert (
        setup.client.post(f"{case.path}/mandate", json=signed, headers=key).json() == grant.json()
    )
    fresh = setup.client.post(f"{case.path}/mandate", json=signed, headers=_key(case.actor))
    assert (
        fresh.status_code == 409
        and fresh.json()["error"]["code"] == "mgr_recovery_attempt_consumed"
    )
    quote = setup.client.post(f"{case.path}/quote", json=quote_data, headers=case.actor[0])
    assert (
        quote.status_code == 409
        and quote.json()["error"]["code"] == "mgr_recovery_attempt_consumed"
    )
    summary = setup.client.get(case.path, headers=case.actor[0]).json()
    assert summary["mandate"]["mandate_id"] == grant.json()["mandate_id"]
    assert summary["mandate"]["consumed_at"] == summary["attempt"]["attempted_at"]
    assert summary["outstanding_minor"] == summary["attempt"]["remaining_minor"] == "49000"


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
    summary = setup.client.get(case.path, headers=case.actor[0]).json()
    assert summary["outstanding_minor"] == summary["attempt"]["remaining_minor"] == "50000"
    assert summary["attempt"]["applied_minor"] == "0" and summary["mandate"]["consumed_at"]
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
    with Session(pg_engine) as session:
        expires_at = session.scalar(select(func.clock_timestamp() + text("interval '20 seconds'")))
    assert isinstance(expires_at, datetime)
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
            # Enter the receipt wait shortly before expiry, within the worker's lock timeout.
            blocker.execute(
                text(
                    "SELECT pg_sleep(greatest(0, extract(epoch FROM "
                    "(:expires - clock_timestamp())) - 3))"
                ),
                {"expires": expires_at},
            )
            worker = executor.submit(_dispatch, pg_engine)
            _wait_for_backend_lock(pg_engine, pid)
            blocker.execute(
                text(
                    "SELECT pg_sleep(greatest(0, extract(epoch FROM "
                    "(:expires - clock_timestamp())) + 0.05))"
                ),
                {"expires": expires_at},
            )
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
        newest = _turn(session, group_waiver, case.program_id, rotation=2, position=1)
        append_audit(
            session,
            actor_type="system",
            action="finance.contribution.cycle_started",
            resource_type="finance_contribution_cycle",
            resource_id=newest.cycle_id,
            scope_id=group_waiver.group_id,
            request_id=uuid4(),
            outcome="success",
            details={"state": "active"},
        )
        assert (
            current_rotation_strikes(session, program_id=case.program_id, member_id=case.actor[1])
            == 0
        )
        opened = session.get(MerryGoRoundRound, newest.round_id)
        opened_cycle = session.get(ContributionCycle, newest.cycle_id)
        assert opened is not None and opened_cycle is not None
        opened.state = opened_cycle.state = "cancelled"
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
def test_queued_recovery_survives_pause_racing_its_retry_and_resumes(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
) -> None:
    case = recovery_case
    run_mgr_recovery_notices(pg_engine, environment="test")
    _synthetic_committed_grace(pg_engine, case.obligation_id)
    mandate, _, _ = _authorize(setup, case)
    with Session(pg_engine) as session, session.begin():
        now = recovery_clock(session)
        _enqueue_due(session, now=now, limit=1)
        (lease,) = claim_jobs(session, worker_id="synthetic-retry", job_type=RECOVERY_JOB, now=now)
        assert retry_job(session, lease, error_code="temporary_unavailable", now=now)
        job = session.get(DurableJob, lease.job_id)
        assert job is not None
        job.next_attempt_at = now

    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as admin:
        with admin.begin():
            pid = admin.execute(select(func.pg_backend_pid())).scalar_one()
            program = admin.get(ContributionProgram, case.program_id, with_for_update=True)
            assert program is not None
            program.state = "paused"
            admin.flush()
            running = executor.submit(_dispatch, pg_engine)
            _wait_for_backend_lock(pg_engine, pid)
        assert running.result(timeout=10) == 0

    assert _dispatch(pg_engine) == 0
    with Session(pg_engine) as session, session.begin():
        job = session.get(DurableJob, lease.job_id)
        assert job is not None and job.subject_id == mandate
        assert job.status == "pending" and job.attempts == 1 and job.lease_generation == 2
        assert job.last_error_code == "temporary_unavailable" and job.next_attempt_at == now
        assert session.get(MerryGoRoundRecoveryAttempt, case.obligation_id) is None
        program = session.get(ContributionProgram, case.program_id)
        assert program is not None
        program.state = "active"
    assert _dispatch(pg_engine) == 1
    with Session(pg_engine) as session:
        assert _attempt(session, case.obligation_id).applied_minor == 12_345
        job = session.get(DurableJob, lease.job_id)
        assert job is not None and job.status == "completed" and job.attempts == 2


@pytest.mark.postgres
@pytest.mark.parametrize(
    "scenario",
    [
        "other_member",
        "forged_ordinary",
        "reversible",
        "balance_blocked",
        "older_rights",
        "orphan_issuance",
    ],
)
def test_recovery_only_blocks_payout_when_applied_to_the_recipient(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    group_waiver: GroupFixture,
    scenario: str,
) -> None:
    case = recovery_case
    recipient_recovered = scenario not in {"other_member", "forged_ordinary"}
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
        if scenario == "forged_ordinary":
            original = session.get(FinanceWallet, observer_wallet)
            assert original is not None
            # A different ledger account cannot establish the original personal-wallet debit.
            original.ledger_account_id = ensure_account(
                session,
                code="finance:test:unproved-recipient-debit",
                account_type="liability",
                normal_side="credit",
                name="Synthetic unproved wallet",
            )
            session.flush()
            with pytest.raises(ValueError, match="recipient_obligation_unsettled"):
                auto_post_merry_go_round_payout(
                    session,
                    cycle_id=target_cycle_id,
                    request_id=uuid4(),
                    authority=authority,
                    recipient_is_active=lambda *_: True,
                )
            return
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
        assert payout.recovery_hold_audit_id == hold.id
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

    # Exact independent Group and Branch authorization remains required for all outcomes.
    opener, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    group, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    branch, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    opened = setup.client.post(
        f"/api/v1/admin/grow/merry-go-round-cycles/{target_cycle_id}/reversal-cases",
        headers={**opener, "Idempotency-Key": uuid4().hex},
        json={"reason_code": "approved_cancellation"},
    )
    assert opened.status_code == 200, opened.text
    case_id = opened.json()["case_id"]
    approval = {"snapshot_digest": opened.json()["snapshot_digest"]}
    url = f"/api/v1/admin/grow/merry-go-round-reversal-cases/{case_id}/approve"
    one = setup.client.post(
        f"{url}/group", headers={**group, "Idempotency-Key": uuid4().hex}, json=approval
    )
    assert one.status_code == 200 and one.json()["state"] == "pending", one.text
    later_id = None
    with Session(pg_engine) as session, session.begin():
        if scenario == "balance_blocked":
            _unattributed_debit(session, target_cycle_id)
        elif scenario == "orphan_issuance":
            settlement = session.scalars(
                select(MerryGoRoundObligationAllocation)
                .where(MerryGoRoundObligationAllocation.cycle_id == target_cycle_id)
                .limit(1)
            ).one()
            recipient_wallet = session.get(FinanceWallet, case.wallet_id)
            assert recipient_wallet is not None
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.test.payout_issued",
                resource_type="test",
                request_id=uuid4(),
                outcome="success",
            )
            post_journal(
                session,
                source_type="finance.contribution.payout",
                source_id=payout_id,
                audit_record_id=audit.id,
                lines=(
                    JournalLine(settlement.cycle_pot_account_id, "debit", 1),
                    JournalLine(recipient_wallet.ledger_account_id, "credit", 1),
                ),
            )
        elif scenario == "older_rights":
            newer = ContributionCycle(
                program_id=case.program_id,
                cycle_number=3,
                program_version=1,
                target_minor=100_000,
                state="scheduled",
                starts_at=datetime.now(UTC) + timedelta(days=1),
                due_at=datetime.now(UTC) + timedelta(days=8),
            )
            session.add(newer)
            session.flush()
            later_id = newer.id
    second = setup.client.post(
        f"{url}/branch", headers={**branch, "Idempotency-Key": uuid4().hex}, json=approval
    )
    assert second.status_code == 200, second.text
    expected = (
        "paid"
        if scenario == "reversible"
        else "superseded_turn"
        if scenario == "older_rights"
        else "payout_already_issued"
        if scenario == "orphan_issuance"
        else "unencumbered_balance_unproved"
    )
    with Session(pg_engine) as session:
        payout = session.get(ContributionPayout, payout_id)
        cycle = session.get(ContributionCycle, target_cycle_id)
        assert payout is not None and cycle is not None
        assert payout.recovery_hold_audit_id is not None and payout.posted_at is None
        assert payout.journal_batch_id is None and payout.destination_wallet_id is None
        if expected == "paid":
            assert second.json()["state"] == "posted", second.text
            assert payout.state == "rejected" and cycle.state == "cancelled"
            refunds = session.scalars(
                select(ContributionRefund)
                .join(
                    ContributionPaymentAllocation,
                    ContributionPaymentAllocation.id == ContributionRefund.payment_allocation_id,
                )
                .where(ContributionPaymentAllocation.cycle_id == target_cycle_id)
            ).all()
            assert sorted(
                (refund.destination_wallet_id, refund.amount_minor) for refund in refunds
            ) == sorted([(case.wallet_id, 50_000), (observer_wallet, 50_000)])
            assert _wallet_balance(session, case.wallet_id).posted_minor == 55_000
            assert _wallet_balance(session, observer_wallet).posted_minor == 50_000
            assert _attempt(session, obligation).applied_minor == 50_000
        else:
            assert second.json()["state"] == "pending", second.text
            assert second.json()["blocker"] == expected, second.text
            assert payout.state == "held_for_review" and cycle.state == "release_pending"
            assert session.scalar(select(func.count()).select_from(ContributionRefund)) == 0
            if later_id is not None:
                later = session.get(ContributionCycle, later_id)
                program = session.get(ContributionProgram, case.program_id)
                assert later is not None and later.state == "scheduled"
                assert program is not None and program.state == "active"


@pytest.mark.postgres
@pytest.mark.parametrize("dispatch_order", ["upcoming_first", "overdue_first", "concurrent"])
def test_eligible_overdue_recovery_precedes_upcoming_same_wallet(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    group_waiver: GroupFixture,
    dispatch_order: str,
) -> None:
    case = recovery_case
    with Session(pg_engine) as session, session.begin():
        following = _turn(session, group_waiver, case.program_id, rotation=1, position=2)
        following_cycle = session.get(ContributionCycle, following.cycle_id)
        assert following_cycle is not None
        following_cycle.escrow_account_id = ensure_branch_escrow(
            session,
            authority=SqlOrganizationAuthority(session),
            branch_organization_id=setup.branch_id,
        ).id
        now = datetime.now(UTC)
        following_cycle.due_at = now + timedelta(hours=1)
        following_cycle.starts_at = now - timedelta(hours=5)
    run_mgr_recovery_notices(pg_engine, environment="test")
    _synthetic_committed_grace(pg_engine, case.obligation_id)
    _grant(setup, member=case.actor, obligation_id=case.obligation_id, maximum_minor=20_000)
    upcoming_id = _consent(pg_engine, case.actor, following.cycle_id, cap=20_000)
    if dispatch_order == "upcoming_first":
        assert dispatch_wallet_collection_jobs(pg_engine, _TEST) == 0
        assert _dispatch(pg_engine) == 1
    elif dispatch_order == "overdue_first":
        assert _dispatch(pg_engine) == 1
    else:
        with ThreadPoolExecutor(max_workers=2) as executor, Session(pg_engine) as blocker:
            with blocker.begin():
                pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
                assert (
                    blocker.get(FinanceWalletBalance, case.wallet_id, with_for_update=True)
                    is not None
                )
                recovery = executor.submit(_dispatch, pg_engine)
                _wait_for_backend_lock(pg_engine, pid)
                upcoming = executor.submit(dispatch_wallet_collection_jobs, pg_engine, _TEST)
                assert upcoming.result(timeout=10) == 0
            assert recovery.result(timeout=10) == 1
    assert dispatch_wallet_collection_jobs(pg_engine, _TEST) == 1
    with Session(pg_engine) as session:
        assert _attempt(session, case.obligation_id).applied_minor == 20_000
        upcoming_mandate = session.get(MerryGoRoundWalletMandate, upcoming_id)
        assert upcoming_mandate is not None and upcoming_mandate.allocation_id is not None
        upcoming_payment = session.get(
            ContributionPaymentAllocation, upcoming_mandate.allocation_id
        )
        assert upcoming_payment is not None and upcoming_payment.amount_minor == 5000


@pytest.mark.postgres
@pytest.mark.parametrize("matching_transaction", [True, False])
def test_overdue_priority_uses_exact_markerless_admission_when_commit_tracking_is_available(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    group_waiver: GroupFixture,
    matching_transaction: bool,
) -> None:
    case = recovery_case
    capture_trigger = (
        "ALTER TABLE uvse_finance_contribution_cycle_participation {} TRIGGER "
        "uvse_mgr_installment_admission_capture"
    )
    with Session(pg_engine) as session, session.begin():
        # Simulate rows written before the admission trigger existed.
        session.execute(text(capture_trigger.format("DISABLE")))
        historical = _turn(
            session, group_waiver, _program(session, group_waiver).id, rotation=1, position=1
        )
        cycle = session.get(ContributionCycle, historical.cycle_id)
        assert cycle is not None
        cycle.escrow_account_id = ensure_branch_escrow(
            session,
            authority=SqlOrganizationAuthority(session),
            branch_organization_id=setup.branch_id,
        ).id
        enrollment = session.scalars(
            select(ContributionCycleParticipation)
            .join(
                ContributionParticipation,
                ContributionParticipation.id == ContributionCycleParticipation.participation_id,
            )
            .where(
                ContributionCycleParticipation.cycle_id == historical.cycle_id,
                ContributionParticipation.identity_id == case.actor[1],
            )
        ).one()
        assert enrollment.mgr_admitted_at is None
        obligation_id = enrollment.id
        audit = AuditRecord(
            actor_type="user",
            actor_id=group_waiver.observer[1],
            action="finance.contribution.merry_go_round_approved",
            resource_type="finance_merry_go_round_round",
            resource_id=historical.round_id,
            scope_id=group_waiver.group_id,
            request_id=uuid4(),
            outcome="success",
            occurred_at=enrollment.created_at,
            details={"state": "collecting"},
        )
        if matching_transaction:
            session.add(audit)
    with Session(pg_engine) as session, session.begin():
        session.execute(text(capture_trigger.format("ENABLE")))
        if not matching_transaction:
            session.add(audit)
        committed = session.get(ContributionCycleParticipation, obligation_id)
        assert committed is not None and committed.mgr_admitted_at is None
    assert run_group_penalty_assessments(pg_engine, limit=10) == 2
    run_mgr_recovery_notices(pg_engine, environment="test")
    _synthetic_committed_grace(pg_engine, obligation_id)
    _grant(setup, member=case.actor, obligation_id=obligation_id, maximum_minor=12_345)
    with Session(pg_engine) as session, session.begin():
        now = recovery_clock(session)
        _publish_kyc_requirement(
            session, setup, published_at=now - timedelta(days=1), notice_effective_at=now
        )
        tracking = session.execute(text("SHOW track_commit_timestamp")).scalar_one() == "on"
    eligibility = setup.client.get("/api/v1/client/finance/eligibility", headers=case.actor[0])
    assert eligibility.status_code == 200 and eligibility.json()["restricted"] is True
    eligible = matching_transaction and tracking
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(
                    has_eligible_overdue_wallet_recovery(
                        case.wallet_id, now=recovery_clock(session), require_debit_policy=False
                    )
                )
            )
            is eligible
        )
    assert _dispatch(pg_engine) == 1
    with Session(pg_engine) as session:
        result = session.get(MerryGoRoundRecoveryAttempt, obligation_id)
        assert (result is not None and result.applied_minor == 12_345) is eligible


@pytest.mark.postgres
def test_policy_published_during_recovery_is_recorded_at_fresh_evaluation(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
) -> None:
    case = recovery_case
    run_mgr_recovery_notices(pg_engine, environment="test")
    _synthetic_committed_grace(pg_engine, case.obligation_id)
    _grant(setup, member=case.actor, obligation_id=case.obligation_id, maximum_minor=20_000)
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as publisher:
        with publisher.begin():
            pid = publisher.execute(select(func.pg_backend_pid())).scalar_one()
            lock_debit_limit_policy_publication(publisher)
            recovering = executor.submit(_dispatch, pg_engine)
            _wait_for_backend_lock(pg_engine, pid)
            policy_id = _publish_cap(publisher, 500)
            hold_clock = recovery_clock(publisher)
        assert recovering.result(timeout=10) == 1
    with Session(pg_engine) as session:
        proof = _attempt(session, case.obligation_id)
        assert proof.debit_limit_policy_id == policy_id and proof.evaluated_at >= hold_clock
        assert proof.applied_minor == 500
