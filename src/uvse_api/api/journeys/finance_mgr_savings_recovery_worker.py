"""Apply authorized overdue recovery using only the member's named ordinary savings."""

import argparse
from datetime import datetime
from uuid import UUID

from sqlalchemy import Engine, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_mgr_installment_admission import (
    require_mgr_installment_admission,
)
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import Settings, get_settings
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import (
    SavingsRecoveryPayment,
    post_contribution_payment,
)
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalBatch
from uvse_api.domains.finance.merry_go_round.collection import CollectionSkipped
from uvse_api.domains.finance.merry_go_round.recovery import (
    RECOVERY_WAIT,
    lock_recovery_obligation,
    recovery_clock,
)
from uvse_api.domains.finance.merry_go_round.recovery_attempt_models import (
    MerryGoRoundRecoveryAttempt,
)
from uvse_api.domains.finance.merry_go_round.recovery_models import MerryGoRoundRecoveryNotice
from uvse_api.domains.finance.merry_go_round.savings_application_models import (
    MerryGoRoundSavingsRecoveryApplication,
)
from uvse_api.domains.finance.merry_go_round.savings_recovery_models import (
    MerryGoRoundSavingsRecoveryMandate,
    MerryGoRoundSavingsRecoveryNotice,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.jobs.models import DurableJob
from uvse_api.infrastructure.jobs.service import (
    JobLease,
    claim_jobs,
    complete_job,
    defer_job,
    enqueue_job,
    execute_job,
    retry_job,
)

_JOB = "finance.mgr.savings_recovery"
_SUBJECT = "mgr_savings_mandate"
_RESOURCE = "mgr_savings_recovery_application"
_BATCH_LOCK = 645_200_141


class SavingsApplicationUnavailable(ValueError):
    """The application no longer has exact and eligible savings custody."""


class SavingsApplicationSuspended(RuntimeError):
    """The contribution program is temporarily paused."""


def _observe_committed_notices(engine: Engine, limit: int) -> None:
    with Session(engine) as session, session.begin():
        pending = session.execute(
            text("""
                SELECT notice.id, notice.obligation_id FROM uvse_finance_mgr_savings_recovery_notice notice
                WHERE notice.observed_at IS NULL AND notice.expires_at > clock_timestamp() + interval '24 hours'
                  AND uvse_mgr_penalty_group_current(notice.group_id)
                  AND uvse_finance_group_member_current(notice.membership_id, notice.member_id, notice.group_id, clock_timestamp())
                  AND uvse_mgr_savings_notice_intact(notice)
                ORDER BY notice.created_at, notice.id LIMIT :batch_size
            """),
            {"batch_size": limit},
        ).all()
    for item in pending:
        try:
            with Session(engine) as session, session.begin():
                session.execute(text("SET LOCAL lock_timeout = '5s'"))
                if not lock_recovery_obligation(session, item.obligation_id):
                    continue
                notice = session.get(
                    MerryGoRoundSavingsRecoveryNotice, item.id, with_for_update=True
                )
                if notice is None or notice.observed_at is not None:
                    continue
                now = recovery_clock(session)
                if notice.expires_at > now + RECOVERY_WAIT:
                    session.execute(
                        text("""
                        UPDATE uvse_finance_mgr_savings_recovery_notice notice SET observed_at = clock_timestamp()
                        WHERE notice.id = :notice AND notice.observed_at IS NULL
                          AND uvse_mgr_penalty_group_current(notice.group_id)
                          AND uvse_finance_group_member_current(notice.membership_id, notice.member_id, notice.group_id, clock_timestamp())
                          AND uvse_mgr_savings_notice_intact(notice)
                    """),
                        {"notice": notice.id},
                    )
        except DBAPIError as error:
            if getattr(error.orig, "sqlstate", None) not in {"55P03", "40P01", "40001"}:
                raise


def _enqueue_due(session: Session, now: datetime, limit: int) -> None:
    mandate = MerryGoRoundSavingsRecoveryMandate
    notice = MerryGoRoundSavingsRecoveryNotice
    prior = MerryGoRoundRecoveryNotice
    applied = (
        select(MerryGoRoundSavingsRecoveryApplication.obligation_id)
        .where(MerryGoRoundSavingsRecoveryApplication.obligation_id == notice.obligation_id)
        .exists()
    )
    queued = (
        select(DurableJob.id)
        .where(DurableJob.job_type == _JOB, DurableJob.subject_id == mandate.id)
        .exists()
    )
    rows = session.execute(
        select(mandate, notice)
        .join(notice, notice.id == mandate.notice_id)
        .join(prior, prior.obligation_id == notice.obligation_id)
        .join(ContributionCycle, ContributionCycle.id == prior.cycle_id)
        .join(ContributionProgram, ContributionProgram.id == prior.program_id)
        .where(
            mandate.revoked_at.is_(None),
            mandate.eligible_at <= now,
            notice.expires_at > now,
            ContributionCycle.state == "active",
            ContributionProgram.state == "active",
            ~applied,
            ~queued,
        )
        .order_by(prior.due_at, notice.obligation_id, mandate.id)
        .limit(limit)
    ).all()
    for authorized, delivered in rows:
        enqueue_job(
            session,
            job_type=_JOB,
            dedupe_key=f"mgr-savings-recovery:{authorized.id}",
            subject_type=_SUBJECT,
            subject_id=authorized.id,
            scope_id=delivered.group_id,
            generation=1,
            correlation_id=authorized.authorization_audit_id,
            scheduled_at=authorized.eligible_at,
        )


def _require_live(
    session: Session,
    mandate: MerryGoRoundSavingsRecoveryMandate,
    notice: MerryGoRoundSavingsRecoveryNotice,
) -> None:
    now = recovery_clock(session)
    intact = session.scalar(
        text("""
        SELECT uvse_mgr_savings_notice_intact(notice)
        FROM uvse_finance_mgr_savings_recovery_notice notice WHERE notice.id = :notice
    """),
        {"notice": notice.id},
    )
    if (
        mandate.revoked_at is not None
        or notice.observed_at is None
        or not mandate.eligible_at <= now < notice.expires_at
        or mandate.terms_digest != notice.terms_digest
        or not intact
    ):
        raise SavingsApplicationUnavailable("mgr_savings_recovery_terms_unavailable")


def _apply(session: Session, lease: JobLease) -> tuple[str, UUID] | None:
    if lease.job_type != _JOB or lease.subject_type != _SUBJECT or lease.generation != 1:
        raise SavingsApplicationUnavailable("mgr_savings_recovery_job_invalid")
    hint = session.get(MerryGoRoundSavingsRecoveryMandate, lease.subject_id)
    notice = session.get(MerryGoRoundSavingsRecoveryNotice, hint.notice_id) if hint else None
    if notice is None or notice.group_id != lease.scope_id:
        raise SavingsApplicationUnavailable("mgr_savings_recovery_job_invalid")
    if not lock_recovery_obligation(session, notice.obligation_id):
        return None
    owner = session.get(
        Identity, notice.member_id, with_for_update={"nowait": True}, populate_existing=True
    )
    mandate = session.get(
        MerryGoRoundSavingsRecoveryMandate,
        lease.subject_id,
        with_for_update={"nowait": True},
        populate_existing=True,
    )
    if owner is None or owner.status != "active" or mandate is None:
        return None
    existing = session.get(MerryGoRoundSavingsRecoveryApplication, notice.obligation_id)
    if existing is not None:
        return (_RESOURCE, notice.obligation_id) if existing.mandate_id == mandate.id else None
    _require_live(session, mandate, notice)
    attempt = session.get(MerryGoRoundRecoveryAttempt, notice.obligation_id)
    original = session.get(MerryGoRoundRecoveryNotice, notice.obligation_id)
    if attempt is None or original is None or attempt.remaining_minor <= 0:
        return None
    program = session.get(
        ContributionProgram,
        original.program_id,
        with_for_update={"nowait": True},
        populate_existing=True,
    )
    cycle = session.get(
        ContributionCycle,
        original.cycle_id,
        with_for_update={"nowait": True},
        populate_existing=True,
    )
    if program is not None and program.state == "paused":
        raise SavingsApplicationSuspended("mgr_savings_recovery_program_paused")
    if program is None or cycle is None or program.state != "active" or cycle.state != "active":
        return None
    authority = SqlOrganizationAuthority(session)
    member = authority.membership(
        notice.membership_id, notice.member_id, now=recovery_clock(session), lock=True
    )
    if member is None or member.group_id != notice.group_id:
        return None
    capacity = session.execute(
        text("""
        SELECT * FROM uvse_mgr_savings_fallback_capacity(:obligation, :savings)
    """),
        {"obligation": notice.obligation_id, "savings": notice.savings_account_id},
    ).one_or_none()
    if (
        capacity is None
        or capacity.member_id != notice.member_id
        or capacity.membership_id != notice.membership_id
        or capacity.membership_version != notice.membership_version
        or capacity.group_id != notice.group_id
        or capacity.savings_ledger_id != notice.savings_ledger_id
        or capacity.maximum_minor <= 0
    ):
        return None

    before = 0

    def admit(payment: SavingsRecoveryPayment) -> int:
        nonlocal before
        if (
            payment.program.id != original.program_id
            or payment.cycle.id != original.cycle_id
            or payment.participation.id != original.participation_id
            or payment.snapshot.id != notice.obligation_id
            or payment.escrow.id != original.escrow_id
            or payment.savings.id != notice.savings_account_id
            or payment.savings.ledger_account_id != notice.savings_ledger_id
        ):
            raise SavingsApplicationUnavailable("mgr_savings_recovery_evidence_changed")
        accounts = sorted({payment.savings.ledger_account_id, payment.escrow.ledger_account_id})
        locked = session.scalars(
            select(FinanceAccount.id)
            .where(FinanceAccount.id.in_(accounts))
            .order_by(FinanceAccount.id)
            .with_for_update(nowait=True)
        ).all()
        if len(locked) != 2:
            raise SavingsApplicationUnavailable("mgr_savings_recovery_accounts_unavailable")
        require_mgr_installment_admission(
            session, enrollment_id=notice.obligation_id, cycle_id=cycle.id, membership=member
        )
        principal = session.scalar(
            text("""
            SELECT uvse_mgr_savings_ordinary_principal(:savings, :member)
        """),
            {"savings": notice.savings_account_id, "member": notice.member_id},
        )
        _require_live(session, mandate, notice)
        before = payment.remaining_minor
        if principal is None or principal <= 0 or before <= 0:
            raise SavingsApplicationUnavailable("mgr_savings_recovery_no_available_principal")
        return min(int(principal), notice.maximum_minor, attempt.remaining_minor, before)

    payment = post_contribution_payment(
        session,
        payer_identity_id=notice.member_id,
        source_wallet_id=None,
        source_savings_account_id=notice.savings_account_id,
        participation_id=original.participation_id,
        cycle_id=cycle.id,
        amount_minor=None,
        idempotency_key=mandate.id,
        request_id=lease.job_id,
        authority=authority,
        recover_from_savings=admit,
    )
    batch = session.get_one(FinanceJournalBatch, payment.journal_batch_id)
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.contribution.mgr.savings_recovery_applied",
        resource_type=_RESOURCE,
        resource_id=notice.obligation_id,
        scope_id=notice.group_id,
        request_id=lease.job_id,
        outcome="success",
        details={
            "terms_sha256": f"sha256:{notice.terms_digest}",
            "amount_minor": payment.amount_minor,
        },
    )
    session.add(
        MerryGoRoundSavingsRecoveryApplication(
            obligation_id=notice.obligation_id,
            mandate_id=mandate.id,
            savings_account_id=notice.savings_account_id,
            payment_command_id=payment.payment_command_id,
            allocation_id=payment.id,
            audit_id=audit.id,
            outstanding_before_minor=before,
            applied_minor=payment.amount_minor,
            posted_at=batch.posted_at,
        )
    )
    session.flush()
    session.execute(
        text("""
        SET CONSTRAINTS mgr_savings_application_proof, mgr_savings_command_proof, mgr_savings_allocation_proof,
                        mgr_savings_batch_proof, mgr_savings_entry_proof IMMEDIATE
    """)
    )
    _require_live(session, mandate, notice)
    NotificationInboxService(session).enqueue(
        NotificationEvent(
            event_id=batch.audit_record_id,
            recipient_id=notice.member_id,
            audience=Audience.CLIENT,
            notice_kind="finance.contribution.paid",
            resource_type="contribution_cycle",
            resource_id=cycle.id,
            organization_id=notice.group_id,
        ),
        audit_record_id=batch.audit_record_id,
    )
    return _RESOURCE, notice.obligation_id


def run_mgr_savings_recovery(engine: Engine, settings: Settings, *, limit: int = 50) -> int:
    if (settings.environment != "test" and not is_local_sandbox(settings)) or not 1 <= limit <= 500:
        raise ValueError("mgr_savings_recovery_configuration_invalid")
    _observe_committed_notices(engine, limit)
    count = 0
    paused = (
        select(ContributionProgram.id)
        .join(
            MerryGoRoundRecoveryNotice,
            MerryGoRoundRecoveryNotice.program_id == ContributionProgram.id,
        )
        .join(
            MerryGoRoundSavingsRecoveryNotice,
            MerryGoRoundSavingsRecoveryNotice.obligation_id
            == MerryGoRoundRecoveryNotice.obligation_id,
        )
        .join(
            MerryGoRoundSavingsRecoveryMandate,
            MerryGoRoundSavingsRecoveryMandate.notice_id == MerryGoRoundSavingsRecoveryNotice.id,
        )
        .where(
            MerryGoRoundSavingsRecoveryMandate.id == DurableJob.subject_id,
            ContributionProgram.state == "paused",
        )
        .exists()
    )
    for _ in range(limit):
        with Session(engine) as session, session.begin():
            if (
                session.scalar(text("SELECT pg_try_advisory_xact_lock(:key)"), {"key": _BATCH_LOCK})
                is not True
            ):
                break
            session.execute(text("SET LOCAL lock_timeout = '5s'"))
            now = recovery_clock(session)
            _enqueue_due(session, now, limit=1)
            leases = claim_jobs(
                session,
                worker_id=_JOB,
                job_type=_JOB,
                eligible_when=~paused,
                limit=1,
                lease_seconds=120,
                now=now,
            )
            if not leases:
                break
            lease = leases[0]
            try:
                count += int(execute_job(session, lease, _apply))
            except SavingsApplicationSuspended:
                defer_job(session, lease)
            except (SavingsApplicationUnavailable, CollectionSkipped):
                complete_job(session, lease)
            except DBAPIError as error:
                sqlstate = getattr(error.orig, "sqlstate", None)
                constraint = getattr(getattr(error.orig, "diag", None), "constraint_name", None)
                if sqlstate == "23514" and constraint == "mgr_savings_application_authority":
                    complete_job(session, lease)
                    continue
                if sqlstate not in {"55P03", "40P01", "40001"}:
                    raise
                retry_job(session, lease, error_code="temporary_unavailable")
            except (ValueError, RuntimeError):
                retry_job(session, lease, error_code="handler_failed")
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=50)
    args = parser.parse_args()
    settings = get_settings()
    if not is_local_sandbox(settings):
        parser.error("MGR savings recovery requires the dedicated local Finance sandbox")
    print(f"processed={run_mgr_savings_recovery(get_engine(), settings, limit=args.limit)}")
