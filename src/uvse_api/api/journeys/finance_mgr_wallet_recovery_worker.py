"""Dispatch fenced MGR own-wallet recovery in the dedicated sandbox."""

import argparse
from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import Engine, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_mgr_installment_admission import (
    require_mgr_installment_admission,
)
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import Settings, get_settings
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionProgram,
)
from uvse_api.domains.finance.merry_go_round.collection import CollectionSkipped
from uvse_api.domains.finance.merry_go_round.recovery import recovery_clock
from uvse_api.domains.finance.merry_go_round.recovery_attempt import (
    MANDATE_JOB_RESOURCE,
    RECOVERY_JOB,
    InvalidRecovery,
    RecoverySuspended,
    RetryRecovery,
    earlier_wallet_recovery_exists,
    execute_recovery_attempt,
)
from uvse_api.domains.finance.merry_go_round.recovery_attempt_models import (
    MerryGoRoundRecoveryAttempt,
)
from uvse_api.domains.finance.merry_go_round.recovery_models import (
    MerryGoRoundRecoveryMandate,
    MerryGoRoundRecoveryNotice,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.contracts import MembershipSnapshot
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

_BATCH_LOCK = 438_170_127
_RETRYABLE_SQLSTATES = {"55P03", "40P01", "40001"}


def _enqueue_due(session: Session, *, now: datetime, limit: int) -> None:
    mandate = MerryGoRoundRecoveryMandate
    notice = MerryGoRoundRecoveryNotice
    attempted = (
        select(MerryGoRoundRecoveryAttempt.obligation_id)
        .where(MerryGoRoundRecoveryAttempt.obligation_id == notice.obligation_id)
        .exists()
    )
    queued = (
        select(DurableJob.id)
        .where(
            DurableJob.job_type == RECOVERY_JOB,
            DurableJob.subject_type == MANDATE_JOB_RESOURCE,
            DurableJob.subject_id == mandate.id,
        )
        .exists()
    )
    rows = session.execute(
        select(mandate, notice)
        .join(notice, notice.obligation_id == mandate.obligation_id)
        .join(ContributionCycle, ContributionCycle.id == notice.cycle_id)
        .join(ContributionProgram, ContributionProgram.id == notice.program_id)
        .where(
            mandate.revoked_at.is_(None),
            mandate.eligible_at <= now,
            mandate.expires_at > now,
            ContributionCycle.state == "active",
            ContributionCycle.collected_minor < ContributionCycle.target_minor,
            ContributionProgram.state == "active",
            ~attempted,
            ~queued,
        )
        .order_by(notice.due_at, notice.obligation_id, mandate.id)
        .limit(limit)
    ).all()
    for authorized, delivered in rows:
        enqueue_job(
            session,
            job_type=RECOVERY_JOB,
            dedupe_key=f"mgr-recovery:{authorized.id}",
            subject_type=MANDATE_JOB_RESOURCE,
            subject_id=authorized.id,
            scope_id=delivered.group_id,
            generation=1,
            correlation_id=authorized.authorization_audit_id,
            scheduled_at=authorized.eligible_at,
        )


def _attempt(session: Session, lease: JobLease, *, environment: str) -> tuple[str, UUID] | None:
    def lock_owner(identity_id: UUID) -> bool:
        row = session.get(Identity, identity_id, with_for_update=True, populate_existing=True)
        return row is not None and row.status == "active"

    def admission(obligation_id: UUID, cycle_id: UUID, membership: MembershipSnapshot) -> None:
        require_mgr_installment_admission(
            session, enrollment_id=obligation_id, cycle_id=cycle_id, membership=membership
        )

    def receipt(
        notice: MerryGoRoundRecoveryNotice, allocation: ContributionPaymentAllocation
    ) -> None:
        payment = session.get(ContributionPaymentCommand, allocation.payment_command_id)
        if payment is None:
            raise InvalidRecovery("mgr_recovery_payment_unavailable")
        NotificationInboxService(session).enqueue(
            NotificationEvent(
                event_id=payment.audit_record_id,
                recipient_id=notice.member_id,
                audience=Audience.CLIENT,
                notice_kind="finance.contribution.paid",
                resource_type="contribution_cycle",
                resource_id=notice.cycle_id,
                organization_id=notice.group_id,
            ),
            audit_record_id=payment.audit_record_id,
        )

    return execute_recovery_attempt(
        session,
        lease,
        environment=environment,
        authority=SqlOrganizationAuthority(session),
        lock_owner=lock_owner,
        require_admission=admission,
        receipt=receipt,
    )


def dispatch_mgr_wallet_recovery(engine: Engine, settings: Settings, *, limit: int = 25) -> int:
    """Attempt one job at a time under a sandbox guard and a fenced, bounded transaction."""
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("mgr_recovery_worker_limit_invalid")
    if settings.environment != "test" and (
        not is_local_sandbox(settings)
        or settings.database_url is None
        or engine.url != make_url(settings.database_url)
    ):
        raise ValueError("mgr_recovery_sandbox_required")
    case_order = (
        select(MerryGoRoundRecoveryNotice.due_at)
        .join(
            MerryGoRoundRecoveryMandate,
            MerryGoRoundRecoveryMandate.obligation_id == MerryGoRoundRecoveryNotice.obligation_id,
        )
        .where(MerryGoRoundRecoveryMandate.id == DurableJob.subject_id)
        .correlate(DurableJob)
        .scalar_subquery()
    )
    obligation_order = (
        select(MerryGoRoundRecoveryMandate.obligation_id)
        .where(MerryGoRoundRecoveryMandate.id == DurableJob.subject_id)
        .correlate(DurableJob)
        .scalar_subquery()
    )
    program_paused = (
        select(ContributionProgram.id)
        .join(
            MerryGoRoundRecoveryNotice,
            MerryGoRoundRecoveryNotice.program_id == ContributionProgram.id,
        )
        .join(
            MerryGoRoundRecoveryMandate,
            MerryGoRoundRecoveryMandate.obligation_id == MerryGoRoundRecoveryNotice.obligation_id,
        )
        .where(
            MerryGoRoundRecoveryMandate.id == DurableJob.subject_id,
            ContributionProgram.state == "paused",
        )
        .correlate(DurableJob)
        .exists()
    )
    processed = 0
    for _ in range(limit):
        with Session(engine) as session, session.begin():
            if not session.scalar(select(func.pg_try_advisory_xact_lock(_BATCH_LOCK))):
                break
            session.execute(text("SET LOCAL lock_timeout = '5s'"))
            now = recovery_clock(session)
            _enqueue_due(session, now=now, limit=1)
            leases = claim_jobs(
                session,
                worker_id="finance.mgr.wallet_recovery",
                job_type=RECOVERY_JOB,
                now=now,
                eligible_when=(
                    ~program_paused
                    & ~earlier_wallet_recovery_exists(DurableJob.subject_id, now=now)
                ),
                limit=1,
                lease_seconds=120,
                order_by=(case_order.asc().nulls_last(), obligation_order.asc().nulls_last()),
            )
            if not leases:
                break
            lease = leases[0]
            try:
                if not execute_job(
                    session,
                    lease,
                    lambda current, fenced: _attempt(
                        current, fenced, environment=settings.environment
                    ),
                ):
                    continue
            except RecoverySuspended:
                defer_job(session, lease)
                continue
            except (InvalidRecovery, CollectionSkipped):
                complete_job(session, lease)
            except DBAPIError as error:
                if getattr(error.orig, "sqlstate", None) not in _RETRYABLE_SQLSTATES:
                    raise
                retry_job(session, lease, error_code="temporary_unavailable")
            except (ValueError, RuntimeError) as error:
                error_code: Literal["temporary_unavailable", "handler_failed"] = (
                    "temporary_unavailable"
                    if isinstance(error, RetryRecovery)
                    else "handler_failed"
                )
                retry_job(session, lease, error_code=error_code)
            processed += 1
    return processed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args()
    settings = get_settings()
    if not is_local_sandbox(settings):
        parser.error("MGR recovery requires the dedicated local Finance sandbox")
    try:
        processed = dispatch_mgr_wallet_recovery(get_engine(), settings, limit=args.limit)
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("mgr_wallet_recovery_batch_failed")
    print(f"processed={processed}")


if __name__ == "__main__":
    main()
