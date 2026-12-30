"""Dispatch one bounded batch of fenced MGR owner-wallet installments."""

import argparse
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
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
)
from uvse_api.domains.finance.merry_go_round.collection import (
    COLLECTION_JOB,
    database_clock,
    execute_collection,
    has_earlier_wallet_collection,
)
from uvse_api.domains.finance.merry_go_round.collection_models import MerryGoRoundWalletMandate
from uvse_api.domains.finance.merry_go_round.recovery_priority import (
    has_eligible_overdue_wallet_recovery,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.contracts import MembershipSnapshot
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.jobs.models import DurableJob
from uvse_api.infrastructure.jobs.service import JobLease, claim_jobs, execute_job, retry_job

_BATCH_LOCK = 438_170_123
_RETRYABLE_SQLSTATES = {"55P03", "40P01", "40001"}


def _collect(session: Session, lease: JobLease, *, environment: str) -> tuple[str, UUID]:
    def lock_owner(mandate: MerryGoRoundWalletMandate) -> bool:
        identity = session.get(
            Identity, mandate.identity_id, with_for_update=True, populate_existing=True
        )
        return (
            identity is not None
            and identity.status == "active"
            and identity.security_version == mandate.security_version
        )

    def receipt(
        mandate: MerryGoRoundWalletMandate, allocation: ContributionPaymentAllocation
    ) -> None:
        payment = session.get(ContributionPaymentCommand, allocation.payment_command_id)
        if payment is None:
            raise RuntimeError("mgr_wallet_collection_payment_unavailable")
        NotificationInboxService(session).enqueue(
            NotificationEvent(
                event_id=payment.audit_record_id,
                recipient_id=mandate.identity_id,
                audience=Audience.CLIENT,
                notice_kind="finance.contribution.paid",
                resource_type="contribution_cycle",
                resource_id=mandate.cycle_id,
                organization_id=mandate.group_id,
            ),
            audit_record_id=payment.audit_record_id,
        )

    def admission(enrollment_id: UUID, cycle_id: UUID, membership: MembershipSnapshot) -> None:
        require_mgr_installment_admission(
            session, enrollment_id=enrollment_id, cycle_id=cycle_id, membership=membership
        )

    return execute_collection(
        session,
        lease,
        environment=environment,
        authority=SqlOrganizationAuthority(session),
        lock_owner=lock_owner,
        require_admission=admission,
        receipt=receipt,
    )


def dispatch_wallet_collection_jobs(engine: Engine, settings: Settings, *, limit: int = 25) -> int:
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("mgr_wallet_collection_limit_invalid")
    if settings.environment != "test" and (
        not is_local_sandbox(settings)
        or settings.database_url is None
        or engine.url != make_url(settings.database_url)
    ):
        raise ValueError("mgr_wallet_collection_sandbox_unavailable")
    due_at = (
        select(MerryGoRoundWalletMandate.due_at)
        .where(MerryGoRoundWalletMandate.id == DurableJob.subject_id)
        .correlate(DurableJob)
        .scalar_subquery()
    )
    wallet_id = (
        select(MerryGoRoundWalletMandate.wallet_id)
        .where(MerryGoRoundWalletMandate.id == DurableJob.subject_id)
        .correlate(DurableJob)
        .scalar_subquery()
    )
    processed = 0
    for _ in range(limit):
        # Serial dispatch preserves deadline order for competing debits, including across workers.
        # The transaction holds a single job and its financial locks.
        with Session(engine) as session, session.begin():
            if not session.scalar(select(func.pg_try_advisory_xact_lock(_BATCH_LOCK))):
                break
            session.execute(text("SET LOCAL lock_timeout = '5s'"))
            now = database_clock(session)
            leases = claim_jobs(
                session,
                worker_id="finance.mgr.wallet_collection",
                job_type=COLLECTION_JOB,
                now=now,
                eligible_when=(
                    ~has_earlier_wallet_collection(DurableJob.subject_id, now=now)
                    & ~has_eligible_overdue_wallet_recovery(
                        wallet_id, now=now, require_debit_policy=settings.environment == "staging"
                    )
                ),
                order_by=(due_at.asc().nulls_last(), DurableJob.subject_id.asc()),
                limit=1,
                lease_seconds=120,
            )
            if not leases:
                break
            lease = leases[0]
            try:
                if not execute_job(
                    session,
                    lease,
                    lambda current_session, current_lease: _collect(
                        current_session, current_lease, environment=settings.environment
                    ),
                ):
                    continue
            except DBAPIError as error:
                if getattr(error.orig, "sqlstate", None) not in _RETRYABLE_SQLSTATES:
                    raise
                retry_job(session, lease, error_code="temporary_unavailable")
            except (ValueError, RuntimeError) as error:
                error_code: Literal[
                    "permanent_rejection", "temporary_unavailable", "handler_failed"
                ] = "handler_failed"
                if str(error) == "mgr_wallet_collection_job_invalid":
                    error_code = "permanent_rejection"
                elif str(error) in {
                    "mgr_wallet_collection_earlier_mandate_pending",
                    "mgr_wallet_collection_overdue_recovery_pending",
                }:
                    error_code = "temporary_unavailable"
                retry_job(session, lease, error_code=error_code)
            processed += 1
    return processed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args()
    settings = get_settings()
    if not is_local_sandbox(settings):
        parser.error("MGR wallet collection requires the dedicated local staging database")
    try:
        processed = dispatch_wallet_collection_jobs(get_engine(), settings, limit=args.limit)
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("mgr_wallet_collection_batch_failed")
    print(f"processed={processed}")


if __name__ == "__main__":
    main()
