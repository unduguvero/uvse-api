"""Dispatch due fixed-deposit maturities using fenced durable leases."""

import argparse
from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import Engine, func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.community import SqlMemberIdentityEligibility
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import get_settings
from uvse_api.domains.audit.contracts import get_audit_reference
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.savings.fixed_deposit_models import FinanceFixedDeposit
from uvse_api.domains.finance.savings.fixed_deposits import (
    FIXED_DEPOSIT_MATURITY_JOB,
    settle_fixed_deposit_maturity,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.jobs.service import JobLease, claim_jobs, execute_job, retry_job


def _settle_job(
    session: Session,
    lease: JobLease,
    *,
    now: datetime | None,
    environment: str,
    allow_renewal: bool,
) -> tuple[str, UUID]:
    if lease.subject_type != "finance_fixed_deposit" or lease.payload_schema_version != 1:
        raise ValueError("finance_fixed_deposit_job_invalid")
    clock: datetime = now or session.execute(select(func.clock_timestamp())).scalar_one()
    deposit = settle_fixed_deposit_maturity(
        session,
        identity_eligibility=SqlMemberIdentityEligibility(session),
        organizations=SqlOrganizationAuthority(session),
        deposit_id=lease.subject_id,
        now=clock,
        environment=environment,
        request_id=lease.correlation_id,
        allow_renewal=allow_renewal,
    )
    if deposit is None:
        deposit = session.get(FinanceFixedDeposit, lease.subject_id)
        if deposit is None:
            raise ValueError("finance_fixed_deposit_job_invalid")
    if deposit.maturity_journal_id is None:
        raise ValueError("finance_fixed_deposit_settlement_pending")
    journal = session.get(FinanceJournalBatch, deposit.maturity_journal_id)
    audit = get_audit_reference(session, journal.audit_record_id) if journal is not None else None
    if audit is None:
        raise RuntimeError("finance_fixed_deposit_maturity_audit_unavailable")
    NotificationInboxService(session).enqueue(
        NotificationEvent(
            event_id=audit.id,
            recipient_id=deposit.owner_identity_id,
            audience=Audience.CLIENT,
            notice_kind="finance.savings.fixed_deposit_matured",
            resource_type="finance_fixed_deposit",
            resource_id=deposit.id,
            organization_id=audit.scope_id,
        ),
        audit_record_id=audit.id,
    )
    return "finance_journal_batch", deposit.maturity_journal_id


def dispatch_fixed_deposit_maturities(
    engine: Engine,
    *,
    environment: str,
    worker_id: str = "finance.fixed-deposits",
    limit: int = 25,
    now: datetime | None = None,
    allow_renewal: bool = True,
) -> int:
    """Settle or retry one bounded set; completion and the credit share a transaction."""
    if environment not in {"staging", "test"}:
        raise ValueError("finance_fixed_deposit_sandbox_unavailable")
    processed = 0
    with Session(engine) as session, session.begin():
        clock: datetime = now or session.execute(select(func.clock_timestamp())).scalar_one()
        leases = claim_jobs(
            session,
            worker_id=worker_id,
            now=clock,
            limit=limit,
            job_type=FIXED_DEPOSIT_MATURITY_JOB,
            lease_seconds=300,
        )
    for lease in leases:
        with Session(engine) as session, session.begin():
            try:
                completed = execute_job(
                    session,
                    lease,
                    lambda current, job: _settle_job(
                        current,
                        job,
                        now=clock,
                        environment=environment,
                        allow_renewal=allow_renewal,
                    ),
                    now=now,
                )
                processed += int(completed)
            except ValueError as error:
                error_code: Literal["dependency_unavailable", "permanent_rejection"] = (
                    "dependency_unavailable"
                    if str(error)
                    in {
                        "finance_fixed_deposit_original_wallet_unavailable",
                        "finance_fixed_deposit_settlement_pending",
                        "finance_insufficient_available_funds",
                    }
                    else "permanent_rejection"
                )
                processed += int(retry_job(session, lease, error_code=error_code, now=now))
            except RuntimeError:
                processed += int(retry_job(session, lease, error_code="handler_failed", now=now))
    return processed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args()
    settings = get_settings()
    if not is_local_sandbox(settings):
        parser.error("finance_fixed_deposit_sandbox_unavailable")
    try:
        processed = dispatch_fixed_deposit_maturities(
            get_engine(),
            environment=settings.environment,
            limit=args.limit,
            allow_renewal=settings.finance_sandbox_fixed_deposit_interest_enabled,
        )
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("finance_fixed_deposit_maturity_batch_failed")
    print(f"processed={processed}")


if __name__ == "__main__":
    main()
