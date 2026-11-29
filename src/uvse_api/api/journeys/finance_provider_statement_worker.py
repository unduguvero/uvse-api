"""Lease-fenced worker for imported provider-statement reconciliation."""

from uuid import UUID

from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.reconciliation.models import FinanceProviderStatementBatch
from uvse_api.domains.finance.reconciliation.service import (
    PROVIDER_STATEMENT_JOB_TYPE,
    reconcile_provider_statement,
)
from uvse_api.infrastructure.jobs.service import (
    JobLease,
    claim_jobs,
    execute_job,
    retry_job,
)

_MAX_ATTEMPTS = 7
_SUBJECT_TYPE = "provider_statement_batch"


def _execute_statement_reconciliation(session: Session, lease: JobLease) -> tuple[str, UUID]:
    if (
        lease.job_type != PROVIDER_STATEMENT_JOB_TYPE
        or lease.subject_type != _SUBJECT_TYPE
        or lease.payload_schema_version != 1
        or lease.scope_id is not None
        or lease.generation is not None
    ):
        raise ValueError("finance_provider_statement_job_reference_invalid")
    batch = session.get(FinanceProviderStatementBatch, lease.subject_id)
    if batch is None:
        raise ValueError("finance_provider_statement_batch_not_found")
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.provider_statement.reconcile.worker",
        resource_type="finance_provider_statement",
        resource_id=batch.id,
        request_id=lease.correlation_id,
        outcome="success",
    )
    run = reconcile_provider_statement(
        session,
        batch_id=batch.id,
        run_reference=f"durable-job:{lease.job_id}",
        audit_record_id=audit.id,
    )
    return "finance_provider_statement_run", run.id


def dispatch_provider_statement_reconciliation_jobs(
    engine: Engine,
    *,
    worker_id: str = "finance.provider-statement",
    limit: int = 25,
) -> int:
    """Reconcile imported batches in a bounded, replay-safe transaction batch."""
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("finance_provider_statement_worker_limit_invalid")
    processed = 0
    with Session(engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("finance_provider_statement_worker_clock_unavailable")
        leases = claim_jobs(
            session,
            worker_id=worker_id,
            now=now,
            limit=limit,
            job_type=PROVIDER_STATEMENT_JOB_TYPE,
            max_attempts=_MAX_ATTEMPTS,
        )
        for lease in leases:
            try:
                if execute_job(session, lease, _execute_statement_reconciliation):
                    processed += 1
            except ValueError:
                retry_job(
                    session, lease, error_code="permanent_rejection", max_attempts=_MAX_ATTEMPTS
                )
                processed += 1
            except RuntimeError:
                retry_job(session, lease, error_code="handler_failed", max_attempts=_MAX_ATTEMPTS)
                processed += 1
    return processed
