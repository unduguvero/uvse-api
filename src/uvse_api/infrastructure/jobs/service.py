"""Transactional enqueue, claim and lease-fenced completion for reference jobs."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import ColumnElement, and_, func, or_, select, true
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.jobs.models import DurableJob
from uvse_api.infrastructure.safe_data import identifier

_RETRY_ERROR_CODES = {
    "temporary_unavailable",
    "permanent_rejection",
    "dependency_unavailable",
    "handler_failed",
}


class JobKeyConflict(ValueError):
    """A stable job key was reused for a different reference or generation."""


@dataclass(frozen=True, slots=True)
class JobLease:
    job_id: UUID
    lease_token: UUID
    job_type: str
    subject_type: str
    subject_id: UUID
    scope_id: UUID | None
    generation: int | None
    payload_schema_version: int
    priority: int
    correlation_id: UUID
    worker_id: str
    lease_generation: int
    attempt: int
    expires_at: datetime


def _time(value: datetime | None) -> datetime:
    value = value or datetime.now(UTC)
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("A timezone-aware clock is required")
    return value


def _clock(session: Session, now: datetime | None) -> datetime:
    if now is not None:
        return _time(now)
    clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return clock


def enqueue_job(
    session: Session,
    *,
    job_type: str,
    dedupe_key: str,
    subject_type: str,
    subject_id: UUID,
    scope_id: UUID | None = None,
    generation: int | None = None,
    payload_schema_version: int = 1,
    priority: int = 0,
    correlation_id: UUID | None = None,
    scheduled_at: datetime | None = None,
) -> DurableJob:
    """Enqueue a typed resource reference; arbitrary payloads are not accepted."""
    require_transaction(session)
    job_type = identifier(job_type, limit=96)
    dedupe_key = identifier(dedupe_key, limit=180)
    subject_type = identifier(subject_type, limit=80)
    if generation is not None and (type(generation) is not int or generation < 1):
        raise ValueError("Job generation must be a positive integer")
    if type(payload_schema_version) is not int or payload_schema_version != 1:
        raise ValueError("Unsupported durable job reference schema version")
    if type(priority) is not int or not 0 <= priority <= 100:
        raise ValueError("Durable job priority is outside the supported bounds")
    if correlation_id is not None and not isinstance(correlation_id, UUID):
        raise ValueError("Job correlation ID must be a UUID")
    requested_schedule = _time(scheduled_at) if scheduled_at is not None else None
    job_correlation_id = correlation_id or uuid4()
    scheduled_time = requested_schedule or _clock(session, None)

    inserted_id = session.scalar(
        pg_insert(DurableJob)
        .values(
            job_type=job_type,
            dedupe_key=dedupe_key,
            subject_type=subject_type,
            subject_id=subject_id,
            scope_id=scope_id,
            generation=generation,
            payload_schema_version=payload_schema_version,
            priority=priority,
            correlation_id=job_correlation_id,
            scheduled_at=scheduled_time,
            next_attempt_at=scheduled_time,
        )
        .on_conflict_do_nothing(constraint="uq_uvse_durable_job_stable_key")
        .returning(DurableJob.id)
    )
    row = (
        session.get(DurableJob, inserted_id)
        if inserted_id is not None
        else session.scalar(
            select(DurableJob)
            .where(DurableJob.job_type == job_type, DurableJob.dedupe_key == dedupe_key)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    if row is None:
        raise RuntimeError("Stable job key conflict did not resolve to a durable job")
    if (
        row.subject_type != subject_type
        or row.subject_id != subject_id
        or row.scope_id != scope_id
        or row.generation != generation
        or row.payload_schema_version != payload_schema_version
        or row.priority != priority
        or (requested_schedule is not None and row.scheduled_at != requested_schedule)
    ):
        raise JobKeyConflict("Stable job key already identifies a different reference")
    return row


def claim_jobs(
    session: Session,
    *,
    worker_id: str,
    now: datetime | None = None,
    limit: int = 25,
    lease_seconds: int = 60,
    max_attempts: int = 10,
    job_type: str | None = None,
    order_by: tuple[ColumnElement[datetime] | ColumnElement[UUID], ...] = (),
    eligible_when: ColumnElement[bool] | None = None,
) -> list[JobLease]:
    """Claim due jobs without waiting behind another worker's row locks."""
    require_transaction(session)
    if not 1 <= limit <= 100 or not 1 <= lease_seconds <= 3600 or not 1 <= max_attempts <= 100:
        raise ValueError("Invalid durable job claim bounds")
    clock = _clock(session, now)
    worker_id = identifier(worker_id, limit=96)
    if job_type is not None:
        job_type = identifier(job_type, limit=96)
    elif order_by or eligible_when is not None:
        raise ValueError("Custom job selection requires a specific job type")
    rows = session.scalars(
        select(DurableJob)
        .where(
            DurableJob.job_type == job_type if job_type is not None else true(),
            DurableJob.scheduled_at <= clock,
            eligible_when if eligible_when is not None else true(),
            or_(
                and_(DurableJob.status == "pending", DurableJob.next_attempt_at <= clock),
                and_(DurableJob.status == "leased", DurableJob.leased_until <= clock),
            ),
        )
        .order_by(*order_by, DurableJob.priority.desc(), DurableJob.next_attempt_at, DurableJob.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )
    expires_at = clock + timedelta(seconds=lease_seconds)
    leases: list[JobLease] = []
    for job in rows:
        if job.attempts >= max_attempts:
            job.status = "dead_letter"
            job.lease_token = None
            job.lease_owner = None
            job.leased_until = None
            job.heartbeat_at = None
            job.last_error_code = "attempts_exhausted"
            continue
        token = uuid4()
        job.status = "leased"
        job.attempts += 1
        job.lease_generation += 1
        job.lease_token = token
        job.lease_owner = worker_id
        job.leased_until = expires_at
        job.heartbeat_at = clock
        leases.append(
            JobLease(
                job_id=job.id,
                lease_token=token,
                job_type=job.job_type,
                subject_type=job.subject_type,
                subject_id=job.subject_id,
                scope_id=job.scope_id,
                generation=job.generation,
                payload_schema_version=job.payload_schema_version,
                priority=job.priority,
                correlation_id=job.correlation_id,
                worker_id=worker_id,
                lease_generation=job.lease_generation,
                attempt=job.attempts,
                expires_at=expires_at,
            )
        )
    session.flush()
    return leases


def _locked_lease(
    session: Session, lease: JobLease, now: datetime | None
) -> tuple[DurableJob, datetime] | None:
    job = session.scalar(
        select(DurableJob)
        .where(
            DurableJob.id == lease.job_id,
            DurableJob.status == "leased",
            DurableJob.lease_token == lease.lease_token,
            DurableJob.lease_generation == lease.lease_generation,
            DurableJob.lease_owner == lease.worker_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    clock = _clock(session, now)
    if job is None or job.leased_until is None or job.leased_until <= clock:
        return None
    return job, clock


def _finish_job(
    job: DurableJob,
    *,
    now: datetime,
    result_type: str | None,
    result_id: UUID | None,
) -> None:
    job.status = "completed"
    job.lease_token = None
    job.lease_owner = None
    job.leased_until = None
    job.heartbeat_at = None
    job.last_error_code = None
    job.completed_at = now
    job.result_type = result_type
    job.result_id = result_id


def complete_job(
    session: Session,
    lease: JobLease,
    *,
    now: datetime | None = None,
    result_type: str | None = None,
    result_id: UUID | None = None,
) -> bool:
    """Complete under the same caller-owned transaction as the job's domain effect."""
    require_transaction(session)
    if (result_type is None) != (result_id is None):
        raise ValueError("A result reference requires both type and ID")
    if result_type is not None:
        result_type = identifier(result_type, limit=80)
    if result_id is not None and not isinstance(result_id, UUID):
        raise ValueError("Result reference ID must be a UUID")
    locked = _locked_lease(session, lease, now)
    if locked is None:
        return False
    job, clock = locked
    _finish_job(job, now=clock, result_type=result_type, result_id=result_id)
    session.flush()
    return True


def execute_job(
    session: Session,
    lease: JobLease,
    handler: Callable[[Session, JobLease], tuple[str, UUID] | None],
    *,
    now: datetime | None = None,
) -> bool:
    """Run a database-only effect and complete its lease in the caller transaction.

    The job row is locked and fenced before the handler runs, then rechecked
    before completion so an expired lease cannot commit an effect. A savepoint
    rolls back every handler write when it raises, even if the caller handles
    the exception and commits its outer transaction. Network work belongs in a
    separate intent/outbox step and must not run while this transaction is open.
    """
    require_transaction(session)
    with session.begin_nested():
        if _locked_lease(session, lease, now) is None:
            return False

        result = handler(session, lease)
        if result is None:
            result_type = result_id = None
        else:
            if not isinstance(result, tuple) or len(result) != 2:
                raise ValueError("Durable job result must be a typed reference")
            result_type, result_id = result
            result_type = identifier(result_type, limit=80)
            if not isinstance(result_id, UUID):
                raise ValueError("Durable job result ID must be a UUID")

        locked = _locked_lease(session, lease, now)
        if locked is None:
            raise RuntimeError("durable_job_lease_expired_during_execution")
        job, clock = locked
        _finish_job(job, now=clock, result_type=result_type, result_id=result_id)
        session.flush()
    return True


def heartbeat_job(
    session: Session,
    lease: JobLease,
    *,
    now: datetime | None = None,
    lease_seconds: int = 60,
) -> bool:
    """Extend a live owned lease without weakening its fencing generation."""
    require_transaction(session)
    if not 1 <= lease_seconds <= 3600:
        raise ValueError("Invalid durable job heartbeat lease bounds")
    locked = _locked_lease(session, lease, now)
    if locked is None:
        return False
    job, clock = locked
    job.heartbeat_at = clock
    job.leased_until = clock + timedelta(seconds=lease_seconds)
    session.flush()
    return True


def defer_job(session: Session, lease: JobLease) -> bool:
    """Return a live lease without charging a claim when its subject is suspended."""
    require_transaction(session)
    locked = _locked_lease(session, lease, None)
    if locked is None:
        return False
    job, _ = locked
    job.status = "pending"
    job.attempts -= 1
    job.lease_token = None
    job.lease_owner = None
    job.leased_until = None
    job.heartbeat_at = None
    session.flush()
    return True


def retry_job(
    session: Session,
    lease: JobLease,
    *,
    error_code: Literal[
        "temporary_unavailable",
        "permanent_rejection",
        "dependency_unavailable",
        "handler_failed",
    ],
    now: datetime | None = None,
    max_attempts: int = 10,
    backoff_base_seconds: int = 5,
    max_backoff_seconds: int = 3600,
) -> bool:
    """Delay a retryable lease or dead-letter a permanent or exhausted failure."""
    require_transaction(session)
    if (
        not 1 <= max_attempts <= 100
        or not 1 <= backoff_base_seconds <= 3600
        or not backoff_base_seconds <= max_backoff_seconds <= 86400
        or error_code not in _RETRY_ERROR_CODES
    ):
        raise ValueError("Invalid durable job retry policy or safe error code")
    locked = _locked_lease(session, lease, now)
    if locked is None:
        return False
    job, clock = locked
    job.status = (
        "dead_letter"
        if error_code == "permanent_rejection" or job.attempts >= max_attempts
        else "pending"
    )
    if job.status == "pending":
        exponent = min(job.attempts - 1, 30)
        delay = min(max_backoff_seconds, backoff_base_seconds * (2**exponent))
        job.next_attempt_at = clock + timedelta(seconds=delay)
    job.lease_token = None
    job.leased_until = None
    job.lease_owner = None
    job.heartbeat_at = None
    job.last_error_code = error_code
    session.flush()
    return True
