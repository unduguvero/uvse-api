"""Transactional enqueue, claim and lease-fenced completion for reference jobs."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import and_, func, or_, select, true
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
    available_at: datetime | None = None,
) -> DurableJob:
    """Enqueue a typed resource reference; arbitrary payloads are not accepted."""
    require_transaction(session)
    job_type = identifier(job_type, limit=96)
    dedupe_key = identifier(dedupe_key, limit=180)
    subject_type = identifier(subject_type, limit=80)
    if generation is not None and (type(generation) is not int or generation < 1):
        raise ValueError("Job generation must be a positive integer")
    scheduled_at = _time(available_at) if available_at is not None else None

    inserted_id = session.scalar(
        pg_insert(DurableJob)
        .values(
            job_type=job_type,
            dedupe_key=dedupe_key,
            subject_type=subject_type,
            subject_id=subject_id,
            scope_id=scope_id,
            generation=generation,
            available_at=scheduled_at or func.clock_timestamp(),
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
    ):
        raise JobKeyConflict("Stable job key already identifies a different reference")
    return row


def claim_jobs(
    session: Session,
    *,
    now: datetime | None = None,
    limit: int = 25,
    lease_seconds: int = 60,
    max_attempts: int = 10,
    job_type: str | None = None,
) -> list[JobLease]:
    """Claim due jobs without waiting behind another worker's row locks."""
    require_transaction(session)
    if not 1 <= limit <= 100 or not 1 <= lease_seconds <= 3600 or not 1 <= max_attempts <= 100:
        raise ValueError("Invalid durable job claim bounds")
    clock = _clock(session, now)
    if job_type is not None:
        job_type = identifier(job_type, limit=96)
    rows = session.scalars(
        select(DurableJob)
        .where(
            DurableJob.job_type == job_type if job_type is not None else true(),
            or_(
                and_(DurableJob.status == "pending", DurableJob.available_at <= clock),
                and_(DurableJob.status == "leased", DurableJob.leased_until <= clock),
            ),
        )
        .order_by(DurableJob.available_at, DurableJob.id)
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
            job.leased_until = None
            job.last_error_code = "attempts_exhausted"
            continue
        token = uuid4()
        job.status = "leased"
        job.attempts += 1
        job.lease_token = token
        job.leased_until = expires_at
        leases.append(
            JobLease(
                job_id=job.id,
                lease_token=token,
                job_type=job.job_type,
                subject_type=job.subject_type,
                subject_id=job.subject_id,
                scope_id=job.scope_id,
                generation=job.generation,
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
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    clock = _clock(session, now)
    if job is None or job.leased_until is None or job.leased_until <= clock:
        return None
    return job, clock


def complete_job(session: Session, lease: JobLease, *, now: datetime | None = None) -> bool:
    """Complete under the same caller-owned transaction as the job's domain effect."""
    require_transaction(session)
    locked = _locked_lease(session, lease, now)
    if locked is None:
        return False
    job, clock = locked
    job.status = "completed"
    job.lease_token = None
    job.leased_until = None
    job.last_error_code = None
    job.completed_at = clock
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
    """Return a fenced lease to the queue using persisted attempts and bounded delay."""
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
    job.status = "dead_letter" if job.attempts >= max_attempts else "pending"
    if job.status == "pending":
        exponent = min(job.attempts - 1, 30)
        delay = min(max_backoff_seconds, backoff_base_seconds * (2**exponent))
        job.available_at = clock + timedelta(seconds=delay)
    job.lease_token = None
    job.leased_until = None
    job.last_error_code = error_code
    session.flush()
    return True
