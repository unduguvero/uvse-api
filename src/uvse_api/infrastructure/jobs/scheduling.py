"""PostgreSQL schedule cursors with bounded, replay-safe catch-up materialization."""

from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.jobs.models import DurableJob, DurableSchedule
from uvse_api.infrastructure.jobs.service import _clock, _time, enqueue_job
from uvse_api.infrastructure.safe_data import identifier


class ScheduleKeyConflict(ValueError):
    """A stable schedule key was reused for a different schedule definition."""


class ScheduleNotFound(LookupError):
    """A requested durable schedule does not exist."""


def register_schedule(
    session: Session,
    *,
    schedule_key: str,
    job_type: str,
    subject_type: str,
    subject_id: UUID,
    start_at: datetime,
    interval_seconds: int,
    scope_id: UUID | None = None,
    generation: int | None = None,
    payload_schema_version: int = 1,
    priority: int = 0,
) -> DurableSchedule:
    """Create or replay a fixed-interval schedule without accepting arbitrary payloads."""
    require_transaction(session)
    schedule_key = identifier(schedule_key, limit=120)
    job_type = identifier(job_type, limit=96)
    subject_type = identifier(subject_type, limit=80)
    start_at = _time(start_at)
    if type(interval_seconds) is not int or not 1 <= interval_seconds <= 31_536_000:
        raise ValueError("Schedule interval is outside the supported bounds")
    if generation is not None and (type(generation) is not int or generation < 1):
        raise ValueError("Schedule generation must be a positive integer")
    if type(payload_schema_version) is not int or payload_schema_version != 1:
        raise ValueError("Unsupported scheduled job reference schema version")
    if type(priority) is not int or not 0 <= priority <= 100:
        raise ValueError("Schedule priority is outside the supported bounds")

    inserted_id = session.scalar(
        pg_insert(DurableSchedule)
        .values(
            schedule_key=schedule_key,
            job_type=job_type,
            subject_type=subject_type,
            subject_id=subject_id,
            scope_id=scope_id,
            generation=generation,
            payload_schema_version=payload_schema_version,
            priority=priority,
            start_at=start_at,
            interval_seconds=interval_seconds,
            cursor=0,
            next_run_at=start_at,
        )
        .on_conflict_do_nothing(constraint="uq_uvse_durable_schedule_key")
        .returning(DurableSchedule.id)
    )
    schedule = (
        session.get(DurableSchedule, inserted_id)
        if inserted_id is not None
        else session.scalar(
            select(DurableSchedule)
            .where(DurableSchedule.schedule_key == schedule_key)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    if schedule is None:
        raise RuntimeError("Stable schedule key conflict did not resolve to a schedule")
    if (
        schedule.job_type != job_type
        or schedule.subject_type != subject_type
        or schedule.subject_id != subject_id
        or schedule.scope_id != scope_id
        or schedule.generation != generation
        or schedule.payload_schema_version != payload_schema_version
        or schedule.priority != priority
        or schedule.start_at != start_at
        or schedule.interval_seconds != interval_seconds
    ):
        raise ScheduleKeyConflict("Stable schedule key already identifies a different schedule")
    return schedule


def set_schedule_enabled(
    session: Session,
    *,
    schedule_key: str,
    enabled: bool,
) -> DurableSchedule:
    """Pause or resume future materialization while preserving the persisted cursor."""
    require_transaction(session)
    schedule_key = identifier(schedule_key, limit=120)
    if type(enabled) is not bool:
        raise ValueError("Schedule enabled state must be a boolean")
    schedule = session.scalar(
        select(DurableSchedule)
        .where(DurableSchedule.schedule_key == schedule_key)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if schedule is None:
        raise ScheduleNotFound("Durable schedule was not found")
    schedule.enabled = enabled
    session.flush()
    return schedule


def materialize_due_schedules(
    session: Session,
    *,
    now: datetime | None = None,
    limit: int = 25,
    max_catch_up_per_schedule: int = 10,
) -> list[DurableJob]:
    """Materialize a bounded number of due occurrences and retain any remaining backlog."""
    require_transaction(session)
    if not 1 <= limit <= 100 or not 1 <= max_catch_up_per_schedule <= 100:
        raise ValueError("Invalid durable schedule materialization bounds")
    clock = _clock(session, now)
    schedules = session.scalars(
        select(DurableSchedule)
        .where(DurableSchedule.enabled.is_(True), DurableSchedule.next_run_at <= clock)
        .order_by(DurableSchedule.next_run_at, DurableSchedule.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )
    jobs: list[DurableJob] = []
    for schedule in schedules:
        for _ in range(max_catch_up_per_schedule):
            occurrence_at = schedule.next_run_at
            if occurrence_at > clock:
                break
            if schedule.cursor >= 2_147_483_647:
                raise RuntimeError("Durable schedule cursor is exhausted")
            stable_occurrence_key = f"{schedule.schedule_key}:{schedule.cursor:012d}"
            job = enqueue_job(
                session,
                job_type=schedule.job_type,
                dedupe_key=stable_occurrence_key,
                subject_type=schedule.subject_type,
                subject_id=schedule.subject_id,
                scope_id=schedule.scope_id,
                generation=schedule.generation,
                payload_schema_version=schedule.payload_schema_version,
                priority=schedule.priority,
                scheduled_at=occurrence_at,
            )
            jobs.append(job)
            schedule.last_scheduled_at = occurrence_at
            schedule.cursor += 1
            schedule.next_run_at = schedule.start_at + timedelta(
                seconds=schedule.interval_seconds * schedule.cursor
            )
    session.flush()
    return jobs
