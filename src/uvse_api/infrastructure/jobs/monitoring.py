"""Read-only aggregate metrics for the reference durable-job queue."""

from datetime import datetime
from typing import TypedDict

from sqlalchemy import and_, func, select
from sqlalchemy.engine import Connection

from uvse_api.infrastructure.jobs.models import DurableJob, DurableSchedule
from uvse_api.infrastructure.safe_data import identifier


class JobTypeMetrics(TypedDict):
    pending_count: int
    due_count: int
    retrying_count: int
    active_lease_count: int
    expired_lease_count: int
    dead_letter_count: int
    overdue_schedule_count: int


class DurableJobMetrics(TypedDict):
    by_type: dict[str, JobTypeMetrics]
    oldest_due_age_seconds: int
    oldest_active_heartbeat_age_seconds: int
    oldest_expired_lease_age_seconds: int
    oldest_schedule_lag_seconds: int


def _empty_type_metrics() -> JobTypeMetrics:
    return {
        "pending_count": 0,
        "due_count": 0,
        "retrying_count": 0,
        "active_lease_count": 0,
        "expired_lease_count": 0,
        "dead_letter_count": 0,
        "overdue_schedule_count": 0,
    }


def _age_seconds(now: datetime, occurred_at: datetime | None) -> int:
    if occurred_at is None:
        return 0
    return max(0, int((now - occurred_at).total_seconds()))


def read_durable_job_metrics(connection: Connection, *, now: datetime) -> DurableJobMetrics:
    """Return queue and scheduler aggregates without exposing individual records.

    The caller supplies one timezone-aware clock reading so all ages and due
    decisions in the snapshot use the same instant. The function only executes
    SELECT statements and deliberately has no alert thresholds or health label.
    """
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("A timezone-aware database clock is required")

    due_at = func.greatest(DurableJob.scheduled_at, DurableJob.next_attempt_at)
    is_due = and_(DurableJob.status == "pending", due_at <= now)
    job_rows = connection.execute(
        select(
            DurableJob.job_type,
            func.count().filter(DurableJob.status == "pending").label("pending_count"),
            func.count().filter(is_due).label("due_count"),
            func.count()
            .filter(and_(DurableJob.status == "pending", DurableJob.attempts > 0))
            .label("retrying_count"),
            func.count()
            .filter(and_(DurableJob.status == "leased", DurableJob.leased_until > now))
            .label("active_lease_count"),
            func.count()
            .filter(and_(DurableJob.status == "leased", DurableJob.leased_until <= now))
            .label("expired_lease_count"),
            func.count().filter(DurableJob.status == "dead_letter").label("dead_letter_count"),
        ).group_by(DurableJob.job_type)
    ).all()

    schedule_rows = connection.execute(
        select(
            DurableSchedule.job_type,
            func.count()
            .filter(and_(DurableSchedule.enabled.is_(True), DurableSchedule.next_run_at <= now))
            .label("overdue_schedule_count"),
        ).group_by(DurableSchedule.job_type)
    ).all()

    oldest_due_at = connection.scalar(
        select(func.min(due_at)).select_from(DurableJob).where(is_due)
    )
    oldest_active_heartbeat_at = connection.scalar(
        select(func.min(DurableJob.heartbeat_at)).where(
            DurableJob.status == "leased", DurableJob.leased_until > now
        )
    )
    oldest_expired_lease_at = connection.scalar(
        select(func.min(DurableJob.leased_until)).where(
            DurableJob.status == "leased", DurableJob.leased_until <= now
        )
    )
    oldest_schedule_at = connection.scalar(
        select(func.min(DurableSchedule.next_run_at)).where(
            DurableSchedule.enabled.is_(True), DurableSchedule.next_run_at <= now
        )
    )

    by_type: dict[str, JobTypeMetrics] = {}
    for job_row in job_rows:
        job_type = identifier(job_row.job_type, limit=96)
        by_type[job_type] = {
            "pending_count": int(job_row.pending_count or 0),
            "due_count": int(job_row.due_count or 0),
            "retrying_count": int(job_row.retrying_count or 0),
            "active_lease_count": int(job_row.active_lease_count or 0),
            "expired_lease_count": int(job_row.expired_lease_count or 0),
            "dead_letter_count": int(job_row.dead_letter_count or 0),
            "overdue_schedule_count": 0,
        }
    for schedule_row in schedule_rows:
        job_type = identifier(schedule_row.job_type, limit=96)
        metrics = by_type.get(job_type)
        if metrics is None:
            metrics = _empty_type_metrics()
            by_type[job_type] = metrics
        metrics["overdue_schedule_count"] = int(schedule_row.overdue_schedule_count or 0)

    return {
        "by_type": by_type,
        "oldest_due_age_seconds": _age_seconds(now, oldest_due_at),
        "oldest_active_heartbeat_age_seconds": _age_seconds(now, oldest_active_heartbeat_at),
        "oldest_expired_lease_age_seconds": _age_seconds(now, oldest_expired_lease_at),
        "oldest_schedule_lag_seconds": _age_seconds(now, oldest_schedule_at),
    }
