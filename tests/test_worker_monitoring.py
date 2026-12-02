"""Aggregate durable-worker metrics without exposing job-level identifiers."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

NOW = datetime(2026, 11, 27, 12, tzinfo=UTC)


def _job(
    *,
    job_type: str,
    key: str,
    status: str = "pending",
    scheduled_at: datetime,
    next_attempt_at: datetime | None = None,
    attempts: int = 0,
    lease_until: datetime | None = None,
    heartbeat_at: datetime | None = None,
):
    from uvse_api.infrastructure.jobs.models import DurableJob

    return DurableJob(
        job_type=job_type,
        dedupe_key=key,
        subject_type="finance_subject",
        subject_id=uuid4(),
        scope_id=UUID(int=10),
        correlation_id=uuid4(),
        status=status,
        attempts=attempts,
        scheduled_at=scheduled_at,
        next_attempt_at=next_attempt_at or scheduled_at,
        lease_token=uuid4() if status == "leased" else None,
        lease_generation=1 if status == "leased" else 0,
        lease_owner="worker.sensitive-name" if status == "leased" else None,
        leased_until=lease_until,
        heartbeat_at=heartbeat_at,
    )


@pytest.mark.postgres
def test_durable_job_snapshot_aggregates_due_retry_lease_dead_letter_and_schedule_metrics(
    pg_engine: Engine,
) -> None:
    from uvse_api.infrastructure.jobs.models import DurableSchedule
    from uvse_api.infrastructure.jobs.monitoring import read_durable_job_metrics

    subject_id = uuid4()
    sensitive_key = "finance-private-dedupe-key"
    with Session(pg_engine) as session, session.begin():
        session.add_all(
            [
                _job(
                    job_type="finance.test_handler",
                    key="finance:test:due-old",
                    scheduled_at=NOW - timedelta(seconds=100),
                    next_attempt_at=NOW - timedelta(seconds=40),
                ),
                _job(
                    job_type="finance.test_handler",
                    key=sensitive_key,
                    scheduled_at=NOW - timedelta(seconds=180),
                    next_attempt_at=NOW - timedelta(seconds=75),
                    attempts=2,
                ),
                _job(
                    job_type="finance.test_handler",
                    key="finance:test:future",
                    scheduled_at=NOW + timedelta(seconds=10),
                    next_attempt_at=NOW + timedelta(seconds=20),
                ),
                _job(
                    job_type="finance.test_handler",
                    key="finance:test:active-lease",
                    status="leased",
                    scheduled_at=NOW - timedelta(seconds=60),
                    lease_until=NOW + timedelta(seconds=30),
                    heartbeat_at=NOW - timedelta(seconds=10),
                ),
                _job(
                    job_type="finance.test_handler",
                    key="finance:test:expired-lease",
                    status="leased",
                    scheduled_at=NOW - timedelta(seconds=100),
                    lease_until=NOW - timedelta(seconds=80),
                    heartbeat_at=NOW - timedelta(seconds=20),
                ),
                _job(
                    job_type="finance.test_handler",
                    key="finance:test:dead-letter",
                    status="dead_letter",
                    scheduled_at=NOW - timedelta(seconds=200),
                ),
                _job(
                    job_type="finance.other_handler",
                    key="finance:other:oldest-due",
                    scheduled_at=NOW - timedelta(seconds=150),
                    next_attempt_at=NOW - timedelta(seconds=120),
                ),
            ]
        )
        session.add_all(
            [
                DurableSchedule(
                    schedule_key="finance:test:overdue",
                    job_type="finance.test_handler",
                    subject_type="finance_subject",
                    subject_id=subject_id,
                    scope_id=UUID(int=10),
                    start_at=NOW - timedelta(seconds=75),
                    interval_seconds=60,
                    next_run_at=NOW - timedelta(seconds=75),
                    enabled=True,
                ),
                DurableSchedule(
                    schedule_key="finance:test:future-schedule",
                    job_type="finance.test_handler",
                    subject_type="finance_subject",
                    subject_id=subject_id,
                    start_at=NOW,
                    interval_seconds=60,
                    next_run_at=NOW + timedelta(seconds=5),
                    enabled=True,
                ),
                DurableSchedule(
                    schedule_key="finance:test:disabled-overdue",
                    job_type="finance.test_handler",
                    subject_type="finance_subject",
                    subject_id=subject_id,
                    start_at=NOW - timedelta(seconds=200),
                    interval_seconds=60,
                    next_run_at=NOW - timedelta(seconds=200),
                    enabled=False,
                ),
            ]
        )

    with pg_engine.connect() as connection, connection.begin():
        metrics = read_durable_job_metrics(connection, now=NOW)

    assert metrics == {
        "by_type": {
            "finance.other_handler": {
                "pending_count": 1,
                "due_count": 1,
                "retrying_count": 0,
                "active_lease_count": 0,
                "expired_lease_count": 0,
                "dead_letter_count": 0,
                "overdue_schedule_count": 0,
            },
            "finance.test_handler": {
                "pending_count": 3,
                "due_count": 2,
                "retrying_count": 1,
                "active_lease_count": 1,
                "expired_lease_count": 1,
                "dead_letter_count": 1,
                "overdue_schedule_count": 1,
            },
        },
        "oldest_due_age_seconds": 120,
        "oldest_active_heartbeat_age_seconds": 10,
        "oldest_expired_lease_age_seconds": 80,
        "oldest_schedule_lag_seconds": 75,
    }
    serialized = repr(metrics)
    assert sensitive_key not in serialized
    assert str(subject_id) not in serialized
    assert "worker.sensitive-name" not in serialized


@pytest.mark.postgres
def test_durable_job_snapshot_returns_zero_metrics_when_empty(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.jobs.monitoring import read_durable_job_metrics

    with pg_engine.connect() as connection, connection.begin():
        metrics = read_durable_job_metrics(connection, now=NOW)

    assert metrics == {
        "by_type": {},
        "oldest_due_age_seconds": 0,
        "oldest_active_heartbeat_age_seconds": 0,
        "oldest_expired_lease_age_seconds": 0,
        "oldest_schedule_lag_seconds": 0,
    }
