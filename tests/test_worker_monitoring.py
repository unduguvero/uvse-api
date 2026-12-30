"""Aggregate durable-worker metrics without exposing job-level identifiers."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select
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


@pytest.mark.postgres
def test_cli_applies_only_configured_durable_thresholds_without_mutating_jobs(
    pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from uvse_api.infrastructure.jobs.models import DurableJob
    from uvse_api.infrastructure.workers import monitoring

    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        retry = _job(
            job_type="finance.test_handler",
            key="finance:private-retry",
            scheduled_at=now - timedelta(days=2),
            attempts=1,
        )
        failed = _job(
            job_type="finance.test_handler",
            key="finance:private-dead",
            status="dead_letter",
            scheduled_at=now,
            attempts=5,
        )
        session.add_all((retry, failed))
        session.flush()
        retry_id, failed_id = retry.id, failed.id

    def forbid_timers(_unit: str) -> str:
        pytest.fail("A database-only check cannot inspect local systemd timers")

    monkeypatch.setattr(monitoring, "get_engine", lambda: pg_engine)
    monkeypatch.setattr(monitoring, "get_settings", lambda: SimpleNamespace(database_url="fixture"))
    monkeypatch.setattr(monitoring, "_unit_state", forbid_timers)
    invocation = ["uvse-check-contribution-workers", "--database-only"]
    monkeypatch.setattr("sys.argv", invocation)
    monitoring.main()
    assert "durable_jobs_thresholds=not_configured" in capsys.readouterr().out

    monkeypatch.setattr(
        "sys.argv",
        [*invocation, "--max-durable-dead-letters", "1", "--max-durable-schedule-lag-seconds", "0"],
    )
    monitoring.main()
    assert "durable_jobs_thresholds=healthy" in capsys.readouterr().out

    monkeypatch.setattr(
        "sys.argv",
        [*invocation, "--max-durable-dead-letters", "0", "--max-durable-due-seconds", "60"],
    )
    with pytest.raises(SystemExit) as raised:
        monitoring.main()
    assert raised.value.code == 1
    result = capsys.readouterr().out
    assert "durable_jobs_dead_letter_count=1" in result
    assert "durable_jobs_thresholds=unhealthy" in result
    assert (
        "durable_jobs_threshold_breaches=durable_jobs_oldest_due_age_seconds,"
        "durable_jobs_dead_letter_count"
    ) in result
    assert "durable_jobs_runtime=not_checked" in result
    assert "status_scope=database_backlog" in result
    assert "finance:private" not in result
    assert str(failed_id) not in result
    with Session(pg_engine) as session:
        assert session.get_one(DurableJob, retry_id).attempts == 1
        failure = session.get_one(DurableJob, failed_id)
        assert failure.status == "dead_letter" and failure.attempts == 5


def test_cli_rejects_negative_durable_threshold_before_accessing_configuration(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from uvse_api.infrastructure.workers import monitoring

    def forbid_settings() -> None:
        pytest.fail("An invalid threshold must fail before reading configuration")

    monkeypatch.setattr(monitoring, "get_settings", forbid_settings)
    monkeypatch.setattr(
        "sys.argv", ["uvse-check-contribution-workers", "--max-durable-dead-letters", "-1"]
    )
    with pytest.raises(SystemExit) as raised:
        monitoring.main()
    assert raised.value.code == 2
    assert "worker_monitor_threshold_invalid" in capsys.readouterr().err
