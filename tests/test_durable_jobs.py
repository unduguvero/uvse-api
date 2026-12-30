"""Durable reference jobs require explicit transactions and fenced PostgreSQL leases."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event
from typing import Any
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from sqlalchemy import Engine, inspect, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from alembic import command

NOW = datetime(2026, 11, 1, 12, tzinfo=UTC)


def _enqueue(
    session: Session,
    *,
    dedupe_key: str = "cycle:2026-11",
    subject_id: UUID | None = None,
    priority: int = 0,
    correlation_id: UUID | None = None,
):
    from uvse_api.infrastructure.jobs.service import enqueue_job

    return enqueue_job(
        session,
        job_type="finance.contribution_cycle",
        dedupe_key=dedupe_key,
        subject_type="contribution_cycle",
        subject_id=subject_id or uuid4(),
        scope_id=UUID(int=1),
        generation=1,
        priority=priority,
        payload_schema_version=1,
        correlation_id=correlation_id,
        scheduled_at=NOW,
    )


def _claim(
    session: Session,
    *,
    worker_id: str = "worker.test",
    now: datetime | None = None,
    limit: int = 25,
    lease_seconds: int = 60,
    max_attempts: int = 10,
):
    from uvse_api.infrastructure.jobs.service import claim_jobs

    return claim_jobs(
        session,
        worker_id=worker_id,
        now=now,
        limit=limit,
        lease_seconds=lease_seconds,
        max_attempts=max_attempts,
    )


@pytest.mark.postgres
def test_enqueue_requires_caller_owned_transaction(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.jobs.service import enqueue_job

    with Session(pg_engine) as session:
        with pytest.raises(RuntimeError, match="caller-owned transaction"):
            enqueue_job(
                session,
                job_type="finance.contribution_cycle",
                dedupe_key="cycle:2026-11",
                subject_type="contribution_cycle",
                subject_id=uuid4(),
            )


@pytest.mark.postgres
def test_stable_key_is_idempotent_and_survives_a_new_session(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.jobs.service import JobKeyConflict

    subject_id = uuid4()
    with Session(pg_engine) as session, session.begin():
        first = _enqueue(session, subject_id=subject_id)
        repeated = _enqueue(session, subject_id=subject_id)
        assert repeated.id == first.id
        with pytest.raises(JobKeyConflict):
            _enqueue(session, subject_id=uuid4())
        first_id = first.id

    with Session(pg_engine) as session:
        persisted = session.get(type(first), first_id)
        assert persisted is not None
        assert persisted.status == "pending"
        assert persisted.subject_id == subject_id


@pytest.mark.postgres
def test_job_rejects_unsafe_identifiers_and_invalid_claim_bounds(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.jobs.models import DurableJob
    from uvse_api.infrastructure.jobs.service import claim_jobs, enqueue_job

    assert "payload" not in DurableJob.__table__.columns
    with Session(pg_engine) as session, session.begin():
        with pytest.raises(ValueError, match="identifier"):
            enqueue_job(
                session,
                job_type="finance.contribution_cycle",
                dedupe_key="contains personal email@example.com",
                subject_type="contribution_cycle",
                subject_id=uuid4(),
            )
        invalid_claims = (
            lambda: claim_jobs(session, worker_id="worker.test", limit=0),
            lambda: claim_jobs(session, worker_id="worker.test", limit=101),
            lambda: claim_jobs(session, worker_id="worker.test", lease_seconds=0),
            lambda: claim_jobs(session, worker_id="worker.test", lease_seconds=3601),
            lambda: claim_jobs(session, worker_id="worker.test", max_attempts=0),
            lambda: claim_jobs(session, worker_id="worker.test", max_attempts=101),
        )
        for invalid_claim in invalid_claims:
            with pytest.raises(ValueError, match="bounds"):
                invalid_claim()
        with pytest.raises(ValueError, match="identifier"):
            claim_jobs(session, worker_id="Worker Unsafe")
        with pytest.raises(ValueError, match="schema version"):
            enqueue_job(
                session,
                job_type="finance.contribution_cycle",
                dedupe_key="cycle:schema-v2",
                subject_type="contribution_cycle",
                subject_id=uuid4(),
                payload_schema_version=2,
            )
        with pytest.raises(ValueError, match="priority"):
            enqueue_job(
                session,
                job_type="finance.contribution_cycle",
                dedupe_key="cycle:priority-101",
                subject_type="contribution_cycle",
                subject_id=uuid4(),
                priority=101,
            )


@pytest.mark.postgres
def test_job_service_rejects_arbitrary_payload_arguments(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.jobs.service import enqueue_job

    enqueue: Any = enqueue_job
    with Session(pg_engine) as session, session.begin():
        with pytest.raises(TypeError, match="payload"):
            enqueue(
                session,
                job_type="finance.contribution_cycle",
                dedupe_key="cycle:2026-11",
                subject_type="contribution_cycle",
                subject_id=uuid4(),
                payload={"state": "safe-reference-only"},
            )


@pytest.mark.postgres
def test_competing_workers_skip_locked_jobs_and_claim_disjoint_rows(
    pg_engine: Engine,
) -> None:

    with Session(pg_engine) as session, session.begin():
        _enqueue(session, dedupe_key="cycle:2026-11:a")
        _enqueue(session, dedupe_key="cycle:2026-11:b")

    locked = Event()
    release = Event()

    def first_worker():
        with Session(pg_engine) as session, session.begin():
            leases = _claim(session, worker_id="worker.one", now=NOW, limit=1)
            locked.set()
            assert release.wait(timeout=5)
            return leases

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(first_worker)
        assert locked.wait(timeout=5)
        try:
            with Session(pg_engine) as session, session.begin():
                second = _claim(session, worker_id="worker.two", now=NOW, limit=1)
        finally:
            release.set()
        first_leases = first.result(timeout=10)

    assert len(first_leases) == 1
    assert len(second) == 1
    assert first_leases[0].job_id != second[0].job_id


@pytest.mark.postgres
def test_expired_lease_is_reclaimed_and_old_token_cannot_complete_or_retry(
    pg_engine: Engine,
) -> None:
    from uvse_api.infrastructure.jobs.service import complete_job, retry_job

    with Session(pg_engine) as session, session.begin():
        _enqueue(session)

    with Session(pg_engine) as session, session.begin():
        old_lease = _claim(session, worker_id="worker.one", now=NOW, lease_seconds=30)[0]
    reclaimed_at = NOW + timedelta(seconds=31)
    with Session(pg_engine) as session, session.begin():
        new_lease = _claim(session, worker_id="worker.two", now=reclaimed_at, lease_seconds=30)[0]
        assert new_lease.job_id == old_lease.job_id
        assert new_lease.lease_token != old_lease.lease_token
    with Session(pg_engine) as session, session.begin():
        assert not complete_job(session, old_lease, now=reclaimed_at)
        assert not retry_job(
            session,
            old_lease,
            error_code="temporary_unavailable",
            now=reclaimed_at,
        )
        assert complete_job(session, new_lease, now=reclaimed_at)


@pytest.mark.postgres
def test_retry_backoff_is_persisted_and_exponential_with_a_cap(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.jobs.models import DurableJob
    from uvse_api.infrastructure.jobs.service import retry_job

    with Session(pg_engine) as session, session.begin():
        _enqueue(session)

    expected_delays = [10, 20, 25]
    clock = NOW
    for attempt, delay in enumerate(expected_delays, start=1):
        with Session(pg_engine) as session, session.begin():
            lease = _claim(session, now=clock, lease_seconds=60)[0]
            assert lease.attempt == attempt
            assert retry_job(
                session,
                lease,
                error_code="temporary_unavailable",
                now=clock,
                max_attempts=5,
                backoff_base_seconds=10,
                max_backoff_seconds=25,
            )
            next_attempt_at = session.scalar(
                select(DurableJob.next_attempt_at).where(DurableJob.id == lease.job_id)
            )
        assert isinstance(next_attempt_at, datetime)
        assert next_attempt_at == clock + timedelta(seconds=delay)
        clock = next_attempt_at


@pytest.mark.postgres
def test_claim_respects_schedule_even_when_retry_time_is_earlier(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        job = _enqueue(session)
        job.next_attempt_at = NOW - timedelta(minutes=1)
        job_id = job.id

    with Session(pg_engine) as session, session.begin():
        assert _claim(session, now=NOW - timedelta(microseconds=1)) == []
        leases = _claim(session, now=NOW)
        assert [lease.job_id for lease in leases] == [job_id]


@pytest.mark.postgres
def test_exhausted_job_moves_to_dead_letter_and_is_not_claimed_again(
    pg_engine: Engine,
) -> None:
    from uvse_api.infrastructure.jobs.models import DurableJob
    from uvse_api.infrastructure.jobs.service import retry_job

    with Session(pg_engine) as session, session.begin():
        created = _enqueue(session)
        job_id = created.id

    with Session(pg_engine) as session, session.begin():
        lease = _claim(session, now=NOW, max_attempts=1)[0]
        assert retry_job(
            session,
            lease,
            error_code="temporary_unavailable",
            now=NOW,
            max_attempts=1,
        )

    with Session(pg_engine) as session, session.begin():
        job = session.get(DurableJob, job_id)
        assert job is not None and job.status == "dead_letter"
        assert _claim(session, now=NOW + timedelta(days=1)) == []


@pytest.mark.postgres
def test_permanent_rejection_dead_letters_without_exhausting_retries(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.jobs.models import DurableJob
    from uvse_api.infrastructure.jobs.service import retry_job

    with Session(pg_engine) as session, session.begin():
        _enqueue(session)
        lease = _claim(session, now=NOW)[0]
        assert retry_job(session, lease, error_code="permanent_rejection", now=NOW)
        assert not retry_job(session, lease, error_code="dependency_unavailable", now=NOW)

    with Session(pg_engine) as session, session.begin():
        job = session.get(DurableJob, lease.job_id)
        assert job is not None and job.status == "dead_letter"
        assert job.attempts == 1 and job.last_error_code == "permanent_rejection"
        assert _claim(session, now=NOW + timedelta(days=1)) == []


@pytest.mark.postgres
def test_enqueue_rolls_back_with_its_caller_transaction(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.jobs.models import DurableJob

    job_id = uuid4()
    with pytest.raises(RuntimeError, match="rollback"), Session(pg_engine) as session:
        with session.begin():
            job = _enqueue(session)
            job_id = job.id
            raise RuntimeError("rollback the job")

    with Session(pg_engine) as session:
        assert session.get(DurableJob, job_id) is None


@pytest.mark.postgres
def test_claim_persists_worker_fence_heartbeat_priority_and_safe_result_reference(
    pg_engine: Engine,
) -> None:
    from uvse_api.infrastructure.jobs.models import DurableJob
    from uvse_api.infrastructure.jobs.service import complete_job

    correlation_id = uuid4()
    with Session(pg_engine) as session, session.begin():
        low = _enqueue(session, dedupe_key="cycle:low", priority=1)
        high = _enqueue(
            session,
            dedupe_key="cycle:high",
            priority=90,
            correlation_id=correlation_id,
        )
        low_id, high_id = low.id, high.id

    with Session(pg_engine) as session, session.begin():
        leases = _claim(session, worker_id="finance.worker.a", now=NOW, limit=2)
        assert [lease.job_id for lease in leases] == [high_id, low_id]
        lease = leases[0]
        assert lease.worker_id == "finance.worker.a"
        assert lease.lease_generation == 1
        assert lease.payload_schema_version == 1
        assert lease.priority == 90
        assert lease.correlation_id == correlation_id
        result_id = uuid4()
        with pytest.raises(ValueError, match="result reference"):
            complete_job(session, lease, now=NOW, result_type="finance.receipt")
        assert complete_job(
            session,
            lease,
            now=NOW,
            result_type="finance.receipt",
            result_id=result_id,
        )

    with Session(pg_engine) as session:
        stored = session.get(DurableJob, high_id)
        assert stored is not None
        assert stored.status == "completed"
        assert stored.lease_owner is None
        assert stored.lease_generation == 1
        assert stored.heartbeat_at is None
        assert stored.result_type == "finance.receipt"
        assert stored.result_id == result_id
        assert stored.correlation_id == correlation_id


@pytest.mark.postgres
def test_heartbeat_extends_current_lease_and_stale_generation_is_fenced(
    pg_engine: Engine,
) -> None:
    from uvse_api.infrastructure.jobs.models import DurableJob
    from uvse_api.infrastructure.jobs.service import heartbeat_job

    with Session(pg_engine) as session, session.begin():
        created = _enqueue(session)
        job_id = created.id
    with Session(pg_engine) as session, session.begin():
        old_lease = _claim(session, worker_id="worker.old", now=NOW, lease_seconds=30)[0]

    heartbeat_at = NOW + timedelta(seconds=20)
    with Session(pg_engine) as session, session.begin():
        assert heartbeat_job(session, old_lease, now=heartbeat_at, lease_seconds=60)
    with Session(pg_engine) as session:
        stored = session.get(DurableJob, job_id)
        assert stored is not None
        assert stored.lease_owner == "worker.old"
        assert stored.heartbeat_at == heartbeat_at
        assert stored.leased_until == heartbeat_at + timedelta(seconds=60)

    reclaimed_at = heartbeat_at + timedelta(seconds=61)
    with Session(pg_engine) as session, session.begin():
        assert not heartbeat_job(session, old_lease, now=reclaimed_at, lease_seconds=60)
    with Session(pg_engine) as session, session.begin():
        new_lease = _claim(session, worker_id="worker.new", now=reclaimed_at)[0]
        assert new_lease.lease_generation == 2
    with Session(pg_engine) as session, session.begin():
        assert not heartbeat_job(session, old_lease, now=reclaimed_at)


@pytest.mark.postgres
def test_schedule_cursor_catches_up_without_skipping_and_pause_resume_is_durable(
    pg_engine: Engine,
) -> None:
    from uvse_api.infrastructure.jobs.models import DurableJob, DurableSchedule
    from uvse_api.infrastructure.jobs.scheduling import (
        materialize_due_schedules,
        register_schedule,
        set_schedule_enabled,
    )

    schedule_id = uuid4()
    subject_id = uuid4()
    schedule_key = "group-0001:cycle-open"
    with Session(pg_engine) as session, session.begin():
        schedule = register_schedule(
            session,
            schedule_key=schedule_key,
            job_type="finance.cycle_open",
            subject_type="finance_profile",
            subject_id=subject_id,
            scope_id=UUID(int=2),
            generation=1,
            priority=50,
            start_at=NOW,
            interval_seconds=60,
        )
        assert schedule.id is not None
        schedule_id = schedule.id

    due_at = NOW + timedelta(minutes=4)
    for expected_cursor in (2, 4):
        with Session(pg_engine) as session, session.begin():
            jobs = materialize_due_schedules(
                session,
                now=due_at,
                limit=10,
                max_catch_up_per_schedule=2,
            )
            assert len(jobs) == 2
            schedule = session.get(DurableSchedule, schedule_id)
            assert schedule is not None
            assert schedule.cursor == expected_cursor
            assert schedule.next_run_at <= due_at

    with Session(pg_engine) as session, session.begin():
        set_schedule_enabled(session, schedule_key=schedule_key, enabled=False)
        assert materialize_due_schedules(session, now=due_at) == []
        set_schedule_enabled(session, schedule_key=schedule_key, enabled=True)
        final_jobs = materialize_due_schedules(session, now=due_at, max_catch_up_per_schedule=2)
        assert len(final_jobs) == 1
        schedule = session.get(DurableSchedule, schedule_id)
        assert schedule is not None and schedule.cursor == 5

    with Session(pg_engine) as session:
        persisted = session.scalars(
            select(DurableJob)
            .where(DurableJob.job_type == "finance.cycle_open")
            .order_by(DurableJob.scheduled_at)
        ).all()
        assert [job.scheduled_at for job in persisted] == [
            NOW + timedelta(minutes=minute) for minute in range(5)
        ]
        assert [job.dedupe_key for job in persisted] == [
            f"{schedule_key}:{cursor:012d}" for cursor in range(5)
        ]
        assert all(job.scope_id == UUID(int=2) and job.priority == 50 for job in persisted)


@pytest.mark.postgres
def test_schedule_registration_is_idempotent_and_transactional(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.jobs.models import DurableJob, DurableSchedule
    from uvse_api.infrastructure.jobs.scheduling import (
        ScheduleKeyConflict,
        materialize_due_schedules,
        register_schedule,
    )

    subject_id = uuid4()
    with Session(pg_engine) as session, session.begin():
        first = register_schedule(
            session,
            schedule_key="group-0002:round-open",
            job_type="finance.round_open",
            subject_type="merry_go_round_profile",
            subject_id=subject_id,
            start_at=NOW,
            interval_seconds=300,
        )
        again = register_schedule(
            session,
            schedule_key="group-0002:round-open",
            job_type="finance.round_open",
            subject_type="merry_go_round_profile",
            subject_id=subject_id,
            start_at=NOW,
            interval_seconds=300,
        )
        assert again.id == first.id
        with pytest.raises(ScheduleKeyConflict):
            register_schedule(
                session,
                schedule_key="group-0002:round-open",
                job_type="finance.round_open",
                subject_type="merry_go_round_profile",
                subject_id=subject_id,
                start_at=NOW,
                interval_seconds=600,
            )

    rollback_key = "group-rollback:cycle"
    with pytest.raises(RuntimeError, match="schedule rollback"), Session(pg_engine) as session:
        with session.begin():
            register_schedule(
                session,
                schedule_key=rollback_key,
                job_type="finance.cycle_open",
                subject_type="finance_profile",
                subject_id=subject_id,
                start_at=NOW,
                interval_seconds=30,
            )
            materialize_due_schedules(session, now=NOW)
            raise RuntimeError("schedule rollback")

    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(DurableSchedule.id).where(DurableSchedule.schedule_key == rollback_key)
            )
            is None
        )
        assert (
            session.scalar(
                select(DurableJob.id).where(DurableJob.dedupe_key.like(f"{rollback_key}:%"))
            )
            is None
        )


@pytest.mark.postgres
def test_concurrent_schedulers_skip_locked_schedule_rows(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.jobs.scheduling import materialize_due_schedules, register_schedule

    with Session(pg_engine) as session, session.begin():
        register_schedule(
            session,
            schedule_key="group-0003:round-open",
            job_type="finance.round_open",
            subject_type="merry_go_round_profile",
            subject_id=uuid4(),
            start_at=NOW,
            interval_seconds=60,
        )

    locked = Event()
    release = Event()

    def first_scheduler():
        with Session(pg_engine) as session, session.begin():
            jobs = materialize_due_schedules(session, now=NOW, max_catch_up_per_schedule=1)
            locked.set()
            assert release.wait(timeout=5)
            return jobs

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(first_scheduler)
        assert locked.wait(timeout=5)
        try:
            with Session(pg_engine) as session, session.begin():
                second = materialize_due_schedules(session, now=NOW, max_catch_up_per_schedule=1)
        finally:
            release.set()
        first_jobs = first.result(timeout=10)

    assert len(first_jobs) == 1
    assert second == []


@pytest.mark.postgres
def test_durable_job_migration_downgrade_and_reupgrade(pg_engine: Engine) -> None:
    assert {"uvse_durable_job", "uvse_durable_schedule"}.issubset(
        inspect(pg_engine).get_table_names()
    )

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0061_durable_reference_jobs")
    assert "uvse_durable_job" in inspect(pg_engine).get_table_names()
    assert "uvse_durable_schedule" not in inspect(pg_engine).get_table_names()

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
    assert "uvse_durable_schedule" in inspect(pg_engine).get_table_names()

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0060_stk_callback_race_recovery")
    assert "uvse_durable_job" not in inspect(pg_engine).get_table_names()

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
    assert {"uvse_durable_job", "uvse_durable_schedule"}.issubset(
        inspect(pg_engine).get_table_names()
    )


@pytest.mark.postgres
def test_durable_job_downgrade_refuses_to_discard_schedule_history(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.jobs.models import DurableJob

    with Session(pg_engine) as session, session.begin():
        job = _enqueue(session)
        job_id = job.id

    with pytest.raises(DBAPIError, match="history must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0061_durable_reference_jobs")

    with Session(pg_engine) as session:
        assert session.get(DurableJob, job_id) is not None
        assert {"uvse_durable_job", "uvse_durable_schedule"}.issubset(
            inspect(pg_engine).get_table_names()
        )
