"""Durable reference jobs require explicit transactions and fenced PostgreSQL leases."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event
from typing import Any
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from sqlalchemy import Engine, inspect, select
from sqlalchemy.orm import Session

from alembic import command

NOW = datetime(2026, 11, 1, 12, tzinfo=UTC)


def _enqueue(session: Session, *, dedupe_key: str = "cycle:2026-11", subject_id=None):
    from uvse_api.infrastructure.jobs.service import enqueue_job

    return enqueue_job(
        session,
        job_type="finance.contribution_cycle",
        dedupe_key=dedupe_key,
        subject_type="contribution_cycle",
        subject_id=subject_id or uuid4(),
        scope_id=UUID(int=1),
        generation=1,
        available_at=NOW,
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
            lambda: claim_jobs(session, limit=0),
            lambda: claim_jobs(session, limit=101),
            lambda: claim_jobs(session, lease_seconds=0),
            lambda: claim_jobs(session, lease_seconds=3601),
            lambda: claim_jobs(session, max_attempts=0),
            lambda: claim_jobs(session, max_attempts=101),
        )
        for invalid_claim in invalid_claims:
            with pytest.raises(ValueError, match="bounds"):
                invalid_claim()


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
    from uvse_api.infrastructure.jobs.service import claim_jobs

    with Session(pg_engine) as session, session.begin():
        _enqueue(session, dedupe_key="cycle:2026-11:a")
        _enqueue(session, dedupe_key="cycle:2026-11:b")

    locked = Event()
    release = Event()

    def first_worker():
        with Session(pg_engine) as session, session.begin():
            leases = claim_jobs(session, now=NOW, limit=1)
            locked.set()
            assert release.wait(timeout=5)
            return leases

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(first_worker)
        assert locked.wait(timeout=5)
        try:
            with Session(pg_engine) as session, session.begin():
                second = claim_jobs(session, now=NOW, limit=1)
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
    from uvse_api.infrastructure.jobs.service import claim_jobs, complete_job, retry_job

    with Session(pg_engine) as session, session.begin():
        _enqueue(session)

    with Session(pg_engine) as session, session.begin():
        old_lease = claim_jobs(session, now=NOW, lease_seconds=30)[0]
    reclaimed_at = NOW + timedelta(seconds=31)
    with Session(pg_engine) as session, session.begin():
        new_lease = claim_jobs(session, now=reclaimed_at, lease_seconds=30)[0]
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
    from uvse_api.infrastructure.jobs.service import claim_jobs, retry_job

    with Session(pg_engine) as session, session.begin():
        _enqueue(session)

    expected_delays = [10, 20, 25]
    clock = NOW
    for attempt, delay in enumerate(expected_delays, start=1):
        with Session(pg_engine) as session, session.begin():
            lease = claim_jobs(session, now=clock, lease_seconds=60)[0]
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
            available_at = session.scalar(
                select(DurableJob.available_at).where(DurableJob.id == lease.job_id)
            )
        assert isinstance(available_at, datetime)
        assert available_at == clock + timedelta(seconds=delay)
        clock = available_at


@pytest.mark.postgres
def test_exhausted_job_moves_to_dead_letter_and_is_not_claimed_again(
    pg_engine: Engine,
) -> None:
    from uvse_api.infrastructure.jobs.models import DurableJob
    from uvse_api.infrastructure.jobs.service import claim_jobs, retry_job

    with Session(pg_engine) as session, session.begin():
        created = _enqueue(session)
        job_id = created.id

    with Session(pg_engine) as session, session.begin():
        lease = claim_jobs(session, now=NOW, max_attempts=1)[0]
        assert retry_job(
            session,
            lease,
            error_code="permanent_rejection",
            now=NOW,
            max_attempts=1,
        )

    with Session(pg_engine) as session, session.begin():
        job = session.get(DurableJob, job_id)
        assert job is not None and job.status == "dead_letter"
        assert claim_jobs(session, now=NOW + timedelta(days=1)) == []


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
def test_durable_job_migration_downgrade_and_reupgrade(pg_engine: Engine) -> None:
    assert "uvse_durable_job" in inspect(pg_engine).get_table_names()

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0060_stk_callback_race_recovery")
    assert "uvse_durable_job" not in inspect(pg_engine).get_table_names()

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
    assert "uvse_durable_job" in inspect(pg_engine).get_table_names()
