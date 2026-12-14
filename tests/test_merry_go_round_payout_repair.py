"""Regression coverage for the bounded durable MGR payout repair scan."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.api.journeys.finance_merry_go_round_payout_worker import _enqueue_ready_cycles
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionProgram,
)
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.infrastructure.jobs.models import DurableJob
from uvse_api.infrastructure.jobs.service import claim_jobs, enqueue_job, retry_job

_PAYOUT_JOB_TYPE = "finance.merry_go_round.payout"


@pytest.mark.postgres
def test_bounded_mgr_payout_repair_skips_existing_keys_and_enqueues_once(
    setup: Setup, pg_engine: Engine
) -> None:
    dead_cycle, delayed_cycle, first_missing_cycle, second_missing_cycle = (
        UUID(int=number) for number in range(1, 5)
    )
    now = datetime.now(UTC)
    later = now + timedelta(days=1)
    with Session(pg_engine) as session, session.begin():
        initiator_id = session.execute(select(Identity.id)).scalar_one()
        program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=setup.group_id,
            scope_organization_id=setup.group_id,
            initiator_identity_id=initiator_id,
            program_type="merry_go_round",
            funding_mode="rotation",
            title="Synthetic MGR payout repair",
            beneficiary_type="member",
            beneficiary_identity_id=initiator_id,
            state="active",
        )
        session.add(program)
        session.flush()
        session.add_all(
            ContributionCycle(
                id=cycle_id,
                program_id=program.id,
                cycle_number=number,
                program_version=program.version,
                target_minor=100,
                collected_minor=100,
                state="active",
                starts_at=now - timedelta(weeks=5 - number),
                due_at=now - timedelta(weeks=4 - number),
            )
            for number, cycle_id in enumerate(
                (dead_cycle, delayed_cycle, first_missing_cycle, second_missing_cycle), start=1
            )
        )
        dead_job = enqueue_job(
            session,
            job_type=_PAYOUT_JOB_TYPE,
            dedupe_key=f"mgr-payout:{dead_cycle}",
            subject_type="contribution_cycle",
            subject_id=dead_cycle,
            scope_id=setup.group_id,
            correlation_id=dead_cycle,
            scheduled_at=now,
        )
        delayed_job = enqueue_job(
            session,
            job_type=_PAYOUT_JOB_TYPE,
            dedupe_key=f"mgr-payout:{delayed_cycle}",
            subject_type="contribution_cycle",
            subject_id=delayed_cycle,
            scope_id=setup.group_id,
            correlation_id=delayed_cycle,
            scheduled_at=later,
        )
        enqueue_job(
            session,
            job_type="finance.test.other",
            dedupe_key=f"mgr-payout:{first_missing_cycle}",
            subject_type="contribution_cycle",
            subject_id=first_missing_cycle,
            scope_id=setup.group_id,
            scheduled_at=later,
        )
        (lease,) = claim_jobs(
            session, worker_id="test.mgr.repair", now=now, limit=1, job_type=_PAYOUT_JOB_TYPE
        )
        assert lease.job_id == dead_job.id
        assert retry_job(session, lease, error_code="permanent_rejection", now=now)
        dead_job_id, delayed_job_id = dead_job.id, delayed_job.id

    def repair() -> int:
        with Session(pg_engine) as session, session.begin():
            return _enqueue_ready_cycles(session, limit=1)

    assert repair() == 1
    with Session(pg_engine) as session:
        assert set(
            session.scalars(
                select(DurableJob.subject_id).where(DurableJob.job_type == _PAYOUT_JOB_TYPE)
            )
        ) == {dead_cycle, delayed_cycle, first_missing_cycle}

    with ThreadPoolExecutor(max_workers=2) as pool:
        repairs = (pool.submit(repair), pool.submit(repair))
        assert sorted(future.result(timeout=5) for future in repairs) == [0, 1]
    assert repair() == 0

    with Session(pg_engine) as session:
        jobs = session.scalars(
            select(DurableJob)
            .where(DurableJob.job_type == _PAYOUT_JOB_TYPE)
            .order_by(DurableJob.subject_id)
        ).all()
        assert [job.subject_id for job in jobs] == [
            dead_cycle,
            delayed_cycle,
            first_missing_cycle,
            second_missing_cycle,
        ]
        dead, delayed, first, second = jobs
        assert (
            dead.id,
            dead.status,
            dead.attempts,
            dead.last_error_code,
            dead.next_attempt_at,
        ) == (
            dead_job_id,
            "dead_letter",
            1,
            "permanent_rejection",
            now,
        )
        assert (delayed.id, delayed.status, delayed.attempts, delayed.next_attempt_at) == (
            delayed_job_id,
            "pending",
            0,
            later,
        )
        for repaired in (first, second):
            assert repaired.status == "pending" and repaired.attempts == 0
            assert repaired.dedupe_key == f"mgr-payout:{repaired.subject_id}"
            assert repaired.scope_id == setup.group_id
            assert repaired.correlation_id == repaired.subject_id
