"""Job effects, journal audit, outbox and completion share one transaction."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

NOW = datetime(2026, 11, 27, 12, tzinfo=UTC)


def _lease(pg_engine: Engine):
    from uvse_api.infrastructure.jobs.service import claim_jobs, enqueue_job

    with Session(pg_engine) as session, session.begin():
        job = enqueue_job(
            session,
            job_type="finance.test.transactional_effect",
            dedupe_key="finance:test:transactional-effect",
            subject_type="finance_test",
            subject_id=UUID(int=100),
            scheduled_at=NOW,
        )
        lease = claim_jobs(
            session,
            worker_id="worker.test.executor",
            now=NOW,
            lease_seconds=60,
            job_type=job.job_type,
        )[0]
    return lease


def _write_financial_effect(session: Session, lease):
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.infrastructure.outbox.service import enqueue

    debit_account = ensure_account(
        session,
        code="finance:test:worker-effect-debit",
        name="Finance worker test debit",
        account_type="asset",
        normal_side="debit",
    )
    credit_account = ensure_account(
        session,
        code="finance:test:worker-effect-credit",
        name="Finance worker test credit",
        account_type="liability",
        normal_side="credit",
    )
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.test.worker_effect",
        resource_type="finance_job",
        resource_id=lease.job_id,
        request_id=lease.correlation_id,
        outcome="success",
    )
    batch_id = post_journal(
        session,
        source_type="finance.test.worker_effect",
        source_id=lease.job_id,
        audit_record_id=audit.id,
        lines=(
            JournalLine(debit_account, "debit", 700),
            JournalLine(credit_account, "credit", 700),
        ),
    )
    enqueue(
        session,
        audit=audit,
        event_type="finance.test.worker_effect",
        resource_type="finance_job",
        resource_id=lease.job_id,
    )
    return "finance.journal_batch", batch_id


@pytest.mark.postgres
def test_worker_effect_audit_outbox_and_completion_rollback_and_commit_together(
    pg_engine: Engine,
) -> None:
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
    from uvse_api.infrastructure.jobs.models import DurableJob
    from uvse_api.infrastructure.jobs.service import execute_job
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    lease = _lease(pg_engine)

    def crash_after_effect(session: Session, claimed_lease) -> None:
        _write_financial_effect(session, claimed_lease)
        raise RuntimeError("simulated crash before transaction commit")

    with Session(pg_engine) as session, session.begin():
        with pytest.raises(RuntimeError, match="simulated crash"):
            execute_job(session, lease, crash_after_effect, now=NOW)

    with Session(pg_engine) as session:
        job = session.get(DurableJob, lease.job_id)
        assert job is not None and job.status == "leased"
        assert (
            session.scalar(
                select(func.count()).where(
                    FinanceJournalBatch.source_type == "finance.test.worker_effect",
                    FinanceJournalBatch.source_id == lease.job_id,
                )
            )
            == 0
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    AuditRecord.action == "finance.test.worker_effect",
                    AuditRecord.resource_id == lease.job_id,
                )
            )
            == 0
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    OutboxEvent.event_type == "finance.test.worker_effect",
                    OutboxEvent.resource_id == lease.job_id,
                )
            )
            == 0
        )

    with Session(pg_engine) as session, session.begin():
        assert execute_job(session, lease, _write_financial_effect, now=NOW) is True

    with Session(pg_engine) as session:
        job = session.get(DurableJob, lease.job_id)
        assert job is not None and job.status == "completed"
        assert job.result_type == "finance.journal_batch"
        assert job.result_id is not None
        assert (
            session.scalar(
                select(func.count()).where(
                    FinanceJournalBatch.source_type == "finance.test.worker_effect",
                    FinanceJournalBatch.source_id == lease.job_id,
                )
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    AuditRecord.action == "finance.test.worker_effect",
                    AuditRecord.resource_id == lease.job_id,
                )
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    OutboxEvent.event_type == "finance.test.worker_effect",
                    OutboxEvent.resource_id == lease.job_id,
                )
            )
            == 1
        )

    handler_called: list[bool] = []

    def forbidden_handler(_session: Session, _lease) -> None:
        handler_called.append(True)

    with Session(pg_engine) as session, session.begin():
        assert execute_job(session, lease, forbidden_handler, now=NOW) is False
    assert handler_called == []


@pytest.mark.postgres
def test_reclaimed_lease_fences_old_handler_before_any_effect(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.jobs.models import DurableJob
    from uvse_api.infrastructure.jobs.service import claim_jobs, execute_job

    old_lease = _lease(pg_engine)
    reclaim_time = NOW + timedelta(seconds=61)
    with Session(pg_engine) as session, session.begin():
        new_lease = claim_jobs(
            session,
            worker_id="worker.test.reclaimer",
            now=reclaim_time,
            lease_seconds=60,
            job_type=old_lease.job_type,
        )[0]

    handler_called: list[bool] = []

    def forbidden_handler(_session: Session, _lease) -> None:
        handler_called.append(True)

    with Session(pg_engine) as session, session.begin():
        assert execute_job(session, old_lease, forbidden_handler, now=reclaim_time) is False
    assert handler_called == []

    with Session(pg_engine) as session:
        job = session.get(DurableJob, old_lease.job_id)
        assert job is not None
        assert job.status == "leased"
        assert job.lease_owner == new_lease.worker_id
        assert job.lease_generation == old_lease.lease_generation + 1


@pytest.mark.postgres
def test_lease_expiring_during_handler_rolls_back_effect_and_completion(
    pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
    from uvse_api.infrastructure.jobs import service
    from uvse_api.infrastructure.jobs.models import DurableJob
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    lease = _lease(pg_engine)
    clocks = iter((NOW, NOW + timedelta(seconds=61)))
    monkeypatch.setattr(service, "_clock", lambda _session, _now: next(clocks))

    with Session(pg_engine) as session, session.begin():
        with pytest.raises(RuntimeError, match="durable_job_lease_expired_during_execution"):
            service.execute_job(session, lease, _write_financial_effect)

    with Session(pg_engine) as session:
        job = session.get(DurableJob, lease.job_id)
        assert job is not None and job.status == "leased"
        assert (
            session.scalar(
                select(func.count()).where(
                    FinanceJournalBatch.source_type == "finance.test.worker_effect",
                    FinanceJournalBatch.source_id == lease.job_id,
                )
            )
            == 0
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    AuditRecord.action == "finance.test.worker_effect",
                    AuditRecord.resource_id == lease.job_id,
                )
            )
            == 0
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    OutboxEvent.event_type == "finance.test.worker_effect",
                    OutboxEvent.resource_id == lease.job_id,
                )
            )
            == 0
        )
