"""Real transactions, retry and concurrent command effects, without a provider mock."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier, Event
from time import monotonic, sleep
from uuid import uuid4

import pytest
from pydantic import JsonValue
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session

NOW = datetime(2026, 10, 29, 12, tzinfo=UTC)


def effect(session: Session) -> dict[str, JsonValue]:
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.infrastructure.outbox.service import enqueue

    resource_id = uuid4()
    audit = append_audit(
        session,
        actor_type="system",
        action="identity.created",
        resource_type="identity",
        resource_id=resource_id,
        request_id=uuid4(),
        outcome="success",
        details={"state": "pending"},
    )
    enqueue(
        session,
        audit=audit,
        event_type="identity.created",
        resource_type="identity",
        resource_id=resource_id,
        available_at=NOW,
    )
    return {"id": str(resource_id), "state": "pending"}


def test_audit_refuses_sensitive_or_unknown_metadata() -> None:
    from uvse_api.domains.audit.records.service import append_audit

    with Session() as session, session.begin():
        with pytest.raises(ValueError, match="metadata"):
            append_audit(
                session,
                actor_type="system",
                action="identity.created",
                resource_type="identity",
                request_id=uuid4(),
                outcome="success",
                details={"password": "never-store-this"},
            )


@pytest.mark.parametrize(
    "details",
    [
        {"request_type": "arbitrary"},
        {"request_type": 1},
        {"cycle_version": 0},
        {"cycle_version": "2"},
    ],
)
def test_audit_validates_contribution_closeout_metadata(
    details: dict[str, str | int | bool | None],
) -> None:
    from uvse_api.domains.audit.records.service import append_audit

    with Session() as session, session.begin():
        with pytest.raises(ValueError, match="metadata|version"):
            append_audit(
                session,
                actor_type="system",
                action="finance.contribution.closeout_requested",
                resource_type="contribution_closeout_request",
                request_id=uuid4(),
                outcome="success",
                details=details,
            )


@pytest.mark.postgres
def test_transaction_rolls_back_audit_outbox_and_idempotency(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.idempotency.service import StoredResult, execute_once

    with pytest.raises(RuntimeError, match="failed business write"):
        with Session(pg_engine) as session, session.begin():
            execute_once(
                session,
                principal_id=uuid4(),
                operation="identity.create",
                key="request-0001",
                payload={"name": "safe-reference"},
                command=lambda s: StoredResult(201, effect(s)),
            )
            raise RuntimeError("failed business write")
    with pg_engine.connect() as connection:
        for table in ["uvse_audit_record", "uvse_outbox", "uvse_idempotency_record"]:
            assert connection.scalar(text(f"SELECT count(*) FROM {table}")) == 0


@pytest.mark.postgres
def test_idempotent_command_replays_and_conflicting_payload_is_rejected(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.idempotency.service import (
        IdempotencyConflict,
        StoredResult,
        execute_once,
    )

    principal = uuid4()

    def run(payload: dict[str, JsonValue]) -> StoredResult:
        with Session(pg_engine) as session, session.begin():
            return execute_once(
                session,
                principal_id=principal,
                operation="identity.create",
                key="request-0001",
                payload=payload,
                command=lambda s: StoredResult(201, effect(s)),
            )

    first = run({"name": "safe-reference"})
    assert run({"name": "safe-reference"}) == first
    with pytest.raises(IdempotencyConflict):
        run({"name": "changed"})
    with pg_engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 1
        assert connection.scalar(text("SELECT count(*) FROM uvse_outbox")) == 1
        assert connection.scalar(text("SELECT count(*) FROM uvse_idempotency_record")) == 1


@pytest.mark.postgres
def test_concurrent_duplicate_command_has_one_effect(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.idempotency.service import StoredResult, execute_once

    principal = uuid4()
    start = Barrier(2)

    def run() -> StoredResult:
        with Session(pg_engine) as session, session.begin():
            start.wait(timeout=5)
            return execute_once(
                session,
                principal_id=principal,
                operation="identity.create",
                key="concurrent-0001",
                payload={"version": 1},
                command=lambda s: StoredResult(201, effect(s)),
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        a, b = [executor.submit(run) for _ in range(2)]
        assert a.result(timeout=10) == b.result(timeout=10)
    with pg_engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 1


@pytest.mark.postgres
def test_idempotency_never_persists_secret_requests_or_responses(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.idempotency.service import StoredResult, execute_once

    for payload, response in [
        ({"pin": "123456"}, {"state": "created"}),
        ({"state": "pending"}, {"nested": {"refresh_token": "secret"}}),
    ]:
        with pytest.raises(ValueError, match="sensitive"):
            with Session(pg_engine) as session, session.begin():
                execute_once(
                    session,
                    principal_id=uuid4(),
                    operation="identity.create",
                    key="sensitive-0001",
                    payload=payload,
                    command=lambda s: StoredResult(201, response),
                )
    with pg_engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM uvse_idempotency_record")) == 0


@pytest.mark.postgres
def test_expired_outbox_lease_cannot_ack_reclaimed_event(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.outbox.service import acknowledge, claim_events

    with Session(pg_engine) as session, session.begin():
        effect(session)
    with Session(pg_engine) as session, session.begin():
        first = claim_events(session, now=NOW, lease_seconds=10)[0]
    with Session(pg_engine) as session, session.begin():
        assert claim_events(session, now=NOW + timedelta(seconds=5)) == []
        assert not acknowledge(session, first, now=NOW + timedelta(seconds=11))
    with Session(pg_engine) as session, session.begin():
        second = claim_events(session, now=NOW + timedelta(seconds=11))[0]
        assert second.event_id == first.event_id
        assert second.lease_token != first.lease_token
        assert not acknowledge(session, first, now=NOW + timedelta(seconds=12))
        assert acknowledge(session, second, now=NOW + timedelta(seconds=12))
    with Session(pg_engine) as session, session.begin():
        assert claim_events(session, now=NOW + timedelta(days=1)) == []


@pytest.mark.postgres
def test_outbox_backoff_and_dead_letter_survive_new_sessions(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.outbox.service import claim_events, retry_event

    with Session(pg_engine) as session, session.begin():
        effect(session)
    with Session(pg_engine) as session, session.begin():
        first = claim_events(session, now=NOW)[0]
        assert retry_event(
            session, first, error_code="provider_unavailable", now=NOW, max_attempts=2
        )
    with Session(pg_engine) as session, session.begin():
        assert claim_events(session, now=NOW + timedelta(seconds=4)) == []
        second = claim_events(session, now=NOW + timedelta(seconds=5))[0]
        assert second.attempt == 2
        assert retry_event(
            session,
            second,
            error_code="provider_unavailable",
            now=NOW + timedelta(seconds=5),
            max_attempts=2,
        )
    with Session(pg_engine) as session, session.begin():
        assert claim_events(session, now=NOW + timedelta(days=1)) == []
    with pg_engine.connect() as connection:
        assert connection.execute(
            text("SELECT status,attempts,last_error_code FROM uvse_outbox")
        ).one() == ("dead_letter", 2, "provider_unavailable")


@pytest.mark.postgres
def test_concurrent_outbox_workers_claim_different_events(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.outbox.service import claim_events

    with Session(pg_engine) as session, session.begin():
        effect(session)
        effect(session)
    start = Barrier(2)

    def claim() -> object:
        with Session(pg_engine) as session, session.begin():
            start.wait(timeout=5)
            return claim_events(session, now=NOW, limit=1)[0].event_id

    with ThreadPoolExecutor(max_workers=2) as executor:
        a, b = [executor.submit(claim) for _ in range(2)]
        assert a.result(timeout=10) != b.result(timeout=10)


@pytest.mark.postgres
@pytest.mark.parametrize("operation", ["acknowledge", "retry"])
def test_worker_waiting_on_row_lock_cannot_finish_after_lease_expiry(
    pg_engine: Engine, operation: str
) -> None:
    from uvse_api.infrastructure.outbox.service import acknowledge, claim_events, retry_event

    with Session(pg_engine) as session, session.begin():
        effect(session)
        session.execute(text("UPDATE uvse_outbox SET available_at=clock_timestamp()"))
        lease = claim_events(session, lease_seconds=1)[0]
    entered = Event()
    worker_pid: list[int] = []

    def finish() -> bool:
        with Session(pg_engine) as session, session.begin():
            worker_pid.append(session.scalar(text("SELECT pg_backend_pid()")))
            entered.set()
            if operation == "acknowledge":
                return acknowledge(session, lease)
            return retry_event(session, lease, error_code="handler_failed")

    with ThreadPoolExecutor(max_workers=1) as executor:
        with pg_engine.begin() as blocker:
            blocker.execute(
                text("SELECT id FROM uvse_outbox WHERE id=:id FOR UPDATE"), {"id": lease.event_id}
            )
            future = executor.submit(finish)
            assert entered.wait(timeout=5)
            deadline = monotonic() + 5
            with pg_engine.connect() as monitor:
                while (
                    monitor.scalar(
                        text("SELECT wait_event_type FROM pg_stat_activity WHERE pid=:pid"),
                        {"pid": worker_pid[0]},
                    )
                    != "Lock"
                ):
                    assert monotonic() < deadline, "worker did not reach row lock"
                    monitor.rollback()
                    sleep(0.01)
            blocker.execute(
                text(
                    "SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM "
                    "(CAST(:expiry AS timestamptz) - clock_timestamp()))) + 0.02)"
                ),
                {"expiry": lease.expires_at},
            )
        assert future.result(timeout=5) is False


@pytest.mark.postgres
def test_reclaimed_lease_uses_database_attempts_instead_of_cached_model(pg_engine: Engine) -> None:
    from uvse_api.infrastructure.outbox.models import OutboxEvent
    from uvse_api.infrastructure.outbox.service import claim_events

    with Session(pg_engine, expire_on_commit=False) as cached:
        with cached.begin():
            result = effect(cached)
            remembered = cached.scalars(select(OutboxEvent)).one()
            assert remembered.attempts == 0
        with Session(pg_engine) as worker, worker.begin():
            claim_events(worker, now=NOW, lease_seconds=1)
        with cached.begin():
            lease = claim_events(cached, now=NOW + timedelta(seconds=2))[0]
            assert str(lease.resource_id) == result["id"]
            assert lease.attempt == 2
