"""Lease committed reference events. Provider acceptance is never final delivery."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import and_, func, or_, select, true
from sqlalchemy.orm import Session, object_session

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.models import OutboxEvent
from uvse_api.infrastructure.safe_data import identifier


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


@dataclass(frozen=True, slots=True)
class EventLease:
    event_id: UUID
    lease_token: UUID
    event_type: str
    resource_type: str
    resource_id: UUID
    attempt: int
    expires_at: datetime


def enqueue(
    session: Session,
    *,
    audit: AuditRecord,
    event_type: str,
    resource_type: str,
    resource_id: UUID,
    available_at: datetime | None = None,
) -> OutboxEvent:
    require_transaction(session)
    if object_session(audit) is not session:
        raise ValueError("Outbox requires audit evidence from the same transaction session")
    session.flush()
    event = OutboxEvent(
        audit_record_id=audit.id,
        event_type=identifier(event_type),
        resource_type=identifier(resource_type, limit=80),
        resource_id=resource_id,
        available_at=_time(available_at),
    )
    session.add(event)
    session.flush()
    return event


def claim_events(
    session: Session,
    *,
    now: datetime | None = None,
    limit: int = 25,
    lease_seconds: int = 60,
    max_attempts: int = 5,
    event_type: str | None = None,
) -> list[EventLease]:
    require_transaction(session)
    if not 1 <= limit <= 100 or not 1 <= lease_seconds <= 3600 or not 1 <= max_attempts <= 100:
        raise ValueError("Invalid outbox claim bounds")
    clock = _clock(session, now)
    if event_type is not None:
        identifier(event_type)
    rows = session.scalars(
        select(OutboxEvent)
        .where(
            OutboxEvent.event_type == event_type if event_type is not None else true(),
            or_(
                and_(OutboxEvent.status == "pending", OutboxEvent.available_at <= clock),
                and_(OutboxEvent.status == "leased", OutboxEvent.leased_until <= clock),
            ),
        )
        .order_by(OutboxEvent.available_at, OutboxEvent.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )
    leases = []
    for event in rows:
        if event.attempts >= max_attempts:
            event.status = "dead_letter"
            event.lease_token = None
            event.leased_until = None
            event.last_error_code = "attempts_exhausted"
            continue
        expires_at = _clock(session, now) + timedelta(seconds=lease_seconds)
        lease_token = uuid4()
        event.status = "leased"
        event.attempts += 1
        event.lease_token = lease_token
        event.leased_until = expires_at
        leases.append(
            EventLease(
                event.id,
                lease_token,
                event.event_type,
                event.resource_type,
                event.resource_id,
                event.attempts,
                expires_at,
            )
        )
    session.flush()
    return leases


def _locked_lease(
    session: Session, lease: EventLease, now: datetime | None
) -> tuple[OutboxEvent, datetime] | None:
    event = session.scalar(
        select(OutboxEvent)
        .where(
            OutboxEvent.id == lease.event_id,
            OutboxEvent.status == "leased",
            OutboxEvent.lease_token == lease.lease_token,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    # Sample the database wall clock AFTER acquiring the row lock. now() is a
    # transaction-start clock and would incorrectly accept leases expired during a wait.
    clock = _clock(session, now)
    if event is None or event.leased_until is None or event.leased_until <= clock:
        return None
    return event, clock


def acknowledge(session: Session, lease: EventLease, *, now: datetime | None = None) -> bool:
    require_transaction(session)
    locked = _locked_lease(session, lease, now)
    if locked is None:
        return False
    event, _ = locked
    event.status = "sent"
    event.lease_token = None
    event.leased_until = None
    event.last_error_code = None
    session.flush()
    return True


def retry_event(
    session: Session,
    lease: EventLease,
    *,
    error_code: Literal["provider_unavailable", "provider_rejected", "handler_failed"],
    now: datetime | None = None,
    max_attempts: int = 5,
) -> bool:
    require_transaction(session)
    if not 1 <= max_attempts <= 100 or error_code not in {
        "provider_unavailable",
        "provider_rejected",
        "handler_failed",
    }:
        raise ValueError("Invalid retry policy or safe error code")
    locked = _locked_lease(session, lease, now)
    if locked is None:
        return False
    event, clock = locked
    event.status = "dead_letter" if event.attempts >= max_attempts else "pending"
    event.available_at = clock + timedelta(seconds=min(3600, 5 * 2 ** min(event.attempts - 1, 10)))
    event.lease_token = None
    event.leased_until = None
    event.last_error_code = error_code
    session.flush()
    return True
