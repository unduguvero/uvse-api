"""Serialize duplicate commands in PostgreSQL and save only safe successful results."""

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from uuid import UUID

from pydantic import JsonValue
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.idempotency.models import IdempotencyRecord
from uvse_api.infrastructure.safe_data import identifier, safe_json


@dataclass(frozen=True, slots=True)
class StoredResult:
    status_code: int
    body: dict[str, JsonValue]


class IdempotencyConflict(ValueError):
    """The key already represents a different request; map to HTTP 409."""


def execute_once(
    session: Session,
    *,
    principal_id: UUID,
    operation: str,
    key: str,
    payload: dict[str, JsonValue],
    command: Callable[[Session], StoredResult],
) -> StoredResult:
    """Caller owns commit/rollback; command must not commit or do external I/O.

    Payload must include authoritative target/scope identifiers for scoped commands.
    Advisory locking serializes absent records as well as concurrent replays.
    Only the fingerprint is retained; credential commands are unsupported here.
    """
    require_transaction(session)
    identifier(operation)
    if not 8 <= len(key) <= 256:
        raise ValueError("Idempotency key must contain 8 to 256 characters")
    normalized = safe_json(payload)
    digest = hashlib.sha256(key.encode()).hexdigest()
    fingerprint = hashlib.sha256(
        json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    lock_bytes = hashlib.sha256(f"{principal_id}:{operation}:{digest}".encode()).digest()[:8]
    lock_id = int.from_bytes(lock_bytes, signed=True)
    session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": lock_id})
    prior = session.scalar(
        select(IdempotencyRecord).where(
            IdempotencyRecord.principal_id == principal_id,
            IdempotencyRecord.operation == operation,
            IdempotencyRecord.key_digest == digest,
        )
    )
    if prior is not None:
        if prior.fingerprint != fingerprint:
            raise IdempotencyConflict("idempotency_payload_conflict")
        return StoredResult(prior.status_code, safe_json(prior.response))
    result = command(session)
    if type(result.status_code) is not int or not 200 <= result.status_code <= 299:
        raise ValueError("Only successful command responses may be persisted")
    body = safe_json(result.body)
    session.add(
        IdempotencyRecord(
            principal_id=principal_id,
            operation=operation,
            key_digest=digest,
            fingerprint=fingerprint,
            status_code=result.status_code,
            response=body,
        )
    )
    session.flush()
    return StoredResult(result.status_code, safe_json(body))
