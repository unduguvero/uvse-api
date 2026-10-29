"""Append a bounded evidence record without committing the caller's transaction."""

from typing import Literal
from uuid import UUID

from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.safe_data import identifier

_DETAIL_KEYS = {"state", "previous_state", "reason_code", "version", "count", "audience", "purpose"}


def append_audit(
    session: Session,
    *,
    actor_type: Literal["user", "operator", "system"],
    action: str,
    resource_type: str,
    request_id: UUID,
    outcome: Literal["success", "denied", "failure"],
    actor_id: UUID | None = None,
    resource_id: UUID | None = None,
    scope_id: UUID | None = None,
    details: dict[str, str | int | bool | None] | None = None,
) -> AuditRecord:
    require_transaction(session)
    values = dict(details or {})
    if set(values) - _DETAIL_KEYS:
        raise ValueError("Audit metadata must use allowlisted machine fields")
    for value in values.values():
        if isinstance(value, str):
            identifier(value, limit=64)
        elif value is not None and type(value) not in {int, bool}:
            raise ValueError("Audit metadata must be scalar machine values")
    if actor_type != "system" and actor_id is None:
        raise ValueError("Attributed audit actor is required")
    record = AuditRecord(
        actor_type=actor_type,
        actor_id=actor_id,
        action=identifier(action),
        resource_type=identifier(resource_type, limit=80),
        resource_id=resource_id,
        scope_id=scope_id,
        request_id=request_id,
        outcome=outcome,
        details=values,
    )
    session.add(record)
    session.flush()
    return record
