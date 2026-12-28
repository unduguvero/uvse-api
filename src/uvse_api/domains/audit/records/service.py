"""Append a bounded evidence record without committing the caller's transaction."""

import re
from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.safe_data import identifier

_REQUIRED_UUID_DETAIL_KEYS = {"exit_case_id", "former_member_session_id"}
_DETAIL_KEYS = {
    "state",
    "previous_state",
    "reason_code",
    "version",
    "count",
    "units",
    "unit_price_minor",
    "audience",
    "purpose",
    "source_system",
    "source_project_hash",
    "source_dataset_hash",
    "source_document_hash",
    "source_revision_hash",
    "source_content_hash",
    "source_reviewer_hash",
    "source_approval_reason_hash",
    "source_renderer_version",
    "document_type",
    "request_type",
    "cycle_version",
    "ordering_algorithm",
    "rounding_policy",
    "rotation_number",
    "input_membership_set_sha256",
    "ordered_membership_sequence_sha256",
    "terms_sha256",
    "agreement_sha256",
    "participation_id",
    "amount_minor",
    "source_wallet_id",
    "approval_policy_id",
    "debit_limit_policy_id",
    "share_capital_minor",
    "cbo_savings_minor",
    "cycle_pot_minor",
    "from_organization_id",
    "from_role",
    "to_organization_id",
    "to_role",
    "assignment_id",
    "appointment_id",
    *_REQUIRED_UUID_DETAIL_KEYS,
}
_UUID_DETAIL_KEYS = {
    "appointment_id",
    "assignment_id",
    "participation_id",
    "from_organization_id",
    "to_organization_id",
    "source_wallet_id",
    "approval_policy_id",
    "debit_limit_policy_id",
    *_REQUIRED_UUID_DETAIL_KEYS,
}
_ENUM_DETAIL_VALUES = {
    "ordering_algorithm": {"secrets_system_random_shuffle_v1"},
    "rounding_policy": {"largest_remainder_pot_tiebreak_v1"},
    "request_type": {"completion", "end"},
}
_POSITIVE_INT_DETAIL_KEYS = {"cycle_version", "rotation_number", "units"}
_POSITIVE_MINOR_DETAIL_KEYS = {
    "amount_minor",
    "unit_price_minor",
    "share_capital_minor",
    "cbo_savings_minor",
    "cycle_pot_minor",
}
_SHA256_DETAIL_KEYS = {
    "agreement_sha256",
    "input_membership_set_sha256",
    "ordered_membership_sequence_sha256",
    "terms_sha256",
}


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
    for key, value in values.items():
        if key in _REQUIRED_UUID_DETAIL_KEYS and not isinstance(value, str):
            raise ValueError("Audit reference must be a canonical UUID")
        if key in _ENUM_DETAIL_VALUES and (
            not isinstance(value, str) or value not in _ENUM_DETAIL_VALUES[key]
        ):
            raise ValueError("Audit metadata enum value is invalid")
        if key in _POSITIVE_INT_DETAIL_KEYS and (type(value) is not int or value <= 0):
            raise ValueError("Audit version metadata must be a positive integer")
        if key in _POSITIVE_MINOR_DETAIL_KEYS and (type(value) is not int or value <= 0):
            raise ValueError("Audit amount metadata must be a positive minor-unit integer")
        if isinstance(value, str):
            if key in _SHA256_DETAIL_KEYS:
                if not re.fullmatch(r"sha256:[a-f0-9]{64}", value):
                    raise ValueError("Audit digest metadata must be a SHA-256 digest")
            elif key in _UUID_DETAIL_KEYS:
                try:
                    if str(UUID(value)) != value:
                        raise ValueError
                except ValueError:
                    raise ValueError("Audit reference must be a canonical UUID") from None
            else:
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


def audit_matches_resource(
    session: Session,
    *,
    audit_record_id: UUID,
    resource_type: str,
    resource_id: UUID,
    scope_id: UUID | None,
) -> bool:
    """Check whether an audit reference binds to the supplied resource scope."""
    row = session.execute(
        select(AuditRecord.id).where(
            AuditRecord.id == audit_record_id,
            AuditRecord.resource_type == resource_type,
            AuditRecord.resource_id == resource_id,
            AuditRecord.scope_id == scope_id,
        )
    ).scalar_one_or_none()
    return row is not None


def get_audit_reference(session: Session, audit_record_id: UUID) -> AuditRecord | None:
    """Load an audit reference for transactional outbox linkage."""
    return session.get(AuditRecord, audit_record_id)


def find_successful_audit(
    session: Session, *, action: str, resource_type: str, resource_id: UUID
) -> AuditRecord | None:
    """Read a successful event for an exact action and resource."""
    return session.scalar(
        select(AuditRecord).where(
            AuditRecord.action == action,
            AuditRecord.resource_type == resource_type,
            AuditRecord.resource_id == resource_id,
            AuditRecord.outcome == "success",
        )
    )
