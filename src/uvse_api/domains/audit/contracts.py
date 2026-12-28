"""Public audit capabilities for trusted domain commands."""

from typing import Protocol
from uuid import UUID

from uvse_api.domains.audit.records.service import (
    append_audit,
    audit_matches_resource,
    find_successful_audit,
    get_audit_reference,
)


class AuditReference(Protocol):
    @property
    def id(self) -> UUID: ...

    @property
    def resource_type(self) -> str: ...

    @property
    def resource_id(self) -> UUID | None: ...

    @property
    def scope_id(self) -> UUID | None: ...


__all__ = [
    "AuditReference",
    "append_audit",
    "audit_matches_resource",
    "find_successful_audit",
    "get_audit_reference",
]
