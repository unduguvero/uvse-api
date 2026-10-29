"""Explicit model registration for migrations; no connection or table creation."""

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.infrastructure.idempotency.models import IdempotencyRecord
from uvse_api.infrastructure.outbox.models import OutboxEvent

__all__ = ["AuditRecord", "IdempotencyRecord", "OutboxEvent"]
