"""Audit immutability is additionally enforced by PostgreSQL migration triggers."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, Index, String, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class AuditRecord(Base):
    __tablename__ = "uvse_audit_record"
    __table_args__ = (
        CheckConstraint("actor_type IN ('user','operator','system')", name="actor_type"),
        CheckConstraint("outcome IN ('success','denied','failure')", name="outcome"),
        CheckConstraint("actor_type = 'system' OR actor_id IS NOT NULL", name="actor_identity"),
        Index(
            "ix_grow_matching_claim_evidence_review",
            "resource_id",
            "actor_id",
            "occurred_at",
            postgresql_where=text("action = 'finance.grow.matching.claim_evidence_reviewed'"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    actor_id: Mapped[UUID | None]
    actor_type: Mapped[str] = mapped_column(String(16))
    action: Mapped[str] = mapped_column(String(120))
    resource_type: Mapped[str] = mapped_column(String(80))
    resource_id: Mapped[UUID | None]
    scope_id: Mapped[UUID | None]
    request_id: Mapped[UUID]
    outcome: Mapped[str] = mapped_column(String(16))
    details: Mapped[dict[str, str | int | bool | None]] = mapped_column(JSONB)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
