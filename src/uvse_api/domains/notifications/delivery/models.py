"""Encrypted mail resources; provider acceptance is distinct from final delivery."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class EmailDelivery(Base):
    __tablename__ = "uvse_email_delivery"
    __table_args__ = (
        CheckConstraint(
            "template IN ('invitation','verify_email','security_notice','factor_recovery','factor_recovery_reset')",
            name="template",
        ),
        CheckConstraint("audience IN ('client','admin')", name="audience"),
        CheckConstraint(
            "state IN ('queued','provider_accepted','local_delivered','dead_letter','cancelled')",
            name="state",
        ),
        CheckConstraint("attempts >= 0", name="attempts"),
        CheckConstraint("valid_until > created_at", name="validity"),
        CheckConstraint(
            "(state = 'queued' AND sealed_payload IS NOT NULL) OR "
            "(state <> 'queued' AND sealed_payload IS NULL)",
            name="private_payload",
        ),
        Index("ix_email_delivery_resource", "resource_type", "resource_id"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    outbox_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_outbox.id"), unique=True)
    resource_type: Mapped[str] = mapped_column(String(80))
    resource_id: Mapped[UUID]
    template: Mapped[str] = mapped_column(String(32))
    audience: Mapped[str] = mapped_column(String(16))
    sealed_payload: Mapped[str | None] = mapped_column(Text)
    state: Mapped[str] = mapped_column(String(32), server_default="queued")
    attempts: Mapped[int] = mapped_column(server_default="0")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    valid_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    provider_message_id: Mapped[str | None] = mapped_column(String(160))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error_code: Mapped[str | None] = mapped_column(String(64))
