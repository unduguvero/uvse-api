"""Encrypted mail resources; provider acceptance is distinct from final delivery."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class EmailDelivery(Base):
    __tablename__ = "uvse_email_delivery"
    __table_args__ = (
        CheckConstraint(
            "template IN ('invitation','verify_email','password_reset','security_notice','factor_recovery','factor_recovery_reset','notification')",
            name="template",
        ),
        CheckConstraint("audience IN ('client','admin')", name="audience"),
        CheckConstraint(
            "state IN ('queued','provider_accepted','local_delivered','delivery_delayed','delivered','bounced','complained','suppressed','provider_failed','dead_letter','cancelled')",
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
        UniqueConstraint("dedupe_key", name="uq_uvse_email_delivery_dedupe_key"),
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
    dedupe_key: Mapped[str | None] = mapped_column(String(64))


class ResendWebhookEvent(Base):
    __tablename__ = "uvse_resend_webhook_event"
    __table_args__ = (
        CheckConstraint(
            "event_type IN ('email.sent','email.delivered','email.delivery_delayed',"
            "'email.bounced','email.complained','email.suppressed','email.failed')",
            name="event_type",
        ),
        UniqueConstraint("provider_event_id", name="uq_uvse_resend_webhook_event_provider_id"),
        Index("ix_uvse_resend_webhook_event_delivery", "email_delivery_id", "received_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    provider_event_id: Mapped[str] = mapped_column(String(128))
    event_digest: Mapped[str] = mapped_column(String(64))
    event_type: Mapped[str] = mapped_column(String(48))
    provider_message_id: Mapped[str | None] = mapped_column(String(160))
    email_delivery_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_email_delivery.id",
            ondelete="RESTRICT",
            name="fk_resend_event_delivery",
        )
    )
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "uvse_audit_record.id",
            name="fk_resend_event_audit",
        )
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
