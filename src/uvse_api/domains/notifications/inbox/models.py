"""Recipient-owned in-app security notices, separate from email delivery state."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class NotificationInboxItem(Base):
    __tablename__ = "uvse_notification_inbox"
    __table_args__ = (
        CheckConstraint("audience IN ('client','admin')", name="audience"),
        CheckConstraint(
            "notice_kind IN ("
            "'sessions.refresh_reused','sessions.logged_out_all','sessions.signed_in',"
            "'sessions.recovered','mfa.verified','mfa.recovery_generated',"
            "'mfa.recovery_consumed','wallet_pin.created','wallet_pin.changed',"
            "'wallet_pin.reset','onboarding.completed')",
            name="notice_kind",
        ),
        CheckConstraint("read_at IS NULL OR read_at >= created_at", name="read_time"),
        UniqueConstraint("audit_record_id", name="uq_uvse_notification_inbox_audit_record"),
        Index(
            "ix_uvse_notification_inbox_owner_audience_created",
            "recipient_id",
            "audience",
            "created_at",
            "id",
        ),
        Index(
            "ix_uvse_notification_inbox_unread",
            "recipient_id",
            "audience",
            "created_at",
            "id",
            postgresql_where=text("read_at IS NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    recipient_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id"))
    audit_record_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_audit_record.id"))
    audience: Mapped[str] = mapped_column(String(16))
    notice_kind: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
