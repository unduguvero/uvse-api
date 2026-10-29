"""Reference-only outbox; credential/OTP/KYC material is never an event payload."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, func, text
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class OutboxEvent(Base):
    __tablename__ = "uvse_outbox"
    __table_args__ = (
        CheckConstraint("status IN ('pending','leased','sent','dead_letter')", name="status"),
        CheckConstraint("attempts >= 0", name="attempts"),
        CheckConstraint(
            "(status = 'leased' AND lease_token IS NOT NULL AND leased_until IS NOT NULL) OR "
            "(status <> 'leased' AND lease_token IS NULL AND leased_until IS NULL)",
            name="lease",
        ),
        Index("ix_uvse_outbox_due", "status", "available_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    audit_record_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_audit_record.id"))
    event_type: Mapped[str] = mapped_column(String(120))
    resource_type: Mapped[str] = mapped_column(String(80))
    resource_id: Mapped[UUID]
    status: Mapped[str] = mapped_column(String(16), server_default="pending")
    attempts: Mapped[int] = mapped_column(server_default=text("0"))
    available_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    lease_token: Mapped[UUID | None]
    leased_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error_code: Mapped[str | None] = mapped_column(String(64))
