"""Verification stores keyed digests only; recoverable codes live in private mail."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, func, text
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class EmailVerificationChallenge(Base):
    __tablename__ = "uvse_email_verification_challenge"
    __table_args__ = (
        CheckConstraint("audience IN ('client','admin')", name="audience"),
        CheckConstraint("attempts BETWEEN 0 AND 5", name="attempts"),
        CheckConstraint("expires_at > created_at", name="expiry"),
        CheckConstraint("consumed_at IS NULL OR invalidated_at IS NULL", name="terminal"),
        CheckConstraint("code_digest ~ '^[0-9a-f]{64}$'", name="code_digest"),
        CheckConstraint("contact_digest ~ '^[0-9a-f]{64}$'", name="contact_digest"),
        Index(
            "uq_email_verification_current",
            "user_id",
            "audience",
            unique=True,
            postgresql_where=text("consumed_at IS NULL AND invalidated_at IS NULL"),
        ),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id"), index=True)
    audience: Mapped[str] = mapped_column(String(16))
    contact_digest: Mapped[str] = mapped_column(String(64))
    code_digest: Mapped[str] = mapped_column(String(64))
    attempts: Mapped[int] = mapped_column(server_default="0")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    invalidated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
