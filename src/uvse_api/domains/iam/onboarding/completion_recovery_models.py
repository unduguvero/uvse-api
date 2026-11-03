"""Bound activation-response recovery and issuance IDs; no recoverable bearer cache."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKeyConstraint, String, func
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class CompletionRecoveryChallenge(Base):
    __tablename__ = "uvse_completion_recovery_challenge"
    __table_args__ = (
        ForeignKeyConstraint(
            ["completion_id", "user_id"],
            ["uvse_onboarding_completion.id", "uvse_onboarding_completion.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["session_id", "user_id"],
            ["uvse_session.id", "uvse_session.user_id"],
            ondelete="RESTRICT",
        ),
        CheckConstraint("audience IN ('client','admin')", name="audience"),
        CheckConstraint("security_version > 0", name="security_version"),
        CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '300 seconds'",
            name="expiry",
        ),
        CheckConstraint(
            "consumed_at IS NULL OR (consumed_at >= created_at AND consumed_at < expires_at)",
            name="consumption",
        ),
        CheckConstraint("cancelled_at IS NULL OR cancelled_at >= created_at", name="cancellation"),
        CheckConstraint("consumed_at IS NULL OR cancelled_at IS NULL", name="terminal_state"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    completion_id: Mapped[UUID] = mapped_column(index=True)
    user_id: Mapped[UUID] = mapped_column(index=True)
    session_id: Mapped[UUID] = mapped_column(unique=True)
    audience: Mapped[str] = mapped_column(String(16))
    security_version: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CompletionSessionIssuance(Base):
    __tablename__ = "uvse_completion_session_issuance"
    __table_args__ = (
        ForeignKeyConstraint(
            ["completion_id", "user_id"],
            ["uvse_onboarding_completion.id", "uvse_onboarding_completion.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["session_id", "user_id"],
            ["uvse_session.id", "uvse_session.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["replacement_of", "user_id"],
            ["uvse_session.id", "uvse_session.user_id"],
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "replacement_of IS NULL OR replacement_of <> session_id", name="replacement"
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    completion_id: Mapped[UUID] = mapped_column(index=True)
    user_id: Mapped[UUID] = mapped_column(index=True)
    session_id: Mapped[UUID] = mapped_column(unique=True)
    replacement_of: Mapped[UUID | None]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
