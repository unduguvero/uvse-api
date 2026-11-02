"""Mutable revision of authoritative readiness evidence, not client-supplied gates."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, String, func
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class OnboardingProgress(Base):
    __tablename__ = "uvse_onboarding_progress"
    __table_args__ = (
        CheckConstraint("state_version > 0", name="state_version"),
        CheckConstraint("evidence_digest ~ '^[0-9a-f]{64}$'", name="evidence_digest"),
    )
    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT"), primary_key=True
    )
    state_version: Mapped[int] = mapped_column(BigInteger)
    evidence_digest: Mapped[str] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
