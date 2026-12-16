"""Digest-only two-stage login challenge, independent of persisted sessions."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class LoginChallenge(Base):
    __tablename__ = "uvse_login_challenge"
    __table_args__ = (
        CheckConstraint("audience IN ('client','admin')", name="audience"),
        CheckConstraint(
            "purpose = 'business' OR (purpose = 'former_member' AND audience = 'client')",
            name="purpose",
        ),
        CheckConstraint("status IN ('pending','proved','consumed')", name="status"),
        CheckConstraint("token_digest ~ '^[0-9a-f]{64}$'", name="token_digest"),
        CheckConstraint("attempts BETWEEN 0 AND 5", name="attempts"),
        CheckConstraint("security_version > 0 AND factor_revision > 0", name="versions"),
        CheckConstraint("expires_at = created_at + interval '300 seconds'", name="expiry"),
        CheckConstraint(
            "(status = 'pending' AND verified_at IS NULL AND consumed_at IS NULL) OR "
            "(status = 'proved' AND verified_at IS NOT NULL AND consumed_at IS NULL) OR "
            "(status = 'consumed' AND verified_at IS NOT NULL AND consumed_at IS NOT NULL)",
            name="stage",
        ),
        CheckConstraint(
            "verified_at IS NULL OR (verified_at >= created_at AND verified_at < expires_at)",
            name="verification",
        ),
        CheckConstraint(
            "consumed_at IS NULL OR (consumed_at >= verified_at AND consumed_at < expires_at)",
            name="consumption",
        ),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id"), index=True)
    factor_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_mfa_factor.id"))
    factor_revision: Mapped[int]
    security_version: Mapped[int]
    audience: Mapped[str] = mapped_column(String(16))
    purpose: Mapped[str] = mapped_column(String(32), default="business", server_default="business")
    token_digest: Mapped[str] = mapped_column(String(64), unique=True)
    status: Mapped[str] = mapped_column(String(16), server_default="pending")
    attempts: Mapped[int] = mapped_column(server_default="0")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
