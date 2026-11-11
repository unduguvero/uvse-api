"""FastAPI-owned factor state; recoverable seeds encrypted, recovery codes digest-only."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class MfaFactor(Base):
    __tablename__ = "uvse_mfa_factor"
    __table_args__ = (
        UniqueConstraint("id", "user_id", name="uq_mfa_factor_owner"),
        CheckConstraint("state IN ('pending','verified','cancelled')", name="state"),
        CheckConstraint("(state = 'verified') = (verified_at IS NOT NULL)", name="verification"),
        CheckConstraint("(state = 'cancelled') = (sealed_secret IS NULL)", name="secret_state"),
        CheckConstraint("expires_at > created_at", name="expiry"),
        CheckConstraint("last_counter >= -1", name="last_counter"),
        CheckConstraint(
            "(state = 'verified' AND last_counter >= 0) OR "
            "(state <> 'verified' AND last_counter = -1)",
            name="counter_state",
        ),
        CheckConstraint("attempts BETWEEN 0 AND 5", name="attempts"),
        CheckConstraint("revision > 0", name="revision"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id"), unique=True)
    enrollment_id: Mapped[UUID] = mapped_column(unique=True, default=uuid4)
    enrollment_session_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_session.id"))
    state: Mapped[str] = mapped_column(String(16))
    sealed_secret: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_counter: Mapped[int] = mapped_column(BigInteger, server_default="-1")
    attempts: Mapped[int] = mapped_column(server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revision: Mapped[int] = mapped_column(server_default="1")


class RecoveryBundle(Base):
    __tablename__ = "uvse_mfa_recovery_bundle"
    __table_args__ = (CheckConstraint("factor_revision > 0", name="factor_revision"),)
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id"), index=True)
    factor_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_mfa_factor.id"))
    factor_revision: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    invalidated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RecoveryCode(Base):
    __tablename__ = "uvse_mfa_recovery_code"
    __table_args__ = (CheckConstraint("digest ~ '^[0-9a-f]{64}$'", name="digest"),)
    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    bundle_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_mfa_recovery_bundle.id"), index=True)
    digest: Mapped[str] = mapped_column(String(64), unique=True)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class MfaSessionProof(Base):
    __tablename__ = "uvse_mfa_session_proof"
    __table_args__ = (
        CheckConstraint("audience IN ('client','admin')", name="audience"),
        CheckConstraint("method IN ('totp','recovery')", name="method"),
        CheckConstraint("factor_revision > 0 AND security_version > 0", name="versions"),
        CheckConstraint(
            "(method = 'recovery') = (recovery_bundle_id IS NOT NULL)", name="recovery"
        ),
    )
    session_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_session.id"), primary_key=True)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id"))
    factor_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_mfa_factor.id"))
    factor_revision: Mapped[int]
    security_version: Mapped[int]
    audience: Mapped[str] = mapped_column(String(16))
    method: Mapped[str] = mapped_column(String(16))
    recovery_bundle_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_mfa_recovery_bundle.id")
    )
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
