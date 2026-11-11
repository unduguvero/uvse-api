"""Platform authority is never an organization role or an identity boolean."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, UniqueConstraint, func, text
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class PlatformGrant(Base):
    __tablename__ = "uvse_platform_grant"
    __table_args__ = (
        UniqueConstraint("id", "user_id"),
        CheckConstraint("status IN ('pending','active','revoked')", name="status"),
        CheckConstraint("expires_at IS NULL OR expires_at > starts_at", name="expiry"),
        CheckConstraint("(status = 'revoked') = (revoked_at IS NOT NULL)", name="revocation"),
        Index(
            "uq_uvse_platform_grant_current",
            "user_id",
            unique=True,
            postgresql_where=text("status <> 'revoked'"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id"))
    status: Mapped[str] = mapped_column(server_default="pending")
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class BootstrapReservation(Base):
    __tablename__ = "uvse_bootstrap_reservation"
    __table_args__ = (CheckConstraint("id = 1", name="singleton"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id"), unique=True)
    grant_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_platform_grant.id"), unique=True)
    audit_record_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_audit_record.id"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
