"""One independently owned identity; activation evidence is a later workflow."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, Index, String, func, text
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class Identity(Base):
    __tablename__ = "uvse_identity"
    __table_args__ = (
        CheckConstraint("status IN ('pending','active','suspended','closed')", name="status"),
        CheckConstraint("security_version > 0", name="security_version"),
        CheckConstraint(
            "email = lower(btrim(email)) AND length(email) BETWEEN 3 AND 254", name="email"
        ),
        CheckConstraint("status <> 'active' OR activated_at IS NOT NULL", name="activation"),
        CheckConstraint("username IS NULL OR username ~ '^[a-z0-9]+$'", name="username_format"),
        Index(
            "uq_uvse_identity_username",
            "username",
            unique=True,
            postgresql_where=text("username IS NOT NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    username: Mapped[str | None] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), server_default="pending")
    security_version: Mapped[int] = mapped_column(server_default=text("1"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
