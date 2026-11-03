"""FastAPI-owned pepper-versioned PIN hashes; never plaintext PINs."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class WalletPin(Base):
    __tablename__ = "uvse_wallet_pin"
    __table_args__ = (
        CheckConstraint("revision > 0", name="revision"),
        CheckConstraint("failed_attempts BETWEEN 0 AND 5", name="failed_attempts"),
        CheckConstraint("(failed_attempts = 5) = (locked_until IS NOT NULL)", name="lock_state"),
        CheckConstraint("pepper_version ~ '^[a-zA-Z0-9_.-]{1,64}$'", name="pepper_version"),
    )
    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT"), primary_key=True
    )
    password_hash: Mapped[str] = mapped_column(Text)
    pepper_version: Mapped[str] = mapped_column(String(64))
    revision: Mapped[int] = mapped_column(server_default="1")
    failed_attempts: Mapped[int] = mapped_column(server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
