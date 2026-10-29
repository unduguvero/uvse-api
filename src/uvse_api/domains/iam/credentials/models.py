"""A versioned password hash; never serialize this persistence model."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, func, text
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class PasswordCredential(Base):
    __tablename__ = "uvse_password_credential"
    __table_args__ = (
        CheckConstraint("hash_version = 1", name="hash_version"),
        CheckConstraint("password_hash LIKE '$argon2id$%'", name="hash_algorithm"),
    )

    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id"), primary_key=True)
    password_hash: Mapped[str] = mapped_column(String(512))
    hash_version: Mapped[int] = mapped_column(server_default=text("1"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
