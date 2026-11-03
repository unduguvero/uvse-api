"""A safe receipt permits registration retry without persisting a bearer or password."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class RegistrationReceipt(Base):
    __tablename__ = "uvse_registration_receipt"
    __table_args__ = (
        UniqueConstraint("invitation_id", "user_id", name="uq_registration_invitation_user"),
        UniqueConstraint("key_digest", name="uq_registration_key_digest"),
        CheckConstraint("key_digest ~ '^[0-9a-f]{64}$'", name="key_digest"),
        CheckConstraint("request_fingerprint ~ '^[0-9a-f]{64}$'", name="request_fingerprint"),
    )

    invitation_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_invitation.id"), primary_key=True)
    key_digest: Mapped[str] = mapped_column(String(64))
    request_fingerprint: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id"), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
