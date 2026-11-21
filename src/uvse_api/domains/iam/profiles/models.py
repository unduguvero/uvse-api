"""Independent editable contact/profile values; no email or credential fields."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class Profile(Base):
    __tablename__ = "uvse_profile"
    __table_args__ = (
        CheckConstraint(
            "first_name = btrim(first_name) AND length(first_name) BETWEEN 1 AND 80",
            name="first_name",
        ),
        CheckConstraint(
            "last_name = btrim(last_name) AND length(last_name) BETWEEN 1 AND 80", name="last_name"
        ),
        CheckConstraint(
            "middle_name IS NULL OR (middle_name = btrim(middle_name) AND length(middle_name) BETWEEN 1 AND 80)",
            name="middle_name",
        ),
        CheckConstraint("phone ~ '^\\+[1-9][0-9]{7,14}$'", name="phone"),
        CheckConstraint("revision > 0", name="revision"),
    )
    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT"), primary_key=True
    )
    first_name: Mapped[str] = mapped_column(String(80))
    middle_name: Mapped[str | None] = mapped_column(String(80))
    last_name: Mapped[str] = mapped_column(String(80))
    phone: Mapped[str] = mapped_column(String(16))
    revision: Mapped[int]
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ProfileAvatar(Base):
    """Current private avatar and deletion tombstone; independent of KYC retention."""

    __tablename__ = "uvse_profile_avatar"
    __table_args__ = (
        UniqueConstraint("user_id", name="uq_profile_avatar_user"),
        UniqueConstraint("asset_id", name="uq_profile_avatar_asset"),
        CheckConstraint("version > 0", name="version"),
        CheckConstraint(
            "(deleted_at IS NULL AND asset_id IS NOT NULL AND ciphertext IS NOT NULL "
            "AND thumbnail_ciphertext IS NOT NULL AND byte_length BETWEEN 1 AND 4194304 "
            "AND thumbnail_byte_length BETWEEN 1 AND 4194304 "
            "AND media_type IN ('image/jpeg', 'image/png') AND width > 0 AND height > 0 "
            "AND width::bigint * height <= 16000000 AND sha256 ~ '^[0-9a-f]{64}$' "
            "AND octet_length(ciphertext) = byte_length + 28 "
            "AND octet_length(thumbnail_ciphertext) = thumbnail_byte_length + 28) OR "
            "(deleted_at IS NOT NULL AND asset_id IS NULL AND ciphertext IS NULL "
            "AND thumbnail_ciphertext IS NULL AND byte_length IS NULL "
            "AND thumbnail_byte_length IS NULL AND media_type IS NULL AND width IS NULL "
            "AND height IS NULL AND sha256 IS NULL)",
            name="retention",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    asset_id: Mapped[UUID | None]
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    version: Mapped[int] = mapped_column(Integer)
    ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
    thumbnail_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
    byte_length: Mapped[int | None] = mapped_column(Integer)
    thumbnail_byte_length: Mapped[int | None] = mapped_column(Integer)
    media_type: Mapped[str | None] = mapped_column(String(32))
    width: Mapped[int | None] = mapped_column(Integer)
    height: Mapped[int | None] = mapped_column(Integer)
    sha256: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
