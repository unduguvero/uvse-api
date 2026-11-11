"""Private document ciphertext and append-only reviewer evidence."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    LargeBinary,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

_STATES = "'not_submitted', 'skipped', 'submitted', 'pending_verification', 'verified', 'needs_changes', 'rejected'"


class KycCase(Base):
    __tablename__ = "uvse_kyc_case"
    __table_args__ = (
        CheckConstraint(f"state IN ({_STATES})", name="state"),
        CheckConstraint("revision > 0", name="revision"),
    )

    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT"), primary_key=True
    )
    organization_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    state: Mapped[str] = mapped_column(String(32))
    revision: Mapped[int]
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class KycAsset(Base):
    __tablename__ = "uvse_kyc_asset"
    __table_args__ = (
        CheckConstraint(
            "document_type IN ('national_id_front', 'national_id_back', 'passport')",
            name="document_type",
        ),
        CheckConstraint("media_type IN ('image/jpeg', 'image/png')", name="media_type"),
        CheckConstraint("byte_length BETWEEN 1 AND 4194304", name="byte_length"),
        CheckConstraint(
            "width > 0 AND height > 0 AND width::bigint * height <= 16000000", name="dimensions"
        ),
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="sha256"),
        CheckConstraint(
            "(active AND ciphertext IS NOT NULL AND octet_length(ciphertext) = byte_length + 28 AND replaced_at IS NULL) OR "
            "(NOT active AND ciphertext IS NULL AND replaced_at IS NOT NULL)",
            name="retention",
        ),
        Index(
            "uq_uvse_kyc_asset_active_type",
            "user_id",
            "document_type",
            unique=True,
            postgresql_where=text("active"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_kyc_case.user_id", ondelete="RESTRICT"))
    document_type: Mapped[str] = mapped_column(String(32))
    ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
    byte_length: Mapped[int]
    media_type: Mapped[str] = mapped_column(String(32))
    width: Mapped[int]
    height: Mapped[int]
    sha256: Mapped[str] = mapped_column(String(64))
    active: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    replaced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class KycReview(Base):
    __tablename__ = "uvse_kyc_review"
    __table_args__ = (
        CheckConstraint(f"previous_state IN ({_STATES})", name="previous_state"),
        CheckConstraint("new_state IN ('verified', 'needs_changes', 'rejected')", name="new_state"),
        CheckConstraint("revision > 0", name="revision"),
        CheckConstraint("user_id <> reviewer_id", name="independent_reviewer"),
        CheckConstraint("reason_code ~ '^[a-z][a-z0-9_.:-]{0,63}$'", name="reason_code"),
        UniqueConstraint("user_id", "revision"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_kyc_case.user_id", ondelete="RESTRICT"))
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    previous_state: Mapped[str] = mapped_column(String(32))
    new_state: Mapped[str] = mapped_column(String(32))
    reason_code: Mapped[str] = mapped_column(String(64))
    revision: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
