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
_KRA_PIN_STATES = "'not_provided', 'pending_verification', 'verified', 'needs_changes'"


class KycCase(Base):
    __tablename__ = "uvse_kyc_case"
    __table_args__ = (
        CheckConstraint(f"state IN ({_STATES})", name="state"),
        CheckConstraint("revision > 0", name="revision"),
        CheckConstraint(
            "document_set_type IS NULL OR document_set_type IN ('national_id', 'passport')",
            name="document_set_type",
        ),
        CheckConstraint(
            "NOT combined_sides_confirmed OR document_set_type = 'national_id'",
            name="combined_sides_confirmation",
        ),
        CheckConstraint(f"kra_pin_status IN ({_KRA_PIN_STATES})", name="kra_pin_status"),
        CheckConstraint(
            "national_id_ciphertext IS NULL OR octet_length(national_id_ciphertext) BETWEEN 29 AND 128",
            name="national_id_ciphertext",
        ),
        CheckConstraint(
            "passport_ciphertext IS NULL OR octet_length(passport_ciphertext) BETWEEN 29 AND 128",
            name="passport_ciphertext",
        ),
        CheckConstraint(
            "kra_pin_ciphertext IS NULL OR octet_length(kra_pin_ciphertext) BETWEEN 29 AND 128",
            name="kra_pin_ciphertext",
        ),
    )

    user_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT"), primary_key=True
    )
    organization_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    state: Mapped[str] = mapped_column(String(32))
    revision: Mapped[int]
    document_set_type: Mapped[str | None] = mapped_column(String(16))
    combined_sides_confirmed: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    national_id_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
    passport_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
    kra_pin_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary)
    kra_pin_status: Mapped[str] = mapped_column(String(24), server_default=text("'not_provided'"))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class KycAsset(Base):
    __tablename__ = "uvse_kyc_asset"
    __table_args__ = (
        CheckConstraint(
            "document_type IN ('national_id_front', 'national_id_back', 'national_id_combined', 'passport', 'kra_pin_certificate')",
            name="document_type",
        ),
        CheckConstraint(
            "media_type IN ('image/jpeg', 'image/png', 'application/pdf')", name="media_type"
        ),
        CheckConstraint("byte_length BETWEEN 1 AND 10485760", name="byte_length"),
        CheckConstraint(
            "(media_type IN ('image/jpeg', 'image/png') AND width > 0 AND height > 0 AND width::bigint * height <= 16000000 AND page_count IS NULL) OR "
            "(media_type = 'application/pdf' AND width IS NULL AND height IS NULL AND page_count IS NOT NULL AND page_count BETWEEN 1 AND 10)",
            name="dimensions",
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
    width: Mapped[int | None]
    height: Mapped[int | None]
    page_count: Mapped[int | None]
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


class KycTaxPinReview(Base):
    __tablename__ = "uvse_kyc_tax_pin_review"
    __table_args__ = (
        CheckConstraint("new_state IN ('verified', 'needs_changes')", name="new_state"),
        CheckConstraint("reason_code ~ '^[a-z][a-z0-9_.:-]{0,63}$'", name="reason_code"),
        CheckConstraint("revision > 0", name="revision"),
        CheckConstraint("user_id <> reviewer_id", name="independent_reviewer"),
        CheckConstraint("verification_source = 'kra_pin_checker'", name="verification_source"),
        UniqueConstraint("user_id", "revision"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_kyc_case.user_id", ondelete="RESTRICT"))
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    new_state: Mapped[str] = mapped_column(String(24))
    reason_code: Mapped[str] = mapped_column(String(64))
    verification_source: Mapped[str] = mapped_column(
        String(32), server_default=text("'kra_pin_checker'")
    )
    revision: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
