"""Persisted manual lost-factor requests and encrypted photo-ID evidence."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FactorRecoveryCase(Base):
    __tablename__ = "uvse_factor_recovery_case"
    __table_args__ = (
        CheckConstraint("audience IN ('client','admin')", name="audience"),
        CheckConstraint(
            "state IN ('requested','under_review','approved','rejected','expired','completed')",
            name="state",
        ),
        CheckConstraint("attempts BETWEEN 0 AND 5", name="attempts"),
        CheckConstraint("expires_at > created_at", name="expiry"),
        CheckConstraint(
            "version > 0 AND factor_revision > 0 AND security_version > 0", name="versions"
        ),
        CheckConstraint("request_token_digest ~ '^[0-9a-f]{64}$'", name="request_digest"),
        CheckConstraint(
            "upload_token_digest IS NULL OR upload_token_digest ~ '^[0-9a-f]{64}$'",
            name="upload_digest",
        ),
        CheckConstraint("email_code_digest ~ '^[0-9a-f]{64}$'", name="email_digest"),
        CheckConstraint(
            "reset_token_digest IS NULL OR reset_token_digest ~ '^[0-9a-f]{64}$'",
            name="reset_digest",
        ),
        CheckConstraint(
            "(audience = 'client' AND membership_id IS NOT NULL AND assignment_id IS NULL) OR "
            "(audience = 'admin' AND assignment_id IS NOT NULL AND membership_id IS NULL)",
            name="context",
        ),
        CheckConstraint(
            "(state = 'requested' AND submitted_at IS NULL) OR "
            "(state IN ('under_review','approved','rejected','completed') AND submitted_at IS NOT NULL) OR "
            "state = 'expired'",
            name="submission",
        ),
        ForeignKeyConstraint(
            ["factor_id", "user_id"],
            ["uvse_mfa_factor.id", "uvse_mfa_factor.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["membership_id", "user_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["assignment_id", "user_id"],
            ["uvse_admin_assignment.id", "uvse_admin_assignment.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(["organization_id"], ["uvse_organization.id"], ondelete="RESTRICT"),
        UniqueConstraint("id", "user_id", name="uq_uvse_factor_recovery_case_id_user_id"),
        UniqueConstraint("request_token_digest"),
        UniqueConstraint("upload_token_digest"),
        Index(
            "uq_factor_recovery_open_subject",
            "user_id",
            unique=True,
            postgresql_where=text("state IN ('requested','under_review','approved')"),
        ),
        Index("ix_factor_recovery_review_queue", "organization_id", "state", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    audience: Mapped[str] = mapped_column(String(16))
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    membership_id: Mapped[UUID | None]
    assignment_id: Mapped[UUID | None]
    factor_id: Mapped[UUID]
    factor_revision: Mapped[int]
    security_version: Mapped[int]
    state: Mapped[str] = mapped_column(String(24), default="requested", server_default="requested")
    request_token_digest: Mapped[str] = mapped_column(String(64))
    upload_token_digest: Mapped[str | None] = mapped_column(String(64))
    email_code_digest: Mapped[str] = mapped_column(String(64))
    reset_token_digest: Mapped[str | None] = mapped_column(String(64))
    reset_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    attempts: Mapped[int] = mapped_column(default=0, server_default="0")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(default=1, server_default="1")


class FactorRecoveryEvidence(Base):
    __tablename__ = "uvse_factor_recovery_evidence"
    __table_args__ = (
        CheckConstraint("byte_length BETWEEN 1 AND 4194304", name="byte_length"),
        CheckConstraint("media_type IN ('image/jpeg','image/png')", name="media_type"),
        CheckConstraint(
            "width > 0 AND height > 0 AND width::bigint * height <= 16000000", name="dimensions"
        ),
        CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="sha256"),
        CheckConstraint("octet_length(ciphertext) = byte_length + 28", name="ciphertext_length"),
        ForeignKeyConstraint(
            ["case_id", "user_id"],
            ["uvse_factor_recovery_case.id", "uvse_factor_recovery_case.user_id"],
            ondelete="RESTRICT",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_factor_recovery_case.id", ondelete="RESTRICT"), unique=True
    )
    user_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    byte_length: Mapped[int]
    media_type: Mapped[str] = mapped_column(String(32))
    width: Mapped[int]
    height: Mapped[int]
    sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FactorRecoveryReview(Base):
    """One immutable, independent human decision for a submitted case."""

    __tablename__ = "uvse_factor_recovery_review"
    __table_args__ = (
        CheckConstraint("decision IN ('approved','rejected')", name="decision"),
        CheckConstraint("reason_code ~ '^[a-z][a-z0-9_.:-]{0,63}$'", name="reason_code"),
        CheckConstraint("reviewer_id <> subject_id", name="independent_reviewer"),
        CheckConstraint("version > 0", name="version"),
        ForeignKeyConstraint(
            ["case_id", "subject_id"],
            ["uvse_factor_recovery_case.id", "uvse_factor_recovery_case.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(["reviewer_id"], ["uvse_identity.id"], ondelete="RESTRICT"),
        UniqueConstraint("case_id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID]
    subject_id: Mapped[UUID]
    reviewer_id: Mapped[UUID]
    decision: Mapped[str] = mapped_column(String(16))
    reason_code: Mapped[str] = mapped_column(String(64))
    version: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FactorRecoveryEnrollment(Base):
    """Restricted TOTP replacement; this capability cannot create a session."""

    __tablename__ = "uvse_factor_recovery_enrollment"
    __table_args__ = (
        CheckConstraint("state IN ('pending','verified','acknowledged','expired')", name="state"),
        CheckConstraint("attempts BETWEEN 0 AND 5", name="attempts"),
        CheckConstraint(
            "version > 0 AND factor_revision > 0 AND security_version > 0", name="versions"
        ),
        CheckConstraint("enrollment_token_digest ~ '^[0-9a-f]{64}$'", name="token_digest"),
        CheckConstraint("length(sealed_secret) > 0", name="sealed_secret"),
        ForeignKeyConstraint(
            ["case_id", "user_id"],
            ["uvse_factor_recovery_case.id", "uvse_factor_recovery_case.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["factor_id", "user_id"],
            ["uvse_mfa_factor.id", "uvse_mfa_factor.user_id"],
            ondelete="RESTRICT",
        ),
        UniqueConstraint("case_id"),
        UniqueConstraint("enrollment_id"),
        UniqueConstraint("enrollment_token_digest"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID]
    user_id: Mapped[UUID]
    factor_id: Mapped[UUID]
    enrollment_id: Mapped[UUID] = mapped_column(default=uuid4)
    enrollment_token_digest: Mapped[str] = mapped_column(String(64))
    sealed_secret: Mapped[str] = mapped_column(Text)
    state: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    attempts: Mapped[int] = mapped_column(default=0, server_default="0")
    version: Mapped[int] = mapped_column(default=1, server_default="1")
    factor_revision: Mapped[int]
    security_version: Mapped[int]
    recovery_bundle_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_mfa_recovery_bundle.id", ondelete="RESTRICT")
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
