"""Versioned matching milestones and private expenditure evidence."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class GrowMatchingMilestone(Base):
    __tablename__ = "uvse_finance_grow_matching_milestone"
    __table_args__ = (
        ForeignKeyConstraint(
            ["version_id", "program_id"],
            [
                "uvse_finance_grow_program_version.id",
                "uvse_finance_grow_program_version.program_id",
            ],
            name="fk_grow_matching_milestone_version",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "program_id", "version_id", "code", name="uq_grow_matching_milestone_code"
        ),
        UniqueConstraint("id", "program_id", "version_id", name="uq_grow_matching_milestone_scope"),
        CheckConstraint("code ~ '^[a-z][a-z0-9_-]{1,39}$'", name="code"),
        CheckConstraint("opens_at < closes_at", name="window"),
        CheckConstraint("cap_bps BETWEEN 1 AND 10000", name="matching_cap"),
        CheckConstraint("maximum_award_minor > 0", name="award_cap"),
        CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    program_id: Mapped[UUID]
    version_id: Mapped[UUID]
    code: Mapped[str] = mapped_column(String(40))
    opens_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    closes_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    cap_bps: Mapped[int] = mapped_column(Integer)
    maximum_award_minor: Mapped[int] = mapped_column(BigInteger)
    terms_sha256: Mapped[str] = mapped_column(String(64))
    approved_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    approved_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class GrowMatchingClaim(Base):
    __tablename__ = "uvse_finance_grow_matching_claim"
    __table_args__ = (
        ForeignKeyConstraint(
            ["milestone_id", "program_id", "version_id"],
            [
                "uvse_finance_grow_matching_milestone.id",
                "uvse_finance_grow_matching_milestone.program_id",
                "uvse_finance_grow_matching_milestone.version_id",
            ],
            name="fk_grow_matching_claim_milestone",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["enrollment_id", "program_id", "version_id", "subject_id", "membership_id"],
            [
                "uvse_finance_grow_program_enrollment.id",
                "uvse_finance_grow_program_enrollment.program_id",
                "uvse_finance_grow_program_enrollment.version_id",
                "uvse_finance_grow_program_enrollment.identity_id",
                "uvse_finance_grow_program_enrollment.membership_id",
            ],
            name="fk_grow_matching_claim_enrollment",
            ondelete="RESTRICT",
        ),
        CheckConstraint("expense_minor > 0", name="expense"),
        CheckConstraint("evidence_sha256 ~ '^[a-f0-9]{64}$'", name="evidence_digest"),
        CheckConstraint("claim_sha256 ~ '^[a-f0-9]{64}$'", name="claim_digest"),
        UniqueConstraint("program_id", "evidence_sha256", name="uq_grow_matching_program_expense"),
        UniqueConstraint("program_id", "evidence_id", name="uq_grow_matching_program_evidence_id"),
        Index("ix_grow_matching_claim_cbo", "review_cbo_id", "submitted_at"),
        Index("ix_grow_matching_claim_owner", "subject_id", "submitted_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    milestone_id: Mapped[UUID]
    program_id: Mapped[UUID]
    version_id: Mapped[UUID]
    enrollment_id: Mapped[UUID]
    subject_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    review_cbo_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    expense_minor: Mapped[int] = mapped_column(BigInteger)
    evidence_id: Mapped[UUID]
    evidence_sha256: Mapped[str] = mapped_column(String(64))
    claim_sha256: Mapped[str] = mapped_column(String(64))
    submitted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class GrowMatchingVerification(Base):
    __tablename__ = "uvse_finance_grow_matching_verification"
    __table_args__ = (
        CheckConstraint("decision IN ('verified','declined')", name="decision"),
        CheckConstraint(
            "(decision = 'verified' AND eligible_minor > 0) OR "
            "(decision = 'declined' AND eligible_minor = 0)",
            name="eligible_expense",
        ),
        CheckConstraint("claim_sha256 ~ '^[a-f0-9]{64}$'", name="claim_digest"),
        CheckConstraint("evidence_sha256 ~ '^[a-f0-9]{64}$'", name="evidence_digest"),
    )

    claim_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_grow_matching_claim.id", ondelete="RESTRICT"), primary_key=True
    )
    verified_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    verified_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    decision: Mapped[str] = mapped_column(String(12))
    eligible_minor: Mapped[int] = mapped_column(BigInteger)
    claim_sha256: Mapped[str] = mapped_column(String(64))
    evidence_id: Mapped[UUID]
    evidence_sha256: Mapped[str] = mapped_column(String(64))
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    evidence_read_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class GrowMatchingClaimFile(Base):
    __tablename__ = "uvse_finance_grow_matching_claim_file"
    __table_args__ = (
        ForeignKeyConstraint(
            ["milestone_id", "program_id", "version_id"],
            [
                "uvse_finance_grow_matching_milestone.id",
                "uvse_finance_grow_matching_milestone.program_id",
                "uvse_finance_grow_matching_milestone.version_id",
            ],
            name="fk_matching_claim_file_milestone",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["enrollment_id", "program_id", "version_id", "subject_id", "membership_id"],
            [
                "uvse_finance_grow_program_enrollment.id",
                "uvse_finance_grow_program_enrollment.program_id",
                "uvse_finance_grow_program_enrollment.version_id",
                "uvse_finance_grow_program_enrollment.identity_id",
                "uvse_finance_grow_program_enrollment.membership_id",
            ],
            name="fk_matching_claim_file_enrollment",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "milestone_id", "enrollment_id", "sha256", name="uq_matching_claim_file_upload"
        ),
        CheckConstraint("sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
        CheckConstraint("media_type IN ('image/jpeg', 'image/png')", name="media_type"),
        CheckConstraint("byte_size BETWEEN 1 AND 4194304", name="byte_size"),
        CheckConstraint("octet_length(ciphertext) = byte_size + 28", name="encrypted_size"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    milestone_id: Mapped[UUID]
    program_id: Mapped[UUID]
    version_id: Mapped[UUID]
    enrollment_id: Mapped[UUID]
    subject_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    review_cbo_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    sha256: Mapped[str] = mapped_column(String(64))
    media_type: Mapped[str] = mapped_column(String(16))
    byte_size: Mapped[int] = mapped_column(Integer)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
