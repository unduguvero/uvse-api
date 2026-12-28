"""Immutable private welfare proposal uploads and their one-way association."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    LargeBinary,
    String,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class WelfareProposalEvidence(Base):
    __tablename__ = "uvse_finance_welfare_proposal_evidence"
    __table_args__ = (
        ForeignKeyConstraint(
            ["beneficiary_membership_id", "beneficiary_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_welfare_proposal_evidence_beneficiary",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "purpose IN ('medical','bereavement','disaster','education','other')",
            name="purpose",
        ),
        CheckConstraint("target_minor > 0 AND closes_at > uploaded_at", name="terms"),
        CheckConstraint("sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
        CheckConstraint("media_type IN ('image/jpeg','image/png')", name="media_type"),
        CheckConstraint("byte_size BETWEEN 1 AND 4194304", name="byte_size"),
        CheckConstraint("octet_length(ciphertext) = byte_size + 28", name="encrypted_size"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    proposal_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_welfare_fund_proposal.id", ondelete="RESTRICT"), unique=True
    )
    group_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    cbo_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    branch_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    beneficiary_id: Mapped[UUID]
    beneficiary_membership_id: Mapped[UUID]
    uploader_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    uploader_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    purpose: Mapped[str] = mapped_column(String(24))
    target_minor: Mapped[int] = mapped_column(BigInteger)
    closes_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    allow_partial_before_target: Mapped[bool] = mapped_column(Boolean)
    allow_residual_beneficiary_payout: Mapped[bool] = mapped_column(Boolean)
    sha256: Mapped[str] = mapped_column(String(64))
    media_type: Mapped[str] = mapped_column(String(16))
    byte_size: Mapped[int] = mapped_column(Integer)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
