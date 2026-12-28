"""Immutable custody and delivery of welfare use case evidence."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class WelfareUseEvidence(Base):
    __tablename__ = "uvse_finance_welfare_use_evidence"
    __table_args__ = (
        CheckConstraint("kind IN ('payout','residual_beneficiary')", name="kind"),
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("sha256 ~ '^[a-f0-9]{64}$'", name="digest"),
        CheckConstraint("media_type IN ('image/jpeg','image/png')", name="media_type"),
        CheckConstraint("byte_size BETWEEN 1 AND 4194304", name="byte_size"),
        CheckConstraint("octet_length(ciphertext) = byte_size + 28", name="encrypted_size"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    fund_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_welfare_fund.proposal_id", ondelete="RESTRICT")
    )
    beneficiary_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    uploader_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    uploader_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    kind: Mapped[str] = mapped_column(String(32))
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    sha256: Mapped[str] = mapped_column(String(64))
    media_type: Mapped[str] = mapped_column(String(16))
    byte_size: Mapped[int] = mapped_column(Integer)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class WelfareUseEvidenceRead(Base):
    __tablename__ = "uvse_finance_welfare_use_evidence_read"
    __table_args__ = (
        CheckConstraint("side IN ('cbo','branch')", name="side"),
        UniqueConstraint("case_id", "session_id", name="uq_welfare_evidence_read_session"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_welfare_use_case.id", ondelete="RESTRICT")
    )
    evidence_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_welfare_use_evidence.id", ondelete="RESTRICT")
    )
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    # Retain the issuing session reference independently of session pruning.
    session_id: Mapped[UUID]
    side: Mapped[str] = mapped_column(String(12))
    read_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
