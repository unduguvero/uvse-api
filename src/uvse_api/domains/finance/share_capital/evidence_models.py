"""Private immutable source documents for sandbox issuer capital decisions."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    LargeBinary,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

type CapitalEvidencePurpose = Literal[
    "redemption_funding", "dividend_accounts", "dividend_resolution", "dividend_withholding"
]
type CapitalEvidenceMedia = Literal["application/pdf", "image/jpeg", "image/png"]


class CapitalCaseEvidence(Base):
    __tablename__ = "uvse_finance_capital_case_evidence"
    __table_args__ = (
        CheckConstraint(
            "purpose IN ('redemption_funding','dividend_accounts','dividend_resolution','dividend_withholding')",
            name="purpose",
        ),
        CheckConstraint("sha256 ~ '^[a-f0-9]{64}$'", name="sha256"),
        CheckConstraint(
            "media_type IN ('application/pdf','image/jpeg','image/png')", name="media_type"
        ),
        CheckConstraint("byte_size BETWEEN 1 AND 4194304", name="size"),
        CheckConstraint(
            "(media_type = 'application/pdf' AND page_count IS NOT NULL AND page_count BETWEEN 1 AND 10) OR "
            "(media_type <> 'application/pdf' AND page_count IS NULL)",
            name="pages",
        ),
        CheckConstraint("octet_length(ciphertext) = byte_size + 28", name="ciphertext"),
        UniqueConstraint(
            "case_id",
            "issuer_terms_id",
            "purpose",
            "uploader_id",
            "assignment_id",
            "sha256",
            name="uq_capital_case_evidence_owner_digest",
        ),
        Index(
            "ix_capital_case_evidence_catalog",
            "case_id",
            "issuer_terms_id",
            "purpose",
            "uploaded_at",
            "id",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    case_id: Mapped[UUID]
    purpose: Mapped[CapitalEvidencePurpose] = mapped_column(String(24))
    issuer_terms_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_share_capital_issuer_terms.id", ondelete="RESTRICT")
    )
    issuer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    custody_branch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    custody_foundation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    uploader_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    session_id: Mapped[UUID]
    sha256: Mapped[str] = mapped_column(String(64))
    media_type: Mapped[CapitalEvidenceMedia] = mapped_column(String(16))
    byte_size: Mapped[int]
    page_count: Mapped[int | None]
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, deferred=True)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class CapitalCaseEvidenceRead(Base):
    __tablename__ = "uvse_finance_capital_case_evidence_read"
    __table_args__ = (
        UniqueConstraint("evidence_id", "session_id", name="uq_capital_case_evidence_read_session"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    evidence_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_capital_case_evidence.id", ondelete="RESTRICT")
    )
    reader_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    session_id: Mapped[UUID]
    delivered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
