"""Reserved welfare use cases and immutable scoped approval decisions."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class WelfareResidualTerms(Base):
    """Optional disclosed use of the residual. Existing funds remain hold-only without it."""

    __tablename__ = "uvse_finance_welfare_residual_terms"
    __table_args__ = (
        CheckConstraint("disposition = 'pay_verified_beneficiary'", name="disposition"),
        CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
    )

    proposal_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_welfare_fund_proposal.id", ondelete="RESTRICT"), primary_key=True
    )
    disposition: Mapped[str] = mapped_column(String(32))
    terms_sha256: Mapped[str] = mapped_column(String(64))


class WelfareUseCase(Base):
    __tablename__ = "uvse_finance_welfare_use_case"
    __table_args__ = (
        CheckConstraint("kind IN ('payout','residual_beneficiary')", name="kind"),
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("evidence_sha256 ~ '^[a-f0-9]{64}$'", name="evidence_digest"),
        CheckConstraint("case_sha256 ~ '^[a-f0-9]{64}$'", name="case_digest"),
        Index("ix_welfare_use_case_fund", "fund_id", "requested_at"),
        Index("ix_welfare_use_case_evidence", "evidence_id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    fund_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_welfare_fund.proposal_id", ondelete="RESTRICT")
    )
    requester_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    requester_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    kind: Mapped[str] = mapped_column(String(32))
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    evidence_id: Mapped[UUID]
    evidence_sha256: Mapped[str] = mapped_column(String(64))
    case_sha256: Mapped[str] = mapped_column(String(64))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class WelfareUseDecision(Base):
    __tablename__ = "uvse_finance_welfare_use_decision"
    __table_args__ = (
        CheckConstraint("side IN ('cbo','branch')", name="side"),
        CheckConstraint("decision IN ('approved','declined')", name="decision"),
        CheckConstraint("case_sha256 ~ '^[a-f0-9]{64}$'", name="case_digest"),
        UniqueConstraint("case_id", "side", name="uq_welfare_use_decision_side"),
        UniqueConstraint("case_id", "reviewer_id", name="uq_welfare_use_decision_reviewer"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_welfare_use_case.id", ondelete="RESTRICT")
    )
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    reviewer_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    side: Mapped[str] = mapped_column(String(12))
    decision: Mapped[str] = mapped_column(String(12))
    case_sha256: Mapped[str] = mapped_column(String(64))
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    evidence_read_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_welfare_use_evidence_read.id", ondelete="RESTRICT")
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
