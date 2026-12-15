"""Private claim evidence bound to historically proved membership custody."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

SUCCESSION_RESOURCE = "finance_succession_claim"

type SuccessionLane = Literal["branch", "foundation"]
type SuccessionOutcome = Literal[
    "verified",
    "unable_to_verify",
    "evidence_reviewed",
    "insufficient_evidence",
    "needs_legal_review",
]


class FinanceSuccessionClaim(Base):
    __tablename__ = "uvse_finance_succession_claim"
    __table_args__ = (
        UniqueConstraint("membership_id", "evidence_id", name="uq_succession_membership_evidence"),
        CheckConstraint("num_nonnulls(posting_id, confirmed_purchase_id) = 1", name="source_proof"),
        CheckConstraint("evidence_sha256 ~ '^[0-9a-f]{64}$'", name="evidence_digest"),
        CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="terms_digest"),
        Index("ix_succession_claim_custody", "branch_id", "foundation_id", "id"),
        Index("ix_succession_claim_purchase", "confirmed_purchase_id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    posting_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_member_transfer_posting.allocation_id", ondelete="RESTRICT")
    )
    confirmed_purchase_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_finance_share_capital_issuance_confirmation.purchase_id", ondelete="RESTRICT"
        )
    )
    membership_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_membership.id", ondelete="RESTRICT")
    )
    subject_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    branch_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    foundation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    evidence_id: Mapped[UUID]
    evidence_sha256: Mapped[str] = mapped_column(String(64))
    terms_sha256: Mapped[str] = mapped_column(String(64))
    opened_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    session_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_session.id", ondelete="RESTRICT"))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FinanceSuccessionDecision(Base):
    __tablename__ = "uvse_finance_succession_decision"
    __table_args__ = (
        CheckConstraint(
            "(lane = 'branch' AND outcome IN ('verified','unable_to_verify')) "
            "OR (lane = 'foundation' AND outcome IN "
            "('evidence_reviewed','insufficient_evidence','needs_legal_review'))",
            name="lane_outcome",
        ),
        CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="terms_digest"),
    )

    claim_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_succession_claim.id", ondelete="RESTRICT"), primary_key=True
    )
    lane: Mapped[SuccessionLane] = mapped_column(String(12), primary_key=True)
    outcome: Mapped[SuccessionOutcome] = mapped_column(String(24))
    terms_sha256: Mapped[str] = mapped_column(String(64))
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    session_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_session.id", ondelete="RESTRICT"))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
