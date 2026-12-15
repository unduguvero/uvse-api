"""Immutable terms, office decisions and ledger receipts for cancelled collective goals."""

from datetime import datetime
from hashlib import sha256
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

COLLECTIVE_RESIDUAL_JOURNAL = "finance.collective_residual.posted"


def residual_journal_source(closeout_id: UUID, wallet_id: UUID) -> UUID:
    """Use the same fixed-width digest as the journal proof trigger."""
    return UUID(bytes=sha256(closeout_id.bytes + wallet_id.bytes).digest()[:16])


class CollectiveGoalResidualCase(Base):
    __tablename__ = "uvse_finance_collective_residual_case"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("cycle_version > 0", name="version"),
        CheckConstraint("terms_digest ~ '^[0-9a-f]{64}$'", name="digest"),
        CheckConstraint("jsonb_typeof(shares) = 'array'", name="shares"),
    )

    closeout_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_closeout_request.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    cycle_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_cycle.id", ondelete="RESTRICT"), unique=True
    )
    cycle_version: Mapped[int]
    proposer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    proposer_membership_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_membership.id", ondelete="RESTRICT")
    )
    session_id: Mapped[UUID]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    terms_digest: Mapped[str] = mapped_column(String(64))
    shares: Mapped[list[dict[str, str]]] = mapped_column(JSONB)
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class CollectiveGoalResidualVote(Base):
    __tablename__ = "uvse_finance_collective_residual_vote"
    __table_args__ = (
        CheckConstraint("office IN ('chairperson','secretary','treasurer')", name="office"),
        CheckConstraint("sequence > 0", name="sequence"),
        UniqueConstraint("closeout_id", "office", "sequence", name="uq_collective_residual_vote"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    closeout_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_collective_residual_case.closeout_id", ondelete="RESTRICT")
    )
    office: Mapped[str] = mapped_column(String(16))
    sequence: Mapped[int]
    voter_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    voter_membership_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_membership.id", ondelete="RESTRICT")
    )
    voter_person_key: Mapped[UUID]
    session_id: Mapped[UUID]
    appointment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class CollectiveGoalResidualSettlement(Base):
    __tablename__ = "uvse_finance_collective_residual_settlement"
    __table_args__ = (
        CheckConstraint("jsonb_typeof(journal_batch_ids) = 'array'", name="batches"),
        CheckConstraint("jsonb_array_length(journal_batch_ids) > 0", name="batch_count"),
    )

    closeout_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_collective_residual_case.closeout_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    session_id: Mapped[UUID]
    journal_batch_ids: Mapped[list[str]] = mapped_column(JSONB)
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    posted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
