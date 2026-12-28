"""Audited decisions and inverse journals for case-specific MGR settlements."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class MerryGoRoundReversalCase(Base):
    __tablename__ = "uvse_finance_mgr_reversal_case"
    __table_args__ = (
        CheckConstraint("length(snapshot_digest) = 64", name="snapshot"),
        CheckConstraint("amount_minor >= 0", name="amount"),
        CheckConstraint(
            "(state = 'pending' AND posted_at IS NULL AND posted_audit_id IS NULL) OR "
            "(state = 'posted' AND posted_at IS NOT NULL AND posted_audit_id IS NOT NULL "
            "AND blocker IS NULL)",
            name="posting",
        ),
        Index("ix_mgr_reversal_case_cycle", "cycle_id"),
        Index(
            "uq_mgr_reversal_case_posted",
            "cycle_id",
            unique=True,
            postgresql_where=text("state = 'posted'"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    cycle_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_cycle.id", ondelete="RESTRICT")
    )
    group_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    branch_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    snapshot_digest: Mapped[str] = mapped_column(String(64))
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    reason_code: Mapped[str] = mapped_column(String(48))
    state: Mapped[str] = mapped_column(String(12), default="pending", server_default="pending")
    blocker: Mapped[str | None] = mapped_column(String(48))
    opened_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    posted_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    posted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class MerryGoRoundReversalApproval(Base):
    __tablename__ = "uvse_finance_mgr_reversal_approval"
    __table_args__ = (
        CheckConstraint("side IN ('group','branch')", name="side"),
        UniqueConstraint("case_id", "side", name="uq_mgr_reversal_approval_side"),
        UniqueConstraint("case_id", "identity_id", name="uq_mgr_reversal_approval_identity"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_reversal_case.id", ondelete="RESTRICT")
    )
    side: Mapped[str] = mapped_column(String(8))
    identity_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class MerryGoRoundAllocationReversal(Base):
    __tablename__ = "uvse_finance_mgr_allocation_reversal"
    __table_args__ = (Index("ix_mgr_allocation_reversal_case", "case_id"),)

    allocation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_merry_go_round_obligation_allocation.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_reversal_case.id", ondelete="RESTRICT")
    )
    journal_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"), unique=True
    )
