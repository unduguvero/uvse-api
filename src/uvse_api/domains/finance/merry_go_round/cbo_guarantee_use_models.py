"""Retained CBO guarantee expenditure and exact repayment principal schedule."""

from datetime import date, datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

CBO_GUARANTEE_USE_ACTION = "finance.contribution.mgr.cbo_guarantee_used"
CBO_GUARANTEE_USE_RESOURCE = "mgr_cbo_guarantee_use"


class MerryGoRoundCboGuaranteeUse(Base):
    """A transaction-local approval is retained only with its exact posting."""

    __tablename__ = "uvse_finance_mgr_cbo_guarantee_use"
    __table_args__ = (
        CheckConstraint("principal_minor > 0", name="principal"),
        CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
        CheckConstraint(
            "source_posted_before_minor >= principal_minor AND source_held_minor >= 0 "
            "AND source_posted_before_minor - source_held_minor >= principal_minor",
            name="pre_posting_funds",
        ),
        CheckConstraint("source_ledger_id <> escrow_ledger_id", name="custody"),
        CheckConstraint(
            "(state = 'pending' AND posted_at IS NULL AND payment_command_id IS NULL "
            "AND allocation_id IS NULL AND journal_batch_id IS NULL) OR "
            "(state = 'posted' AND posted_at IS NOT NULL AND posted_at = admitted_at "
            "AND payment_command_id IS NOT NULL AND allocation_id IS NOT NULL AND journal_batch_id IS NOT NULL)",
            name="posting_state",
        ),
        Index("ix_mgr_cbo_guarantee_wallet_usage", "source_wallet_id", "state", "posted_at"),
    )

    commitment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_cbo_guarantee_commitment.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    obligation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_recovery_attempt.obligation_id", ondelete="RESTRICT"),
        unique=True,
    )
    admin_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    session_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_session.id", ondelete="RESTRICT"))
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    source_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    escrow_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_escrow.id", ondelete="RESTRICT")
    )
    escrow_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    assent_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    debit_limit_policy_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_debit_limit_policy.id", ondelete="RESTRICT")
    )
    terms_sha256: Mapped[str] = mapped_column(String(64))
    principal_minor: Mapped[int] = mapped_column(BigInteger)
    source_posted_before_minor: Mapped[int] = mapped_column(BigInteger)
    source_held_minor: Mapped[int] = mapped_column(BigInteger)
    admitted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    state: Mapped[str] = mapped_column(String(12))
    payment_command_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_contribution_payment_command.id", ondelete="RESTRICT"), unique=True
    )
    allocation_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_contribution_payment_allocation.id", ondelete="RESTRICT"),
        unique=True,
    )
    journal_batch_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"), unique=True
    )
    posted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class MerryGoRoundCboGuaranteeInstallment(Base):
    """The original written principal due. Repayment requires a separate operation."""

    __tablename__ = "uvse_finance_mgr_cbo_guarantee_installment"
    __table_args__ = (
        CheckConstraint("ordinal BETWEEN 1 AND 120", name="ordinal"),
        CheckConstraint("amount_minor > 0", name="amount"),
        UniqueConstraint("commitment_id", "due_date", name="uq_mgr_cbo_guarantee_installment_due"),
    )

    commitment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_cbo_guarantee_use.commitment_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    ordinal: Mapped[int] = mapped_column(primary_key=True)
    due_date: Mapped[date] = mapped_column(Date())
    amount_minor: Mapped[int] = mapped_column(BigInteger)
