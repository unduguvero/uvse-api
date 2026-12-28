"""Immutable ledger receipts for approved collective-goal installments."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Index, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.infrastructure.database.base import Base

COLLECTIVE_INSTALLMENT_JOURNAL = "finance.collective_installment.posted"


class CollectiveGoalInstallmentSettlement(Base):
    __tablename__ = "uvse_finance_collective_installment_settlement"
    __table_args__ = (
        CheckConstraint(f"amount_minor BETWEEN 1 AND {MAX_MINOR_UNITS}", name="amount_minor"),
        UniqueConstraint("audit_record_id", name="uq_collective_installment_settlement_audit"),
        UniqueConstraint("journal_batch_id", name="uq_collective_installment_settlement_journal"),
        Index("ix_collective_installment_settlement_cycle", "cycle_id"),
    )

    installment_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "uvse_finance_collective_installment_decision.installment_id", ondelete="RESTRICT"
        ),
        primary_key=True,
    )
    cycle_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_cycle.id", ondelete="RESTRICT")
    )
    escrow_account_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_escrow.id", ondelete="RESTRICT")
    )
    beneficiary_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    beneficiary_ledger_account_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    journal_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT")
    )
    posted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
