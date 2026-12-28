"""Ring-fenced program savings custody and one immutable decision per installment."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

GROW_SAVINGS_FUNDING_SOURCE = "finance.grow.program_savings_funded"


class FinanceGrowSavingsCustody(Base):
    __tablename__ = "uvse_finance_grow_savings_custody"

    program_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_grow_program.id", ondelete="RESTRICT"), primary_key=True
    )
    ledger_account_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT"), unique=True
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class FinanceGrowSavingsFunding(Base):
    __tablename__ = "uvse_finance_grow_savings_funding"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint(
            "outcome IN ('posted','insufficient_funds','debit_limit','authorization_ended',"
            "'window_closed','custody_unavailable','source_unavailable','savings_limit','eligibility_changed')",
            name="outcome",
        ),
        CheckConstraint("(outcome = 'posted') = (journal_batch_id IS NOT NULL)", name="journal"),
    )

    obligation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_grow_contribution_obligation.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    program_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_grow_program.id", ondelete="RESTRICT")
    )
    wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    outcome: Mapped[str] = mapped_column(String(24))
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    debit_limit_policy_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_debit_limit_policy.id", ondelete="RESTRICT")
    )
    journal_batch_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"), unique=True
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
