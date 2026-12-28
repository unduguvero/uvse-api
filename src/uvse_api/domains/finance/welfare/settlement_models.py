"""Append-only receipts for exactly one governed payment per welfare case."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

WELFARE_SETTLEMENT_SOURCE = "finance.welfare.use.settled"


class WelfareSettlement(Base):
    __tablename__ = "uvse_finance_welfare_settlement"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        UniqueConstraint("journal_batch_id", name="uq_welfare_settlement_journal"),
        UniqueConstraint("audit_id", name="uq_welfare_settlement_audit"),
    )

    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_welfare_use_case.id", ondelete="RESTRICT"), primary_key=True
    )
    fund_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_welfare_fund.proposal_id", ondelete="RESTRICT"), index=True
    )
    cbo_decision_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_welfare_use_decision.id", ondelete="RESTRICT")
    )
    branch_decision_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_welfare_use_decision.id", ondelete="RESTRICT")
    )
    wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    wallet_ledger_account_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    posted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    journal_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT")
    )
    audit_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"))
