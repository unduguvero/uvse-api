"""Record one exact savings application after the cycle's wallet recovery attempt."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

SAVINGS_RECOVERY_BASIS = "overdue_savings_recovery"
SAVINGS_RECOVERY_PAYMENT_SOURCE = "finance.contribution.mgr.savings_recovery_payment"
SAVINGS_RECOVERY_REFUND_SOURCE = "finance.contribution.mgr.savings_recovery_refund"


class MerryGoRoundSavingsRecoveryApplication(Base):
    __tablename__ = "uvse_finance_mgr_savings_recovery_application"
    __table_args__ = (
        CheckConstraint("applied_minor > 0", name="amount"),
        CheckConstraint("outstanding_before_minor >= applied_minor", name="outstanding"),
    )

    obligation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_recovery_attempt.obligation_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    mandate_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_savings_recovery_mandate.id", ondelete="RESTRICT"), unique=True
    )
    savings_account_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_savings_account.id", ondelete="RESTRICT")
    )
    payment_command_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_payment_command.id", ondelete="RESTRICT"), unique=True
    )
    allocation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_payment_allocation.id", ondelete="RESTRICT"),
        unique=True,
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    outstanding_before_minor: Mapped[int] = mapped_column(BigInteger)
    applied_minor: Mapped[int] = mapped_column(BigInteger)
    posted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
