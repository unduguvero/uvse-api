"""Exact proof for one settled former-member payout."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

LATE_PAYOUT_SETTLEMENT_SOURCE = "finance.exit.payout.settlement"


class FinanceExitPayoutSettlement(Base):
    __tablename__ = "uvse_finance_exit_payout_settlement"
    __table_args__ = (
        CheckConstraint("principal_minor > 0 AND posted_before_minor > 0", name="amounts"),
    )

    intent_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_payout_intent.id", ondelete="RESTRICT"), primary_key=True
    )
    provider_event_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_provider_event.id", ondelete="RESTRICT"), unique=True
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    originator_conversation_id: Mapped[str] = mapped_column(String(80))
    conversation_id: Mapped[str] = mapped_column(String(80))
    principal_minor: Mapped[int] = mapped_column(BigInteger)
    posted_before_minor: Mapped[int] = mapped_column(BigInteger)
    confirmed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
