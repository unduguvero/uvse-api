"""Persisted, non-destructive ledger/projection reconciliation findings."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Index, String, func
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FinanceReconciliationFinding(Base):
    __tablename__ = "uvse_finance_reconciliation_finding"
    __table_args__ = (
        CheckConstraint(
            "finding_type IN ('wallet_balance_mismatch','hold_balance_mismatch')",
            name="finding_type",
        ),
        CheckConstraint("state IN ('open','resolved')", name="state"),
        Index("ix_uvse_finance_reconciliation_open", "state", "detected_at"),
        Index(
            "uq_finance_reconciliation_active_wallet_type",
            "wallet_id",
            "finding_type",
            unique=True,
            postgresql_where="state = 'open' AND wallet_id IS NOT NULL",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    wallet_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    finding_type: Mapped[str] = mapped_column(String(40))
    expected_minor: Mapped[int | None] = mapped_column(BigInteger)
    observed_minor: Mapped[int | None] = mapped_column(BigInteger)
    state: Mapped[str] = mapped_column(String(16), default="open", server_default="open")
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
