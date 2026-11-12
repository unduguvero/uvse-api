"""Wallet reservations reduce spendable funds without changing posted value."""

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
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FinanceHold(Base):
    __tablename__ = "uvse_finance_hold"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("state IN ('active','released','consumed','expired')", name="state"),
        CheckConstraint(
            "(state = 'active' AND finalized_at IS NULL) OR "
            "(state <> 'active' AND finalized_at IS NOT NULL)",
            name="finalized",
        ),
        UniqueConstraint("source_type", "source_id", name="uq_uvse_finance_hold_source"),
        Index("ix_uvse_finance_hold_wallet_state", "wallet_id", "state"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    source_type: Mapped[str] = mapped_column(String(80))
    source_id: Mapped[UUID]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    state: Mapped[str] = mapped_column(String(16), default="active", server_default="active")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    finalized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
