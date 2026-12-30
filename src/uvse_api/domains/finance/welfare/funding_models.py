"""Immutable provenance for each contribution to a dedicated welfare fund."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

WELFARE_FUNDING_SOURCE = "finance.welfare.fund.contributed"


class WelfareContribution(Base):
    __tablename__ = "uvse_finance_welfare_contribution"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("disclosure_sha256 ~ '^[a-f0-9]{64}$'", name="disclosure_digest"),
        ForeignKeyConstraint(
            ["membership_id", "payer_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_welfare_contribution_payer",
            ondelete="RESTRICT",
        ),
        Index("ix_welfare_contribution_payer", "payer_id", "posted_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    fund_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_welfare_fund.proposal_id", ondelete="RESTRICT")
    )
    payer_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    disclosure_sha256: Mapped[str] = mapped_column(String(64))
    posted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    journal_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"), unique=True
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
