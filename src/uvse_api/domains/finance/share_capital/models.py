"""Member-attributed Branch share-capital purchases."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

SHARE_UNIT_PRICE_MINOR = 50_000
SHARE_CAPITAL_PURCHASE_SOURCE = "finance.share_capital.direct_purchase"


class FinanceShareCapitalPurchase(Base):
    """Append-only proof of a direct whole-share purchase from a member wallet."""

    __tablename__ = "uvse_finance_share_capital_purchase"
    __table_args__ = (
        CheckConstraint("units > 0", name="units"),
        CheckConstraint(
            f"amount_minor = units * {SHARE_UNIT_PRICE_MINOR}", name="approved_unit_price"
        ),
        CheckConstraint("currency = 'KES'", name="currency"),
        ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_share_purchase_branch",
        ),
        ForeignKeyConstraint(
            ["membership_id", "member_identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_share_purchase_membership",
        ),
        ForeignKeyConstraint(
            ["source_wallet_id", "member_identity_id"],
            ["uvse_finance_wallet.id", "uvse_finance_wallet.identity_id"],
            ondelete="RESTRICT",
            name="fk_share_purchase_source_wallet",
        ),
        ForeignKeyConstraint(
            ["journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            ondelete="RESTRICT",
            name="fk_share_purchase_journal",
        ),
        ForeignKeyConstraint(
            ["created_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_share_purchase_audit",
        ),
        UniqueConstraint("journal_batch_id", name="uq_share_purchase_journal"),
        Index("ix_share_purchase_branch_time", "branch_organization_id", "created_at"),
        Index("ix_share_purchase_member_time", "member_identity_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    branch_organization_id: Mapped[UUID]
    branch_organization_kind: Mapped[str] = mapped_column(
        String(16), default="branch", server_default="branch"
    )
    member_identity_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    source_wallet_id: Mapped[UUID]
    units: Mapped[int] = mapped_column(BigInteger)
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    journal_batch_id: Mapped[UUID]
    created_audit_id: Mapped[UUID]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
