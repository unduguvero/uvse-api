"""Owner-scoped savings account ownership over double-entry ledger accounts."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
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

PERSONAL_SAVINGS_FUNDING_SOURCE = "finance.savings.personal.funding"
PERSONAL_SAVINGS_WITHDRAWAL_SOURCE = "finance.savings.personal.withdrawal"


class FinanceSavingsAccount(Base):
    """Savings ownership and restrictions; balances remain derived from ledger entries."""

    __tablename__ = "uvse_finance_savings_account"
    __table_args__ = (
        CheckConstraint("owner_type IN ('identity','organization')", name="owner_type"),
        CheckConstraint(
            "(owner_type = 'identity' AND owner_identity_id IS NOT NULL "
            "AND owner_organization_id IS NULL AND owner_organization_kind IS NULL) OR "
            "(owner_type = 'organization' AND owner_identity_id IS NULL "
            "AND owner_organization_id IS NOT NULL AND owner_organization_kind IS NOT NULL)",
            name="owner",
        ),
        CheckConstraint(
            "purpose IN ('personal_savings','group_savings','cbo_savings',"
            "'branch_reserve','foundation_reserve','project_savings')",
            name="purpose",
        ),
        CheckConstraint(
            "owner_organization_kind IS NULL OR owner_organization_kind IN "
            "('group','cbo','branch','foundation')",
            name="organization_kind",
        ),
        CheckConstraint(
            "(owner_type = 'identity' AND purpose = 'personal_savings') OR "
            "(owner_type = 'organization' AND "
            "((owner_organization_kind = 'group' AND purpose = 'group_savings') OR "
            "(owner_organization_kind = 'cbo' AND purpose = 'cbo_savings') OR "
            "(owner_organization_kind = 'branch' AND purpose = 'branch_reserve') OR "
            "(owner_organization_kind = 'foundation' AND purpose = 'foundation_reserve')))",
            name="owner_purpose",
        ),
        CheckConstraint("state IN ('active','frozen','closed')", name="state"),
        CheckConstraint("currency = 'KES'", name="currency"),
        ForeignKeyConstraint(
            ["owner_organization_id", "owner_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_uvse_finance_savings_account_organization",
        ),
        ForeignKeyConstraint(
            ["owner_identity_id"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_uvse_finance_savings_account_identity",
        ),
        ForeignKeyConstraint(
            ["ledger_account_id"],
            ["uvse_finance_account.id"],
            ondelete="RESTRICT",
            name="fk_uvse_finance_savings_account_ledger",
        ),
        UniqueConstraint(
            "owner_organization_id",
            "owner_organization_kind",
            "purpose",
            name="uq_uvse_finance_savings_account_organization_purpose",
        ),
        UniqueConstraint("ledger_account_id", name="uq_uvse_finance_savings_account_ledger"),
        Index(
            "uq_uvse_finance_savings_account_identity_purpose",
            "owner_identity_id",
            "purpose",
            unique=True,
            postgresql_where="owner_identity_id IS NOT NULL",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    owner_type: Mapped[str] = mapped_column(String(16))
    owner_identity_id: Mapped[UUID | None]
    owner_organization_id: Mapped[UUID | None]
    owner_organization_kind: Mapped[str | None] = mapped_column(String(16))
    purpose: Mapped[str] = mapped_column(String(32))
    ledger_account_id: Mapped[UUID]
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    state: Mapped[str] = mapped_column(String(16), default="active", server_default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
