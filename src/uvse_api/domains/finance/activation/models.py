"""Branch-scoped activation-fee funding and immutable installment evidence."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

ACTIVATION_FEE_MINOR = 60_000


class FinanceActivationFee(Base):
    """One immutable-scope, monotonically funded KES 600 member requirement."""

    __tablename__ = "uvse_finance_activation_fee"
    __table_args__ = (
        CheckConstraint("branch_organization_kind = 'branch'", name="branch_kind"),
        CheckConstraint(f"funded_minor BETWEEN 0 AND {ACTIVATION_FEE_MINOR}", name="funded"),
        CheckConstraint(
            f"(funded_minor = {ACTIVATION_FEE_MINOR}) = "
            "(completed_at IS NOT NULL AND allocation_journal_batch_id IS NOT NULL)",
            name="completion",
        ),
        CheckConstraint("version > 0", name="version"),
        ForeignKeyConstraint(
            ["eligibility_policy_id", "branch_organization_id"],
            [
                "uvse_finance_eligibility_policy.id",
                "uvse_finance_eligibility_policy.branch_organization_id",
            ],
            ondelete="RESTRICT",
            name="fk_finance_activation_fee_policy_branch",
        ),
        ForeignKeyConstraint(
            ["membership_id", "member_user_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_finance_activation_fee_membership",
        ),
        ForeignKeyConstraint(
            ["membership_id", "cbo_organization_id"],
            ["uvse_membership.id", "uvse_membership.cbo_id"],
            ondelete="RESTRICT",
            name="fk_finance_activation_fee_membership_cbo",
        ),
        ForeignKeyConstraint(
            ["cbo_organization_id", "branch_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            ondelete="RESTRICT",
            name="fk_finance_activation_fee_cbo_branch",
        ),
        ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_finance_activation_fee_branch",
        ),
        ForeignKeyConstraint(
            ["allocation_journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            ondelete="RESTRICT",
            name="fk_finance_activation_fee_allocation_batch",
        ),
        UniqueConstraint("membership_id", name="uq_finance_activation_fee_membership"),
        UniqueConstraint("id", "member_user_id", name="uq_finance_activation_fee_id_member"),
        Index(
            "ix_finance_activation_fee_branch_member",
            "branch_organization_id",
            "member_user_id",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    eligibility_policy_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    member_user_id: Mapped[UUID]
    cbo_organization_id: Mapped[UUID]
    branch_organization_id: Mapped[UUID]
    branch_organization_kind: Mapped[str] = mapped_column(default="branch", server_default="branch")
    funded_minor: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    allocation_journal_batch_id: Mapped[UUID | None]
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(default=1, server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FinanceActivationFeePayment(Base):
    """Append-only wallet-funded installment with exact journal and audit references."""

    __tablename__ = "uvse_finance_activation_fee_payment"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("currency = 'KES'", name="currency"),
        ForeignKeyConstraint(
            ["activation_fee_id", "payer_identity_id"],
            ["uvse_finance_activation_fee.id", "uvse_finance_activation_fee.member_user_id"],
            ondelete="RESTRICT",
            name="fk_finance_activation_fee_payment_payer",
        ),
        ForeignKeyConstraint(
            ["source_wallet_id", "payer_identity_id"],
            ["uvse_finance_wallet.id", "uvse_finance_wallet.identity_id"],
            ondelete="RESTRICT",
            name="fk_finance_activation_fee_payment_wallet",
        ),
        ForeignKeyConstraint(
            ["journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            ondelete="RESTRICT",
            name="fk_finance_activation_fee_payment_batch",
        ),
        ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_finance_activation_fee_payment_audit",
        ),
        UniqueConstraint(
            "activation_fee_id",
            "journal_batch_id",
            name="uq_finance_activation_fee_payment_batch",
        ),
        Index(
            "ix_finance_activation_fee_payment_fee_created",
            "activation_fee_id",
            "created_at",
            "id",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    activation_fee_id: Mapped[UUID]
    payer_identity_id: Mapped[UUID]
    source_wallet_id: Mapped[UUID]
    journal_batch_id: Mapped[UUID]
    audit_record_id: Mapped[UUID]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(default="KES", server_default="KES")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
