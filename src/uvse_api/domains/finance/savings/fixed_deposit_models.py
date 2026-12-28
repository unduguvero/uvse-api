"""Funded fixed-deposit term snapshots and exactly-once maturity references."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

FIXED_DEPOSIT_FUNDING_SOURCE = "finance.savings.fixed_deposit.funding"
FIXED_DEPOSIT_MATURITY_SOURCE = "finance.savings.fixed_deposit.maturity"


class FinanceFixedDeposit(Base):
    """One owner, original wallet and pinned terms per fully funded deposit."""

    __tablename__ = "uvse_finance_fixed_deposit"
    __table_args__ = (
        ForeignKeyConstraint(
            ["membership_id", "owner_identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_fixed_deposit_owner_membership",
        ),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint("policy_version > 0 AND term_days > 0", name="terms"),
        CheckConstraint("annual_rate_basis_points BETWEEN 0 AND 10000", name="rate"),
        CheckConstraint(
            "principal_minor > 0 AND interest_minor >= 0 AND "
            "interest_minor <= 9223372036854775807 - principal_minor",
            name="amounts",
        ),
        CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="digest"),
        CheckConstraint("matures_at > funded_at", name="maturity_time"),
        CheckConstraint(
            "(matured_at IS NULL AND maturity_journal_id IS NULL) OR "
            "(maturity_journal_id IS NOT NULL AND matured_at IS NOT NULL AND matured_at >= matures_at)",
            name="maturity_evidence",
        ),
        Index("ix_fixed_deposit_owner_history", "owner_identity_id", "funded_at", "id"),
        Index(
            "ix_fixed_deposit_due",
            "matures_at",
            "id",
            postgresql_where=text("matured_at IS NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    owner_identity_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    liability_account_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT"), unique=True
    )
    funding_journal_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"), unique=True
    )
    maturity_journal_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"), unique=True
    )
    currency: Mapped[str] = mapped_column(String(3))
    principal_minor: Mapped[int] = mapped_column(BigInteger)
    interest_minor: Mapped[int] = mapped_column(BigInteger)
    policy_version: Mapped[int]
    term_days: Mapped[int]
    annual_rate_basis_points: Mapped[int]
    terms_digest: Mapped[str] = mapped_column(String(64))
    funded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    matures_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    matured_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FinanceFixedDepositRollover(Base):
    """One explicit and revocable instruction for a specific funded term."""

    __tablename__ = "uvse_finance_fixed_deposit_rollover"
    __table_args__ = (
        CheckConstraint("offer_digest ~ '^[a-f0-9]{64}$'", name="offer_digest"),
        CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        CheckConstraint("policy_version > 0 AND term_days > 0", name="terms"),
        CheckConstraint("annual_rate_basis_points BETWEEN 0 AND 10000", name="rate"),
        CheckConstraint(
            "principal_minor > 0 AND interest_minor >= 0 AND "
            "interest_minor <= 9223372036854775807 - principal_minor",
            name="amounts",
        ),
        CheckConstraint(
            "(outcome IS NULL AND resolved_at IS NULL AND resolution_audit_id IS NULL "
            " AND renewed_deposit_id IS NULL AND reason IS NULL) OR "
            "(outcome IS NOT NULL AND resolved_at IS NOT NULL AND resolved_at >= authorized_at "
            " AND resolution_audit_id IS NOT NULL AND ("
            "    (outcome = 'revoked' AND renewed_deposit_id IS NULL AND reason IS NULL) OR "
            "    (outcome = 'rolled_over' AND renewed_deposit_id IS NOT NULL AND reason IS NULL) OR "
            "    (outcome = 'wallet' AND renewed_deposit_id IS NULL AND reason IS NOT NULL "
            "      AND reason IN ('terms_changed','scope_changed','eligibility_restricted',"
            "                     'eligibility_unavailable'))))",
            name="resolution",
        ),
    )

    deposit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_fixed_deposit.id", ondelete="RESTRICT"), primary_key=True
    )
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    branch_organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    authorized_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    authorization_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    offer_digest: Mapped[str] = mapped_column(String(64))
    terms_digest: Mapped[str] = mapped_column(String(64))
    principal_minor: Mapped[int] = mapped_column(BigInteger)
    interest_minor: Mapped[int] = mapped_column(BigInteger)
    policy_version: Mapped[int]
    term_days: Mapped[int]
    annual_rate_basis_points: Mapped[int]
    outcome: Mapped[str | None] = mapped_column(String(16))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolution_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    renewed_deposit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_fixed_deposit.id", ondelete="RESTRICT"), unique=True
    )
    reason: Mapped[str | None] = mapped_column(String(32))
