"""Immutable published Finance pricing and approval policy versions."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FinanceFeePolicy(Base):
    __tablename__ = "uvse_finance_fee_policy"
    __table_args__ = (
        UniqueConstraint("policy_key", "version", name="uq_finance_fee_policy_version"),
        CheckConstraint("version > 0", name="version"),
        CheckConstraint("state IN ('draft','published','retired')", name="state"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint("threshold_minor >= 0", name="threshold"),
        CheckConstraint("rate_basis_points BETWEEN 0 AND 10000", name="rate"),
        CheckConstraint("provider_charge_minor = 0", name="provider_charge"),
        CheckConstraint("fee_basis = 'full_payout'", name="fee_basis"),
        CheckConstraint("rounding = 'half_up'", name="rounding"),
        CheckConstraint(
            "(state = 'draft' AND published_at IS NULL AND effective_at IS NULL) OR "
            "(state IN ('published','retired') AND published_at IS NOT NULL AND effective_at IS NOT NULL)",
            name="publication",
        ),
        Index("ix_finance_fee_policy_effective", "policy_key", "state", "effective_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    policy_key: Mapped[str] = mapped_column(String(80))
    version: Mapped[int] = mapped_column(Integer)
    state: Mapped[str] = mapped_column(String(16), default="draft", server_default="draft")
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    threshold_minor: Mapped[int] = mapped_column(BigInteger)
    rate_basis_points: Mapped[int] = mapped_column(Integer)
    provider_charge_minor: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    fee_basis: Mapped[str] = mapped_column(String(24), default="full_payout")
    rounding: Mapped[str] = mapped_column(String(16), default="half_up")
    created_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    created_audit_record_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    published_audit_record_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    effective_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FinanceApprovalPolicy(Base):
    __tablename__ = "uvse_finance_approval_policy"
    __table_args__ = (
        UniqueConstraint("policy_key", "version", name="uq_finance_approval_policy_version"),
        CheckConstraint("version > 0", name="version"),
        CheckConstraint("state IN ('draft','published','retired')", name="state"),
        CheckConstraint(
            "(state = 'draft' AND published_at IS NULL AND effective_at IS NULL) OR "
            "(state IN ('published','retired') AND published_at IS NOT NULL AND effective_at IS NOT NULL)",
            name="publication",
        ),
        Index("ix_finance_approval_policy_effective", "policy_key", "state", "effective_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    policy_key: Mapped[str] = mapped_column(String(80))
    version: Mapped[int] = mapped_column(Integer)
    state: Mapped[str] = mapped_column(String(16), default="draft", server_default="draft")
    created_by: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    created_audit_record_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    published_audit_record_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    effective_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FinanceEligibilityPolicy(Base):
    """Immutable Branch-scoped optional finance requirements and grace schedule."""

    __tablename__ = "uvse_finance_eligibility_policy"
    __table_args__ = (
        ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_finance_eligibility_policy_branch",
        ),
        UniqueConstraint(
            "branch_organization_id",
            "version",
            name="uq_finance_eligibility_policy_branch_version",
        ),
        CheckConstraint("branch_organization_kind = 'branch'", name="branch_kind"),
        CheckConstraint("version > 0", name="version"),
        CheckConstraint("state IN ('draft','published')", name="state"),
        CheckConstraint("grace_period_seconds >= 0", name="grace_period"),
        CheckConstraint(
            "(kyc_required OR activation_fee_required) = (notice_effective_at IS NOT NULL)",
            name="notice_required",
        ),
        CheckConstraint(
            "(state = 'draft' AND published_at IS NULL AND effective_at IS NULL AND published_audit_record_id IS NULL) OR "
            "(state = 'published' AND published_at IS NOT NULL AND effective_at IS NOT NULL AND published_audit_record_id IS NOT NULL)",
            name="publication",
        ),
        CheckConstraint(
            "state = 'draft' OR (effective_at >= published_at AND ("
            "(kyc_required OR activation_fee_required) AND "
            "effective_at >= notice_effective_at + make_interval(secs => grace_period_seconds::double precision) "
            "OR NOT (kyc_required OR activation_fee_required)))",
            name="effective_schedule",
        ),
        Index(
            "ix_finance_eligibility_policy_effective",
            "branch_organization_id",
            "state",
            "effective_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    branch_organization_id: Mapped[UUID]
    branch_organization_kind: Mapped[str] = mapped_column(
        String(16), default="branch", server_default="branch"
    )
    version: Mapped[int] = mapped_column(Integer)
    state: Mapped[str] = mapped_column(String(16), default="draft", server_default="draft")
    kyc_required: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    activation_fee_required: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false"
    )
    grace_period_seconds: Mapped[int] = mapped_column(BigInteger)
    notice_effective_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[UUID] = mapped_column(
        ForeignKey(
            "uvse_identity.id",
            ondelete="RESTRICT",
            name="fk_finance_eligibility_policy_creator",
        )
    )
    created_audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "uvse_audit_record.id",
            ondelete="RESTRICT",
            name="fk_finance_eligibility_policy_created_audit",
        )
    )
    published_audit_record_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_audit_record.id",
            ondelete="RESTRICT",
            name="fk_finance_eligibility_policy_published_audit",
        )
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    effective_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FinanceApprovalTier(Base):
    __tablename__ = "uvse_finance_approval_tier"
    __table_args__ = (
        UniqueConstraint(
            "policy_id", "minimum_amount_minor", name="uq_finance_approval_tier_threshold"
        ),
        CheckConstraint("minimum_amount_minor >= 0", name="minimum_amount"),
        CheckConstraint("additional_approvals BETWEEN 0 AND 10", name="additional_approvals"),
        Index("ix_finance_approval_tier_order", "policy_id", "minimum_amount_minor"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    policy_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_approval_policy.id", ondelete="RESTRICT")
    )
    minimum_amount_minor: Mapped[int] = mapped_column(BigInteger)
    additional_approvals: Mapped[int] = mapped_column(Integer)


class FinanceQuote(Base):
    __tablename__ = "uvse_finance_quote"
    __table_args__ = (
        CheckConstraint("operation IN ('internal_transfer','withdrawal')", name="operation"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("platform_fee_minor >= 0", name="platform_fee"),
        CheckConstraint("provider_charge_minor = 0", name="provider_charge"),
        CheckConstraint("total_debit_minor = amount_minor + platform_fee_minor", name="total"),
        CheckConstraint("required_source_approvals BETWEEN 0 AND 11", name="approvals"),
        CheckConstraint("state IN ('issued','expired','invalidated','consumed')", name="state"),
        CheckConstraint(
            "(state = 'issued' AND invalidation_reason IS NULL) OR "
            "(state = 'expired' AND invalidation_reason = 'expired') OR "
            "(state = 'invalidated' AND invalidation_reason IN ('policy_changed','authorization_changed')) OR "
            "(state = 'consumed' AND invalidation_reason IS NULL)",
            name="invalidation_reason",
        ),
        CheckConstraint(
            "(operation = 'internal_transfer' AND destination_wallet_id IS NOT NULL) OR "
            "(operation = 'withdrawal' AND destination_wallet_id IS NULL)",
            name="destination",
        ),
        CheckConstraint(
            "(operation = 'internal_transfer' AND recipient_ciphertext IS NULL AND recipient_digest IS NULL AND recipient_last_four IS NULL) OR "
            "(operation = 'withdrawal' AND recipient_ciphertext IS NOT NULL AND length(recipient_digest) = 64 AND recipient_last_four ~ '^[0-9]{4}$')",
            name="recipient",
        ),
        Index("ix_finance_quote_actor_created", "actor_id", "created_at"),
        Index("ix_finance_quote_expiry", "state", "expires_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    destination_wallet_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    recipient_ciphertext: Mapped[str | None] = mapped_column(String(2048))
    recipient_digest: Mapped[str | None] = mapped_column(String(64))
    recipient_last_four: Mapped[str | None] = mapped_column(String(4))
    operation: Mapped[str] = mapped_column(String(24))
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    platform_fee_minor: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    provider_charge_minor: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    total_debit_minor: Mapped[int] = mapped_column(BigInteger)
    fee_policy_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_fee_policy.id", ondelete="RESTRICT")
    )
    approval_policy_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_approval_policy.id", ondelete="RESTRICT")
    )
    fee_policy_version: Mapped[int] = mapped_column(Integer)
    approval_policy_version: Mapped[int] = mapped_column(Integer)
    required_source_approvals: Mapped[int] = mapped_column(Integer)
    snapshot_digest: Mapped[str] = mapped_column(String(64))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    state: Mapped[str] = mapped_column(String(16), default="issued", server_default="issued")
    invalidation_reason: Mapped[str | None] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FinanceQuoteAllocation(Base):
    """Immutable conserved destination legs for a split or bulk transfer quote."""

    __tablename__ = "uvse_finance_quote_allocation"
    __table_args__ = (
        UniqueConstraint("quote_id", "leg_number", name="uq_finance_quote_allocation_leg"),
        UniqueConstraint(
            "quote_id", "destination_wallet_id", name="uq_finance_quote_allocation_wallet"
        ),
        CheckConstraint("leg_number BETWEEN 0 AND 99", name="leg_number"),
        CheckConstraint("amount_minor > 0", name="amount"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    quote_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_finance_quote.id", ondelete="RESTRICT"))
    destination_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    leg_number: Mapped[int] = mapped_column(Integer)
    amount_minor: Mapped[int] = mapped_column(BigInteger)
