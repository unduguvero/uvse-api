"""Immutable subscription period snapshots and their durable scheduling cursor."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FinanceCboSubscription(Base):
    """Foundation-bound CBO schedule cursor, advanced only with a durable obligation."""

    __tablename__ = "uvse_finance_cbo_subscription"
    __table_args__ = (
        ForeignKeyConstraint(
            ["cbo_organization_id", "cbo_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_finance_cbo_subscription_cbo",
        ),
        ForeignKeyConstraint(
            ["cbo_organization_id", "branch_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            ondelete="RESTRICT",
            name="fk_finance_cbo_subscription_branch_parent",
        ),
        ForeignKeyConstraint(
            ["branch_organization_id", "branch_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_finance_cbo_subscription_branch",
        ),
        ForeignKeyConstraint(
            ["branch_organization_id", "foundation_organization_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            ondelete="RESTRICT",
            name="fk_finance_cbo_subscription_foundation_parent",
        ),
        ForeignKeyConstraint(
            ["foundation_organization_id", "foundation_organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_finance_cbo_subscription_foundation",
        ),
        ForeignKeyConstraint(
            ["anchor_policy_id"],
            ["uvse_finance_cbo_subscription_policy.id"],
            ondelete="RESTRICT",
            name="fk_finance_cbo_subscription_anchor_policy_id",
        ),
        ForeignKeyConstraint(
            ["anchor_policy_id", "anchor_policy_scope_id"],
            [
                "uvse_finance_cbo_subscription_policy.id",
                "uvse_finance_cbo_subscription_policy.foundation_organization_id",
            ],
            ondelete="RESTRICT",
            name="fk_finance_cbo_subscription_anchor_policy_scope",
        ),
        ForeignKeyConstraint(
            ["created_audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_finance_cbo_subscription_created_audit",
        ),
        UniqueConstraint("cbo_organization_id", name="uq_finance_cbo_subscription_cbo"),
        UniqueConstraint(
            "id",
            "cbo_organization_id",
            "foundation_organization_id",
            name="uq_finance_cbo_subscription_scope",
        ),
        CheckConstraint("cbo_organization_kind = 'cbo'", name="cbo_kind"),
        CheckConstraint("branch_organization_kind = 'branch'", name="branch_kind"),
        CheckConstraint("foundation_organization_kind = 'foundation'", name="foundation_kind"),
        CheckConstraint("anchor_policy_version > 0", name="anchor_policy_version"),
        CheckConstraint(
            "anchor_policy_scope_id IS NULL OR anchor_policy_scope_id = foundation_organization_id",
            name="anchor_policy_scope",
        ),
        CheckConstraint("next_period_number > 0", name="next_period_number"),
        CheckConstraint("cadence_period_number > 0", name="cadence_period_number"),
        CheckConstraint("cadence_period_months > 0", name="cadence_period_months"),
        CheckConstraint("cursor_version > 0", name="cursor_version"),
        CheckConstraint("next_period_start_at >= anchor_at", name="next_period_start"),
        CheckConstraint(
            "cadence_anchor_at >= anchor_at AND cadence_anchor_at <= next_period_start_at",
            name="cadence_anchor",
        ),
        CheckConstraint("next_due_at > next_period_start_at", name="next_due"),
        Index(
            "ix_finance_cbo_subscription_due",
            "next_due_at",
            "last_scanned_at",
            "cbo_organization_id",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    cbo_organization_id: Mapped[UUID]
    cbo_organization_kind: Mapped[str] = mapped_column(
        String(16), default="cbo", server_default="cbo"
    )
    branch_organization_id: Mapped[UUID]
    branch_organization_kind: Mapped[str] = mapped_column(
        String(16), default="branch", server_default="branch"
    )
    foundation_organization_id: Mapped[UUID]
    foundation_organization_kind: Mapped[str] = mapped_column(
        String(16), default="foundation", server_default="foundation"
    )
    anchor_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    anchor_policy_id: Mapped[UUID]
    anchor_policy_scope_id: Mapped[UUID | None]
    anchor_policy_version: Mapped[int] = mapped_column(Integer)
    next_period_number: Mapped[int] = mapped_column(Integer)
    next_period_start_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    next_due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    cadence_anchor_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    cadence_period_number: Mapped[int] = mapped_column(Integer)
    cadence_period_months: Mapped[int] = mapped_column(Integer)
    last_scanned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    cursor_version: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    created_audit_record_id: Mapped[UUID]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FinanceCboSubscriptionObligation(Base):
    """Immutable policy and period snapshot; posting and collection are separate workflows."""

    __tablename__ = "uvse_finance_cbo_subscription_obligation"
    __table_args__ = (
        ForeignKeyConstraint(
            ["subscription_id", "cbo_organization_id", "foundation_organization_id"],
            [
                "uvse_finance_cbo_subscription.id",
                "uvse_finance_cbo_subscription.cbo_organization_id",
                "uvse_finance_cbo_subscription.foundation_organization_id",
            ],
            ondelete="RESTRICT",
            name="fk_finance_cbo_sub_obligation_subscription_scope",
        ),
        ForeignKeyConstraint(
            ["policy_id"],
            ["uvse_finance_cbo_subscription_policy.id"],
            ondelete="RESTRICT",
            name="fk_finance_cbo_sub_obligation_policy_id",
        ),
        ForeignKeyConstraint(
            ["policy_id", "policy_scope_id"],
            [
                "uvse_finance_cbo_subscription_policy.id",
                "uvse_finance_cbo_subscription_policy.foundation_organization_id",
            ],
            ondelete="RESTRICT",
            name="fk_finance_cbo_sub_obligation_policy_scope",
        ),
        ForeignKeyConstraint(
            ["created_audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_finance_cbo_sub_obligation_created_audit",
        ),
        UniqueConstraint(
            "subscription_id", "period_number", name="uq_finance_cbo_sub_obligation_period"
        ),
        CheckConstraint("policy_version > 0", name="policy_version"),
        CheckConstraint(
            "policy_scope_id IS NULL OR policy_scope_id = foundation_organization_id",
            name="policy_scope",
        ),
        CheckConstraint("period_number > 0", name="period_number"),
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("period_months > 0", name="period_months"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint("due_at > period_start_at", name="period_window"),
        Index(
            "ix_finance_cbo_sub_obligation_due",
            "cbo_organization_id",
            "due_at",
            "period_number",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    subscription_id: Mapped[UUID]
    cbo_organization_id: Mapped[UUID]
    foundation_organization_id: Mapped[UUID]
    period_number: Mapped[int] = mapped_column(Integer)
    policy_id: Mapped[UUID]
    policy_scope_id: Mapped[UUID | None]
    policy_version: Mapped[int] = mapped_column(Integer)
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    period_months: Mapped[int] = mapped_column(Integer)
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    period_start_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_audit_record_id: Mapped[UUID]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
