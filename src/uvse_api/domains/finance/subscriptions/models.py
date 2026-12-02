"""Immutable subscription period snapshots and their durable scheduling cursor."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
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


class FinanceCboSubscriptionPayment(Base):
    """A designated partial payment with independent approval and hold evidence."""

    __tablename__ = "uvse_finance_cbo_subscription_payment"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("expires_at > created_at", name="approval_window"),
        CheckConstraint(
            "state IN ('pending','held','settled','rejected','cancelled')", name="state"
        ),
        CheckConstraint(
            "(reviewer_id IS NULL AND reviewer_assignment_id IS NULL AND decision_audit_id IS NULL) OR "
            "(reviewer_id IS NOT NULL AND reviewer_id <> requester_id AND "
            "reviewer_assignment_id IS NOT NULL AND decision_audit_id IS NOT NULL)",
            name="reviewer",
        ),
        CheckConstraint(
            "(state = 'pending' AND decision_audit_id IS NULL AND hold_id IS NULL) OR "
            "(state = 'rejected' AND decision_audit_id IS NOT NULL AND hold_id IS NULL) OR "
            "(state IN ('held','settled') AND decision_audit_id IS NOT NULL AND hold_id IS NOT NULL) OR "
            "(state = 'cancelled' AND (decision_audit_id IS NULL) = (hold_id IS NULL))",
            name="decision_evidence",
        ),
        CheckConstraint(
            "(state = 'cancelled') = (cancellation_audit_id IS NOT NULL)", name="cancellation"
        ),
        CheckConstraint("(state = 'settled') = (settled_at IS NOT NULL)", name="settlement"),
        CheckConstraint(
            "hold_id IS NOT NULL OR debit_limit_policy_id IS NULL", name="debit_policy"
        ),
        UniqueConstraint("hold_id", name="uq_finance_cbo_sub_payment_hold"),
        Index("ix_finance_cbo_sub_payment_obligation", "obligation_id", "state", "expires_at"),
        Index("ix_finance_cbo_sub_payment_wallet_usage", "source_wallet_id", "state", "settled_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    obligation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_cbo_subscription_obligation.id", ondelete="RESTRICT")
    )
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    state: Mapped[str] = mapped_column(String(12))
    requester_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    requester_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    requester_person_key: Mapped[UUID]
    reviewer_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    reviewer_assignment_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    decision_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    cancellation_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    hold_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_hold.id", ondelete="RESTRICT")
    )
    debit_limit_policy_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_debit_limit_policy.id", ondelete="RESTRICT")
    )
    created_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    settled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FinanceCboSubscriptionReceipt(Base):
    """The single immutable receipt for a fully posted subscription period."""

    __tablename__ = "uvse_finance_cbo_subscription_receipt"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        UniqueConstraint("journal_batch_id", name="uq_finance_cbo_sub_receipt_journal"),
    )

    obligation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_cbo_subscription_obligation.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    journal_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT")
    )
    foundation_subscription_account_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    posted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FinanceCboSubscriptionNotice(Base):
    """One durable record per overdue action on a policy-snapshotted period."""

    __tablename__ = "uvse_finance_cbo_subscription_notice"
    __table_args__ = (
        CheckConstraint("notice_type IN ('reminder','escalation')", name="notice_type"),
        CheckConstraint("remaining_minor > 0", name="remaining"),
        UniqueConstraint("audit_record_id", name="uq_finance_cbo_sub_notice_audit"),
    )

    obligation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_cbo_subscription_obligation.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    notice_type: Mapped[str] = mapped_column(String(12), primary_key=True)
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    remaining_minor: Mapped[int] = mapped_column(BigInteger)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
