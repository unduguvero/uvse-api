"""Organization contribution obligations and ledger-linked installments."""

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
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class ContributionObligation(Base):
    __tablename__ = "uvse_finance_contribution_obligation"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            ondelete="RESTRICT",
            name="fk_contribution_obligation_organization",
        ),
        CheckConstraint("organization_kind IN ('cbo','group')", name="organization_kind"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint("target_minor > 0", name="target"),
        CheckConstraint("state IN ('open','closed','cancelled')", name="state"),
        CheckConstraint("version > 0", name="version"),
        ForeignKeyConstraint(
            ["created_by"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_contribution_creator",
        ),
        ForeignKeyConstraint(
            ["created_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_contribution_obligation_audit",
        ),
        Index("ix_contribution_obligation_org_state_due", "organization_id", "state", "due_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    organization_id: Mapped[UUID]
    organization_kind: Mapped[str] = mapped_column(String(16))
    created_by: Mapped[UUID]
    title: Mapped[str] = mapped_column(String(120))
    description: Mapped[str | None] = mapped_column(String(500))
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    target_minor: Mapped[int] = mapped_column(BigInteger)
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    state: Mapped[str] = mapped_column(String(16), default="open", server_default="open")
    enrollment_required: Mapped[bool] = mapped_column(default=False, server_default="false")
    version: Mapped[int] = mapped_column(default=1, server_default="1")
    created_audit_id: Mapped[UUID]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ContributionPayment(Base):
    __tablename__ = "uvse_finance_contribution_payment"
    __table_args__ = (
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint("amount_minor > 0", name="amount"),
        ForeignKeyConstraint(
            ["obligation_id"],
            ["uvse_finance_contribution_obligation.id"],
            ondelete="RESTRICT",
            name="fk_contribution_payment_obligation",
        ),
        ForeignKeyConstraint(
            ["request_id"],
            ["uvse_finance_request.id"],
            ondelete="RESTRICT",
            name="fk_contribution_payment_request",
        ),
        ForeignKeyConstraint(
            ["payer_id"], ["uvse_identity.id"], ondelete="RESTRICT", name="fk_contribution_payer"
        ),
        ForeignKeyConstraint(
            ["journal_batch_id"],
            ["uvse_finance_journal_batch.id"],
            ondelete="RESTRICT",
            name="fk_contribution_payment_journal",
        ),
        ForeignKeyConstraint(
            ["audit_record_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_contribution_payment_audit",
        ),
        UniqueConstraint("request_id", name="uq_contribution_payment_request"),
        Index("ix_contribution_payment_obligation_created", "obligation_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    obligation_id: Mapped[UUID]
    request_id: Mapped[UUID]
    payer_id: Mapped[UUID]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    journal_batch_id: Mapped[UUID]
    audit_record_id: Mapped[UUID]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ContributionSubscription(Base):
    """One member's invitation/request and assigned share of an obligation."""

    __tablename__ = "uvse_finance_contribution_subscription"
    __table_args__ = (
        CheckConstraint(
            "state IN ('invited','requested','active','declined','cancelled')", name="state"
        ),
        CheckConstraint(
            "assigned_amount_minor IS NULL OR assigned_amount_minor > 0", name="assigned_amount"
        ),
        CheckConstraint(
            "state <> 'active' OR (assigned_amount_minor IS NOT NULL AND decision_audit_id IS NOT NULL)",
            name="active_assignment",
        ),
        ForeignKeyConstraint(
            ["obligation_id"],
            ["uvse_finance_contribution_obligation.id"],
            ondelete="RESTRICT",
            name="fk_contribution_subscription_obligation",
        ),
        ForeignKeyConstraint(
            ["member_id"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_contribution_subscriber",
        ),
        ForeignKeyConstraint(
            ["invited_by"],
            ["uvse_identity.id"],
            ondelete="RESTRICT",
            name="fk_contribution_inviter",
        ),
        ForeignKeyConstraint(
            ["invitation_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_contribution_subscription_invite_audit",
        ),
        ForeignKeyConstraint(
            ["decision_audit_id"],
            ["uvse_audit_record.id"],
            ondelete="RESTRICT",
            name="fk_contribution_subscription_decision_audit",
        ),
        UniqueConstraint("obligation_id", "member_id", name="uq_contribution_subscription_member"),
        Index(
            "ix_contribution_subscription_obligation_state", "obligation_id", "state", "member_id"
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    obligation_id: Mapped[UUID]
    member_id: Mapped[UUID]
    state: Mapped[str] = mapped_column(String(16))
    assigned_amount_minor: Mapped[int | None] = mapped_column(BigInteger)
    invited_by: Mapped[UUID | None]
    invitation_audit_id: Mapped[UUID | None]
    decision_audit_id: Mapped[UUID | None]
    invited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    responded_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ContributionReminder(Base):
    """Durable claim for one fixed deadline stage of an obligation."""

    __tablename__ = "uvse_finance_contribution_reminder"
    __table_args__ = (
        CheckConstraint("lead_time_seconds IN (259200,86400,21600,3600)", name="lead_time"),
        CheckConstraint("state IN ('pending','completed','skipped')", name="state"),
        CheckConstraint(
            "(state = 'pending' AND completed_at IS NULL) OR (state IN ('completed','skipped') AND completed_at IS NOT NULL)",
            name="completion",
        ),
        ForeignKeyConstraint(
            ["obligation_id"],
            ["uvse_finance_contribution_obligation.id"],
            ondelete="RESTRICT",
            name="fk_contribution_reminder_obligation",
        ),
        UniqueConstraint(
            "obligation_id", "lead_time_seconds", name="uq_contribution_reminder_stage"
        ),
        Index("ix_contribution_reminder_due", "state", "scheduled_at", "id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    obligation_id: Mapped[UUID]
    lead_time_seconds: Mapped[int]
    scheduled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    state: Mapped[str] = mapped_column(String(16), default="pending", server_default="pending")
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FinanceGroupPenaltyAssessment(Base):
    """Immutable assessment for an exact enrolled Group rotation obligation."""

    __tablename__ = "uvse_finance_group_penalty_assessment"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("outstanding_at_due_minor > 0", name="outstanding"),
        CheckConstraint("assessed_at > due_at", name="assessed_after_due"),
        CheckConstraint("policy_version > 0", name="policy_version"),
        CheckConstraint("currency = 'KES'", name="currency"),
        UniqueConstraint("audit_record_id", name="uq_finance_group_penalty_assessment_audit"),
        Index("ix_finance_group_penalty_member_due", "member_id", "due_at"),
        Index("ix_finance_group_penalty_group_due", "group_id", "due_at"),
    )

    cycle_participation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_cycle_participation.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    member_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    group_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    currency: Mapped[str] = mapped_column(String(3))
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    outstanding_at_due_minor: Mapped[int] = mapped_column(BigInteger)
    policy_version: Mapped[int]
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    assessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )


class FinanceGroupPenaltyPayment(Base):
    """One authorized payment and balanced receipt for a recorded penalty."""

    __tablename__ = "uvse_finance_group_penalty_payment"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("source_wallet_id <> destination_wallet_id", name="distinct_wallets"),
        UniqueConstraint("audit_record_id", name="uq_finance_group_penalty_payment_audit"),
        UniqueConstraint("journal_batch_id", name="uq_finance_group_penalty_payment_journal"),
        Index("ix_finance_group_penalty_payment_wallet_usage", "source_wallet_id", "posted_at"),
    )

    assessment_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "uvse_finance_group_penalty_assessment.cycle_participation_id", ondelete="RESTRICT"
        ),
        primary_key=True,
    )
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    destination_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    debit_limit_policy_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_debit_limit_policy.id", ondelete="RESTRICT")
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    journal_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT")
    )
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    posted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
