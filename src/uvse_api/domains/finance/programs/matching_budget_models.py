"""Sponsor-owned Grow matching budgets and their independently approved funding."""

from datetime import datetime
from uuid import UUID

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
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

GROW_MATCHING_BUDGET_FUNDING_SOURCE = "finance.grow.matching.budget_funded"


class GrowMatchingBudget(Base):
    __tablename__ = "uvse_finance_grow_matching_budget"
    __table_args__ = (
        ForeignKeyConstraint(
            ["program_id", "sponsor_id", "sponsor_kind"],
            [
                "uvse_finance_grow_program.id",
                "uvse_finance_grow_program.publisher_organization_id",
                "uvse_finance_grow_program.publisher_organization_kind",
            ],
            ondelete="RESTRICT",
            name="fk_grow_matching_budget_sponsor",
        ),
        ForeignKeyConstraint(
            ["version_id", "program_id"],
            [
                "uvse_finance_grow_program_version.id",
                "uvse_finance_grow_program_version.program_id",
            ],
            ondelete="RESTRICT",
            name="fk_grow_matching_budget_version",
        ),
        CheckConstraint("sponsor_kind IN ('branch','foundation')", name="sponsor_kind"),
        CheckConstraint("ceiling_minor > 0", name="ceiling"),
        CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    program_id: Mapped[UUID]
    version_id: Mapped[UUID] = mapped_column(unique=True)
    sponsor_id: Mapped[UUID]
    sponsor_kind: Mapped[str] = mapped_column(String(16))
    ledger_account_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT"), unique=True
    )
    ceiling_minor: Mapped[int] = mapped_column(BigInteger)
    terms_sha256: Mapped[str] = mapped_column(String(64))
    opened_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    opened_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class GrowMatchingBudgetIntent(Base):
    __tablename__ = "uvse_finance_grow_matching_budget_intent"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("approvals_required > 0", name="approval_count"),
        CheckConstraint("requested_at < expires_at", name="window"),
        CheckConstraint("request_sha256 ~ '^[a-f0-9]{64}$'", name="request_digest"),
        Index("ix_grow_matching_budget_intent_expiry", "budget_id", "expires_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    budget_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_grow_matching_budget.id", ondelete="RESTRICT")
    )
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    hold_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_hold.id", ondelete="RESTRICT"), unique=True
    )
    approval_policy_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_approval_policy.id", ondelete="RESTRICT")
    )
    approvals_required: Mapped[int] = mapped_column(Integer)
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    request_sha256: Mapped[str] = mapped_column(String(64))
    requester_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    requester_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class GrowMatchingBudgetDecision(Base):
    __tablename__ = "uvse_finance_grow_matching_budget_decision"
    __table_args__ = (
        CheckConstraint("decision IN ('approved','declined')", name="decision"),
        CheckConstraint("request_sha256 ~ '^[a-f0-9]{64}$'", name="request_digest"),
        UniqueConstraint(
            "intent_id", "reviewer_id", name="uq_grow_matching_budget_decision_reviewer"
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    intent_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_grow_matching_budget_intent.id", ondelete="RESTRICT")
    )
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    reviewer_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    decision: Mapped[str] = mapped_column(String(12))
    request_sha256: Mapped[str] = mapped_column(String(64))
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class GrowMatchingBudgetPosting(Base):
    __tablename__ = "uvse_finance_grow_matching_budget_posting"

    intent_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_grow_matching_budget_intent.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    journal_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"), unique=True
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
