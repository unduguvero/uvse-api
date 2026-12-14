"""Independent source approvals for same-organization wallet and savings transfers."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

ORGANIZATION_SAVINGS_FUNDING_HOLD = "finance.savings.organization.funding"
ORGANIZATION_SAVINGS_FUNDING_SOURCE = "finance.savings.organization.wallet_funded"
ORGANIZATION_SAVINGS_WITHDRAWAL_SOURCE = "finance.savings.organization.wallet_withdrawn"


class OrganizationSavingsWalletMovement(Base):
    __tablename__ = "uvse_finance_org_savings_wallet_movement"
    __table_args__ = (
        CheckConstraint("organization_kind IN ('group','cbo')", name="scope"),
        CheckConstraint(
            "(movement = 'funding' AND hold_id IS NOT NULL) OR "
            "(movement = 'withdrawal' AND hold_id IS NULL AND debit_limit_policy_id IS NULL)",
            name="movement",
        ),
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("required_approvals BETWEEN 1 AND 11", name="approval_count"),
        CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        CheckConstraint("expires_at > created_at", name="expiry"),
        CheckConstraint(
            "(state = 'pending' AND final_audit_id IS NULL AND finalized_at IS NULL AND journal_id IS NULL) OR "
            "(state = 'posted' AND final_audit_id IS NOT NULL AND finalized_at IS NOT NULL AND journal_id IS NOT NULL) OR "
            "(state IN ('declined','cancelled','expired') AND final_audit_id IS NOT NULL AND finalized_at IS NOT NULL AND journal_id IS NULL)",
            name="state",
        ),
        UniqueConstraint("hold_id", name="uq_org_savings_wallet_funding_hold"),
        UniqueConstraint("request_audit_id", name="uq_org_savings_wallet_funding_request_audit"),
        UniqueConstraint("final_audit_id", name="uq_org_savings_wallet_funding_final_audit"),
        UniqueConstraint("journal_id", name="uq_org_savings_wallet_funding_journal"),
        Index("ix_org_savings_wallet_funding_scope", "organization_id", "state", "id"),
        Index("ix_org_savings_wallet_funding_due", "state", "expires_at"),
        Index("ix_org_savings_wallet_custody", "savings_account_id", "state", "movement"),
        Index("ix_org_savings_wallet_funding_usage", "wallet_id", "state", "finalized_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    organization_kind: Mapped[str] = mapped_column(String(16))
    movement: Mapped[str] = mapped_column(String(16))
    wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    wallet_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    savings_account_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_savings_account.id", ondelete="RESTRICT")
    )
    savings_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    requester_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    membership_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_membership.id", ondelete="RESTRICT")
    )
    appointment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    approval_policy_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_approval_policy.id", ondelete="RESTRICT")
    )
    debit_limit_policy_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_debit_limit_policy.id", ondelete="RESTRICT")
    )
    required_approvals: Mapped[int]
    terms_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    hold_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_hold.id", ondelete="RESTRICT")
    )
    request_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    state: Mapped[str] = mapped_column(String(16))
    final_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    journal_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT")
    )
    finalized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class OrganizationSavingsWalletMovementDecision(Base):
    __tablename__ = "uvse_finance_org_savings_wallet_movement_decision"
    __table_args__ = (
        CheckConstraint("decision IN ('approved','declined')", name="decision"),
        CheckConstraint(
            "decision = 'approved' OR (reason IS NOT NULL AND length(btrim(reason)) > 0)",
            name="decline_reason",
        ),
        UniqueConstraint(
            "request_id", "reviewer_id", name="uq_org_savings_wallet_funding_reviewer"
        ),
        UniqueConstraint("audit_id", name="uq_org_savings_wallet_funding_decision_audit"),
    )
    id: Mapped[UUID] = mapped_column(primary_key=True)
    request_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_org_savings_wallet_movement.id", ondelete="RESTRICT")
    )
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    decision: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str | None] = mapped_column(String(240))
    audit_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"))
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
