"""Independent sponsor approvals and exact payouts against funded Grow matching budgets."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

GROW_MATCHING_GRANT_SETTLEMENT_SOURCE = "finance.grow.matching.grant_paid"


class GrowMatchingGrantApproval(Base):
    __tablename__ = "uvse_finance_grow_matching_grant_approval"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("approved_at < expires_at", name="window"),
        CheckConstraint("approval_sha256 ~ '^[a-f0-9]{64}$'", name="approval_digest"),
        UniqueConstraint(
            "id", "claim_id", "budget_id", name="uq_grow_matching_grant_approval_scope"
        ),
        Index("ix_grow_matching_grant_budget", "budget_id", "expires_at"),
        Index("ix_grow_matching_grant_claim", "claim_id", "approved_at"),
        Index(
            "uq_grow_matching_grant_initial",
            "claim_id",
            unique=True,
            postgresql_where=text("renewed_from_sha256 IS NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    claim_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_grow_matching_claim.id", ondelete="RESTRICT")
    )
    budget_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_grow_matching_budget.id", ondelete="RESTRICT")
    )
    verification_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    approval_policy_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_approval_policy.id", ondelete="RESTRICT")
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    approval_sha256: Mapped[str] = mapped_column(String(64), unique=True)
    renewed_from_sha256: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey(
            "uvse_finance_grow_matching_grant_approval.approval_sha256", ondelete="RESTRICT"
        ),
        unique=True,
    )
    approved_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    approved_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class GrowMatchingGrantSettlement(Base):
    __tablename__ = "uvse_finance_grow_matching_grant_settlement"
    __table_args__ = (
        ForeignKeyConstraint(
            ["approval_id", "claim_id", "budget_id"],
            [
                "uvse_finance_grow_matching_grant_approval.id",
                "uvse_finance_grow_matching_grant_approval.claim_id",
                "uvse_finance_grow_matching_grant_approval.budget_id",
            ],
            name="fk_grow_matching_grant_settlement_scope",
            ondelete="RESTRICT",
        ),
        CheckConstraint("amount_minor > 0", name="amount"),
        Index("ix_grow_matching_grant_settlement_budget", "budget_id", "posted_at"),
    )

    claim_id: Mapped[UUID] = mapped_column(primary_key=True)
    approval_id: Mapped[UUID]
    budget_id: Mapped[UUID]
    beneficiary_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    journal_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"), unique=True
    )
    posted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
