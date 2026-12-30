"""Private immutable proposal terms for an emergency or welfare fund."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class WelfareFundProposal(Base):
    __tablename__ = "uvse_finance_welfare_fund_proposal"
    __table_args__ = (
        CheckConstraint(
            "purpose IN ('medical','bereavement','disaster','education','other')",
            name="purpose",
        ),
        CheckConstraint("target_minor > 0 AND closes_at > proposed_at", name="fund_terms"),
        CheckConstraint("evidence_sha256 ~ '^[a-f0-9]{64}$'", name="evidence_digest"),
        CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        ForeignKeyConstraint(
            ["group_id", "cbo_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            name="fk_welfare_proposal_group",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["cbo_id", "branch_id"],
            ["uvse_organization.id", "uvse_organization.parent_id"],
            name="fk_welfare_proposal_cbo",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["beneficiary_membership_id", "beneficiary_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_welfare_proposal_beneficiary",
            ondelete="RESTRICT",
        ),
        Index("ix_welfare_proposal_group", "group_id", "proposed_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    group_id: Mapped[UUID]
    cbo_id: Mapped[UUID]
    branch_id: Mapped[UUID]
    proposer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    proposer_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    beneficiary_id: Mapped[UUID]
    beneficiary_membership_id: Mapped[UUID]
    purpose: Mapped[str] = mapped_column(String(24))
    target_minor: Mapped[int] = mapped_column(BigInteger)
    closes_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    allow_partial_before_target: Mapped[bool] = mapped_column(Boolean)
    evidence_id: Mapped[UUID]
    evidence_sha256: Mapped[str] = mapped_column(String(64))
    terms_sha256: Mapped[str] = mapped_column(String(64))
    proposed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class WelfareFund(Base):
    """Restricted welfare liability. Closure does not release any ledger funds."""

    __tablename__ = "uvse_finance_welfare_fund"
    __table_args__ = (
        CheckConstraint(
            "(closed_at IS NULL AND closed_audit_id IS NULL) OR "
            "(closed_at IS NOT NULL AND closed_at >= opened_at AND closed_audit_id IS NOT NULL)",
            name="closeout",
        ),
    )

    proposal_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_welfare_fund_proposal.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    ledger_account_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT"), unique=True
    )
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    opened_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    closed_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
