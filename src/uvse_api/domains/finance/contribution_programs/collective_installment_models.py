"""Collective installment budget reservations and independent approval evidence."""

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
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.infrastructure.database.base import Base


class CollectiveGoalInstallment(Base):
    """A nonspendable reservation against one exact plan and its beneficiary."""

    __tablename__ = "uvse_finance_collective_installment"
    __table_args__ = (
        ForeignKeyConstraint(
            ["requester_membership_id", "requester_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_collective_installment_requester",
            ondelete="RESTRICT",
        ),
        CheckConstraint(f"amount_minor BETWEEN 1 AND {MAX_MINOR_UNITS}", name="amount_minor"),
        CheckConstraint("length(btrim(purpose)) BETWEEN 1 AND 300", name="purpose"),
        CheckConstraint("evidence_sha256 ~ '^[a-f0-9]{64}$'", name="evidence_digest"),
        CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        UniqueConstraint(
            "plan_id", "installment_reference_id", name="uq_collective_installment_ref"
        ),
        UniqueConstraint(
            "plan_id", "evidence_reference_id", name="uq_collective_installment_evidence"
        ),
        UniqueConstraint(
            "plan_id", "evidence_sha256", name="uq_collective_installment_evidence_hash"
        ),
        UniqueConstraint("audit_record_id", name="uq_collective_installment_audit"),
        Index("ix_collective_installment_goal_plan", "goal_id", "plan_id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    goal_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT")
    )
    plan_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_collective_goal_plan.id", ondelete="RESTRICT")
    )
    requester_id: Mapped[UUID]
    requester_membership_id: Mapped[UUID]
    requester_appointment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    installment_reference_id: Mapped[UUID]
    evidence_reference_id: Mapped[UUID]
    evidence_sha256: Mapped[str] = mapped_column(String(64))
    purpose: Mapped[str] = mapped_column(String(300))
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    terms_digest: Mapped[str] = mapped_column(String(64))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )


class CollectiveGoalInstallmentDecision(Base):
    """An independent scoped decision on the immutable installment request."""

    __tablename__ = "uvse_finance_collective_installment_decision"
    __table_args__ = (
        CheckConstraint("decision IN ('approve', 'decline')", name="decision"),
        UniqueConstraint("audit_record_id", name="uq_collective_installment_decision_audit"),
    )

    installment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_collective_installment.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    reviewer_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    decision: Mapped[str] = mapped_column(String(8))
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
