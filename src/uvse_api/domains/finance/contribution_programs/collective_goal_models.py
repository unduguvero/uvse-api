"""Immutable collective-goal business disclosures and executive ballots."""

from datetime import date, datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    String,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.infrastructure.database.base import Base


class CollectiveGoalPlan(Base):
    """An exact disclosure of a collective goal's requested business budget."""

    __tablename__ = "uvse_finance_collective_goal_plan"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "organization_kind"],
            ["uvse_organization.id", "uvse_organization.kind"],
            name="fk_collective_goal_plan_scope",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["proposer_membership_id", "proposer_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_collective_goal_plan_proposer",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["beneficiary_membership_id", "beneficiary_identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_collective_goal_plan_beneficiary_member",
            ondelete="RESTRICT",
        ),
        CheckConstraint("organization_kind IN ('group', 'cbo')", name="scope_kind"),
        CheckConstraint("revision > 0 AND goal_version > 0", name="versions"),
        CheckConstraint(
            f"goal_target_minor BETWEEN 1 AND {MAX_MINOR_UNITS} "
            f"AND budget_minor BETWEEN 1 AND {MAX_MINOR_UNITS}",
            name="amounts",
        ),
        CheckConstraint("length(btrim(purpose)) BETWEEN 1 AND 300", name="purpose"),
        CheckConstraint("length(btrim(objective)) BETWEEN 1 AND 1000", name="objective"),
        CheckConstraint("ends_on >= starts_on", name="timeline"),
        CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        CheckConstraint(
            "jsonb_typeof(evidence_refs) = 'array' AND jsonb_array_length(evidence_refs) BETWEEN 1 AND 8",
            name="evidence_refs",
        ),
        CheckConstraint(
            "(beneficiary_identity_id IS NOT NULL AND beneficiary_membership_id IS NOT NULL "
            "AND beneficiary_organization_id IS NULL) OR "
            "(beneficiary_identity_id IS NULL AND beneficiary_membership_id IS NULL "
            "AND beneficiary_organization_id IS NOT NULL AND beneficiary_organization_id = organization_id)",
            name="beneficiary",
        ),
        UniqueConstraint("goal_id", "revision", name="uq_collective_goal_plan_revision"),
        UniqueConstraint("audit_record_id", name="uq_collective_goal_plan_audit"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    goal_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT")
    )
    revision: Mapped[int]
    goal_version: Mapped[int]
    organization_id: Mapped[UUID]
    organization_kind: Mapped[str] = mapped_column(String(16))
    proposer_id: Mapped[UUID]
    proposer_membership_id: Mapped[UUID]
    proposer_appointment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    beneficiary_identity_id: Mapped[UUID | None]
    beneficiary_membership_id: Mapped[UUID | None]
    beneficiary_organization_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    goal_target_minor: Mapped[int] = mapped_column(BigInteger)
    budget_minor: Mapped[int] = mapped_column(BigInteger)
    purpose: Mapped[str] = mapped_column(String(300))
    objective: Mapped[str] = mapped_column(String(1000))
    starts_on: Mapped[date] = mapped_column(Date)
    ends_on: Mapped[date] = mapped_column(Date)
    evidence_refs: Mapped[list[dict[str, str]]] = mapped_column(JSONB)
    terms_digest: Mapped[str] = mapped_column(String(64))
    proposed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )


class CollectiveGoalPlanVote(Base):
    """One exact decision from each currently authorized executive seat."""

    __tablename__ = "uvse_finance_collective_goal_plan_vote"
    __table_args__ = (
        ForeignKeyConstraint(
            ["voter_membership_id", "voter_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_collective_goal_vote_member",
            ondelete="RESTRICT",
        ),
        CheckConstraint("office IN ('chairperson', 'secretary', 'treasurer')", name="office"),
        CheckConstraint("decision IN ('approve', 'decline')", name="decision"),
        UniqueConstraint("plan_id", "voter_id", name="uq_collective_goal_vote_identity"),
        UniqueConstraint("plan_id", "voter_person_key", name="uq_collective_goal_vote_person"),
        UniqueConstraint("audit_record_id", name="uq_collective_goal_vote_audit"),
    )

    plan_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_collective_goal_plan.id", ondelete="RESTRICT"), primary_key=True
    )
    office: Mapped[str] = mapped_column(String(16), primary_key=True)
    office_appointment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    voter_id: Mapped[UUID]
    voter_membership_id: Mapped[UUID]
    voter_person_key: Mapped[UUID]
    decision: Mapped[str] = mapped_column(String(8))
    voted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
