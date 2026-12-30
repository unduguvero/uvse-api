"""Group decisions and exclusive Group penalty settlement evidence."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FinanceGroupGovernanceCase(Base):
    """The exact terms of an executive proposal once submitted for a vote."""

    __tablename__ = "uvse_finance_group_governance_case"
    __table_args__ = (
        CheckConstraint("kind = 'penalty_waiver'", name="kind"),
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("length(btrim(reason)) BETWEEN 1 AND 300", name="reason"),
        CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        ForeignKeyConstraint(
            ["proposer_membership_id", "proposer_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_group_governance_proposer_membership",
        ),
        UniqueConstraint("audit_record_id", name="uq_group_governance_case_audit"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(24))
    group_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    subject_id: Mapped[UUID]
    beneficiary_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    proposer_id: Mapped[UUID]
    proposer_membership_id: Mapped[UUID]
    proposer_appointment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    reason: Mapped[str] = mapped_column(String(300))
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    terms_digest: Mapped[str] = mapped_column(String(64))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    proposed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FinanceGroupGovernanceVote(Base):
    """An immutable affirmative vote for one seat by one distinct person."""

    __tablename__ = "uvse_finance_group_governance_vote"
    __table_args__ = (
        CheckConstraint("office IN ('chairperson','secretary','treasurer')", name="office"),
        ForeignKeyConstraint(
            ["voter_membership_id", "voter_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_group_governance_voter_membership",
        ),
        UniqueConstraint("case_id", "voter_id", name="uq_group_governance_case_voter"),
        UniqueConstraint("case_id", "voter_person_key", name="uq_group_governance_case_person"),
        UniqueConstraint("audit_record_id", name="uq_group_governance_vote_audit"),
    )

    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_group_governance_case.id", ondelete="RESTRICT"), primary_key=True
    )
    office: Mapped[str] = mapped_column(String(24), primary_key=True)
    office_appointment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    voter_id: Mapped[UUID]
    voter_membership_id: Mapped[UUID]
    voter_person_key: Mapped[UUID]
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FinanceGroupPenaltyWaiver(Base):
    """An assessed obligation resolved without a payment or a journal."""

    __tablename__ = "uvse_finance_group_penalty_waiver"
    __table_args__ = (
        UniqueConstraint("case_id", name="uq_group_penalty_waiver_case"),
        UniqueConstraint("audit_record_id", name="uq_group_penalty_waiver_audit"),
    )

    assessment_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "uvse_finance_group_penalty_assessment.cycle_participation_id", ondelete="RESTRICT"
        ),
        primary_key=True,
    )
    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_group_governance_case.id", ondelete="RESTRICT")
    )
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    waived_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class FinanceGroupPenaltyResolution(Base):
    """A single shared database uniqueness boundary for payment and waiver."""

    __tablename__ = "uvse_finance_group_penalty_resolution"
    __table_args__ = (CheckConstraint("kind IN ('paid','waived')", name="kind"),)

    assessment_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "uvse_finance_group_penalty_assessment.cycle_participation_id", ondelete="RESTRICT"
        ),
        primary_key=True,
    )
    kind: Mapped[str] = mapped_column(String(8))
