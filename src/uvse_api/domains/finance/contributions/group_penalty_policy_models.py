"""Immutable Group late-penalty revisions and executive-seat approvals."""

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
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FinanceGroupPenaltyPolicyProposal(Base):
    __tablename__ = "uvse_finance_group_penalty_policy_proposal"
    __table_args__ = (
        CheckConstraint("from_version >= 1", name="prior_version"),
        CheckConstraint("amount_minor BETWEEN 1 AND 9000000000000000", name="amount"),
        CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="digest"),
        ForeignKeyConstraint(
            ["membership_id", "proposer_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_penalty_policy_proposer_membership",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("audit_record_id", name="uq_penalty_policy_proposal_audit"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    group_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    from_version: Mapped[int]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    terms_digest: Mapped[str] = mapped_column(String(64))
    proposer_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    appointment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    proposed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("clock_timestamp()")
    )


class FinanceGroupPenaltyPolicyVote(Base):
    __tablename__ = "uvse_finance_group_penalty_policy_vote"
    __table_args__ = (
        CheckConstraint("office IN ('chairperson','secretary','treasurer')", name="office"),
        ForeignKeyConstraint(
            ["membership_id", "voter_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_penalty_policy_voter_membership",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("proposal_id", "voter_id", name="uq_penalty_policy_voter"),
        UniqueConstraint("proposal_id", "person_key", name="uq_penalty_policy_person"),
        UniqueConstraint("audit_record_id", name="uq_penalty_policy_vote_audit"),
    )

    proposal_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_group_penalty_policy_proposal.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    office: Mapped[str] = mapped_column(String(24), primary_key=True)
    voter_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    person_key: Mapped[UUID]
    appointment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    approved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("clock_timestamp()")
    )


class FinanceGroupPenaltyPolicyVersion(Base):
    __tablename__ = "uvse_finance_group_penalty_policy_version"
    __table_args__ = (
        CheckConstraint("version >= 2", name="version"),
        UniqueConstraint("group_id", "version", name="uq_penalty_policy_group_version"),
        UniqueConstraint("audit_record_id", name="uq_penalty_policy_version_audit"),
    )

    proposal_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_group_penalty_policy_proposal.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    group_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    version: Mapped[int]
    published_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("clock_timestamp()")
    )
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )


class FinanceGroupPenaltyRotationPolicy(Base):
    """The published policy pinned when the first round sealed its new roster."""

    __tablename__ = "uvse_finance_group_penalty_rotation_policy"
    __table_args__ = (
        CheckConstraint("rotation_number > 0", name="rotation"),
        ForeignKeyConstraint(
            ["first_round_id"],
            ["uvse_finance_merry_go_round_round.id"],
            ondelete="RESTRICT",
            deferrable=True,
            initially="DEFERRED",
        ),
        UniqueConstraint("first_round_id", name="uq_penalty_policy_rotation_round"),
    )

    program_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT"), primary_key=True
    )
    rotation_number: Mapped[int] = mapped_column(primary_key=True)
    first_round_id: Mapped[UUID]
    policy_proposal_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_group_penalty_policy_version.proposal_id", ondelete="RESTRICT")
    )
    sealed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
