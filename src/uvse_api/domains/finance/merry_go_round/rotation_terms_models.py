"""Durable authorization and consent for a future MGR rotation."""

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


class MerryGoRoundTermsProposal(Base):
    __tablename__ = "uvse_finance_mgr_terms_proposal"
    __table_args__ = (
        CheckConstraint("rotation_number >= 2", name="rotation"),
        CheckConstraint("amount_minor BETWEEN 3 AND 9000000000000000", name="amount"),
        CheckConstraint("recurrence IN ('weekly','monthly')", name="recurrence"),
        CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="digest"),
        ForeignKeyConstraint(
            ["proposer_membership_id", "proposer_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_mgr_terms_proposer_member",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("program_id", "rotation_number", name="uq_mgr_terms_program_rotation"),
        UniqueConstraint("audit_record_id", name="uq_mgr_terms_proposal_audit"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    program_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT")
    )
    group_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    rotation_number: Mapped[int]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    recurrence: Mapped[str] = mapped_column(String(16))
    terms_digest: Mapped[str] = mapped_column(String(64))
    proposer_id: Mapped[UUID]
    proposer_membership_id: Mapped[UUID]
    proposer_appointment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    proposed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )


class MerryGoRoundTermsVote(Base):
    __tablename__ = "uvse_finance_mgr_terms_vote"
    __table_args__ = (
        CheckConstraint("office IN ('chairperson','secretary','treasurer')", name="office"),
        ForeignKeyConstraint(
            ["membership_id", "voter_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_mgr_terms_voter_member",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("proposal_id", "voter_person_key", name="uq_mgr_terms_vote_person"),
        UniqueConstraint("proposal_id", "voter_id", name="uq_mgr_terms_vote_identity"),
        UniqueConstraint("audit_record_id", name="uq_mgr_terms_vote_audit"),
    )

    proposal_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_terms_proposal.id", ondelete="RESTRICT"), primary_key=True
    )
    office: Mapped[str] = mapped_column(String(24), primary_key=True)
    appointment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    voter_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    voter_person_key: Mapped[UUID]
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )


class MerryGoRoundTermsNotice(Base):
    __tablename__ = "uvse_finance_mgr_terms_notice"
    __table_args__ = (
        CheckConstraint(
            "(accepted_at IS NULL AND acceptance_audit_id IS NULL) OR "
            "(accepted_at IS NOT NULL AND acceptance_audit_id IS NOT NULL)",
            name="acceptance",
        ),
        ForeignKeyConstraint(
            ["membership_id", "identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_mgr_terms_notice_member",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("proposal_id", "identity_id", name="uq_mgr_terms_notice_identity"),
        UniqueConstraint("inbox_id", name="uq_mgr_terms_inbox"),
        UniqueConstraint("acceptance_audit_id", name="uq_mgr_terms_acceptance_audit"),
    )

    proposal_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_terms_proposal.id", ondelete="RESTRICT"), primary_key=True
    )
    membership_id: Mapped[UUID] = mapped_column(primary_key=True)
    identity_id: Mapped[UUID]
    inbox_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_notification_inbox.id", ondelete="RESTRICT")
    )
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    acceptance_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )


class MerryGoRoundTermsOutcome(Base):
    __tablename__ = "uvse_finance_mgr_terms_outcome"
    __table_args__ = (
        CheckConstraint(
            "(state = 'applied' AND cycle_id IS NOT NULL AND stale_reason IS NULL) OR "
            "(state = 'stale' AND cycle_id IS NULL AND stale_reason IS NOT NULL AND stale_reason IN "
            "('approvals_incomplete','authority_changed','not_all_members_accepted','roster_unavailable'))",
            name="state",
        ),
        UniqueConstraint("cycle_id", name="uq_mgr_terms_effective_cycle"),
        UniqueConstraint("audit_record_id", name="uq_mgr_terms_outcome_audit"),
    )

    proposal_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_terms_proposal.id", ondelete="RESTRICT"), primary_key=True
    )
    cycle_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_contribution_cycle.id", ondelete="RESTRICT")
    )
    state: Mapped[str] = mapped_column(String(12))
    stale_reason: Mapped[str | None] = mapped_column(String(32))
    resolved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
