"""Immutable strike threshold and separately governed future MGR exclusion."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    FetchedValue,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

DISCIPLINE_RESOURCE = "finance_mgr_discipline_case"


class MerryGoRoundDisciplineCase(Base):
    __tablename__ = "uvse_finance_mgr_discipline_case"
    __table_args__ = (
        Index("ix_mgr_discipline_group_member", "group_id", "member_id"),
        ForeignKeyConstraint(
            ["membership_id", "member_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_mgr_discipline_case_member",
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "program_id", "member_id", "rotation_number", name="uq_mgr_discipline_rotation_member"
        ),
        CheckConstraint("rotation_number > 0", name="rotation"),
        CheckConstraint(
            "strike_one_id <> strike_two_id AND strike_one_id <> strike_three_id AND strike_two_id <> strike_three_id",
            name="strikes",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, server_default=text("gen_random_uuid()"))
    program_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT")
    )
    group_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    cbo_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    membership_id: Mapped[UUID]
    member_id: Mapped[UUID]
    rotation_number: Mapped[int]
    strike_one_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_recovery_attempt.obligation_id", ondelete="RESTRICT")
    )
    strike_two_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_recovery_attempt.obligation_id", ondelete="RESTRICT")
    )
    strike_three_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_recovery_attempt.obligation_id", ondelete="RESTRICT")
    )
    captured_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("clock_timestamp()")
    )


class MerryGoRoundDisciplineNotice(Base):
    __tablename__ = "uvse_finance_mgr_discipline_notice"
    __table_args__ = (
        UniqueConstraint("inbox_id", name="uq_mgr_discipline_notice_inbox"),
        UniqueConstraint("audit_id", name="uq_mgr_discipline_notice_audit"),
        CheckConstraint("observed_at IS NULL OR observed_at >= inbox_created_at", name="observed"),
    )

    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_discipline_case.id", ondelete="RESTRICT"), primary_key=True
    )
    inbox_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_notification_inbox.id", ondelete="RESTRICT")
    )
    audit_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"))
    inbox_created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("clock_timestamp()")
    )
    publication_xid: Mapped[str] = mapped_column(
        String(20), server_default=text("pg_current_xact_id()::text")
    )
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class MerryGoRoundDisciplineResponse(Base):
    __tablename__ = "uvse_finance_mgr_discipline_response"
    __table_args__ = (
        CheckConstraint("length(btrim(statement)) BETWEEN 1 AND 300", name="statement"),
        UniqueConstraint("audit_id", name="uq_mgr_discipline_response_audit"),
    )

    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_discipline_notice.case_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    statement: Mapped[str] = mapped_column(String(300))
    submitted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("clock_timestamp()")
    )
    audit_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"))


class MerryGoRoundDisciplineVote(Base):
    __tablename__ = "uvse_finance_mgr_discipline_vote"
    __table_args__ = (
        ForeignKeyConstraint(
            ["membership_id", "voter_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_mgr_discipline_voter_member",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("case_id", "office", "audit_id", name="uq_mgr_discipline_ballot_office"),
        UniqueConstraint("supersedes_audit_id", name="uq_mgr_discipline_ballot_successor"),
        ForeignKeyConstraint(
            ["case_id", "office", "supersedes_audit_id"],
            [
                "uvse_finance_mgr_discipline_vote.case_id",
                "uvse_finance_mgr_discipline_vote.office",
                "uvse_finance_mgr_discipline_vote.audit_id",
            ],
            name="fk_mgr_discipline_superseded_ballot",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "supersedes_audit_id IS DISTINCT FROM audit_id", name="not_self_superseded"
        ),
        Index(
            "uq_mgr_discipline_first_ballot",
            "case_id",
            "office",
            unique=True,
            postgresql_where=text("supersedes_audit_id IS NULL"),
        ),
        CheckConstraint("office IN ('chairperson','secretary','treasurer')", name="office"),
    )

    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_discipline_notice.case_id", ondelete="RESTRICT"),
    )
    office: Mapped[str] = mapped_column(String(24))
    appointment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    voter_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    person_key: Mapped[UUID]
    approved: Mapped[bool] = mapped_column(Boolean)
    voted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("clock_timestamp()")
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), primary_key=True
    )
    supersedes_audit_id: Mapped[UUID | None]


class MerryGoRoundDisciplineDecision(Base):
    __tablename__ = "uvse_finance_mgr_discipline_decision"
    __table_args__ = (
        UniqueConstraint("audit_id", name="uq_mgr_discipline_decision_audit"),
        CheckConstraint("fence_order > 0", name="fence_order"),
    )

    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_discipline_case.id", ondelete="RESTRICT"), primary_key=True
    )
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    confirmed: Mapped[bool] = mapped_column(Boolean)
    fence_order: Mapped[int] = mapped_column(BigInteger, server_default=FetchedValue())
    decided_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("clock_timestamp()")
    )
    audit_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"))


class MerryGoRoundDisciplineRosterSeal(Base):
    """Order a newly issued roster against confirmed Group discipline decisions."""

    __tablename__ = "uvse_finance_mgr_discipline_roster_seal"
    __table_args__ = (
        CheckConstraint("rotation_number > 0", name="rotation"),
        CheckConstraint("fence_order IS NULL OR fence_order > 0", name="fence_order"),
    )

    program_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT"), primary_key=True
    )
    rotation_number: Mapped[int] = mapped_column(primary_key=True)
    fence_order: Mapped[int | None] = mapped_column(BigInteger)
