"""Keep voluntary exit requests and their point-in-time reviews immutable."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, Index, String
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

MEMBER_EXIT_RESOURCE = "finance_member_exit_case"

type ExitOutcome = Literal["resolution_required", "reviewed_clear", "withdrawn"]


class MemberExitCase(Base):
    __tablename__ = "uvse_finance_member_exit_case"
    __table_args__ = (
        Index("ix_member_exit_membership", "membership_id", "membership_version"),
        CheckConstraint("membership_version > 0", name="membership_version"),
        Index("ix_member_exit_owner", "member_id", "id"),
        Index("ix_member_exit_branch", "branch_id", "foundation_id", "id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    member_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    membership_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_membership.id", ondelete="RESTRICT")
    )
    membership_version: Mapped[int]
    checklist_nonce: Mapped[UUID]
    branch_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    foundation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    session_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_session.id", ondelete="RESTRICT"))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class MemberExitReview(Base):
    __tablename__ = "uvse_finance_member_exit_review"
    __table_args__ = (
        CheckConstraint("number > 0", name="number"),
        CheckConstraint("checklist_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
        CheckConstraint(
            "(outcome = 'resolution_required' AND assignment_id IS NOT NULL AND cardinality(blockers) > 0) OR "
            "(outcome = 'reviewed_clear' AND assignment_id IS NOT NULL AND cardinality(blockers) = 0) OR "
            "(outcome = 'withdrawn' AND assignment_id IS NULL AND cardinality(blockers) = 0)",
            name="outcome",
        ),
    )

    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_member_exit_case.id", ondelete="RESTRICT"), primary_key=True
    )
    number: Mapped[int] = mapped_column(primary_key=True)
    outcome: Mapped[ExitOutcome] = mapped_column(String(24))
    blockers: Mapped[list[str]] = mapped_column(ARRAY(String(48)))
    checklist_sha256: Mapped[str] = mapped_column(String(64))
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    session_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_session.id", ondelete="RESTRICT"))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class MemberExitCompletion(Base):
    """Immutable evidence for the owner’s restricted access to their original wallet receipts."""

    __tablename__ = "uvse_finance_member_exit_completion"
    __table_args__ = (
        ForeignKeyConstraint(
            ["case_id", "review_number"],
            ["uvse_finance_member_exit_review.case_id", "uvse_finance_member_exit_review.number"],
            name="fk_member_exit_completion_review",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["wallet_id", "member_id"],
            ["uvse_finance_wallet.id", "uvse_finance_wallet.identity_id"],
            name="fk_member_exit_completion_wallet_owner",
            ondelete="RESTRICT",
        ),
    )

    case_id: Mapped[UUID] = mapped_column(primary_key=True)
    review_number: Mapped[int]
    member_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT"), unique=True
    )
    wallet_id: Mapped[UUID | None] = mapped_column(unique=True)
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    completed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
