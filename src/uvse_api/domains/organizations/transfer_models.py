"""Binding evidence for a member's cross-CBO or cross-Branch move."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, String, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

TRANSFER_TABLE = "uvse_membership_transfer"
VOTE_TABLE = "uvse_membership_transfer_vote"
_ORGANIZATION = "uvse_organization.id"
_MEMBERSHIP = "uvse_membership.id"
_AUDIT = "uvse_audit_record.id"
_IDENTITY = "uvse_identity.id"


class MembershipTransfer(Base):
    __tablename__ = TRANSFER_TABLE
    __table_args__ = (
        CheckConstraint("source_cbo_id <> destination_cbo_id", name="different_cbos"),
        CheckConstraint("source_version > 0", name="source_version"),
        CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
        CheckConstraint("state IN ('pending','approved','rejected','cancelled')", name="state"),
        CheckConstraint(
            "(state = 'approved') = (destination_membership_id IS NOT NULL)", name="destination"
        ),
        CheckConstraint(
            "(state = 'pending' AND decided_at IS NULL AND decision_audit_id IS NULL) OR "
            "(state <> 'pending' AND decided_at IS NOT NULL AND decision_audit_id IS NOT NULL)",
            name="decision",
        ),
        Index(
            "uq_membership_transfer_pending",
            "source_membership_id",
            unique=True,
            postgresql_where=text("state = 'pending'"),
        ),
        Index("ix_membership_transfer_member", "member_id", "id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    member_id: Mapped[UUID] = mapped_column(ForeignKey(_IDENTITY, ondelete="RESTRICT"))
    source_membership_id: Mapped[UUID] = mapped_column(ForeignKey(_MEMBERSHIP, ondelete="RESTRICT"))
    source_version: Mapped[int]
    source_cbo_id: Mapped[UUID] = mapped_column(ForeignKey(_ORGANIZATION, ondelete="RESTRICT"))
    source_group_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(_ORGANIZATION, ondelete="RESTRICT")
    )
    source_branch_id: Mapped[UUID] = mapped_column(ForeignKey(_ORGANIZATION, ondelete="RESTRICT"))
    destination_cbo_id: Mapped[UUID] = mapped_column(ForeignKey(_ORGANIZATION, ondelete="RESTRICT"))
    destination_branch_id: Mapped[UUID] = mapped_column(
        ForeignKey(_ORGANIZATION, ondelete="RESTRICT")
    )
    foundation_id: Mapped[UUID] = mapped_column(ForeignKey(_ORGANIZATION, ondelete="RESTRICT"))
    terms_sha256: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(16))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    request_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey(_AUDIT, ondelete="RESTRICT"), unique=True
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(_AUDIT, ondelete="RESTRICT"), unique=True
    )
    destination_membership_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(_MEMBERSHIP, ondelete="RESTRICT"), unique=True
    )


class MembershipTransferVote(Base):
    __tablename__ = VOTE_TABLE
    __table_args__ = (
        UniqueConstraint("transfer_id", "reviewer_id", name="uq_membership_transfer_vote_reviewer"),
        CheckConstraint("side IN ('source','destination')", name="side"),
        CheckConstraint("decision IN ('approved','rejected')", name="decision"),
    )

    transfer_id: Mapped[UUID] = mapped_column(
        ForeignKey(f"{TRANSFER_TABLE}.id", ondelete="RESTRICT"), primary_key=True
    )
    side: Mapped[str] = mapped_column(String(12), primary_key=True)
    decision: Mapped[str] = mapped_column(String(12))
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey(_IDENTITY, ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(ForeignKey(_AUDIT, ondelete="RESTRICT"), unique=True)
