"""Immutable Group merry-go-round recipient order and cycle rounds."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class MerryGoRoundRecipient(Base):
    """A participant's approved, immutable position in one Group rotation."""

    __tablename__ = "uvse_finance_merry_go_round_recipient"
    __table_args__ = (
        CheckConstraint("position > 0", name="position"),
        CheckConstraint("rotation_number > 0", name="rotation_number"),
        ForeignKeyConstraint(
            ["membership_id", "identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["program_id"], ["uvse_finance_contribution_program.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(["approved_by"], ["uvse_identity.id"], ondelete="RESTRICT"),
        UniqueConstraint(
            "program_id", "rotation_number", "position", name="uq_mgr_program_rotation_position"
        ),
        UniqueConstraint(
            "program_id",
            "rotation_number",
            "membership_id",
            name="uq_mgr_program_rotation_membership",
        ),
        UniqueConstraint("program_id", "id", name="uq_mgr_program_recipient"),
        Index("ix_uvse_merry_go_round_recipient_identity", "identity_id", "program_id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    program_id: Mapped[UUID]
    rotation_number: Mapped[int] = mapped_column(default=1, server_default="1")
    position: Mapped[int]
    membership_id: Mapped[UUID]
    identity_id: Mapped[UUID]
    approved_by: Mapped[UUID]
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class MerryGoRoundRound(Base):
    """A single cycle bound to exactly one locked recipient."""

    __tablename__ = "uvse_finance_merry_go_round_round"
    __table_args__ = (
        CheckConstraint("round_number > 0", name="round_number"),
        CheckConstraint(
            "state IN ('scheduled','collecting','release_pending','completed','cancelled')",
            name="state",
        ),
        ForeignKeyConstraint(
            ["program_id"], ["uvse_finance_contribution_program.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["cycle_id"], ["uvse_finance_contribution_cycle.id"], ondelete="RESTRICT"
        ),
        ForeignKeyConstraint(
            ["program_id", "recipient_id"],
            [
                "uvse_finance_merry_go_round_recipient.program_id",
                "uvse_finance_merry_go_round_recipient.id",
            ],
            ondelete="RESTRICT",
        ),
        UniqueConstraint("cycle_id", name="uq_mgr_round_cycle"),
        UniqueConstraint("program_id", "round_number", name="uq_mgr_round_number"),
        Index("ix_uvse_merry_go_round_program_state", "program_id", "state"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    program_id: Mapped[UUID]
    cycle_id: Mapped[UUID]
    round_number: Mapped[int]
    recipient_id: Mapped[UUID]
    state: Mapped[str] = mapped_column(
        String(24), default="collecting", server_default="collecting"
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class MerryGoRoundVoluntaryExit(Base):
    """Immutable member decision to leave after a fully settled rotation."""

    __tablename__ = "uvse_finance_merry_go_round_exit"
    __table_args__ = (
        ForeignKeyConstraint(
            ["program_id", "recipient_id"],
            [
                "uvse_finance_merry_go_round_recipient.program_id",
                "uvse_finance_merry_go_round_recipient.id",
            ],
            ondelete="RESTRICT",
        ),
        UniqueConstraint("recipient_id", name="uq_mgr_exit_recipient"),
        UniqueConstraint("audit_record_id", name="uq_mgr_exit_audit"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    program_id: Mapped[UUID]
    recipient_id: Mapped[UUID]
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    exited_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class MerryGoRoundEnrollment(Base):
    """A member's version-bound consent and review for one future rotation."""

    __tablename__ = "uvse_finance_mgr_enrollment"
    __table_args__ = (
        ForeignKeyConstraint(
            ["membership_id", "identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_mgr_enrollment_membership",
        ),
        UniqueConstraint(
            "program_id", "rotation_number", "identity_id", name="uq_mgr_enrollment_member"
        ),
        CheckConstraint(
            "state IN ('requested','approved','declined','applied','stale')", name="state"
        ),
        CheckConstraint("rotation_number > 1 AND revision > 0", name="version"),
        CheckConstraint("terms_program_version > 0 AND assigned_minor > 0", name="terms"),
        CheckConstraint("recurrence IN ('weekly','monthly')", name="recurrence"),
        CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        CheckConstraint(
            "(state = 'requested' AND reviewer_id IS NULL AND reviewer_assignment_id IS NULL "
            "AND reviewed_at IS NULL AND review_audit_id IS NULL) OR "
            "(state <> 'requested' AND reviewer_id IS NOT NULL AND reviewer_assignment_id IS NOT NULL "
            "AND reviewed_at IS NOT NULL AND reviewed_at >= requested_at "
            "AND review_audit_id IS NOT NULL)",
            name="review",
        ),
        CheckConstraint(
            "(state = 'applied' AND applied_cycle_id IS NOT NULL "
            "AND resolution_audit_id IS NOT NULL AND stale_reason IS NULL) OR "
            "(state = 'stale' AND applied_cycle_id IS NULL "
            "AND resolution_audit_id IS NOT NULL AND stale_reason IS NOT NULL) OR "
            "(state IN ('requested','approved','declined') AND applied_cycle_id IS NULL "
            "AND resolution_audit_id IS NULL AND stale_reason IS NULL)",
            name="resolution",
        ),
        Index("ix_mgr_enrollment_queue", "program_id", "rotation_number", "state"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    program_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT")
    )
    membership_id: Mapped[UUID]
    identity_id: Mapped[UUID]
    rotation_number: Mapped[int]
    terms_cycle_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_cycle.id", ondelete="RESTRICT")
    )
    terms_program_version: Mapped[int]
    assigned_minor: Mapped[int] = mapped_column(BigInteger)
    recurrence: Mapped[str] = mapped_column(String(16))
    terms_digest: Mapped[str] = mapped_column(String(64))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consent_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    state: Mapped[str] = mapped_column(String(16), default="requested", server_default="requested")
    revision: Mapped[int] = mapped_column(default=1, server_default="1")
    reviewer_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    reviewer_assignment_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    applied_cycle_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_finance_contribution_cycle.id",
            ondelete="RESTRICT",
            deferrable=True,
            initially="DEFERRED",
        )
    )
    resolution_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    stale_reason: Mapped[str | None] = mapped_column(String(64))
