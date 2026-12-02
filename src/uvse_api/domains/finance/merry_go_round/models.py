"""Immutable Group merry-go-round recipient order and cycle rounds."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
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
