"""Append-only terms history for continuing an owner-funded personal goal."""

from datetime import datetime
from uuid import UUID, uuid4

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


class ContributionGoalContinuation(Base):
    __tablename__ = "uvse_finance_goal_continuation"
    __table_args__ = (
        ForeignKeyConstraint(
            ["membership_id", "owner_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_goal_continuation_membership",
        ),
        UniqueConstraint("cycle_id", "previous_version", name="uq_goal_continuation_revision"),
        CheckConstraint("previous_version > 0", name="previous_version"),
        CheckConstraint("retained_minor > 0", name="retained"),
        CheckConstraint(
            "(action = 'extend' AND target_minor = retained_minor AND due_at > previous_due_at) OR "
            "(action = 'rollover' AND target_minor > retained_minor AND due_at >= previous_due_at)",
            name="terms",
        ),
        CheckConstraint("due_at > approved_at", name="window"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    cycle_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_cycle.id", ondelete="RESTRICT")
    )
    owner_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    action: Mapped[str] = mapped_column(String(8))
    previous_version: Mapped[int]
    retained_minor: Mapped[int] = mapped_column(BigInteger)
    target_minor: Mapped[int] = mapped_column(BigInteger)
    previous_due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
