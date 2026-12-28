"""Immutable lineage from a completed target to a separate owner-funded goal."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class ContributionGoalTranche(Base):
    __tablename__ = "uvse_finance_goal_tranche"
    __table_args__ = (
        CheckConstraint("source_cycle_id <> tranche_cycle_id", name="distinct_cycles"),
        CheckConstraint("source_version > 0", name="source_version"),
        CheckConstraint("target_minor > 0 AND due_at > opened_at", name="terms"),
        ForeignKeyConstraint(
            ["membership_id", "owner_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            ondelete="RESTRICT",
            name="fk_goal_tranche_membership",
        ),
        UniqueConstraint("tranche_cycle_id", name="uq_goal_tranche_new_cycle"),
        UniqueConstraint("audit_id", name="uq_goal_tranche_audit"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    source_cycle_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_cycle.id", ondelete="RESTRICT")
    )
    tranche_cycle_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_cycle.id", ondelete="RESTRICT")
    )
    owner_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    source_version: Mapped[int]
    target_minor: Mapped[int] = mapped_column(BigInteger)
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"))
