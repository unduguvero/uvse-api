"""Durable Grow contribution schedule cursors and immutable due installments."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FinanceGrowContributionSchedule(Base):
    __tablename__ = "uvse_finance_grow_contribution_schedule"
    __table_args__ = (
        CheckConstraint(
            "(next_installment IS NULL AND next_due_at IS NULL AND next_check_at IS NULL) OR "
            "(next_installment IS NOT NULL AND next_installment > 0 AND next_due_at IS NOT NULL "
            "AND next_check_at IS NOT NULL AND next_check_at >= next_due_at "
            "AND unsupported_audit_id IS NULL)",
            name="cursor",
        ),
        Index("ix_grow_contribution_schedule_due", "next_check_at", "mandate_id"),
    )

    mandate_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_grow_contribution_mandate.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    next_installment: Mapped[int | None]
    next_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_check_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    unsupported_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class FinanceGrowContributionObligation(Base):
    __tablename__ = "uvse_finance_grow_contribution_obligation"
    __table_args__ = (
        CheckConstraint("installment > 0 AND amount_minor > 0", name="installment"),
        CheckConstraint("recorded_at >= due_at", name="due"),
        UniqueConstraint("enrollment_id", "installment", name="uq_grow_contribution_installment"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    mandate_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_grow_contribution_mandate.id", ondelete="RESTRICT")
    )
    enrollment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_grow_program_enrollment.id", ondelete="RESTRICT")
    )
    installment: Mapped[int]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
