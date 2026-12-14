"""Immutable evidence of one authorized post-grace wallet attempt and strike."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class MerryGoRoundRecoveryAttempt(Base):
    """Each committed row is one qualifying strike for the exact member and cycle."""

    __tablename__ = "uvse_finance_mgr_recovery_attempt"
    __table_args__ = (
        UniqueConstraint("cycle_id", "member_id", name="uq_mgr_recovery_strike_member_cycle"),
        CheckConstraint(
            "submitted_minor > 0 AND outstanding_before_minor > 0 "
            "AND eligible_minor >= 0 AND eligible_minor <= submitted_minor "
            "AND eligible_minor <= outstanding_before_minor AND applied_minor = eligible_minor "
            "AND remaining_minor = outstanding_before_minor - applied_minor",
            name="amounts",
        ),
        CheckConstraint(
            "(applied_minor > 0 AND allocation_id IS NOT NULL AND reason = 'collected') OR "
            "(applied_minor = 0 AND allocation_id IS NULL AND reason IN "
            "('wallet_frozen','no_available_funds','debit_limit_exhausted'))",
            name="result",
        ),
        CheckConstraint("rotation_number > 0 AND evaluated_at <= attempted_at", name="chronology"),
        Index("ix_mgr_recovery_strike_rotation", "program_id", "member_id", "rotation_number"),
    )

    obligation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_recovery_notice.obligation_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    mandate_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_recovery_mandate.id", ondelete="RESTRICT"),
        unique=True,
    )
    program_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT")
    )
    cycle_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_cycle.id", ondelete="RESTRICT")
    )
    member_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    rotation_number: Mapped[int]
    submitted_minor: Mapped[int] = mapped_column(BigInteger)
    outstanding_before_minor: Mapped[int] = mapped_column(BigInteger)
    eligible_minor: Mapped[int] = mapped_column(BigInteger)
    applied_minor: Mapped[int] = mapped_column(BigInteger)
    remaining_minor: Mapped[int] = mapped_column(BigInteger)
    reason: Mapped[str] = mapped_column(String(24))
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    attempted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    allocation_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_contribution_payment_allocation.id", ondelete="RESTRICT"),
        unique=True,
    )
    debit_limit_policy_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_debit_limit_policy.id", ondelete="RESTRICT")
    )
