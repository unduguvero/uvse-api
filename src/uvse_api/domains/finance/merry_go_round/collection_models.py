"""Immutable consent and outcome evidence for one MGR wallet installment."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    String,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class MerryGoRoundWalletMandate(Base):
    __tablename__ = "uvse_finance_mgr_wallet_mandate"
    __table_args__ = (
        ForeignKeyConstraint(
            ["membership_id", "identity_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_mgr_wallet_mandate_membership",
            ondelete="RESTRICT",
        ),
        Index("ix_uvse_mgr_wallet_mandate_owner", "cycle_id", "identity_id"),
        Index(
            "ix_uvse_mgr_wallet_mandate_priority",
            "wallet_id",
            "due_at",
            "id",
            postgresql_where="state = 'authorized'",
        ),
        CheckConstraint("maximum_minor > 0 AND maximum_minor <= assigned_minor", name="amount"),
        CheckConstraint(
            "consent_version = 1 AND program_version > 0 AND security_version > 0 AND consent_digest ~ '^[a-f0-9]{64}$'",
            name="terms",
        ),
        CheckConstraint("starts_at < due_at AND authorized_at < due_at", name="window"),
        CheckConstraint(
            "(state = 'authorized' AND resolved_at IS NULL AND resolution_audit_id IS NULL "
            "AND reason_code IS NULL) OR "
            "(state IN ('collected','revoked','skipped') AND resolved_at >= authorized_at "
            "AND resolved_at IS NOT NULL AND resolution_audit_id IS NOT NULL "
            "AND ((state = 'skipped' AND reason_code IS NOT NULL AND reason_code IN "
            "('window_closed','scope_changed','terms_changed','already_funded',"
            "'wallet_unavailable','no_available_funds','debit_limit_unavailable','member_restricted')) OR "
            "(state <> 'skipped' AND reason_code IS NULL)))",
            name="resolution",
        ),
        CheckConstraint(
            "(state = 'collected' AND allocation_id IS NOT NULL AND resolved_at < due_at "
            "AND resolved_at >= greatest(starts_at, due_at - interval '6 hours')) OR "
            "(state <> 'collected' AND allocation_id IS NULL AND debit_limit_policy_id IS NULL)",
            name="collection",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_cycle_participation.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    group_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    program_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_program.id", ondelete="RESTRICT")
    )
    cycle_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_cycle.id", ondelete="RESTRICT")
    )
    participation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_participation.id", ondelete="RESTRICT")
    )
    identity_id: Mapped[UUID]
    membership_id: Mapped[UUID]
    wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    consent_version: Mapped[int]
    program_version: Mapped[int]
    security_version: Mapped[int]
    consent_digest: Mapped[str] = mapped_column(String(64))
    assigned_minor: Mapped[int] = mapped_column(BigInteger)
    maximum_minor: Mapped[int] = mapped_column(BigInteger)
    starts_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    authorized_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    authorization_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    state: Mapped[str] = mapped_column(String(12))
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resolution_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    reason_code: Mapped[str | None] = mapped_column(String(32))
    allocation_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_contribution_payment_allocation.id", ondelete="RESTRICT"),
        unique=True,
    )
    debit_limit_policy_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_debit_limit_policy.id", ondelete="RESTRICT")
    )
