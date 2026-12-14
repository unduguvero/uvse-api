"""Durable private recovery-notice evidence and exact own-wallet mandates."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

NOTICE_RESOURCE = "finance_contribution_cycle_participation"
MANDATE_RESOURCE = "finance_mgr_recovery_mandate"


class MerryGoRoundRecoveryNotice(Base):
    __tablename__ = "uvse_finance_mgr_recovery_notice"
    __table_args__ = (
        ForeignKeyConstraint(
            ["membership_id", "member_id"],
            ["uvse_membership.id", "uvse_membership.user_id"],
            name="fk_mgr_recovery_notice_member",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("inbox_id", name="uq_mgr_recovery_notice_inbox"),
        UniqueConstraint("audit_record_id", name="uq_mgr_recovery_notice_audit"),
    )

    obligation_id: Mapped[UUID] = mapped_column(
        ForeignKey(
            "uvse_finance_group_penalty_assessment.cycle_participation_id", ondelete="RESTRICT"
        ),
        primary_key=True,
    )
    member_id: Mapped[UUID]
    membership_id: Mapped[UUID]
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
    round_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_merry_go_round_round.id", ondelete="RESTRICT")
    )
    branch_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    escrow_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_contribution_escrow.id", ondelete="RESTRICT")
    )
    due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    inbox_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_notification_inbox.id", ondelete="RESTRICT")
    )
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    inbox_created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("clock_timestamp()")
    )
    publishing_transaction: Mapped[str] = mapped_column(
        String(20), server_default=text("pg_current_xact_id()::text")
    )


class MerryGoRoundRecoveryVisibility(Base):
    __tablename__ = "uvse_finance_mgr_recovery_visibility"

    obligation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_recovery_notice.obligation_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("clock_timestamp()")
    )


class MerryGoRoundRecoveryMandate(Base):
    __tablename__ = "uvse_finance_mgr_recovery_mandate"
    __table_args__ = (
        ForeignKeyConstraint(
            ["wallet_id", "member_id"],
            ["uvse_finance_wallet.id", "uvse_finance_wallet.identity_id"],
            name="fk_mgr_recovery_mandate_wallet_owner",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("authorization_audit_id", name="uq_mgr_recovery_mandate_authorization"),
        UniqueConstraint("revocation_audit_id", name="uq_mgr_recovery_mandate_revocation"),
        CheckConstraint("membership_version > 0", name="membership_version"),
        CheckConstraint(
            "maximum_minor > 0 AND maximum_minor <= outstanding_minor AND outstanding_minor <= assigned_minor",
            name="amounts",
        ),
        CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="digest"),
        CheckConstraint("expires_at > greatest(eligible_at, authorized_at)", name="window"),
        CheckConstraint(
            "(revoked_at IS NULL AND revocation_audit_id IS NULL) OR (revoked_at >= authorized_at AND revocation_audit_id IS NOT NULL AND revoked_at IS NOT NULL)",
            name="revocation",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    obligation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_recovery_visibility.obligation_id", ondelete="RESTRICT")
    )
    wallet_id: Mapped[UUID]
    member_id: Mapped[UUID]
    membership_version: Mapped[int]
    assigned_minor: Mapped[int] = mapped_column(BigInteger)
    outstanding_minor: Mapped[int] = mapped_column(BigInteger)
    maximum_minor: Mapped[int] = mapped_column(BigInteger)
    eligible_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    terms_digest: Mapped[str] = mapped_column(String(64))
    authorization_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    authorized_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("clock_timestamp()")
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revocation_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
