"""Private savings recovery terms and independently accepted mandates."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Index, String, text
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

SAVINGS_NOTICE_RESOURCE = "finance_mgr_savings_recovery_notice"
SAVINGS_MANDATE_RESOURCE = "finance_mgr_savings_recovery_mandate"
SAVINGS_MANDATE_AUTHORIZED = "finance.contribution.mgr.savings_mandate_authorized"
SAVINGS_MANDATE_REVOKED = "finance.contribution.mgr.savings_mandate_revoked"


class MerryGoRoundSavingsRecoveryNotice(Base):
    __tablename__ = "uvse_finance_mgr_savings_recovery_notice"
    __table_args__ = (
        CheckConstraint("membership_version > 0", name="version"),
        CheckConstraint("maximum_minor BETWEEN 1 AND 9000000000000000", name="amount"),
        CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="digest"),
        CheckConstraint("expires_at > created_at", name="expiry"),
        CheckConstraint("observed_at IS NULL OR observed_at >= created_at", name="observation"),
        Index("ix_mgr_savings_recovery_obligation", "obligation_id", "expires_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    obligation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_recovery_attempt.obligation_id", ondelete="RESTRICT")
    )
    member_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    membership_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_membership.id", ondelete="RESTRICT")
    )
    group_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    membership_version: Mapped[int]
    savings_account_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_savings_account.id", ondelete="RESTRICT")
    )
    savings_ledger_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_account.id", ondelete="RESTRICT")
    )
    inbox_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_notification_inbox.id", ondelete="RESTRICT"), unique=True
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    maximum_minor: Mapped[int] = mapped_column(BigInteger)
    terms_digest: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("clock_timestamp()")
    )
    publishing_transaction: Mapped[str] = mapped_column(
        String(20), server_default=text("pg_current_xact_id()::text")
    )
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class MerryGoRoundSavingsRecoveryMandate(Base):
    __tablename__ = "uvse_finance_mgr_savings_recovery_mandate"
    __table_args__ = (
        CheckConstraint("terms_digest ~ '^[a-f0-9]{64}$'", name="digest"),
        CheckConstraint("authorizing_generation > 0", name="session_generation"),
        CheckConstraint(
            "(revoked_at IS NULL AND revocation_audit_id IS NULL) OR "
            "(revoked_at IS NOT NULL AND revoked_at >= authorized_at AND revocation_audit_id IS NOT NULL)",
            name="revocation",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    notice_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_mgr_savings_recovery_notice.id", ondelete="RESTRICT"), unique=True
    )
    authorizing_session_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )
    authorizing_generation: Mapped[int] = mapped_column(BigInteger)
    eligible_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    terms_digest: Mapped[str] = mapped_column(String(64))
    authorization_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    authorized_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=text("clock_timestamp()")
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revocation_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
