"""Immutable proof of a consented compensating member transfer."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

DISPUTE_SETTLEMENT_SOURCE = "finance.transfer.dispute_compensated"


class FinanceTransferDisputeSettlement(Base):
    __tablename__ = "uvse_finance_transfer_dispute_settlement"
    __table_args__ = (
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="terms"),
        CheckConstraint("scope_kind IN ('branch','foundation')", name="scope_kind"),
    )

    dispute_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_transfer_dispute.id", ondelete="RESTRICT"), primary_key=True
    )
    review_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    consent_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    scope_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    scope_kind: Mapped[str] = mapped_column(String(16))
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    reviewer_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    terms_sha256: Mapped[str] = mapped_column(String(64))
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    journal_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT"), unique=True
    )
    debit_limit_policy_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_debit_limit_policy.id", ondelete="RESTRICT")
    )
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    posted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
