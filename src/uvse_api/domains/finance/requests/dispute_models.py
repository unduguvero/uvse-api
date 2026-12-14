"""Immutable intake for a member's disputed posted transfer allocation."""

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


class FinanceTransferDispute(Base):
    __tablename__ = "uvse_finance_transfer_dispute"
    __table_args__ = (
        UniqueConstraint(
            "transfer_id", "destination_wallet_id", name="uq_finance_transfer_dispute_leg"
        ),
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint(
            "reason IN ('incorrect_recipient','incorrect_amount','duplicate_transfer','other')",
            name="reason",
        ),
        CheckConstraint(
            "(evidence_id IS NULL AND evidence_sha256 IS NULL) OR "
            "(evidence_id IS NOT NULL AND evidence_sha256 IS NOT NULL AND evidence_sha256 ~ '^[0-9a-f]{64}$')",
            name="private_evidence",
        ),
        Index("ix_finance_transfer_dispute_sender", "opened_by", "opened_at", "id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    transfer_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_request.id", ondelete="RESTRICT")
    )
    original_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT")
    )
    destination_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    opened_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    reason: Mapped[str] = mapped_column(String(24))
    evidence_id: Mapped[UUID | None]
    evidence_sha256: Mapped[str | None] = mapped_column(String(64))
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    opened_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
