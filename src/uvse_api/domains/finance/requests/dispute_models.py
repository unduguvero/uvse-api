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


class FinanceTransferDisputeScope(Base):
    """The one retained original-scope determination at intake or migration."""

    __tablename__ = "uvse_finance_transfer_dispute_scope"
    __table_args__ = (CheckConstraint("provenance_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),)

    dispute_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_transfer_dispute.id", ondelete="RESTRICT"), primary_key=True
    )
    provenance_sha256: Mapped[str | None] = mapped_column(String(64))


class FinanceTransferDisputeReview(Base):
    """One independently authorized decision and the terms of the recipient offer."""

    __tablename__ = "uvse_finance_transfer_dispute_review"
    __table_args__ = (
        CheckConstraint("decision IN ('approved','declined')", name="decision"),
        CheckConstraint("expires_at > reviewed_at", name="expiry"),
        CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
    )

    dispute_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_transfer_dispute.id", ondelete="RESTRICT"), primary_key=True
    )
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    reviewer_assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    scope_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    decision: Mapped[str] = mapped_column(String(12))
    approval_policy_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_approval_policy.id", ondelete="RESTRICT")
    )
    terms_sha256: Mapped[str] = mapped_column(String(64))
    actor_session_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )
    reviewed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class FinanceTransferDisputeConsent(Base):
    """Voluntary receipt for the exact original recipient and disclosed terms."""

    __tablename__ = "uvse_finance_transfer_dispute_consent"
    __table_args__ = (
        CheckConstraint("decision IN ('authorized','declined')", name="decision"),
        CheckConstraint("expires_at > authorized_at", name="expiry"),
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
    )

    dispute_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_transfer_dispute_review.dispute_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    recipient_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    destination_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    decision: Mapped[str] = mapped_column(String(12))
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    terms_sha256: Mapped[str] = mapped_column(String(64))
    actor_session_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )
    authorized_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )


class FinanceTransferDisputeRevocation(Base):
    """An immutable withdrawal of recipient authorization before settlement."""

    __tablename__ = "uvse_finance_transfer_dispute_revocation"
    __table_args__ = (CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),)

    dispute_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_transfer_dispute_consent.dispute_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    recipient_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    terms_sha256: Mapped[str] = mapped_column(String(64))
    actor_session_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )
    revoked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
