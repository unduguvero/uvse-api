"""Retain requests and decisions for exact late-credit payouts after voluntary exit."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, DateTime, ForeignKey, Index, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

LATE_PAYOUT_RESOURCE = "finance_exit_payout_case"


class FormerMemberLatePayout(Base):
    __tablename__ = "uvse_finance_exit_payout_case"
    __table_args__ = (
        CheckConstraint(
            "principal_minor > 0 AND principal_minor % 100 = 0 AND fee_minor >= 0 "
            "AND gross_minor = principal_minor + fee_minor",
            name="split",
        ),
        CheckConstraint("terms_sha256 ~ '^[0-9a-f]{64}$'", name="digest"),
        Index("ix_exit_payout_completion", "completion_id", "requested_at"),
        Index(
            "uq_exit_payout_root_credit",
            "credit_entry_id",
            unique=True,
            postgresql_where=text("replaces_case_id IS NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True)
    completion_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_member_exit_completion.case_id", ondelete="RESTRICT")
    )
    credit_entry_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_entry.id", ondelete="RESTRICT")
    )
    replaces_case_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_exit_payout_case.id", ondelete="RESTRICT"), unique=True
    )
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    destination_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_withdrawal_destination.id", ondelete="RESTRICT")
    )
    destination_ciphertext: Mapped[str] = mapped_column(Text, deferred=True)
    destination_last_four: Mapped[str] = mapped_column(String(4))
    fee_policy_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_fee_policy.id", ondelete="RESTRICT")
    )
    request_session_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )
    request_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    gross_minor: Mapped[int] = mapped_column(BigInteger)
    principal_minor: Mapped[int] = mapped_column(BigInteger)
    fee_minor: Mapped[int] = mapped_column(BigInteger)
    terms_sha256: Mapped[str] = mapped_column(String(64))
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


type LatePayoutDecision = Literal["approved", "declined"]


class FormerMemberLatePayoutReview(Base):
    __tablename__ = "uvse_finance_exit_payout_review"
    __table_args__ = (
        CheckConstraint("decision IN ('approved','declined')", name="decision"),
        CheckConstraint("reviewer_person_id <> member_person_id", name="independence"),
    )

    case_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_exit_payout_case.id", ondelete="RESTRICT"), primary_key=True
    )
    reviewer_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    reviewer_person_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_verified_person.id", ondelete="RESTRICT")
    )
    member_person_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_verified_person.id", ondelete="RESTRICT")
    )
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    review_session_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )
    review_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    decision: Mapped[LatePayoutDecision] = mapped_column(String(8))
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
