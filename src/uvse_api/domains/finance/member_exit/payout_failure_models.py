"""Retained evidence and independent authority for a late-credit hold release."""

from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

LATE_PAYOUT_FAILURE_RESOURCE = "finance_exit_payout_failure"


class FinanceExitPayoutFailure(Base):
    __tablename__ = "uvse_finance_exit_payout_failure"
    __table_args__ = (
        CheckConstraint(
            "principal_minor > 0 AND body_digest ~ '^[0-9a-f]{64}$' "
            "AND terms_sha256 ~ '^[0-9a-f]{64}$'",
            name="evidence",
        ),
        CheckConstraint(
            "(proposal_audit_id IS NULL) = (proposal_session_id IS NULL) AND "
            "(proposal_audit_id IS NULL) = (proposal_person_id IS NULL) AND "
            "(proposal_audit_id IS NULL) = (proposal_grant_id IS NULL) AND "
            "(decision_audit_id IS NULL) = (decision_session_id IS NULL) AND "
            "(decision_audit_id IS NULL) = (decision_person_id IS NULL) AND "
            "(decision_audit_id IS NULL) = (decision_grant_id IS NULL) AND "
            "(decision_audit_id IS NULL) = (posted_before_minor IS NULL) AND "
            "(decision_audit_id IS NULL OR proposal_audit_id IS NOT NULL)",
            name="governance",
        ),
    )

    intent_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_payout_intent.id", ondelete="RESTRICT"), primary_key=True
    )
    evidence_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    originator_conversation_id: Mapped[str] = mapped_column(String(80))
    conversation_id: Mapped[str] = mapped_column(String(80))
    query_originator_conversation_id: Mapped[str] = mapped_column(String(80), unique=True)
    query_conversation_id: Mapped[str] = mapped_column(String(80))
    principal_minor: Mapped[int] = mapped_column(BigInteger)
    body_digest: Mapped[str] = mapped_column(String(64))
    terms_sha256: Mapped[str] = mapped_column(String(64))
    proposal_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    proposal_session_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )
    proposal_person_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_verified_person.id", ondelete="RESTRICT")
    )
    proposal_grant_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_platform_grant.id", ondelete="RESTRICT")
    )
    decision_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    decision_session_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )
    decision_person_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_verified_person.id", ondelete="RESTRICT")
    )
    decision_grant_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_platform_grant.id", ondelete="RESTRICT")
    )
    posted_before_minor: Mapped[int | None] = mapped_column(BigInteger)
