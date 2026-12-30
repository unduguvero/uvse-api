"""Private emergency review evidence. These records carry no payment authority."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base

EMERGENCY_REVIEW_RESOURCE = "finance_emergency_review"


class FinanceEmergencyReviewScope(Base):
    """Source jurisdiction captured when the original request reserves its funds."""

    __tablename__ = "uvse_finance_emergency_review_scope"
    __table_args__ = (Index("ix_finance_emergency_review_scope_branch", "branch_id"),)

    request_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_request.id", ondelete="RESTRICT"), primary_key=True
    )
    membership_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_membership.id", ondelete="RESTRICT")
    )
    cbo_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    branch_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_organization.id", ondelete="RESTRICT"))
    foundation_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )


class FinanceEmergencyReview(Base):
    __tablename__ = "uvse_finance_emergency_review"
    __table_args__ = (
        CheckConstraint("request_revision > 0", name="request_revision"),
        CheckConstraint("reason_digest ~ '^[a-f0-9]{64}$'", name="reason_digest"),
        CheckConstraint(
            "(decision IS NULL AND reviewer_id IS NULL AND reviewer_session_id IS NULL "
            "AND reviewer_assignment_id IS NULL AND decision_audit_id IS NULL AND decided_at IS NULL) "
            "OR (decision IS NOT NULL AND decision IN ('approved','declined') "
            "AND reviewer_id IS NOT NULL AND reviewer_session_id IS NOT NULL "
            "AND reviewer_assignment_id IS NOT NULL AND decision_audit_id IS NOT NULL "
            "AND decided_at IS NOT NULL AND decided_at >= opened_at)",
            name="decision",
        ),
    )

    request_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_emergency_review_scope.request_id", ondelete="RESTRICT"),
        primary_key=True,
    )
    request_revision: Mapped[int] = mapped_column(Integer)
    opened_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    opening_session_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )
    reason_ciphertext: Mapped[str] = mapped_column(String(2048))
    reason_digest: Mapped[str] = mapped_column(String(64))
    opened_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    decision: Mapped[str | None] = mapped_column(String(16))
    reviewer_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    reviewer_session_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )
    reviewer_assignment_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    decision_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT"), unique=True
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
