"""Immutable money-movement snapshots and append-only source decisions."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FinanceRequest(Base):
    __tablename__ = "uvse_finance_request"
    __table_args__ = (
        CheckConstraint("operation = 'internal_transfer'", name="operation"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("platform_fee_minor = 0", name="internal_fee"),
        CheckConstraint("total_debit_minor = amount_minor", name="total_debit"),
        CheckConstraint("required_approvals BETWEEN 0 AND 11", name="required_approvals"),
        CheckConstraint(
            "state IN ('pending_approval','posted','rejected','cancelled','expired')", name="state"
        ),
        CheckConstraint("source_wallet_id <> destination_wallet_id", name="different_wallets"),
        CheckConstraint("length(snapshot_digest) = 64", name="snapshot_digest"),
        CheckConstraint(
            "(source_organization_id IS NULL AND source_kind IS NULL AND requester_appointment_id IS NULL AND required_approvals = 0) OR "
            "(source_organization_id IS NOT NULL AND source_kind IS NOT NULL AND source_kind IN ('cbo','group') AND requester_appointment_id IS NOT NULL AND required_approvals >= 1)",
            name="source_authority",
        ),
        CheckConstraint(
            "(state IN ('pending_approval','cancelled','expired','rejected') AND settled_at IS NULL AND journal_batch_id IS NULL) OR "
            "(state = 'posted' AND settled_at IS NOT NULL AND journal_batch_id IS NOT NULL)",
            name="settlement",
        ),
        UniqueConstraint("quote_id", name="uq_uvse_finance_request_quote"),
        Index("ix_finance_request_requester_created", "requester_id", "created_at"),
        Index("ix_finance_request_source_state", "source_organization_id", "state", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    quote_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_finance_quote.id", ondelete="RESTRICT"))
    operation: Mapped[str] = mapped_column(String(24), default="internal_transfer")
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    destination_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    source_organization_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    source_kind: Mapped[str | None] = mapped_column(String(16))
    requester_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    requester_appointment_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    requester_person_key: Mapped[UUID]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    platform_fee_minor: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    total_debit_minor: Mapped[int] = mapped_column(BigInteger)
    approval_policy_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_approval_policy.id", ondelete="RESTRICT")
    )
    approval_policy_version: Mapped[int] = mapped_column(Integer)
    required_approvals: Mapped[int] = mapped_column(Integer)
    snapshot_digest: Mapped[str] = mapped_column(String(64))
    justification: Mapped[str | None] = mapped_column(String(240))
    state: Mapped[str] = mapped_column(String(24), default="pending_approval")
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    settled_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    journal_batch_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    settled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revision: Mapped[int] = mapped_column(Integer, default=1, server_default="1")


class FinanceApprovalDecision(Base):
    __tablename__ = "uvse_finance_approval_decision"
    __table_args__ = (
        CheckConstraint("decision IN ('approved','rejected')", name="decision"),
        CheckConstraint("length(approver_person_key) = 36", name="approver_person_key"),
        UniqueConstraint("request_id", "approver_id", name="uq_finance_decision_approver"),
        UniqueConstraint("request_id", "approver_person_key", name="uq_finance_decision_person"),
        Index("ix_finance_decision_request_created", "request_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    request_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_request.id", ondelete="RESTRICT")
    )
    approver_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    assignment_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    approver_person_key: Mapped[str] = mapped_column(String(36))
    decision: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str | None] = mapped_column(String(240))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
