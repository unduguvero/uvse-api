"""Immutable money-movement snapshots and append-only source decisions."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    FetchedValue,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FinanceRequest(Base):
    __tablename__ = "uvse_finance_request"
    __table_args__ = (
        CheckConstraint("operation IN ('internal_transfer','withdrawal')", name="operation"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("platform_fee_minor >= 0", name="platform_fee"),
        CheckConstraint(
            "total_debit_minor = amount_minor + platform_fee_minor", name="total_debit"
        ),
        CheckConstraint("required_approvals BETWEEN 0 AND 11", name="required_approvals"),
        CheckConstraint(
            "state IN ('pending_approval','approved','processing','needs_reconciliation','posted','failed','rejected','cancelled','expired')",
            name="state",
        ),
        CheckConstraint(
            "(operation = 'internal_transfer' AND destination_wallet_id IS NOT NULL AND destination_wallet_id <> source_wallet_id AND platform_fee_minor = 0) OR "
            "(operation = 'withdrawal' AND destination_wallet_id IS NULL)",
            name="operation_destination",
        ),
        CheckConstraint("length(snapshot_digest) = 64", name="snapshot_digest"),
        CheckConstraint(
            "(requester_audience = 'client' AND source_organization_id IS NULL AND source_kind IS NULL AND requester_appointment_id IS NULL AND requester_assignment_id IS NULL AND required_approvals = 0) OR "
            "(requester_audience = 'client' AND source_organization_id IS NOT NULL AND source_kind IN ('cbo','group') AND requester_appointment_id IS NOT NULL AND requester_assignment_id IS NULL AND required_approvals >= 1) OR "
            "(requester_audience = 'admin' AND source_organization_id IS NOT NULL AND source_kind = 'branch' AND requester_appointment_id IS NULL AND requester_assignment_id IS NOT NULL AND required_approvals = 0)",
            name="source_authority",
        ),
        CheckConstraint(
            "(state IN ('pending_approval','approved','processing','needs_reconciliation','cancelled','expired','rejected','failed') AND settled_at IS NULL AND journal_batch_id IS NULL) OR "
            "(state = 'posted' AND settled_at IS NOT NULL AND journal_batch_id IS NOT NULL)",
            name="settlement",
        ),
        UniqueConstraint("quote_id", name="uq_uvse_finance_request_quote"),
        Index("ix_finance_request_requester_created", "requester_id", "created_at"),
        Index("ix_finance_request_source_state", "source_organization_id", "state", "created_at"),
        Index("ix_finance_request_wallet_limit_usage", "source_wallet_id", "state", "settled_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    quote_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_finance_quote.id", ondelete="RESTRICT"))
    operation: Mapped[str] = mapped_column(String(24), default="internal_transfer")
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    destination_wallet_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT"), nullable=True
    )
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    source_organization_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_organization.id", ondelete="RESTRICT")
    )
    source_kind: Mapped[str | None] = mapped_column(String(16))
    requester_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    requester_audience: Mapped[str] = mapped_column(
        String(16), default="client", server_default="client"
    )
    requester_appointment_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_executive_appointment.id", ondelete="RESTRICT")
    )
    requester_assignment_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_admin_assignment.id", ondelete="RESTRICT")
    )
    requester_person_key: Mapped[UUID]
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    platform_fee_minor: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    total_debit_minor: Mapped[int] = mapped_column(BigInteger)
    approval_policy_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_approval_policy.id", ondelete="RESTRICT")
    )
    approval_policy_version: Mapped[int] = mapped_column(Integer)
    debit_limit_policy_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_finance_debit_limit_policy.id",
            name="fk_finance_request_debit_limit_policy",
            ondelete="RESTRICT",
        )
    )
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


class FinanceRequestAllocation(Base):
    """Atomic destination allocation copied from the immutable quote at request time."""

    __tablename__ = "uvse_finance_request_allocation"
    __table_args__ = (
        UniqueConstraint("request_id", "leg_number", name="uq_finance_request_allocation_leg"),
        UniqueConstraint(
            "request_id", "destination_wallet_id", name="uq_finance_request_allocation_wallet"
        ),
        CheckConstraint("leg_number BETWEEN 0 AND 99", name="leg_number"),
        CheckConstraint("amount_minor > 0", name="amount"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    request_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_request.id", ondelete="RESTRICT")
    )
    destination_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    leg_number: Mapped[int] = mapped_column(Integer)
    amount_minor: Mapped[int] = mapped_column(BigInteger)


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


class FinancePayoutIntent(Base):
    __tablename__ = "uvse_finance_payout_intent"
    # The prepared case columns are absent from older rollback schemas.
    __mapper_args__ = {"eager_defaults": False}
    __table_args__ = (
        CheckConstraint("provider_key = 'mpesa_daraja_b2c'", name="provider"),
        CheckConstraint(
            "state IN ('prepared','ready','dispatching','processing','needs_reconciliation','settled','failed','cancelled')",
            name="state",
        ),
        CheckConstraint("dispatch_attempts BETWEEN 0 AND 1", name="dispatch_attempts"),
        CheckConstraint(
            "(state IN ('prepared','ready','cancelled') AND dispatch_attempts = 0 AND dispatch_started_at IS NULL) OR "
            "(state IN ('dispatching','processing','needs_reconciliation','settled','failed') AND dispatch_attempts = 1 AND dispatch_started_at IS NOT NULL)",
            name="dispatch_state",
        ),
        CheckConstraint(
            "(state = 'settled' AND settled_at IS NOT NULL AND settled_audit_id IS NOT NULL) OR "
            "(state <> 'settled' AND settled_at IS NULL)",
            name="settlement",
        ),
        CheckConstraint("length(recipient_digest) = 64", name="recipient_digest"),
        CheckConstraint("length(callback_token_digest) = 64", name="callback_token_digest"),
        CheckConstraint(
            "(request_id IS NOT NULL AND exit_payout_case_id IS NULL AND exit_payout_hold_id IS NULL "
            "AND state <> 'prepared') OR (request_id IS NULL AND exit_payout_case_id IS NOT NULL "
            "AND exit_payout_hold_id IS NOT NULL AND ((state = 'prepared' AND revision = 1 "
            "AND originator_conversation_id IS NULL AND conversation_id IS NULL "
            "AND provider_receipt_id IS NULL AND failure_code IS NULL AND settled_audit_id IS NULL) "
            "OR (state IN ('dispatching','processing','needs_reconciliation','settled','failed') "
            "AND revision > 1 AND (state = 'settled' OR (provider_receipt_id IS NULL AND "
            "settled_audit_id IS NULL)) AND (state NOT IN ('processing','settled','failed') OR "
            "(originator_conversation_id IS NOT NULL AND conversation_id IS NOT NULL)))))",
            name="source",
        ),
        UniqueConstraint("request_id", name="uq_finance_payout_intent_request"),
        UniqueConstraint("exit_payout_case_id", name="uq_finance_payout_intent_exit_case"),
        UniqueConstraint("exit_payout_hold_id", name="uq_finance_payout_intent_exit_hold"),
        UniqueConstraint(
            "provider_key", "originator_conversation_id", name="uq_finance_payout_originator"
        ),
        UniqueConstraint("provider_key", "provider_receipt_id", name="uq_finance_payout_receipt"),
        UniqueConstraint("callback_token_digest", name="uq_finance_payout_callback_token"),
        Index("ix_finance_payout_intent_state", "state", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    request_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_request.id", ondelete="RESTRICT")
    )
    exit_payout_case_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_finance_exit_payout_review.case_id",
            name="fk_finance_payout_intent_exit_review",
            ondelete="RESTRICT",
        ),
        server_default=FetchedValue(),
        deferred=True,
    )
    exit_payout_hold_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_finance_hold.id",
            name="fk_finance_payout_intent_exit_hold",
            ondelete="RESTRICT",
        ),
        server_default=FetchedValue(),
        deferred=True,
    )
    provider_key: Mapped[str] = mapped_column(String(32))
    state: Mapped[str] = mapped_column(String(32), default="ready", server_default="ready")
    recipient_ciphertext: Mapped[str] = mapped_column(String(2048))
    recipient_digest: Mapped[str] = mapped_column(String(64))
    callback_token_ciphertext: Mapped[str] = mapped_column(String(2048))
    callback_token_digest: Mapped[str] = mapped_column(String(64))
    originator_conversation_id: Mapped[str | None] = mapped_column(String(80))
    conversation_id: Mapped[str | None] = mapped_column(String(80))
    provider_receipt_id: Mapped[str | None] = mapped_column(String(40))
    failure_code: Mapped[str | None] = mapped_column(String(40))
    dispatch_attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    created_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    settled_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    dispatch_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    settled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revision: Mapped[int] = mapped_column(Integer, default=1, server_default="1")


class FinancePayoutReversalIntent(Base):
    """One full, member-requested reversal of a settled Daraja B2C payout."""

    __tablename__ = "uvse_finance_payout_reversal_intent"
    __table_args__ = (
        CheckConstraint("provider_key = 'mpesa_daraja_b2c'", name="provider"),
        CheckConstraint(
            "currency = 'KES' AND amount_minor > 0 AND platform_fee_minor >= 0 "
            "AND total_debit_minor = amount_minor + platform_fee_minor",
            name="amounts",
        ),
        CheckConstraint(
            "state IN ('ready','dispatching','processing','needs_reconciliation','settled','failed')",
            name="state",
        ),
        CheckConstraint("dispatch_attempts BETWEEN 0 AND 1", name="dispatch_attempts"),
        CheckConstraint(
            "(state = 'ready' AND dispatch_attempts = 0 AND dispatch_started_at IS NULL) OR "
            "(state IN ('dispatching','processing','needs_reconciliation','settled','failed') "
            "AND dispatch_attempts = 1 AND dispatch_started_at IS NOT NULL)",
            name="dispatch_state",
        ),
        CheckConstraint(
            "(state = 'settled' AND settled_at IS NOT NULL AND settled_audit_id IS NOT NULL "
            "AND journal_batch_id IS NOT NULL) OR "
            "(state <> 'settled' AND settled_at IS NULL AND journal_batch_id IS NULL)",
            name="settlement",
        ),
        CheckConstraint("length(callback_token_digest) = 64", name="callback_token_digest"),
        UniqueConstraint("request_id", name="uq_finance_payout_reversal_request"),
        UniqueConstraint("payout_intent_id", name="uq_finance_payout_reversal_payout"),
        UniqueConstraint(
            "provider_key", "provider_receipt_id", name="uq_finance_payout_reversal_receipt"
        ),
        UniqueConstraint("callback_token_digest", name="uq_finance_payout_reversal_callback"),
        Index("ix_finance_payout_reversal_state", "state", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    request_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_request.id", ondelete="RESTRICT")
    )
    payout_intent_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_payout_intent.id", ondelete="RESTRICT")
    )
    member_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    source_wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    provider_key: Mapped[str] = mapped_column(String(32), default="mpesa_daraja_b2c")
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    platform_fee_minor: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    total_debit_minor: Mapped[int] = mapped_column(BigInteger)
    callback_token_ciphertext: Mapped[str] = mapped_column(String(2048))
    callback_token_digest: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(32), default="ready", server_default="ready")
    dispatch_attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    originator_conversation_id: Mapped[str | None] = mapped_column(String(80))
    conversation_id: Mapped[str | None] = mapped_column(String(80))
    provider_receipt_id: Mapped[str | None] = mapped_column(String(40))
    failure_code: Mapped[str | None] = mapped_column(String(40))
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
    dispatch_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    settled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revision: Mapped[int] = mapped_column(Integer, default=1, server_default="1")


class FinancePayoutReversalEvent(Base):
    """Digest-only callback history for a payout reversal."""

    __tablename__ = "uvse_finance_payout_reversal_event"
    __table_args__ = (
        CheckConstraint("provider_key = 'mpesa_daraja_b2c'", name="provider"),
        CheckConstraint("event_kind IN ('result','timeout')", name="event_kind"),
        CheckConstraint("length(event_digest) = 64", name="event_digest"),
        CheckConstraint("length(body_digest) = 64", name="body_digest"),
        UniqueConstraint("event_digest", name="uq_finance_payout_reversal_event_digest"),
        Index("ix_finance_payout_reversal_event_intent", "reversal_intent_id", "received_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    reversal_intent_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_payout_reversal_intent.id", ondelete="RESTRICT")
    )
    provider_key: Mapped[str] = mapped_column(String(32), default="mpesa_daraja_b2c")
    event_digest: Mapped[str] = mapped_column(String(64))
    body_digest: Mapped[str] = mapped_column(String(64))
    event_kind: Mapped[str] = mapped_column(String(16))
    outcome_code: Mapped[str] = mapped_column(String(40))
    provider_receipt_id: Mapped[str | None] = mapped_column(String(40))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class FinanceDepositIntent(Base):
    __tablename__ = "uvse_finance_deposit_intent"
    __table_args__ = (
        CheckConstraint("provider_key = 'mpesa_daraja_stk'", name="provider"),
        CheckConstraint("currency = 'KES'", name="currency"),
        CheckConstraint("amount_minor >= 100 AND amount_minor % 100 = 0", name="amount"),
        CheckConstraint(
            "state IN ('ready','dispatching','processing','needs_reconciliation','settled','failed')",
            name="state",
        ),
        CheckConstraint("dispatch_attempts BETWEEN 0 AND 1", name="dispatch_attempts"),
        CheckConstraint(
            "(((state = 'ready' AND dispatch_attempts = 0 AND dispatch_started_at IS NULL) OR "
            "(state IN ('dispatching','processing','needs_reconciliation','settled','failed') "
            "AND dispatch_attempts = 1 AND dispatch_started_at IS NOT NULL)) "
            "AND failure_code IS DISTINCT FROM 'member_closed_before_dispatch') OR "
            "(state = 'failed' AND dispatch_attempts = 0 AND dispatch_started_at IS NULL "
            "AND failure_code IS NOT NULL "
            "AND failure_code IN ('wallet_closed_before_dispatch','member_closed_before_dispatch') "
            "AND merchant_request_id IS NULL AND checkout_request_id IS NULL "
            "AND provider_receipt_id IS NULL AND settled_audit_id IS NULL)",
            name="dispatch_state",
        ),
        CheckConstraint(
            "(state = 'settled' AND settled_at IS NOT NULL AND settled_audit_id IS NOT NULL AND journal_batch_id IS NOT NULL) OR "
            "(state <> 'settled' AND settled_at IS NULL AND journal_batch_id IS NULL)",
            name="settlement",
        ),
        CheckConstraint("length(payer_digest) = 64", name="payer_digest"),
        CheckConstraint("length(callback_token_digest) = 64", name="callback_token_digest"),
        UniqueConstraint("provider_key", "merchant_request_id", name="uq_finance_deposit_merchant"),
        UniqueConstraint("provider_key", "checkout_request_id", name="uq_finance_deposit_checkout"),
        UniqueConstraint("provider_key", "provider_receipt_id", name="uq_finance_deposit_receipt"),
        UniqueConstraint("callback_token_digest", name="uq_finance_deposit_callback_token"),
        Index("ix_finance_deposit_owner_created", "member_id", "created_at"),
        Index("ix_finance_deposit_state", "state", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    provider_key: Mapped[str] = mapped_column(String(32))
    member_id: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    wallet_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    currency: Mapped[str] = mapped_column(String(3), default="KES", server_default="KES")
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    payer_ciphertext: Mapped[str] = mapped_column(String(2048))
    payer_digest: Mapped[str] = mapped_column(String(64))
    callback_token_ciphertext: Mapped[str] = mapped_column(String(2048))
    callback_token_digest: Mapped[str] = mapped_column(String(64))
    state: Mapped[str] = mapped_column(String(32), default="ready", server_default="ready")
    dispatch_attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    merchant_request_id: Mapped[str | None] = mapped_column(String(80))
    checkout_request_id: Mapped[str | None] = mapped_column(String(80))
    provider_receipt_id: Mapped[str | None] = mapped_column(String(40))
    failure_code: Mapped[str | None] = mapped_column(String(40))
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
    dispatch_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    settled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revision: Mapped[int] = mapped_column(Integer, default=1, server_default="1")


class FinanceDepositCallbackReceipt(Base):
    """Immutable normalized facts received before an STK request is accepted."""

    __tablename__ = "uvse_finance_deposit_callback_receipt"
    __table_args__ = (
        CheckConstraint("provider_key = 'mpesa_daraja_stk'", name="provider"),
        CheckConstraint("length(event_digest) = 64", name="event_digest"),
        CheckConstraint("length(body_digest) = 64", name="body_digest"),
        CheckConstraint("result_code IS NULL OR result_code >= 0", name="result_code"),
        CheckConstraint("amount_minor IS NULL OR amount_minor >= 0", name="amount"),
        UniqueConstraint("provider_key", "event_digest", name="uq_finance_deposit_callback_digest"),
        Index("ix_finance_deposit_callback_received", "deposit_intent_id", "received_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    deposit_intent_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_deposit_intent.id", ondelete="RESTRICT")
    )
    provider_key: Mapped[str] = mapped_column(String(32))
    event_digest: Mapped[str] = mapped_column(String(64))
    body_digest: Mapped[str] = mapped_column(String(64))
    merchant_request_id: Mapped[str | None] = mapped_column(String(80))
    checkout_request_id: Mapped[str | None] = mapped_column(String(80))
    result_code: Mapped[int | None] = mapped_column(Integer)
    amount_minor: Mapped[int | None] = mapped_column(BigInteger)
    receipt_id: Mapped[str | None] = mapped_column(String(40))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class FinanceProviderEvent(Base):
    __tablename__ = "uvse_finance_provider_event"
    __table_args__ = (
        CheckConstraint("provider_key IN ('mpesa_daraja_b2c','mpesa_daraja_stk')", name="provider"),
        CheckConstraint(
            "event_kind IN ('result','timeout','status_result','status_timeout','deposit_result','deposit_timeout')",
            name="event_kind",
        ),
        CheckConstraint(
            "(payout_intent_id IS NOT NULL AND deposit_intent_id IS NULL) OR "
            "(payout_intent_id IS NULL AND deposit_intent_id IS NOT NULL)",
            name="intent_reference",
        ),
        CheckConstraint("length(event_digest) = 64", name="event_digest"),
        CheckConstraint("length(body_digest) = 64", name="body_digest"),
        UniqueConstraint("provider_key", "event_digest", name="uq_finance_provider_event_digest"),
        Index("ix_finance_provider_event_intent", "payout_intent_id", "received_at"),
        Index("ix_finance_provider_event_deposit", "deposit_intent_id", "received_at"),
        Index(
            "uq_finance_provider_event_receipt",
            "provider_key",
            "provider_receipt_id",
            unique=True,
            postgresql_where="provider_receipt_id IS NOT NULL",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    payout_intent_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_payout_intent.id", ondelete="RESTRICT"), nullable=True
    )
    deposit_intent_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_finance_deposit_intent.id",
            ondelete="RESTRICT",
            name="fk_finance_provider_event_deposit_intent",
        ),
        nullable=True,
    )
    provider_key: Mapped[str] = mapped_column(String(32))
    event_digest: Mapped[str] = mapped_column(String(64))
    body_digest: Mapped[str] = mapped_column(String(64))
    event_kind: Mapped[str] = mapped_column(String(16))
    outcome_code: Mapped[str] = mapped_column(String(40))
    provider_receipt_id: Mapped[str | None] = mapped_column(String(40))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class FinanceStatusQuery(Base):
    __tablename__ = "uvse_finance_status_query"
    __table_args__ = (
        CheckConstraint(
            "state IN ('queued','dispatching','processing','result_received','needs_reconciliation','failed')",
            name="state",
        ),
        CheckConstraint("dispatch_attempts BETWEEN 0 AND 1", name="dispatch_attempts"),
        CheckConstraint(
            "(state = 'queued' AND dispatch_attempts = 0 AND dispatch_started_at IS NULL) OR "
            "(state IN ('dispatching','processing','result_received','needs_reconciliation','failed') AND dispatch_attempts = 1 AND dispatch_started_at IS NOT NULL)",
            name="dispatch_state",
        ),
        CheckConstraint(
            "length(original_conversation_id) BETWEEN 1 AND 80", name="original_conversation_id"
        ),
        Index("ix_finance_status_query_state", "state", "created_at"),
        Index(
            "uq_finance_status_query_active_intent",
            "payout_intent_id",
            unique=True,
            postgresql_where=text("state IN ('queued','dispatching','processing')"),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    payout_intent_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_payout_intent.id", ondelete="RESTRICT")
    )
    initiated_by: Mapped[UUID] = mapped_column(ForeignKey("uvse_identity.id", ondelete="RESTRICT"))
    original_conversation_id: Mapped[str] = mapped_column(String(80))
    state: Mapped[str] = mapped_column(String(32), default="queued", server_default="queued")
    dispatch_attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    query_originator_conversation_id: Mapped[str | None] = mapped_column(String(80))
    query_conversation_id: Mapped[str | None] = mapped_column(String(80))
    provider_status: Mapped[str | None] = mapped_column(String(40))
    requested_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    completed_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    dispatch_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revision: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
