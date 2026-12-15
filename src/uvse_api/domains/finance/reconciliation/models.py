"""Persisted, non-destructive ledger/projection reconciliation findings."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from uvse_api.infrastructure.database.base import Base


class FinanceReconciliationFinding(Base):
    __tablename__ = "uvse_finance_reconciliation_finding"
    __table_args__ = (
        CheckConstraint(
            "finding_type IN ('wallet_balance_mismatch','hold_balance_mismatch',"
            "'journal_batch_unbalanced')",
            name="finding_type",
        ),
        CheckConstraint(
            "(finding_type IN ('wallet_balance_mismatch','hold_balance_mismatch') "
            "AND wallet_id IS NOT NULL AND journal_batch_id IS NULL) OR "
            "(finding_type = 'journal_batch_unbalanced' AND wallet_id IS NULL "
            "AND journal_batch_id IS NOT NULL)",
            name="finding_target",
        ),
        CheckConstraint("state IN ('open','resolved')", name="state"),
        Index("ix_uvse_finance_reconciliation_open", "state", "detected_at"),
        Index(
            "uq_finance_reconciliation_active_wallet_type",
            "wallet_id",
            "finding_type",
            unique=True,
            postgresql_where="state = 'open' AND wallet_id IS NOT NULL",
        ),
        Index(
            "uq_finance_reconciliation_active_journal_type",
            "journal_batch_id",
            "finding_type",
            unique=True,
            postgresql_where="state = 'open' AND journal_batch_id IS NOT NULL",
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    wallet_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_wallet.id", ondelete="RESTRICT")
    )
    journal_batch_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT")
    )
    finding_type: Mapped[str] = mapped_column(String(40))
    expected_minor: Mapped[int | None] = mapped_column(BigInteger)
    observed_minor: Mapped[int | None] = mapped_column(BigInteger)
    state: Mapped[str] = mapped_column(String(16), default="open", server_default="open")
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class FinanceProviderStatementBatch(Base):
    """Source identity and window for one normalized provider statement artifact."""

    __tablename__ = "uvse_finance_provider_statement_batch"
    __table_args__ = (
        CheckConstraint("provider_key IN ('mpesa_daraja_b2c','mpesa_daraja_stk')", name="provider"),
        CheckConstraint(
            "length(statement_reference) BETWEEN 1 AND 120", name="statement_reference"
        ),
        CheckConstraint("source_sha256 ~ '^[a-f0-9]{64}$'", name="source_sha256"),
        CheckConstraint("window_start < window_end", name="window"),
        UniqueConstraint(
            "provider_key", "statement_reference", name="uq_finance_provider_statement_source"
        ),
        Index("ix_finance_provider_statement_window", "provider_key", "window_start", "window_end"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    provider_key: Mapped[str] = mapped_column(String(32))
    statement_reference: Mapped[str] = mapped_column(String(120))
    source_sha256: Mapped[str] = mapped_column(String(64))
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    imported_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    imported_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class FinanceProviderStatementLine(Base):
    """Immutable normalized statement facts; source payloads remain outside this table."""

    __tablename__ = "uvse_finance_provider_statement_line"
    __table_args__ = (
        CheckConstraint("source_line_number > 0", name="source_line_number"),
        CheckConstraint(
            "record_kind IN ('deposit','payout','payout_reversal')", name="record_kind"
        ),
        CheckConstraint("length(provider_reference) BETWEEN 1 AND 120", name="provider_reference"),
        CheckConstraint("direction IN ('debit','credit')", name="direction"),
        CheckConstraint("amount_minor > 0", name="amount"),
        CheckConstraint("currency ~ '^[A-Z]{3}$'", name="currency"),
        CheckConstraint(
            "(provider_charge_minor IS NULL AND provider_charge_source IS NULL) OR "
            "(provider_charge_minor IS NOT NULL AND provider_charge_minor > 0 "
            "AND provider_charge_source IS NOT NULL AND provider_charge_source = 'b2c_clearing' "
            "AND record_kind = 'payout' AND direction = 'debit' AND currency = 'KES')",
            name="payout_charge",
        ),
        CheckConstraint("normalized_sha256 ~ '^[a-f0-9]{64}$'", name="normalized_sha256"),
        UniqueConstraint("batch_id", "source_line_number", name="uq_finance_statement_batch_line"),
        Index("ix_finance_statement_line_reference", "provider_reference"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_provider_statement_batch.id", ondelete="RESTRICT")
    )
    source_line_number: Mapped[int] = mapped_column(Integer)
    record_kind: Mapped[str] = mapped_column(String(24))
    provider_reference: Mapped[str] = mapped_column(String(120))
    direction: Mapped[str] = mapped_column(String(8))
    amount_minor: Mapped[int] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(String(3))
    provider_charge_minor: Mapped[int | None] = mapped_column(BigInteger)
    provider_charge_source: Mapped[str | None] = mapped_column(String(24))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    normalized_sha256: Mapped[str] = mapped_column(String(64))
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class FinanceProviderPayoutCostPosting(Base):
    """One independent platform expense anchored to the original payout and statement."""

    __tablename__ = "uvse_finance_provider_payout_cost_posting"
    __table_args__ = (
        UniqueConstraint("statement_line_id", name="uq_finance_provider_payout_cost_line"),
        UniqueConstraint("journal_batch_id", name="uq_finance_provider_payout_cost_journal"),
        UniqueConstraint("audit_record_id", name="uq_finance_provider_payout_cost_audit"),
    )

    payout_intent_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_payout_intent.id", ondelete="RESTRICT"), primary_key=True
    )
    statement_line_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_provider_statement_line.id", ondelete="RESTRICT")
    )
    journal_batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT")
    )
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    reviewer_session_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_session.id", ondelete="RESTRICT")
    )


class FinanceProviderStatementReference(Base):
    """First durable occurrence of a provider receipt reference, serialized by uniqueness."""

    __tablename__ = "uvse_finance_provider_statement_reference"
    __table_args__ = (
        CheckConstraint("provider_key IN ('mpesa_daraja_b2c','mpesa_daraja_stk')", name="provider"),
        CheckConstraint("length(provider_reference) BETWEEN 1 AND 120", name="provider_reference"),
        UniqueConstraint(
            "provider_key", "provider_reference", name="uq_finance_statement_provider_reference"
        ),
        UniqueConstraint("statement_line_id", name="uq_finance_statement_reference_line"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    provider_key: Mapped[str] = mapped_column(String(32))
    provider_reference: Mapped[str] = mapped_column(String(120))
    statement_line_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_provider_statement_line.id", ondelete="RESTRICT")
    )
    claimed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FinanceProviderStatementRun(Base):
    """Append-only, idempotent reconciliation attempt over one imported batch."""

    __tablename__ = "uvse_finance_provider_statement_run"
    __table_args__ = (
        CheckConstraint("length(run_reference) BETWEEN 1 AND 120", name="run_reference"),
        UniqueConstraint("batch_id", "run_reference", name="uq_finance_statement_batch_run"),
        Index("ix_finance_statement_run_created", "batch_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    batch_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_provider_statement_batch.id", ondelete="RESTRICT")
    )
    run_reference: Mapped[str] = mapped_column(String(120))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class FinanceProviderStatementResult(Base):
    """Immutable result for one normalized statement line in one run."""

    __tablename__ = "uvse_finance_provider_statement_result"
    __table_args__ = (
        CheckConstraint(
            "outcome IN ('matched','ledger_mismatch','unexpected_provider_success',"
            "'missing_internal_intent','duplicate_statement_reference','amount_mismatch',"
            "'currency_mismatch','direction_mismatch','missing_external_statement_record')",
            name="outcome",
        ),
        CheckConstraint(
            "(outcome IN ('matched','ledger_mismatch','unexpected_provider_success','amount_mismatch',"
            "'missing_external_statement_record',"
            "'currency_mismatch','direction_mismatch') AND "
            "num_nonnulls(deposit_intent_id, payout_intent_id, payout_reversal_intent_id) = 1 "
            "AND expected_amount_minor IS NOT NULL AND expected_currency IS NOT NULL "
            "AND expected_direction IS NOT NULL) OR "
            "(outcome IN ('missing_internal_intent','duplicate_statement_reference') AND "
            "num_nonnulls(deposit_intent_id, payout_intent_id, payout_reversal_intent_id) = 0 "
            "AND expected_amount_minor IS NULL AND expected_currency IS NULL "
            "AND expected_direction IS NULL)",
            name="matched_intent",
        ),
        CheckConstraint(
            "(outcome = 'duplicate_statement_reference' AND duplicate_of_line_id IS NOT NULL) OR "
            "(outcome <> 'duplicate_statement_reference' AND duplicate_of_line_id IS NULL)",
            name="duplicate_target",
        ),
        CheckConstraint(
            "(outcome = 'missing_external_statement_record' AND statement_line_id IS NULL) OR "
            "(outcome <> 'missing_external_statement_record' AND statement_line_id IS NOT NULL)",
            name="statement_source",
        ),
        CheckConstraint(
            "(outcome = 'missing_external_statement_record' AND observed_currency IS NULL "
            "AND observed_direction IS NULL) OR "
            "(outcome <> 'missing_external_statement_record' AND observed_currency IS NOT NULL "
            "AND observed_direction IS NOT NULL)",
            name="observed_facts",
        ),
        CheckConstraint(
            "(outcome = 'matched' AND journal_batch_id IS NOT NULL AND ledger_consistent IS TRUE) OR "
            "(outcome = 'ledger_mismatch' AND journal_batch_id IS NOT NULL AND ledger_consistent IS FALSE) OR "
            "(outcome NOT IN ('matched','ledger_mismatch'))",
            name="journal_match",
        ),
        CheckConstraint(
            "expected_amount_minor IS NULL OR expected_amount_minor > 0", name="expected_amount"
        ),
        CheckConstraint(
            "(outcome = 'missing_external_statement_record' AND observed_amount_minor IS NULL) OR "
            "(outcome <> 'missing_external_statement_record' AND observed_amount_minor > 0)",
            name="observed_amount",
        ),
        CheckConstraint(
            "expected_currency IS NULL OR expected_currency ~ '^[A-Z]{3}$'",
            name="expected_currency",
        ),
        CheckConstraint(
            "expected_direction IS NULL OR expected_direction IN ('debit','credit')",
            name="expected_direction",
        ),
        UniqueConstraint("run_id", "statement_line_id", name="uq_finance_statement_run_line"),
        Index("ix_finance_statement_result_outcome", "outcome", "evaluated_at"),
        Index(
            "ix_finance_statement_case_findings",
            "evaluated_at",
            "id",
            postgresql_where="outcome <> 'matched'",
        ),
        Index(
            "uq_finance_statement_run_missing_deposit",
            "run_id",
            "deposit_intent_id",
            unique=True,
            postgresql_where=(
                "outcome = 'missing_external_statement_record' AND deposit_intent_id IS NOT NULL"
            ),
        ),
        Index(
            "uq_finance_statement_run_missing_payout",
            "run_id",
            "payout_intent_id",
            unique=True,
            postgresql_where=(
                "outcome = 'missing_external_statement_record' AND payout_intent_id IS NOT NULL"
            ),
        ),
        Index(
            "uq_finance_statement_run_missing_reversal",
            "run_id",
            "payout_reversal_intent_id",
            unique=True,
            postgresql_where=(
                "outcome = 'missing_external_statement_record' "
                "AND payout_reversal_intent_id IS NOT NULL"
            ),
        ),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    run_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_provider_statement_run.id", ondelete="RESTRICT")
    )
    statement_line_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_provider_statement_line.id", ondelete="RESTRICT"), nullable=True
    )
    duplicate_of_line_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_provider_statement_line.id", ondelete="RESTRICT")
    )
    journal_batch_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT")
    )
    ledger_consistent: Mapped[bool | None] = mapped_column(Boolean)
    outcome: Mapped[str] = mapped_column(String(40))
    deposit_intent_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_deposit_intent.id", ondelete="RESTRICT")
    )
    payout_intent_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_payout_intent.id", ondelete="RESTRICT")
    )
    payout_reversal_intent_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_payout_reversal_intent.id", ondelete="RESTRICT")
    )
    expected_amount_minor: Mapped[int | None] = mapped_column(BigInteger)
    observed_amount_minor: Mapped[int | None] = mapped_column(BigInteger)
    expected_currency: Mapped[str | None] = mapped_column(String(3))
    observed_currency: Mapped[str | None] = mapped_column(String(3))
    expected_direction: Mapped[str | None] = mapped_column(String(8))
    observed_direction: Mapped[str | None] = mapped_column(String(8))
    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )


class FinanceProviderStatementCase(Base):
    """Current operator workflow over one immutable provider finding."""

    __tablename__ = "uvse_finance_provider_statement_case"
    __table_args__ = (
        CheckConstraint("state IN ('open','investigating','escalated')", name="state"),
        CheckConstraint("(state = 'open') = (owner_id IS NULL)", name="scoped_owner"),
        CheckConstraint("version > 0", name="version"),
        UniqueConstraint("audit_record_id", name="uq_finance_provider_case_audit"),
    )

    finding_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_provider_statement_result.id", ondelete="RESTRICT"),
        primary_key=True,
    )
    owner_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_identity.id", ondelete="RESTRICT")
    )
    state: Mapped[str] = mapped_column(String(16))
    version: Mapped[int]
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    audit_record_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )


class FinanceProviderCorrection(Base):
    """One exact sandbox correction candidate with retained callback evidence."""

    __tablename__ = "uvse_finance_provider_correction"
    __table_args__ = (
        CheckConstraint(
            "(kind = 'payout_reversal' AND reversal_event_id IS NOT NULL "
            "AND reversal_intent_id IS NOT NULL AND status_event_id IS NULL "
            "AND status_query_id IS NULL AND duplicate_original_journal_id IS NULL "
            "AND duplicate_success_event_id IS NULL) OR "
            "(kind = 'terminal_failure_hold_release' AND reversal_event_id IS NULL "
            "AND reversal_intent_id IS NULL AND status_event_id IS NOT NULL "
            "AND status_query_id IS NOT NULL AND duplicate_original_journal_id IS NULL "
            "AND duplicate_success_event_id IS NULL) OR "
            "(kind = 'duplicate_internal_posting' AND reversal_event_id IS NULL "
            "AND reversal_intent_id IS NULL AND status_event_id IS NULL "
            "AND status_query_id IS NULL AND duplicate_original_journal_id IS NOT NULL "
            "AND duplicate_success_event_id IS NOT NULL)",
            name="evidence",
        ),
        CheckConstraint(
            "(state = 'ready' AND version = 1 AND proposal_audit_id IS NULL "
            "AND proposal_grant_id IS NULL AND decision_audit_id IS NULL AND journal_batch_id IS NULL) OR "
            "(state = 'proposed' AND version = 2 AND proposal_audit_id IS NOT NULL "
            "AND proposal_grant_id IS NOT NULL AND decision_audit_id IS NULL AND journal_batch_id IS NULL) OR "
            "(state IN ('applied','rejected') AND version = 3 "
            "AND proposal_audit_id IS NOT NULL AND proposal_grant_id IS NOT NULL AND decision_audit_id IS NOT NULL "
            "AND ((journal_batch_id IS NOT NULL) = "
            "(state = 'applied' AND kind IN ('payout_reversal','duplicate_internal_posting'))))",
            name="state",
        ),
        CheckConstraint("terms_sha256 ~ '^[a-f0-9]{64}$'", name="terms_digest"),
        UniqueConstraint("reversal_event_id", name="uq_finance_provider_correction_reversal_event"),
        UniqueConstraint("status_event_id", name="uq_finance_provider_correction_status_event"),
        UniqueConstraint(
            "duplicate_original_journal_id", name="uq_finance_provider_correction_duplicate_journal"
        ),
        Index(
            "uq_finance_provider_correction_applied",
            "kind",
            "payout_intent_id",
            unique=True,
            postgresql_where="state = 'applied'",
        ),
        Index("ix_finance_provider_correction_created", "created_at", "id"),
    )

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    payout_intent_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_finance_payout_intent.id", ondelete="RESTRICT")
    )
    reversal_intent_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_payout_reversal_intent.id", ondelete="RESTRICT")
    )
    reversal_event_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_payout_reversal_event.id", ondelete="RESTRICT")
    )
    status_query_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_status_query.id", ondelete="RESTRICT")
    )
    status_event_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_provider_event.id", ondelete="RESTRICT")
    )
    duplicate_original_journal_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_finance_journal_batch.id",
            name="fk_finance_correction_duplicate_journal",
            ondelete="RESTRICT",
        )
    )
    duplicate_success_event_id: Mapped[UUID | None] = mapped_column(
        ForeignKey(
            "uvse_finance_provider_event.id",
            name="fk_finance_correction_duplicate_event",
            ondelete="RESTRICT",
        )
    )
    evidence_audit_id: Mapped[UUID] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    proposal_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    proposal_grant_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_platform_grant.id", ondelete="RESTRICT")
    )
    decision_audit_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_audit_record.id", ondelete="RESTRICT")
    )
    journal_batch_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("uvse_finance_journal_batch.id", ondelete="RESTRICT")
    )
    kind: Mapped[str] = mapped_column(String(40))
    state: Mapped[str] = mapped_column(String(16))
    version: Mapped[int] = mapped_column(Integer)
    terms: Mapped[dict[str, object]] = mapped_column(JSONB)
    terms_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
