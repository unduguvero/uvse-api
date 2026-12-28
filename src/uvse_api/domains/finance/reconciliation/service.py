"""Read-only ledger verifiers and durable, non-repairing findings."""

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import case, func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import InstrumentedAttribute
from sqlalchemy.sql.elements import ColumnElement

from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.reconciliation.models import (
    FinanceProviderStatementBatch,
    FinanceProviderStatementLine,
    FinanceProviderStatementReference,
    FinanceProviderStatementResult,
    FinanceProviderStatementRun,
    FinanceReconciliationFinding,
)
from uvse_api.domains.finance.requests.models import (
    FinanceDepositIntent,
    FinancePayoutIntent,
    FinancePayoutReversalIntent,
    FinanceRequest,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.jobs.service import enqueue_job


@dataclass(frozen=True, slots=True)
class WalletBalanceMismatch:
    wallet_id: UUID
    finding_type: str
    expected_minor: int
    observed_minor: int


@dataclass(frozen=True, slots=True)
class JournalBatchMismatch:
    journal_batch_id: UUID
    debit_minor: int
    credit_minor: int


def journal_batch_mismatches(session: Session) -> tuple[JournalBatchMismatch, ...]:
    """Find posted journal batches whose debit and credit totals differ."""
    debit_total = func.coalesce(
        func.sum(
            case(
                (FinanceJournalEntry.direction == "debit", FinanceJournalEntry.amount_minor),
                else_=0,
            )
        ),
        0,
    )
    credit_total = func.coalesce(
        func.sum(
            case(
                (FinanceJournalEntry.direction == "credit", FinanceJournalEntry.amount_minor),
                else_=0,
            )
        ),
        0,
    )
    rows = session.execute(
        select(FinanceJournalBatch.id, debit_total, credit_total)
        .outerjoin(
            FinanceJournalEntry,
            FinanceJournalEntry.journal_batch_id == FinanceJournalBatch.id,
        )
        .where(FinanceJournalBatch.state == "posted")
        .group_by(FinanceJournalBatch.id)
        .having(debit_total != credit_total)
        .order_by(FinanceJournalBatch.id)
    ).all()
    return tuple(
        JournalBatchMismatch(
            journal_batch_id=journal_batch_id,
            debit_minor=int(debit_minor),
            credit_minor=int(credit_minor),
        )
        for journal_batch_id, debit_minor, credit_minor in rows
    )


def wallet_balance_mismatches(session: Session) -> tuple[WalletBalanceMismatch, ...]:
    """Compare authoritative posted journal totals to materialized wallet values."""
    wallets = session.execute(
        select(
            FinanceWallet.id,
            FinanceWallet.ledger_account_id,
            FinanceAccount.normal_side,
            FinanceWalletBalance.posted_minor,
            FinanceWalletBalance.held_minor,
        )
        .join(FinanceAccount, FinanceAccount.id == FinanceWallet.ledger_account_id)
        .join(FinanceWalletBalance, FinanceWalletBalance.wallet_id == FinanceWallet.id)
        .order_by(FinanceWallet.id)
    ).all()
    results: list[WalletBalanceMismatch] = []
    for wallet_id, account_id, normal_side, posted_minor, projected_holds in wallets:
        credits = session.scalar(
            select(func.coalesce(func.sum(FinanceJournalEntry.amount_minor), 0))
            .join(
                FinanceJournalBatch,
                FinanceJournalBatch.id == FinanceJournalEntry.journal_batch_id,
            )
            .where(
                FinanceJournalEntry.account_id == account_id,
                FinanceJournalEntry.direction == normal_side,
                FinanceJournalBatch.state == "posted",
            )
        )
        contra = "debit" if normal_side == "credit" else "credit"
        debits = session.scalar(
            select(func.coalesce(func.sum(FinanceJournalEntry.amount_minor), 0))
            .join(
                FinanceJournalBatch,
                FinanceJournalBatch.id == FinanceJournalEntry.journal_batch_id,
            )
            .where(
                FinanceJournalEntry.account_id == account_id,
                FinanceJournalEntry.direction == contra,
                FinanceJournalBatch.state == "posted",
            )
        )
        ledger_minor = (credits or 0) - (debits or 0)
        if ledger_minor != posted_minor:
            results.append(
                WalletBalanceMismatch(
                    wallet_id, "wallet_balance_mismatch", ledger_minor, posted_minor
                )
            )
        active_holds = session.scalar(
            select(func.coalesce(func.sum(FinanceHold.amount_minor), 0)).where(
                FinanceHold.wallet_id == wallet_id,
                FinanceHold.state == "active",
            )
        )
        if (active_holds or 0) != projected_holds:
            results.append(
                WalletBalanceMismatch(
                    wallet_id,
                    "hold_balance_mismatch",
                    active_holds or 0,
                    projected_holds or 0,
                )
            )
    return tuple(results)


def persist_wallet_balance_mismatches(
    session: Session, *, detected_at: datetime | None = None
) -> int:
    """Persist new balance exceptions without silently repairing projections."""
    require_transaction(session)
    timestamp = detected_at or session.scalar(select(func.clock_timestamp()))
    if timestamp is None:
        raise RuntimeError("finance_reconciliation_clock_unavailable")
    inserted = 0
    for mismatch in wallet_balance_mismatches(session):
        finding_id = session.scalar(
            pg_insert(FinanceReconciliationFinding)
            .values(
                wallet_id=mismatch.wallet_id,
                finding_type=mismatch.finding_type,
                expected_minor=mismatch.expected_minor,
                observed_minor=mismatch.observed_minor,
                state="open",
                detected_at=timestamp,
            )
            .on_conflict_do_nothing(
                index_elements=[
                    FinanceReconciliationFinding.wallet_id,
                    FinanceReconciliationFinding.finding_type,
                ],
                index_where=(
                    (FinanceReconciliationFinding.state == "open")
                    & FinanceReconciliationFinding.wallet_id.is_not(None)
                ),
            )
            .returning(FinanceReconciliationFinding.id)
        )
        inserted += finding_id is not None
    session.flush()
    return inserted


def persist_journal_batch_mismatches(
    session: Session, *, detected_at: datetime | None = None
) -> int:
    """Persist open journal imbalance findings without changing ledger evidence."""
    require_transaction(session)
    timestamp = detected_at or session.scalar(select(func.clock_timestamp()))
    if timestamp is None:
        raise RuntimeError("finance_reconciliation_clock_unavailable")
    inserted = 0
    for mismatch in journal_batch_mismatches(session):
        finding_id = session.scalar(
            pg_insert(FinanceReconciliationFinding)
            .values(
                journal_batch_id=mismatch.journal_batch_id,
                finding_type="journal_batch_unbalanced",
                expected_minor=mismatch.debit_minor,
                observed_minor=mismatch.credit_minor,
                state="open",
                detected_at=timestamp,
            )
            .on_conflict_do_nothing(
                index_elements=[
                    FinanceReconciliationFinding.journal_batch_id,
                    FinanceReconciliationFinding.finding_type,
                ],
                index_where=(
                    (FinanceReconciliationFinding.state == "open")
                    & FinanceReconciliationFinding.journal_batch_id.is_not(None)
                ),
            )
            .returning(FinanceReconciliationFinding.id)
        )
        inserted += finding_id is not None
    session.flush()
    return inserted


@dataclass(frozen=True, slots=True)
class NormalizedProviderStatementRecord:
    """Provider-neutral statement facts after an adapter has verified the source file."""

    line_number: int
    record_kind: str
    provider_reference: str
    direction: str
    amount_minor: int
    currency: str
    occurred_at: datetime
    provider_charge_minor: int | None = None
    provider_charge_source: str | None = None

    def charge_fields(self) -> list[list[int | str]]:
        if self.provider_charge_minor is None or self.provider_charge_source is None:
            return []
        return [[self.provider_charge_minor, self.provider_charge_source]]


@dataclass(frozen=True, slots=True)
class _ProviderStatementInternalMatch:
    intent_kind: str
    intent_id: UUID
    expected_amount_minor: int
    expected_currency: str
    expected_direction: str
    is_settled: bool
    journal_batch_id: UUID | None
    ledger_consistent: bool | None


_STATEMENT_RECORD_PROVIDER = {
    "deposit": "mpesa_daraja_stk",
    "payout": "mpesa_daraja_b2c",
    "payout_reversal": "mpesa_daraja_b2c",
}
_STATEMENT_RECORD_DIRECTION = {
    "deposit": "credit",
    "payout": "debit",
    "payout_reversal": "credit",
}
_STATEMENT_DIGEST = re.compile(r"^[a-f0-9]{64}$")
_STATEMENT_CURRENCY = re.compile(r"^[A-Z]{3}$")


def _posted_journal_account_total(
    session: Session,
    *,
    journal_batch_id: UUID | None,
    direction: str,
    account_id: UUID | None = None,
    account_code: str | None = None,
) -> int | None:
    if journal_batch_id is None or (account_id is None) == (account_code is None):
        return None
    posted = session.scalar(
        select(FinanceJournalBatch.id).where(
            FinanceJournalBatch.id == journal_batch_id,
            FinanceJournalBatch.state == "posted",
        )
    )
    if posted is None:
        return None
    statement = (
        select(func.coalesce(func.sum(FinanceJournalEntry.amount_minor), 0))
        .join(FinanceJournalBatch, FinanceJournalBatch.id == FinanceJournalEntry.journal_batch_id)
        .join(FinanceAccount, FinanceAccount.id == FinanceJournalEntry.account_id)
        .where(
            FinanceJournalEntry.journal_batch_id == journal_batch_id,
            FinanceJournalEntry.direction == direction,
            FinanceJournalBatch.state == "posted",
        )
    )
    statement = (
        statement.where(FinanceJournalEntry.account_id == account_id)
        if account_id is not None
        else statement.where(FinanceAccount.code == account_code)
    )
    total = session.scalar(statement)
    return int(total or 0)


def _journal_lines_match(
    session: Session,
    *,
    journal_batch_id: UUID | None,
    expected_lines: tuple[tuple[UUID | str, str, int], ...],
) -> bool:
    for account, direction, expected_minor in expected_lines:
        if isinstance(account, UUID):
            account_id, account_code = account, None
        else:
            account_id, account_code = None, account
        observed = _posted_journal_account_total(
            session,
            journal_batch_id=journal_batch_id,
            direction=direction,
            account_id=account_id,
            account_code=account_code,
        )
        if observed is None or observed != expected_minor:
            return False
    return True


def _normalized_statement_digest(record: NormalizedProviderStatementRecord) -> str:
    canonical = [
        record.line_number,
        record.record_kind,
        record.provider_reference,
        record.direction,
        record.amount_minor,
        record.currency,
        record.occurred_at.isoformat(timespec="microseconds"),
        *record.charge_fields(),
    ]
    return hashlib.sha256(
        b"uvse.finance.provider_statement.normalized.v1\0"
        + json.dumps(canonical, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    ).hexdigest()


def _validate_provider_statement(
    *,
    provider_key: str,
    statement_reference: str,
    source_sha256: str,
    window_start: datetime,
    window_end: datetime,
    records: tuple[NormalizedProviderStatementRecord, ...],
) -> None:
    if provider_key not in {"mpesa_daraja_b2c", "mpesa_daraja_stk"}:
        raise ValueError("finance_provider_statement_provider_invalid")
    if not 1 <= len(statement_reference) <= 120 or not statement_reference.strip():
        raise ValueError("finance_provider_statement_reference_invalid")
    if not _STATEMENT_DIGEST.fullmatch(source_sha256):
        raise ValueError("finance_provider_statement_digest_invalid")
    if (
        window_start.tzinfo is None
        or window_end.tzinfo is None
        or window_start.utcoffset() is None
        or window_end.utcoffset() is None
        or window_start >= window_end
    ):
        raise ValueError("finance_provider_statement_window_invalid")
    line_numbers: set[int] = set()
    for record in records:
        if (
            type(record.line_number) is not int
            or record.line_number <= 0
            or record.line_number in line_numbers
        ):
            raise ValueError("finance_provider_statement_line_number_invalid")
        line_numbers.add(record.line_number)
        if _STATEMENT_RECORD_PROVIDER.get(record.record_kind) != provider_key:
            raise ValueError("finance_provider_statement_record_provider_invalid")
        if not 1 <= len(record.provider_reference) <= 120 or not record.provider_reference.strip():
            raise ValueError("finance_provider_statement_provider_reference_invalid")
        if record.direction not in {"debit", "credit"}:
            raise ValueError("finance_provider_statement_direction_invalid")
        if type(record.amount_minor) is not int or not 1 <= record.amount_minor <= MAX_MINOR_UNITS:
            raise ValueError("finance_provider_statement_amount_invalid")
        if not _STATEMENT_CURRENCY.fullmatch(record.currency):
            raise ValueError("finance_provider_statement_currency_invalid")
        if record.provider_charge_minor is not None or record.provider_charge_source is not None:
            if (
                record.record_kind != "payout"
                or record.direction != "debit"
                or record.currency != "KES"
                or record.provider_charge_source != "b2c_clearing"
                or type(record.provider_charge_minor) is not int
                or not 1 <= record.provider_charge_minor <= MAX_MINOR_UNITS
            ):
                raise ValueError("finance_provider_statement_payout_charge_invalid")
        if record.occurred_at.tzinfo is None or record.occurred_at.utcoffset() is None:
            raise ValueError("finance_provider_statement_time_invalid")


PROVIDER_STATEMENT_JOB_TYPE = "finance.provider_statement.reconcile"


def lock_provider_statement(session: Session, provider_key: str, statement_reference: str) -> None:
    require_transaction(session)
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:source, 0))"),
        {"source": f"finance:provider-statement:{provider_key}:{statement_reference}"},
    )


def import_provider_statement(
    session: Session,
    *,
    provider_key: str,
    statement_reference: str,
    source_sha256: str,
    window_start: datetime,
    window_end: datetime,
    imported_audit_id: UUID,
    records: tuple[NormalizedProviderStatementRecord, ...],
    candidate_id: UUID | None = None,
) -> FinanceProviderStatementBatch:
    """Persist a digest-identified normalized source without storing provider payloads."""
    require_transaction(session)
    _validate_provider_statement(
        provider_key=provider_key,
        statement_reference=statement_reference,
        source_sha256=source_sha256,
        window_start=window_start,
        window_end=window_end,
        records=records,
    )
    lock_provider_statement(session, provider_key, statement_reference)
    candidate_id = candidate_id or uuid4()
    inserted_id = session.scalar(
        pg_insert(FinanceProviderStatementBatch)
        .values(
            id=candidate_id,
            provider_key=provider_key,
            statement_reference=statement_reference,
            source_sha256=source_sha256,
            window_start=window_start,
            window_end=window_end,
            imported_audit_id=imported_audit_id,
        )
        .on_conflict_do_nothing(
            index_elements=[
                FinanceProviderStatementBatch.provider_key,
                FinanceProviderStatementBatch.statement_reference,
            ]
        )
        .returning(FinanceProviderStatementBatch.id)
    )
    batch_id = inserted_id or session.scalar(
        select(FinanceProviderStatementBatch.id)
        .where(
            FinanceProviderStatementBatch.provider_key == provider_key,
            FinanceProviderStatementBatch.statement_reference == statement_reference,
        )
        .with_for_update()
    )
    if batch_id is None:
        raise RuntimeError("finance_provider_statement_batch_unavailable")
    batch = session.get(FinanceProviderStatementBatch, batch_id)
    if batch is None:
        raise RuntimeError("finance_provider_statement_batch_unavailable")
    if (
        batch.source_sha256 != source_sha256
        or batch.window_start != window_start
        or batch.window_end != window_end
    ):
        raise ValueError("finance_provider_statement_source_conflict")

    if inserted_id is not None:
        for record in records:
            session.execute(
                pg_insert(FinanceProviderStatementLine)
                .values(
                    id=uuid4(),
                    batch_id=batch.id,
                    source_line_number=record.line_number,
                    record_kind=record.record_kind,
                    provider_reference=record.provider_reference,
                    direction=record.direction,
                    amount_minor=record.amount_minor,
                    currency=record.currency,
                    provider_charge_minor=record.provider_charge_minor,
                    provider_charge_source=record.provider_charge_source,
                    occurred_at=record.occurred_at,
                    normalized_sha256=_normalized_statement_digest(record),
                )
                .on_conflict_do_nothing(
                    index_elements=[
                        FinanceProviderStatementLine.batch_id,
                        FinanceProviderStatementLine.source_line_number,
                    ]
                )
            )
    persisted_lines = session.scalars(
        select(FinanceProviderStatementLine)
        .where(FinanceProviderStatementLine.batch_id == batch.id)
        .order_by(FinanceProviderStatementLine.source_line_number)
    ).all()
    expected = {record.line_number: _normalized_statement_digest(record) for record in records}
    actual = {line.source_line_number: line.normalized_sha256 for line in persisted_lines}
    if actual != expected:
        raise ValueError("finance_provider_statement_content_conflict")
    enqueue_job(
        session,
        job_type=PROVIDER_STATEMENT_JOB_TYPE,
        dedupe_key=f"provider-statement:{batch.id}",
        subject_type="provider_statement_batch",
        subject_id=batch.id,
        correlation_id=batch.id,
    )
    return batch


def _internal_statement_match(
    session: Session,
    *,
    provider_key: str,
    line: FinanceProviderStatementLine,
) -> _ProviderStatementInternalMatch | None:
    if line.record_kind == "deposit":
        deposit_row = session.execute(
            select(
                FinanceDepositIntent.id,
                FinanceDepositIntent.amount_minor,
                FinanceDepositIntent.currency,
                FinanceDepositIntent.state,
                FinanceDepositIntent.journal_batch_id,
                FinanceWallet.ledger_account_id,
            )
            .where(
                FinanceDepositIntent.provider_key == provider_key,
                FinanceDepositIntent.provider_receipt_id == line.provider_reference,
            )
            .join(FinanceWallet, FinanceWallet.id == FinanceDepositIntent.wallet_id)
        ).one_or_none()
        if deposit_row is None:
            return None
        intent_id, amount, currency, state, journal_batch_id, wallet_account_id = deposit_row
        is_settled = state == "settled" and journal_batch_id is not None
        ledger_consistent = (
            _journal_lines_match(
                session,
                journal_batch_id=journal_batch_id,
                expected_lines=(
                    (wallet_account_id, "credit", amount),
                    ("finance:mpesa:stk-deposit-clearing", "debit", amount),
                ),
            )
            if is_settled
            else None
        )
        return _ProviderStatementInternalMatch(
            "deposit",
            intent_id,
            amount,
            currency,
            _STATEMENT_RECORD_DIRECTION[line.record_kind],
            is_settled,
            journal_batch_id,
            ledger_consistent,
        )

    if line.record_kind == "payout":
        payout_row = session.execute(
            select(
                FinancePayoutIntent.id,
                FinanceRequest.amount_minor,
                FinanceRequest.currency,
                FinancePayoutIntent.state,
                FinanceRequest.state,
                FinanceRequest.journal_batch_id,
                FinanceWallet.ledger_account_id,
                FinanceRequest.total_debit_minor,
                FinanceRequest.platform_fee_minor,
            )
            .join(FinanceRequest, FinanceRequest.id == FinancePayoutIntent.request_id)
            .join(FinanceWallet, FinanceWallet.id == FinanceRequest.source_wallet_id)
            .where(
                FinancePayoutIntent.provider_key == provider_key,
                FinancePayoutIntent.provider_receipt_id == line.provider_reference,
            )
        ).one_or_none()
        if payout_row is None:
            return None
        (
            intent_id,
            amount,
            currency,
            intent_state,
            request_state,
            journal_batch_id,
            wallet_account_id,
            total_debit,
            platform_fee,
        ) = payout_row
        is_settled = (
            intent_state == "settled" and request_state == "posted" and journal_batch_id is not None
        )
        ledger_consistent = (
            _journal_lines_match(
                session,
                journal_batch_id=journal_batch_id,
                expected_lines=(
                    (wallet_account_id, "debit", total_debit),
                    ("finance.mpesa.b2c_clearing", "credit", amount),
                    ("finance.withdrawal.fee_income", "credit", platform_fee),
                ),
            )
            if is_settled
            else None
        )
        return _ProviderStatementInternalMatch(
            "payout",
            intent_id,
            amount,
            currency,
            _STATEMENT_RECORD_DIRECTION[line.record_kind],
            is_settled,
            journal_batch_id,
            ledger_consistent,
        )

    reversal_row = session.execute(
        select(
            FinancePayoutReversalIntent.id,
            FinancePayoutReversalIntent.amount_minor,
            FinancePayoutReversalIntent.currency,
            FinancePayoutReversalIntent.state,
            FinancePayoutReversalIntent.journal_batch_id,
            FinancePayoutReversalIntent.source_wallet_id,
            FinancePayoutReversalIntent.total_debit_minor,
            FinancePayoutReversalIntent.platform_fee_minor,
            FinanceWallet.ledger_account_id,
        )
        .where(
            FinancePayoutReversalIntent.provider_key == provider_key,
            FinancePayoutReversalIntent.provider_receipt_id == line.provider_reference,
        )
        .join(
            FinanceWallet,
            FinanceWallet.id == FinancePayoutReversalIntent.source_wallet_id,
        )
    ).one_or_none()
    if reversal_row is None:
        return None
    (
        intent_id,
        amount,
        currency,
        state,
        journal_batch_id,
        _source_wallet_id,
        total_debit,
        platform_fee,
        wallet_account_id,
    ) = reversal_row
    is_settled = state == "settled" and journal_batch_id is not None
    ledger_consistent = (
        _journal_lines_match(
            session,
            journal_batch_id=journal_batch_id,
            expected_lines=(
                (wallet_account_id, "credit", total_debit),
                ("finance.mpesa.b2c_clearing", "debit", amount),
                ("finance.withdrawal.fee_income", "debit", platform_fee),
            ),
        )
        if is_settled
        else None
    )
    return _ProviderStatementInternalMatch(
        "payout_reversal",
        intent_id,
        amount,
        currency,
        _STATEMENT_RECORD_DIRECTION[line.record_kind],
        is_settled,
        journal_batch_id,
        ledger_consistent,
    )


def _settled_internal_records_missing_from_statement(
    session: Session, *, batch: FinanceProviderStatementBatch
) -> tuple[_ProviderStatementInternalMatch, ...]:
    """Find settled provider intents in this exact window with no statement reference."""

    def reference_is_present(
        reference: InstrumentedAttribute[str | None],
    ) -> ColumnElement[bool]:
        return (
            select(FinanceProviderStatementLine.id)
            .where(
                FinanceProviderStatementLine.batch_id == batch.id,
                FinanceProviderStatementLine.provider_reference == reference,
            )
            .exists()
        )

    matches: list[_ProviderStatementInternalMatch] = []

    if batch.provider_key == "mpesa_daraja_stk":
        rows = session.execute(
            select(
                FinanceDepositIntent.id,
                FinanceDepositIntent.amount_minor,
                FinanceDepositIntent.currency,
                FinanceDepositIntent.journal_batch_id,
                FinanceWallet.ledger_account_id,
            )
            .join(FinanceWallet, FinanceWallet.id == FinanceDepositIntent.wallet_id)
            .where(
                FinanceDepositIntent.provider_key == batch.provider_key,
                FinanceDepositIntent.state == "settled",
                FinanceDepositIntent.provider_receipt_id.is_not(None),
                FinanceDepositIntent.settled_at >= batch.window_start,
                FinanceDepositIntent.settled_at < batch.window_end,
                ~reference_is_present(FinanceDepositIntent.provider_receipt_id),
            )
            .order_by(FinanceDepositIntent.id)
        ).all()
        for intent_id, amount, currency, journal_batch_id, wallet_account_id in rows:
            matches.append(
                _ProviderStatementInternalMatch(
                    "deposit",
                    intent_id,
                    amount,
                    currency,
                    "credit",
                    True,
                    journal_batch_id,
                    _journal_lines_match(
                        session,
                        journal_batch_id=journal_batch_id,
                        expected_lines=(
                            (wallet_account_id, "credit", amount),
                            ("finance:mpesa:stk-deposit-clearing", "debit", amount),
                        ),
                    ),
                )
            )
        return tuple(matches)

    payout_rows = session.execute(
        select(
            FinancePayoutIntent.id,
            FinanceRequest.amount_minor,
            FinanceRequest.currency,
            FinanceRequest.journal_batch_id,
            FinanceWallet.ledger_account_id,
            FinanceRequest.total_debit_minor,
            FinanceRequest.platform_fee_minor,
        )
        .join(FinanceRequest, FinanceRequest.id == FinancePayoutIntent.request_id)
        .join(FinanceWallet, FinanceWallet.id == FinanceRequest.source_wallet_id)
        .where(
            FinancePayoutIntent.provider_key == batch.provider_key,
            FinancePayoutIntent.state == "settled",
            FinanceRequest.state == "posted",
            FinancePayoutIntent.provider_receipt_id.is_not(None),
            FinancePayoutIntent.settled_at >= batch.window_start,
            FinancePayoutIntent.settled_at < batch.window_end,
            ~reference_is_present(FinancePayoutIntent.provider_receipt_id),
        )
        .order_by(FinancePayoutIntent.id)
    ).all()
    for (
        intent_id,
        amount,
        currency,
        journal_batch_id,
        wallet_account_id,
        total_debit,
        platform_fee,
    ) in payout_rows:
        matches.append(
            _ProviderStatementInternalMatch(
                "payout",
                intent_id,
                amount,
                currency,
                "debit",
                True,
                journal_batch_id,
                _journal_lines_match(
                    session,
                    journal_batch_id=journal_batch_id,
                    expected_lines=(
                        (wallet_account_id, "debit", total_debit),
                        ("finance.mpesa.b2c_clearing", "credit", amount),
                        ("finance.withdrawal.fee_income", "credit", platform_fee),
                    ),
                ),
            )
        )

    reversal_rows = session.execute(
        select(
            FinancePayoutReversalIntent.id,
            FinancePayoutReversalIntent.amount_minor,
            FinancePayoutReversalIntent.currency,
            FinancePayoutReversalIntent.journal_batch_id,
            FinancePayoutReversalIntent.total_debit_minor,
            FinancePayoutReversalIntent.platform_fee_minor,
            FinanceWallet.ledger_account_id,
        )
        .join(
            FinanceWallet,
            FinanceWallet.id == FinancePayoutReversalIntent.source_wallet_id,
        )
        .where(
            FinancePayoutReversalIntent.provider_key == batch.provider_key,
            FinancePayoutReversalIntent.state == "settled",
            FinancePayoutReversalIntent.provider_receipt_id.is_not(None),
            FinancePayoutReversalIntent.settled_at >= batch.window_start,
            FinancePayoutReversalIntent.settled_at < batch.window_end,
            ~reference_is_present(FinancePayoutReversalIntent.provider_receipt_id),
        )
        .order_by(FinancePayoutReversalIntent.id)
    ).all()
    for (
        intent_id,
        amount,
        currency,
        journal_batch_id,
        total_debit,
        platform_fee,
        wallet_account_id,
    ) in reversal_rows:
        matches.append(
            _ProviderStatementInternalMatch(
                "payout_reversal",
                intent_id,
                amount,
                currency,
                "credit",
                True,
                journal_batch_id,
                _journal_lines_match(
                    session,
                    journal_batch_id=journal_batch_id,
                    expected_lines=(
                        (wallet_account_id, "credit", total_debit),
                        ("finance.mpesa.b2c_clearing", "debit", amount),
                        ("finance.withdrawal.fee_income", "debit", platform_fee),
                    ),
                ),
            )
        )
    return tuple(matches)


def _persist_missing_external_statement_records(
    session: Session,
    *,
    run: FinanceProviderStatementRun,
    batch: FinanceProviderStatementBatch,
) -> None:
    for match in _settled_internal_records_missing_from_statement(session, batch=batch):
        intent_columns: dict[str, UUID | None] = {
            "deposit_intent_id": None,
            "payout_intent_id": None,
            "payout_reversal_intent_id": None,
        }
        intent_columns[f"{match.intent_kind}_intent_id"] = match.intent_id
        session.add(
            FinanceProviderStatementResult(
                run_id=run.id,
                statement_line_id=None,
                journal_batch_id=match.journal_batch_id,
                ledger_consistent=match.ledger_consistent,
                outcome="missing_external_statement_record",
                expected_amount_minor=match.expected_amount_minor,
                observed_amount_minor=None,
                expected_currency=match.expected_currency,
                observed_currency=None,
                expected_direction=match.expected_direction,
                observed_direction=None,
                **intent_columns,
            )
        )


def reconcile_provider_statement(
    session: Session,
    *,
    batch_id: UUID,
    run_reference: str,
    audit_record_id: UUID,
) -> FinanceProviderStatementRun:
    """Compare imported facts to immutable intent settlement snapshots; never settle them."""
    require_transaction(session)
    if not 1 <= len(run_reference) <= 120 or not run_reference.strip():
        raise ValueError("finance_provider_statement_run_reference_invalid")
    batch = session.scalar(
        select(FinanceProviderStatementBatch)
        .where(FinanceProviderStatementBatch.id == batch_id)
        .with_for_update()
    )
    if batch is None:
        raise ValueError("finance_provider_statement_batch_not_found")
    run_id = session.scalar(
        pg_insert(FinanceProviderStatementRun)
        .values(
            id=uuid4(),
            batch_id=batch.id,
            run_reference=run_reference,
            audit_record_id=audit_record_id,
        )
        .on_conflict_do_nothing(
            index_elements=[
                FinanceProviderStatementRun.batch_id,
                FinanceProviderStatementRun.run_reference,
            ]
        )
        .returning(FinanceProviderStatementRun.id)
    )
    if run_id is None:
        run = session.scalar(
            select(FinanceProviderStatementRun).where(
                FinanceProviderStatementRun.batch_id == batch.id,
                FinanceProviderStatementRun.run_reference == run_reference,
            )
        )
        if run is None:
            raise RuntimeError("finance_provider_statement_run_unavailable")
        return run
    run = session.get(FinanceProviderStatementRun, run_id)
    if run is None:
        raise RuntimeError("finance_provider_statement_run_unavailable")

    lines = session.scalars(
        select(FinanceProviderStatementLine)
        .where(FinanceProviderStatementLine.batch_id == batch.id)
        .order_by(FinanceProviderStatementLine.source_line_number)
    ).all()
    for line in lines:
        claimed_line_id = session.scalar(
            pg_insert(FinanceProviderStatementReference)
            .values(
                id=uuid4(),
                provider_key=batch.provider_key,
                provider_reference=line.provider_reference,
                statement_line_id=line.id,
            )
            .on_conflict_do_nothing(
                index_elements=[
                    FinanceProviderStatementReference.provider_key,
                    FinanceProviderStatementReference.provider_reference,
                ]
            )
            .returning(FinanceProviderStatementReference.statement_line_id)
        )
        if claimed_line_id is None:
            claimed_line_id = session.scalar(
                select(FinanceProviderStatementReference.statement_line_id).where(
                    FinanceProviderStatementReference.provider_key == batch.provider_key,
                    FinanceProviderStatementReference.provider_reference == line.provider_reference,
                )
            )
            if claimed_line_id is None:
                raise RuntimeError("finance_provider_statement_reference_claim_unavailable")
        if claimed_line_id != line.id:
            outcome = "duplicate_statement_reference"
            match = None
            duplicate_of_line_id = claimed_line_id
        else:
            match = _internal_statement_match(session, provider_key=batch.provider_key, line=line)
            duplicate_of_line_id = None
            if match is None:
                outcome = "missing_internal_intent"
            elif line.direction != match.expected_direction:
                outcome = "direction_mismatch"
            elif line.currency != match.expected_currency:
                outcome = "currency_mismatch"
            elif line.amount_minor != match.expected_amount_minor:
                outcome = "amount_mismatch"
            elif not match.is_settled:
                outcome = "unexpected_provider_success"
            elif not match.ledger_consistent:
                outcome = "ledger_mismatch"
            else:
                outcome = "matched"

        intent_columns: dict[str, UUID | None] = {
            "deposit_intent_id": None,
            "payout_intent_id": None,
            "payout_reversal_intent_id": None,
        }
        if match is not None:
            intent_columns[f"{match.intent_kind}_intent_id"] = match.intent_id
        session.add(
            FinanceProviderStatementResult(
                run_id=run.id,
                statement_line_id=line.id,
                duplicate_of_line_id=duplicate_of_line_id,
                journal_batch_id=match.journal_batch_id if match else None,
                ledger_consistent=match.ledger_consistent if match else None,
                outcome=outcome,
                expected_amount_minor=match.expected_amount_minor if match else None,
                observed_amount_minor=line.amount_minor,
                expected_currency=match.expected_currency if match else None,
                observed_currency=line.currency,
                expected_direction=match.expected_direction if match else None,
                observed_direction=line.direction,
                **intent_columns,
            )
        )
    _persist_missing_external_statement_records(session, run=run, batch=batch)
    session.flush()
    return run
