"""Read-only ledger verifiers and durable, non-repairing findings."""

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.reconciliation.models import FinanceReconciliationFinding
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.infrastructure.database.transactions import require_transaction


@dataclass(frozen=True, slots=True)
class WalletBalanceMismatch:
    wallet_id: UUID
    finding_type: str
    expected_minor: int
    observed_minor: int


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
