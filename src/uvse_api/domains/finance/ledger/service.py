"""Source-idempotent balanced journals and wallet balance projections."""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import get_audit_reference
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.safe_data import identifier

JournalDirection = Literal["debit", "credit"]


@dataclass(frozen=True, slots=True)
class JournalLine:
    account_id: UUID
    direction: JournalDirection
    amount_minor: int


def ensure_account(
    session: Session,
    *,
    code: str,
    name: str,
    account_type: Literal["asset", "liability", "equity", "income", "expense"],
    normal_side: JournalDirection,
) -> UUID:
    """Idempotently create a KES account, rejecting code reuse with new meaning."""
    require_transaction(session)
    canonical_code = identifier(code, limit=120)
    if not name.strip() or len(name) > 160:
        raise ValueError("finance_account_invalid")
    statement = (
        pg_insert(FinanceAccount)
        .values(
            code=canonical_code,
            name=name.strip(),
            account_type=account_type,
            normal_side=normal_side,
            currency="KES",
            state="active",
        )
        .on_conflict_do_nothing(index_elements=[FinanceAccount.code])
        .returning(FinanceAccount.id)
    )
    account_id = session.scalar(statement)
    if account_id is not None:
        return account_id
    existing = session.scalar(select(FinanceAccount).where(FinanceAccount.code == canonical_code))
    if (
        existing is None
        or existing.name != name.strip()
        or existing.account_type != account_type
        or existing.normal_side != normal_side
        or existing.currency != "KES"
    ):
        raise ValueError("finance_account_code_conflict")
    return existing.id


def _canonical_lines(lines: tuple[JournalLine, ...]) -> tuple[JournalLine, ...]:
    if not 2 <= len(lines) <= 100:
        raise ValueError("finance_journal_lines_invalid")
    for line in lines:
        if (
            line.direction not in {"debit", "credit"}
            or type(line.amount_minor) is not int
            or not 1 <= line.amount_minor <= MAX_MINOR_UNITS
        ):
            raise ValueError("finance_journal_line_invalid")
    debits = sum(line.amount_minor for line in lines if line.direction == "debit")
    credits = sum(line.amount_minor for line in lines if line.direction == "credit")
    if debits == 0 or credits == 0 or debits != credits or debits > MAX_MINOR_UNITS:
        raise ValueError("finance_journal_unbalanced")
    return tuple(
        sorted(lines, key=lambda line: (str(line.account_id), line.direction, line.amount_minor))
    )


def _fingerprint(lines: tuple[JournalLine, ...]) -> str:
    canonical = [[str(line.account_id), line.direction, line.amount_minor] for line in lines]
    return hashlib.sha256(
        b"uvse.finance.journal.v1\0" + json.dumps(canonical, separators=(",", ":")).encode("ascii")
    ).hexdigest()


def journal_fingerprint(lines: tuple[JournalLine, ...]) -> str:
    """Compute the posting fingerprint for an exact multiset of ledger lines."""
    return _fingerprint(_canonical_lines(lines))


def post_journal(
    session: Session,
    *,
    source_type: str,
    source_id: UUID,
    audit_record_id: UUID,
    lines: tuple[JournalLine, ...],
    posted_at: datetime | None = None,
) -> UUID:
    """Post one balanced KES batch atomically; duplicate source is idempotent."""
    require_transaction(session)
    source = identifier(source_type, limit=80)
    if posted_at is not None and (posted_at.tzinfo is None or posted_at.utcoffset() is None):
        raise ValueError("finance_journal_posted_at_invalid")
    canonical_lines = _canonical_lines(lines)
    fingerprint = _fingerprint(canonical_lines)
    if get_audit_reference(session, audit_record_id) is None:
        raise ValueError("finance_journal_audit_missing")
    existing = session.scalar(
        select(FinanceJournalBatch).where(
            FinanceJournalBatch.source_type == source,
            FinanceJournalBatch.source_id == source_id,
        )
    )
    if existing is not None:
        if existing.fingerprint != fingerprint:
            raise ValueError("finance_journal_source_conflict")
        return existing.id

    with session.begin_nested():
        account_ids = sorted({line.account_id for line in canonical_lines}, key=str)
        accounts = list(
            session.scalars(
                select(FinanceAccount)
                .where(FinanceAccount.id.in_(account_ids))
                .order_by(FinanceAccount.id)
                .with_for_update()
            )
        )
        if len(accounts) != len(account_ids) or any(
            account.currency != "KES" or account.state != "active" for account in accounts
        ):
            raise ValueError("finance_journal_account_invalid")

        account_by_id = {account.id: account for account in accounts}
        wallet_accounts = {
            wallet.ledger_account_id: wallet
            for wallet in session.scalars(
                select(FinanceWallet)
                .where(FinanceWallet.ledger_account_id.in_(account_ids))
                .order_by(FinanceWallet.id)
                .with_for_update()
            )
        }
        balances = {
            balance.wallet_id: balance
            for balance in session.scalars(
                select(FinanceWalletBalance)
                .where(FinanceWalletBalance.wallet_id.in_([w.id for w in wallet_accounts.values()]))
                .order_by(FinanceWalletBalance.wallet_id)
                .with_for_update()
            )
        }
        deltas: dict[UUID, int] = {}
        for line in canonical_lines:
            wallet = wallet_accounts.get(line.account_id)
            if wallet is None:
                continue
            balance = balances.get(wallet.id)
            if balance is None or wallet.state != "active":
                raise ValueError("finance_wallet_unavailable")
            normal_side = account_by_id[line.account_id].normal_side
            delta = line.amount_minor if line.direction == normal_side else -line.amount_minor
            deltas[wallet.id] = deltas.get(wallet.id, 0) + delta
        for wallet_id, delta in deltas.items():
            balance = balances[wallet_id]
            next_posted = balance.posted_minor + delta
            if next_posted < balance.held_minor or next_posted > MAX_MINOR_UNITS:
                raise ValueError("finance_insufficient_available_funds")

        inserted_batch = session.scalar(
            pg_insert(FinanceJournalBatch)
            .values(
                source_type=source,
                source_id=source_id,
                fingerprint=fingerprint,
                audit_record_id=audit_record_id,
                state="posted",
                **({"posted_at": posted_at} if posted_at is not None else {}),
            )
            .on_conflict_do_nothing(
                index_elements=[FinanceJournalBatch.source_type, FinanceJournalBatch.source_id]
            )
            .returning(FinanceJournalBatch.id)
        )
        if inserted_batch is None:
            concurrent = session.scalar(
                select(FinanceJournalBatch).where(
                    FinanceJournalBatch.source_type == source,
                    FinanceJournalBatch.source_id == source_id,
                )
            )
            if concurrent is None or concurrent.fingerprint != fingerprint:
                raise ValueError("finance_journal_source_conflict")
            return concurrent.id

        session.add_all(
            [
                FinanceJournalEntry(
                    journal_batch_id=inserted_batch,
                    line_number=index,
                    account_id=line.account_id,
                    direction=line.direction,
                    amount_minor=line.amount_minor,
                    currency="KES",
                )
                for index, line in enumerate(canonical_lines, start=1)
            ]
        )
        for wallet_id, delta in deltas.items():
            balance = balances[wallet_id]
            balance.posted_minor += delta
            balance.version += 1
        session.flush()
        if not isinstance(inserted_batch, UUID):
            raise RuntimeError("finance_journal_batch_persist_failed")
        return inserted_batch
