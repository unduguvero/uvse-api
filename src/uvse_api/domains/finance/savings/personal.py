"""Personal savings funding and receipts on the existing KES ledger."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal, cast
from uuid import UUID, uuid4

from sqlalchemy import and_, case, func, select, tuple_
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.savings.models import (
    PERSONAL_SAVINGS_FUNDING_SOURCE,
    FinanceSavingsAccount,
)
from uvse_api.domains.finance.savings.service import ensure_personal_savings_account
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.organizations.contracts import MembershipSnapshot
from uvse_api.infrastructure.database.transactions import require_transaction

type SavingsState = Literal["not_opened", "active", "frozen", "closed"]


@dataclass(frozen=True, slots=True)
class PersonalSavingsPosition:
    state: SavingsState
    principal_minor: int


@dataclass(frozen=True, slots=True)
class PersonalSavingsReceipt:
    journal_batch_id: UUID
    amount_minor: int
    posted_at: datetime


def _personal_account(session: Session, owner_identity_id: UUID) -> FinanceSavingsAccount | None:
    return session.scalar(
        select(FinanceSavingsAccount).where(
            FinanceSavingsAccount.owner_identity_id == owner_identity_id,
            FinanceSavingsAccount.owner_type == "identity",
            FinanceSavingsAccount.purpose == "personal_savings",
        )
    )


def _position(
    session: Session,
    account: FinanceSavingsAccount | None,
) -> PersonalSavingsPosition:
    if account is None:
        return PersonalSavingsPosition("not_opened", 0)
    ledger = session.get(FinanceAccount, account.ledger_account_id)
    if (
        ledger is None
        or ledger.code != f"finance:savings:personal:{account.owner_identity_id}"
        or ledger.account_type != "liability"
        or ledger.normal_side != "credit"
        or ledger.currency != "KES"
        or (account.state == "active" and ledger.state != "active")
    ):
        raise ValueError("finance_personal_savings_reconciliation_required")

    entry = FinanceJournalEntry
    batch = FinanceJournalBatch
    recognized = and_(
        entry.direction == "credit", batch.source_type == PERSONAL_SAVINGS_FUNDING_SOURCE
    )
    principal, unknown = session.execute(
        select(
            func.coalesce(func.sum(case((recognized, entry.amount_minor), else_=0)), 0),
            func.count().filter(~recognized),
        )
        .join(batch, batch.id == entry.journal_batch_id)
        .where(entry.account_id == account.ledger_account_id)
    ).one()
    if unknown or not 0 <= principal <= MAX_MINOR_UNITS:
        raise ValueError("finance_personal_savings_reconciliation_required")
    return PersonalSavingsPosition(cast(SavingsState, account.state), int(principal))


def read_personal_savings_position(
    session: Session, *, owner_identity_id: UUID
) -> PersonalSavingsPosition:
    """Derive principal from recognized member funding credits only."""
    return _position(session, _personal_account(session, owner_identity_id))


def read_personal_savings_statement(
    session: Session, *, owner_identity_id: UUID, before: UUID | None, limit: int
) -> tuple[PersonalSavingsPosition, tuple[PersonalSavingsReceipt, ...]]:
    account = _personal_account(session, owner_identity_id)
    position = _position(session, account)
    if account is None:
        if before is not None:
            raise ValueError("finance_personal_savings_receipt_unavailable")
        return position, ()
    entry = FinanceJournalEntry
    batch = FinanceJournalBatch
    filters = (
        entry.account_id == account.ledger_account_id,
        entry.direction == "credit",
        batch.source_type == PERSONAL_SAVINGS_FUNDING_SOURCE,
    )
    statement = (
        select(batch.id, entry.amount_minor, batch.posted_at)
        .join(entry, entry.journal_batch_id == batch.id)
        .where(*filters)
    )
    if before is not None:
        cursor = session.execute(statement.where(batch.id == before)).one_or_none()
        if cursor is None:
            raise ValueError("finance_personal_savings_receipt_unavailable")
        statement = statement.where(tuple_(batch.posted_at, batch.id) < (cursor.posted_at, before))

    rows = session.execute(statement.order_by(batch.posted_at.desc(), batch.id.desc()).limit(limit))
    return position, tuple(
        PersonalSavingsReceipt(batch_id, amount, posted_at) for batch_id, amount, posted_at in rows
    )


def fund_personal_savings(
    session: Session,
    *,
    membership: MembershipSnapshot,
    amount_minor: int,
    environment: str,
    request_id: UUID,
) -> tuple[PersonalSavingsPosition, PersonalSavingsReceipt]:
    require_transaction(session)
    if environment not in {"staging", "test"}:
        raise ValueError("finance_personal_savings_sandbox_unavailable")
    if type(amount_minor) is not int or not 0 < amount_minor <= MAX_MINOR_UNITS:
        raise ValueError("finance_personal_savings_funding_invalid")
    owner = membership.user_id
    wallet_id = session.scalar(
        select(FinanceWallet.id).where(
            FinanceWallet.identity_id == owner,
            FinanceWallet.purpose == "personal",
            FinanceWallet.state == "active",
        )
    )
    if wallet_id is None:
        raise ValueError("finance_wallet_unavailable")
    lock_wallet_debit_admission(session, wallet_id)
    wallet = session.scalar(
        select(FinanceWallet)
        .where(FinanceWallet.id == wallet_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if wallet is None or wallet.state != "active" or wallet.currency != "KES":
        raise ValueError("finance_wallet_unavailable")
    account = ensure_personal_savings_account(session, owner_identity_id=owner)
    before = _position(session, account)
    if before.principal_minor + amount_minor > MAX_MINOR_UNITS:
        raise ValueError("finance_personal_savings_funding_invalid")
    # Admission and its ledger debit belong to the same policy window even
    # when a transaction began before the local midnight boundary.
    admitted_at: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    policy_id = authorize_wallet_debit(
        session,
        source=wallet,
        total_debit_minor=amount_minor,
        environment=environment,
        admitted_at=admitted_at,
    )
    funding_id = uuid4()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=owner,
        action="finance.savings.personal_funded",
        resource_type="finance_savings_account",
        resource_id=account.id,
        scope_id=membership.scope.organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "purpose": "personal_savings_funding",
            "amount_minor": amount_minor,
            "source_wallet_id": str(wallet.id),
            **({"debit_limit_policy_id": str(policy_id)} if policy_id is not None else {}),
        },
    )
    journal_id = post_journal(
        session,
        source_type=PERSONAL_SAVINGS_FUNDING_SOURCE,
        source_id=funding_id,
        audit_record_id=audit.id,
        posted_at=admitted_at,
        lines=(
            JournalLine(wallet.ledger_account_id, "debit", amount_minor),
            JournalLine(account.ledger_account_id, "credit", amount_minor),
        ),
    )
    journal = session.get(FinanceJournalBatch, journal_id)
    if journal is None:
        raise ValueError("finance_personal_savings_reconciliation_required")
    return _position(session, account), PersonalSavingsReceipt(
        journal.id, amount_minor, journal.posted_at
    )
