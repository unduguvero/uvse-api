"""Personal savings funding and receipts on the existing KES ledger."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal, cast
from uuid import UUID, uuid4

from sqlalchemy import ColumnElement, case, func, or_, select, tuple_
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.merry_go_round.savings_application_models import (
    SAVINGS_RECOVERY_PAYMENT_SOURCE,
    SAVINGS_RECOVERY_REFUND_SOURCE,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import authorize_wallet_debit
from uvse_api.domains.finance.savings.models import (
    PERSONAL_SAVINGS_FUNDING_SOURCE,
    PERSONAL_SAVINGS_WITHDRAWAL_SOURCE,
    FinanceSavingsAccount,
)
from uvse_api.domains.finance.savings.service import ensure_personal_savings_account
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.organizations.contracts import MembershipSnapshot
from uvse_api.infrastructure.database.transactions import require_transaction

type SavingsState = Literal["not_opened", "active", "frozen", "closed"]
type SavingsMovement = Literal["funding", "withdrawal"]
type SavingsReceiptMovement = Literal[
    "funding", "withdrawal", "mgr_recovery", "mgr_recovery_refund"
]

_RECEIPT_MOVEMENT: dict[str, SavingsReceiptMovement] = {
    PERSONAL_SAVINGS_FUNDING_SOURCE: "funding",
    PERSONAL_SAVINGS_WITHDRAWAL_SOURCE: "withdrawal",
    SAVINGS_RECOVERY_PAYMENT_SOURCE: "mgr_recovery",
    SAVINGS_RECOVERY_REFUND_SOURCE: "mgr_recovery_refund",
}


@dataclass(frozen=True, slots=True)
class PersonalSavingsPosition:
    state: SavingsState
    principal_minor: int


@dataclass(frozen=True, slots=True)
class PersonalSavingsReceipt:
    journal_batch_id: UUID
    amount_minor: int
    posted_at: datetime
    movement: SavingsReceiptMovement


def _movements() -> tuple[ColumnElement[bool], ColumnElement[bool]]:
    entry, batch = FinanceJournalEntry, FinanceJournalBatch
    exact_recovery = func.uvse_mgr_savings_additional_movement_proven(entry.id).is_(True)
    credit = (entry.direction == "credit") & or_(
        batch.source_type == PERSONAL_SAVINGS_FUNDING_SOURCE,
        (batch.source_type == SAVINGS_RECOVERY_REFUND_SOURCE) & exact_recovery,
    )
    debit = (entry.direction == "debit") & or_(
        batch.source_type == PERSONAL_SAVINGS_WITHDRAWAL_SOURCE,
        (batch.source_type == SAVINGS_RECOVERY_PAYMENT_SOURCE) & exact_recovery,
    )
    return credit, debit


def _personal_account(
    session: Session, owner_identity_id: UUID, *, lock: Literal["read", "write"] | None = None
) -> FinanceSavingsAccount | None:
    statement = select(FinanceSavingsAccount).where(
        FinanceSavingsAccount.owner_identity_id == owner_identity_id,
        FinanceSavingsAccount.owner_type == "identity",
        FinanceSavingsAccount.purpose == "personal_savings",
    )
    if lock is not None:
        statement = statement.with_for_update(read=lock == "read").execution_options(
            populate_existing=True
        )
    return session.scalar(statement)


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
    funding, withdrawal = _movements()
    principal, unknown = session.execute(
        select(
            func.coalesce(
                func.sum(
                    case((funding, entry.amount_minor), (withdrawal, -entry.amount_minor), else_=0)
                ),
                0,
            ),
            func.count().filter(~or_(funding, withdrawal)),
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
    """Derive principal from recognized wallet funding and withdrawal entries."""
    return _position(session, _personal_account(session, owner_identity_id))


def read_personal_savings_statement(
    session: Session, *, owner_identity_id: UUID, before: UUID | None, limit: int
) -> tuple[PersonalSavingsPosition, tuple[PersonalSavingsReceipt, ...]]:
    account = _personal_account(session, owner_identity_id, lock="read")
    position = _position(session, account)
    if account is None:
        if before is not None:
            raise ValueError("finance_personal_savings_receipt_unavailable")
        return position, ()
    entry = FinanceJournalEntry
    batch = FinanceJournalBatch
    funding, withdrawal = _movements()
    statement = (
        select(batch.id, entry.amount_minor, batch.posted_at, batch.source_type)
        .join(entry, entry.journal_batch_id == batch.id)
        .where(
            entry.account_id == account.ledger_account_id,
            or_(funding, withdrawal),
        )
    )
    if before is not None:
        cursor = session.execute(statement.where(batch.id == before)).one_or_none()
        if cursor is None:
            raise ValueError("finance_personal_savings_receipt_unavailable")
        statement = statement.where(tuple_(batch.posted_at, batch.id) < (cursor.posted_at, before))

    rows = session.execute(statement.order_by(batch.posted_at.desc(), batch.id.desc()).limit(limit))
    return position, tuple(
        PersonalSavingsReceipt(
            batch_id,
            amount,
            posted_at,
            _RECEIPT_MOVEMENT[source_type],
        )
        for batch_id, amount, posted_at, source_type in rows
    )


def move_personal_savings(
    session: Session,
    *,
    membership: MembershipSnapshot,
    wallet: FinanceWallet,
    amount_minor: int,
    movement: SavingsMovement,
    environment: str,
    request_id: UUID,
) -> tuple[PersonalSavingsPosition, PersonalSavingsReceipt]:
    """Move principal using the member wallet locked by the caller."""
    require_transaction(session)
    if environment not in {"staging", "test"}:
        raise ValueError("finance_personal_savings_sandbox_unavailable")
    if type(amount_minor) is not int or not 0 < amount_minor <= MAX_MINOR_UNITS:
        raise ValueError("finance_personal_savings_amount_invalid")
    owner = membership.user_id
    if not wallet.is_active_personal_for(owner):
        raise ValueError("finance_wallet_unavailable")
    funding = movement == "funding"
    account = (
        ensure_personal_savings_account(session, owner_identity_id=owner)
        if funding
        else _personal_account(session, owner, lock="write")
    )
    before = _position(session, account)
    if account is None or (not funding and before.principal_minor < amount_minor):
        raise ValueError("finance_savings_insufficient_available_principal")
    if before.state != "active":
        raise ValueError("finance_savings_account_unavailable")
    if funding and before.principal_minor + amount_minor > MAX_MINOR_UNITS:
        raise ValueError("finance_personal_savings_amount_invalid")
    # The posted funding debit and its admission share the same calendar window.
    admitted_at: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    policy_id = None
    if funding:
        policy_id = authorize_wallet_debit(
            session,
            source=wallet,
            total_debit_minor=amount_minor,
            environment=environment,
            admitted_at=admitted_at,
        )
    journal_source = (
        PERSONAL_SAVINGS_FUNDING_SOURCE if funding else PERSONAL_SAVINGS_WITHDRAWAL_SOURCE
    )
    debit, credit = (
        (wallet.ledger_account_id, account.ledger_account_id)
        if funding
        else (account.ledger_account_id, wallet.ledger_account_id)
    )
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=owner,
        action="finance.savings.personal_funded"
        if funding
        else "finance.savings.personal_withdrawn",
        resource_type="finance_savings_account",
        resource_id=account.id,
        scope_id=membership.scope.organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "purpose": f"personal_savings_{movement}",
            "amount_minor": amount_minor,
            **({"source_wallet_id": str(wallet.id)} if funding else {}),
            **({"debit_limit_policy_id": str(policy_id)} if policy_id is not None else {}),
        },
    )
    journal_id = post_journal(
        session,
        source_type=journal_source,
        source_id=uuid4(),
        audit_record_id=audit.id,
        posted_at=admitted_at,
        lines=(
            JournalLine(debit, "debit", amount_minor),
            JournalLine(credit, "credit", amount_minor),
        ),
    )
    journal = session.get(FinanceJournalBatch, journal_id)
    if journal is None:
        raise ValueError("finance_personal_savings_reconciliation_required")
    return _position(session, account), PersonalSavingsReceipt(
        journal.id, amount_minor, journal.posted_at, movement
    )
