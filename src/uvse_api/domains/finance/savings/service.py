"""Savings accounts and collective statements on the owner-scoped ledger."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal, cast
from uuid import UUID, uuid4

from sqlalchemy import case, func, select, true, tuple_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import JournalDirection, ensure_account
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.organizations.contracts import (
    OrganizationAuthority,
    OrganizationKind,
    OrganizationScope,
)
from uvse_api.infrastructure.database.transactions import require_transaction

type OrganizationSavingsPurpose = Literal[
    "group_savings", "cbo_savings", "branch_reserve", "foundation_reserve"
]
type OrganizationSavingsState = Literal["not_opened", "active", "frozen", "closed"]

_ORGANIZATION_PURPOSES: dict[OrganizationKind, tuple[OrganizationSavingsPurpose, str]] = {
    OrganizationKind.GROUP: ("group_savings", "Group savings"),
    OrganizationKind.CBO: ("cbo_savings", "CBO MGR savings"),
    OrganizationKind.BRANCH: ("branch_reserve", "Branch reserve"),
    OrganizationKind.FOUNDATION: ("foundation_reserve", "Foundation reserve"),
}


@dataclass(frozen=True, slots=True)
class OrganizationSavingsEntry:
    entry_id: UUID
    posted_at: datetime
    direction: JournalDirection
    amount_minor: int


@dataclass(frozen=True, slots=True)
class OrganizationSavingsStatement:
    purpose: OrganizationSavingsPurpose
    state: OrganizationSavingsState
    posted_minor: int
    entries: tuple[OrganizationSavingsEntry, ...]
    next_before: UUID | None


def _organization_ledger_code(scope: OrganizationScope, purpose: str) -> str:
    if scope.kind is OrganizationKind.CBO:
        return f"finance:mgr:savings:{scope.organization_id}"
    return f"finance:savings:{purpose}:{scope.organization_id}"


def organization_savings_clear_for_archive(
    session: Session, *, organization_ids: list[UUID]
) -> bool:
    """Keep organizations with a booked savings or reserve balance available for settlement."""
    outstanding = session.scalar(
        select(FinanceSavingsAccount.id)
        .join(
            FinanceJournalEntry,
            FinanceJournalEntry.account_id == FinanceSavingsAccount.ledger_account_id,
        )
        .where(FinanceSavingsAccount.owner_organization_id.in_(organization_ids))
        .group_by(FinanceSavingsAccount.id)
        .having(
            func.sum(
                case(
                    (FinanceJournalEntry.direction == "credit", FinanceJournalEntry.amount_minor),
                    else_=-FinanceJournalEntry.amount_minor,
                )
            )
            != 0
        )
        .limit(1)
    )
    return outstanding is None


def read_organization_savings_statement(
    session: Session, *, scope: OrganizationScope, before: UUID | None, limit: int
) -> OrganizationSavingsStatement:
    """Read booked liability and posted entries, without provisioning an account."""
    purpose, _ = _ORGANIZATION_PURPOSES[scope.kind]
    matched = session.execute(
        select(FinanceSavingsAccount, FinanceAccount)
        .join(FinanceAccount, FinanceAccount.id == FinanceSavingsAccount.ledger_account_id)
        .where(
            FinanceSavingsAccount.owner_type == "organization",
            FinanceSavingsAccount.owner_organization_id == scope.organization_id,
            FinanceSavingsAccount.owner_organization_kind == scope.kind.value,
            FinanceSavingsAccount.purpose == purpose,
        )
    ).one_or_none()
    if matched is None:
        if before is not None:
            raise ValueError("finance_organization_savings_cursor_invalid")
        return OrganizationSavingsStatement(purpose, "not_opened", 0, (), None)
    account, ledger = matched
    if (
        ledger.code != _organization_ledger_code(scope, purpose)
        or ledger.account_type != "liability"
        or ledger.normal_side != "credit"
        or ledger.currency != "KES"
        or (account.state == "active" and ledger.state != "active")
    ):
        raise ValueError("finance_organization_savings_reconciliation_required")

    entry = FinanceJournalEntry
    batch = FinanceJournalBatch
    entries = (
        select(entry.id, batch.posted_at, entry.direction, entry.amount_minor)
        .join(batch, batch.id == entry.journal_batch_id)
        .where(entry.account_id == ledger.id)
    )
    if before is not None:
        anchor = session.execute(entries.where(entry.id == before)).one_or_none()
        if anchor is None:
            raise ValueError("finance_organization_savings_cursor_invalid")
        entries = entries.where(tuple_(batch.posted_at, entry.id) < (anchor.posted_at, before))
    page = entries.order_by(batch.posted_at.desc(), entry.id.desc()).limit(limit + 1).subquery()
    posted = (
        select(
            func.coalesce(
                func.sum(
                    case(
                        (entry.direction == "credit", entry.amount_minor), else_=-entry.amount_minor
                    )
                ),
                0,
            ).label("amount")
        )
        .where(entry.account_id == ledger.id)
        .subquery()
    )
    rows = session.execute(
        select(posted.c.amount, page.c.id, page.c.posted_at, page.c.direction, page.c.amount_minor)
        .select_from(posted.outerjoin(page, true()))
        .order_by(page.c.posted_at.desc(), page.c.id.desc())
    ).all()
    total = int(rows[0].amount)
    if not 0 <= total <= MAX_MINOR_UNITS:
        raise ValueError("finance_organization_savings_reconciliation_required")
    items = tuple(
        OrganizationSavingsEntry(row.id, row.posted_at, row.direction, row.amount_minor)
        for row in rows[:limit]
        if row.id is not None
    )
    return OrganizationSavingsStatement(
        purpose,
        cast(OrganizationSavingsState, account.state),
        total,
        items,
        items[-1].entry_id if len(rows) > limit else None,
    )


def ensure_personal_savings_account(
    session: Session,
    *,
    owner_identity_id: UUID,
) -> FinanceSavingsAccount:
    """Ensure a member-owned savings liability without creating a second balance."""
    require_transaction(session)
    ledger_account_id = ensure_account(
        session,
        code=f"finance:savings:personal:{owner_identity_id}",
        name="Personal savings",
        account_type="liability",
        normal_side="credit",
    )
    inserted_id = session.scalar(
        pg_insert(FinanceSavingsAccount)
        .values(
            id=uuid4(),
            owner_type="identity",
            owner_identity_id=owner_identity_id,
            owner_organization_id=None,
            owner_organization_kind=None,
            purpose="personal_savings",
            ledger_account_id=ledger_account_id,
            currency="KES",
            state="active",
        )
        .on_conflict_do_nothing(
            index_elements=[
                FinanceSavingsAccount.owner_identity_id,
                FinanceSavingsAccount.purpose,
            ],
            index_where=FinanceSavingsAccount.owner_identity_id.is_not(None),
        )
        .returning(FinanceSavingsAccount.id)
    )
    account = _find_savings_account(
        session,
        account_id=inserted_id,
        owner_identity_id=owner_identity_id,
        purpose="personal_savings",
    )
    if (
        account is None
        or account.owner_type != "identity"
        or account.owner_identity_id != owner_identity_id
        or account.owner_organization_id is not None
        or account.purpose != "personal_savings"
        or account.ledger_account_id != ledger_account_id
    ):
        raise ValueError("finance_savings_account_ownership_conflict")
    if account.state != "active":
        raise ValueError("finance_savings_account_unavailable")
    return account


def ensure_organization_savings_account(
    session: Session,
    *,
    authority: OrganizationAuthority,
    organization_id: UUID,
) -> FinanceSavingsAccount:
    """Ensure the product account prescribed for a validated organization owner."""
    require_transaction(session)
    scope = authority.scope(organization_id, lock=True)
    if scope is None:
        raise ValueError("finance_savings_organization_owner_required")
    return _ensure_organization_savings_for_scope(session, scope)


def _ensure_organization_savings_for_scope(
    session: Session,
    scope: OrganizationScope,
) -> FinanceSavingsAccount:
    purpose_details = _ORGANIZATION_PURPOSES.get(scope.kind)
    if purpose_details is None:
        raise ValueError("finance_savings_organization_owner_required")
    purpose, account_name = purpose_details
    code = _organization_ledger_code(scope, purpose)
    ledger_account_id = ensure_account(
        session,
        code=code,
        name=account_name,
        account_type="liability",
        normal_side="credit",
    )
    inserted_id = session.scalar(
        pg_insert(FinanceSavingsAccount)
        .values(
            id=uuid4(),
            owner_type="organization",
            owner_identity_id=None,
            owner_organization_id=scope.organization_id,
            owner_organization_kind=scope.kind.value,
            purpose=purpose,
            ledger_account_id=ledger_account_id,
            currency="KES",
            state="active",
        )
        .on_conflict_do_nothing(constraint="uq_uvse_finance_savings_account_organization_purpose")
        .returning(FinanceSavingsAccount.id)
    )
    account = _find_savings_account(
        session,
        account_id=inserted_id,
        owner_organization_id=scope.organization_id,
        owner_organization_kind=scope.kind.value,
        purpose=purpose,
    )
    if (
        account is None
        or account.owner_type != "organization"
        or account.owner_identity_id is not None
        or account.owner_organization_id != scope.organization_id
        or account.owner_organization_kind != scope.kind.value
        or account.purpose != purpose
        or account.ledger_account_id != ledger_account_id
    ):
        raise ValueError("finance_savings_account_ownership_conflict")
    if account.state != "active":
        raise ValueError("finance_savings_account_unavailable")
    return account


def ensure_cbo_savings_account(
    session: Session,
    *,
    authority: OrganizationAuthority,
    cbo_organization_id: UUID,
) -> FinanceSavingsAccount:
    """Ensure the CBO MGR accumulation account has explicit owner metadata."""
    require_transaction(session)
    scope = authority.scope(cbo_organization_id, lock=True)
    if scope is None or scope.kind is not OrganizationKind.CBO:
        raise ValueError("finance_savings_cbo_owner_required")
    return _ensure_organization_savings_for_scope(session, scope)


def _find_savings_account(
    session: Session,
    *,
    account_id: UUID | None,
    owner_identity_id: UUID | None = None,
    owner_organization_id: UUID | None = None,
    owner_organization_kind: str | None = None,
    purpose: str,
) -> FinanceSavingsAccount | None:
    account = (
        session.get(FinanceSavingsAccount, account_id)
        if account_id is not None
        else session.scalar(
            select(FinanceSavingsAccount)
            .where(
                FinanceSavingsAccount.owner_identity_id == owner_identity_id,
                FinanceSavingsAccount.owner_organization_id == owner_organization_id,
                FinanceSavingsAccount.owner_organization_kind == owner_organization_kind,
                FinanceSavingsAccount.purpose == purpose,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    return account
