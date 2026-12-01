"""Savings account provisioning over owner-scoped ledger accounts."""

from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from uvse_api.domains.finance.ledger.service import ensure_account
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.organizations.contracts import (
    OrganizationAuthority,
    OrganizationKind,
    OrganizationScope,
)
from uvse_api.infrastructure.database.transactions import require_transaction

_ORGANIZATION_PURPOSES = {
    OrganizationKind.GROUP: ("group_savings", "Group savings"),
    OrganizationKind.CBO: ("cbo_savings", "CBO MGR savings"),
    OrganizationKind.BRANCH: ("branch_reserve", "Branch reserve"),
    OrganizationKind.FOUNDATION: ("foundation_reserve", "Foundation reserve"),
}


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
    code = (
        f"finance:mgr:savings:{scope.organization_id}"
        if scope.kind is OrganizationKind.CBO
        else f"finance:savings:{purpose}:{scope.organization_id}"
    )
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
