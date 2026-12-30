"""Idempotent zero-balance wallet provisioning from trusted server identities."""

from uuid import UUID

from sqlalchemy import or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from uvse_api.domains.finance.ledger.service import ensure_account
from uvse_api.domains.finance.wallets.identifiers import new_wallet_account_number
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.contracts import lock_identity_for_personal_wallet_provisioning
from uvse_api.domains.organizations.contracts import OrganizationKind, OrganizationScope
from uvse_api.infrastructure.database.transactions import require_transaction


def ensure_personal_wallet(session: Session, *, identity_id: UUID) -> FinanceWallet:
    """Create or return the single Client personal wallet for this identity."""
    require_transaction(session)
    existing = session.scalar(
        select(FinanceWallet.id).where(FinanceWallet.identity_id == identity_id)
    )
    if existing is None:
        lock_identity_for_personal_wallet_provisioning(session, identity_id=identity_id)
    return _ensure_wallet(
        session,
        identity_id=identity_id,
        organization_id=None,
        organization_kind=None,
        purpose="personal",
    )


def ensure_organization_wallet(session: Session, *, scope: OrganizationScope) -> FinanceWallet:
    """Create or return a Foundation/Branch/CBO/Group wallet for an authorized scope."""
    require_transaction(session)
    if scope.kind not in {
        OrganizationKind.FOUNDATION,
        OrganizationKind.BRANCH,
        OrganizationKind.CBO,
        OrganizationKind.GROUP,
    }:
        raise ValueError("finance_organization_wallet_scope_invalid")
    return _ensure_wallet(
        session,
        identity_id=None,
        organization_id=scope.organization_id,
        organization_kind=scope.kind.value,
        purpose="general",
    )


def organization_wallets_clear_for_archive(
    session: Session, *, organization_ids: tuple[UUID, ...] | list[UUID]
) -> bool:
    """Fail closed when an organization wallet has funds or lacks its projection."""
    if not organization_ids:
        return True
    outstanding = session.scalar(
        select(FinanceWallet.id)
        .outerjoin(FinanceWalletBalance, FinanceWalletBalance.wallet_id == FinanceWallet.id)
        .where(
            FinanceWallet.organization_id.in_(organization_ids),
            or_(
                FinanceWalletBalance.wallet_id.is_(None),
                FinanceWalletBalance.posted_minor > 0,
                FinanceWalletBalance.held_minor > 0,
            ),
        )
        .limit(1)
    )
    return outstanding is None


def _ensure_wallet(
    session: Session,
    *,
    identity_id: UUID | None,
    organization_id: UUID | None,
    organization_kind: str | None,
    purpose: str,
) -> FinanceWallet:
    if identity_id is not None:
        owner_code = f"wallet:identity:{identity_id}:personal"
        account_name = "Client personal wallet liability"
    elif organization_id is not None and organization_kind is not None:
        owner_code = f"wallet:organization:{organization_id}:general"
        account_name = f"{organization_kind.upper()} general wallet liability"
    else:
        raise ValueError("finance_wallet_owner_invalid")
    account_id = ensure_account(
        session,
        code=owner_code,
        name=account_name,
        account_type="liability",
        normal_side="credit",
    )
    filters = (
        (FinanceWallet.identity_id == identity_id,)
        if identity_id is not None
        else (
            FinanceWallet.organization_id == organization_id,
            FinanceWallet.purpose == purpose,
        )
    )
    wallet: FinanceWallet | None = None
    wallet_id: UUID | None = None
    for _attempt in range(8):
        account_number = new_wallet_account_number()
        values = {
            "identity_id": identity_id,
            "organization_id": organization_id,
            "organization_kind": organization_kind,
            "purpose": purpose,
            "ledger_account_id": account_id,
            "account_number": account_number,
            "currency": "KES",
            "state": "active",
            "version": 1,
        }
        statement = (
            pg_insert(FinanceWallet)
            .values(**values)
            .on_conflict_do_nothing()
            .returning(FinanceWallet.id)
        )
        wallet_id = session.scalar(statement)
        if wallet_id is not None:
            break
        wallet = session.scalar(select(FinanceWallet).where(*filters))
        if wallet is not None:
            break
        account_collision = session.scalar(
            select(FinanceWallet.id).where(FinanceWallet.account_number == account_number)
        )
        if account_collision is None:
            raise ValueError("finance_wallet_provisioning_conflict")
    else:
        raise ValueError("finance_wallet_account_number_unavailable")
    if wallet_id is not None:
        wallet = session.get(FinanceWallet, wallet_id)
    if wallet is None or wallet.ledger_account_id != account_id:
        raise ValueError("finance_wallet_provisioning_conflict")
    session.execute(
        pg_insert(FinanceWalletBalance)
        .values(wallet_id=wallet.id, posted_minor=0, held_minor=0, version=1)
        .on_conflict_do_nothing(index_elements=[FinanceWalletBalance.wallet_id])
    )
    session.flush()
    return wallet
