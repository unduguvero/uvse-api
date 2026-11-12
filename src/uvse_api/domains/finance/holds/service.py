"""Available-funds reservations protected by wallet balance row locks."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.safe_data import identifier


def create_hold(
    session: Session,
    *,
    wallet_id: UUID,
    source_type: str,
    source_id: UUID,
    amount_minor: int,
    expires_at: datetime | None = None,
) -> FinanceHold:
    """Reserve funds once per operation source without changing posted value."""
    require_transaction(session)
    if type(amount_minor) is not int or not 1 <= amount_minor <= MAX_MINOR_UNITS:
        raise ValueError("finance_hold_amount_invalid")
    source = identifier(source_type, limit=80)
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    if expires_at is not None and (
        expires_at.tzinfo is None or expires_at.utcoffset() is None or expires_at <= now
    ):
        raise ValueError("finance_hold_expiry_invalid")
    wallet = session.scalar(
        select(FinanceWallet)
        .where(FinanceWallet.id == wallet_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    balance = session.scalar(
        select(FinanceWalletBalance)
        .where(FinanceWalletBalance.wallet_id == wallet_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if wallet is None or balance is None or wallet.state != "active":
        raise ValueError("finance_wallet_unavailable")
    existing = session.scalar(
        select(FinanceHold).where(
            FinanceHold.source_type == source,
            FinanceHold.source_id == source_id,
        )
    )
    if existing is not None:
        if (
            existing.wallet_id != wallet_id
            or existing.amount_minor != amount_minor
            or existing.expires_at != expires_at
            or existing.state != "active"
        ):
            raise ValueError("finance_hold_source_conflict")
        return existing
    if amount_minor > balance.posted_minor - balance.held_minor:
        raise ValueError("finance_insufficient_available_funds")
    hold_id = session.scalar(
        pg_insert(FinanceHold)
        .values(
            wallet_id=wallet_id,
            source_type=source,
            source_id=source_id,
            amount_minor=amount_minor,
            state="active",
            expires_at=expires_at,
            created_at=now,
        )
        .on_conflict_do_nothing(index_elements=[FinanceHold.source_type, FinanceHold.source_id])
        .returning(FinanceHold.id)
    )
    if hold_id is None:
        concurrent = session.scalar(
            select(FinanceHold).where(
                FinanceHold.source_type == source,
                FinanceHold.source_id == source_id,
            )
        )
        if (
            concurrent is None
            or concurrent.wallet_id != wallet_id
            or concurrent.amount_minor != amount_minor
            or concurrent.expires_at != expires_at
            or concurrent.state != "active"
        ):
            raise ValueError("finance_hold_source_conflict")
        return concurrent
    hold = session.get(FinanceHold, hold_id)
    if hold is None:
        raise ValueError("finance_hold_persist_failed")
    balance.held_minor += amount_minor
    balance.version += 1
    session.flush()
    return hold


def release_hold(session: Session, *, hold_id: UUID, state: str = "released") -> bool:
    """Release an active hold idempotently; expired holds record expiry instead."""
    require_transaction(session)
    if state not in {"released", "expired"}:
        raise ValueError("finance_hold_transition_invalid")
    probe = session.get(FinanceHold, hold_id)
    if probe is None:
        raise LookupError("finance_hold_not_found")
    wallet_id = probe.wallet_id
    session.scalar(select(FinanceWallet.id).where(FinanceWallet.id == wallet_id).with_for_update())
    balance = session.scalar(
        select(FinanceWalletBalance)
        .where(FinanceWalletBalance.wallet_id == wallet_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    hold = session.scalar(
        select(FinanceHold)
        .where(FinanceHold.id == hold_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if hold is None or balance is None:
        raise LookupError("finance_hold_not_found")
    if hold.state != "active":
        return False
    if balance.held_minor < hold.amount_minor:
        raise RuntimeError("finance_hold_projection_inconsistent")
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    if state == "expired" and (hold.expires_at is None or hold.expires_at > now):
        raise ValueError("finance_hold_expiry_not_reached")
    hold.state, hold.finalized_at = state, now
    balance.held_minor -= hold.amount_minor
    balance.version += 1
    session.flush()
    return True


def consume_hold(session: Session, *, hold_id: UUID) -> bool:
    """Finalize a posted debit by removing its reservation after journal projection updates."""
    require_transaction(session)
    probe = session.get(FinanceHold, hold_id)
    if probe is None:
        raise LookupError("finance_hold_not_found")
    session.scalar(
        select(FinanceWallet.id).where(FinanceWallet.id == probe.wallet_id).with_for_update()
    )
    balance = session.scalar(
        select(FinanceWalletBalance)
        .where(FinanceWalletBalance.wallet_id == probe.wallet_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    hold = session.scalar(
        select(FinanceHold)
        .where(FinanceHold.id == hold_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if hold is None or balance is None:
        raise LookupError("finance_hold_not_found")
    if hold.state == "consumed":
        return False
    if hold.state != "active" or balance.held_minor < hold.amount_minor:
        raise ValueError("finance_hold_transition_invalid")
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    hold.state, hold.finalized_at = "consumed", now
    balance.held_minor -= hold.amount_minor
    balance.version += 1
    session.flush()
    return True
