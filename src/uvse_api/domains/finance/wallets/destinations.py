"""Record and enforce trusted, wallet-scoped withdrawal destination verification."""

import re
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWithdrawalDestination
from uvse_api.infrastructure.security.proofs import ProofProtector


def _phone_digest(protector: ProofProtector, wallet_id: UUID, phone: str) -> str:
    return protector.digest(phone, f"finance.withdrawal.destination:{wallet_id}")


def active_withdrawal_destination(
    session: Session,
    protector: ProofProtector,
    *,
    wallet_id: UUID,
    phone: str,
    destination_id: UUID | None = None,
) -> FinanceWithdrawalDestination | None:
    statement = select(FinanceWithdrawalDestination).where(
        FinanceWithdrawalDestination.wallet_id == wallet_id,
        FinanceWithdrawalDestination.phone_digest == _phone_digest(protector, wallet_id, phone),
        FinanceWithdrawalDestination.revoked_at.is_(None),
    )
    if destination_id is not None:
        statement = statement.where(FinanceWithdrawalDestination.id == destination_id)
    return session.scalar(statement.with_for_update(read=True))


def record_sandbox_withdrawal_destination(
    session: Session, protector: ProofProtector, *, wallet_id: UUID, phone: str
) -> FinanceWithdrawalDestination:
    """Record synthetic verification from the trusted fixture operator."""
    if re.fullmatch(r"\+254[17][0-9]{8}", phone) is None:
        raise ValueError("finance_withdrawal_destination_phone_invalid")
    wallet = session.get(FinanceWallet, wallet_id, with_for_update=True)
    if (
        wallet is None
        or wallet.state != "active"
        or not (wallet.identity_id is not None or wallet.organization_kind in {"cbo", "group"})
    ):
        raise ValueError("finance_withdrawal_destination_wallet_invalid")
    current = active_withdrawal_destination(session, protector, wallet_id=wallet_id, phone=phone)
    if current is not None:
        return current
    destination_id = uuid4()
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.withdrawal_destination.sandbox_verified",
        resource_type="finance_withdrawal_destination",
        resource_id=destination_id,
        scope_id=wallet.organization_id,
        request_id=destination_id,
        outcome="success",
        details={"purpose": "local_synthetic_verification"},
    )
    destination = FinanceWithdrawalDestination(
        id=destination_id,
        wallet_id=wallet_id,
        phone_digest=_phone_digest(protector, wallet_id, phone),
        verification_audit_id=audit.id,
    )
    session.add(destination)
    session.flush()
    return destination


def revoke_withdrawal_destination(session: Session, destination_id: UUID) -> None:
    destination = session.get(
        FinanceWithdrawalDestination, destination_id, with_for_update=True, populate_existing=True
    )
    if destination is None:
        raise LookupError("finance_withdrawal_destination_missing")
    if destination.revoked_at is not None:
        return
    now = session.scalar(select(func.clock_timestamp()))
    if now is None:
        raise RuntimeError("finance_clock_unavailable")
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.withdrawal_destination.revoked",
        resource_type="finance_withdrawal_destination",
        resource_id=destination_id,
        request_id=destination_id,
        outcome="success",
        details={"purpose": "local_synthetic_revocation"},
    )
    destination.revoked_at = now
    destination.revocation_audit_id = audit.id
    session.flush()
