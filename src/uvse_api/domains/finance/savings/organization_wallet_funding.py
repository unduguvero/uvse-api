"""Reservations and provenance for organization savings wallet transfers."""

from collections.abc import Callable
from datetime import datetime
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.service import release_hold
from uvse_api.domains.finance.savings.organization_wallet_funding_models import (
    OrganizationSavingsWalletMovement,
)
from uvse_api.infrastructure.outbox.service import enqueue

type FundingEndState = Literal["declined", "cancelled", "expired"]
FUNDING_RESOURCE = "finance_org_savings_wallet_movement"


def terminate_wallet_funding(
    session: Session,
    request: OrganizationSavingsWalletMovement,
    *,
    state: FundingEndState,
    request_id: UUID,
    actor_id: UUID | None = None,
) -> None:
    if request.state != "pending":
        raise ValueError("finance_organization_savings_funding_not_pending")
    if request.hold_id is not None and not release_hold(
        session, hold_id=request.hold_id, state="expired" if state == "expired" else "released"
    ):
        raise ValueError("finance_org_savings_funding_hold_unavailable")
    audit = append_audit(
        session,
        actor_type="system" if actor_id is None else "user",
        actor_id=actor_id,
        action="finance.savings.organization.wallet_movement_ended",
        resource_type=FUNDING_RESOURCE,
        resource_id=request.id,
        scope_id=request.organization_id,
        request_id=request_id,
        outcome="success",
        details={"state": state, "terms_sha256": f"sha256:{request.terms_sha256}"},
    )
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    request.state = state
    request.finalized_at = now
    request.final_audit_id = audit.id
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type=FUNDING_RESOURCE,
        resource_id=request.id,
    )


def organization_withdrawal_capacity(
    session: Session, account_id: UUID, *, except_id: UUID | None
) -> int:
    """Read only the recognized ordinary balance after additional pending debits."""
    available = session.scalar(
        text("SELECT uvse_org_savings_withdrawal_capacity(:account, :excluded, NULL)"),
        {"account": account_id, "excluded": except_id},
    )
    if available is None:
        raise ValueError("finance_organization_savings_reconciliation_required")
    return int(available)


def proven_ordinary_withdrawal_batches(
    session: Session, *, savings_id: UUID, ledger_id: UUID
) -> set[UUID]:
    """Prove exact CBO savings debits under the caller's existing account locks."""
    move = OrganizationSavingsWalletMovement
    batches = {
        journal_id
        for journal_id in session.scalars(
            select(move.journal_id).where(
                move.savings_account_id == savings_id,
                move.savings_ledger_id == ledger_id,
                move.movement == "withdrawal",
                move.state == "posted",
            )
        )
        if journal_id is not None
    }
    if batches:
        try:
            organization_withdrawal_capacity(session, savings_id, except_id=None)
        except ValueError:
            return set()
    return batches


def expire_org_savings_wallet_funding(
    engine: Engine,
    *,
    limit: int = 25,
    notify: Callable[[Session, OrganizationSavingsWalletMovement], None] | None = None,
) -> int:
    """Expire an ordered, locked batch without touching money beyond its source reservations."""
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("finance_expiry_limit_invalid")
    funding = OrganizationSavingsWalletMovement
    with Session(engine) as session, session.begin():
        records = list(
            session.scalars(
                select(funding)
                .where(funding.state == "pending", funding.expires_at <= func.clock_timestamp())
                .order_by(funding.expires_at, funding.id)
                .limit(limit)
                .with_for_update(skip_locked=True)
            )
        )
        for request in records:
            terminate_wallet_funding(session, request, state="expired", request_id=uuid4())
            if notify is not None:
                notify(session, request)
    return len(records)
