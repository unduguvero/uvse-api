"""Bounded expiry worker for transfer and never-dispatched withdrawal requests."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import Engine, Select, func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_payouts import withdrawal_ready_for_first_dispatch
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import release_hold
from uvse_api.domains.finance.policies.models import FinanceQuote
from uvse_api.domains.finance.requests.models import FinancePayoutIntent, FinanceRequest
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.infrastructure.security.proofs import ProofProtector


def expire_pending_finance_requests(
    engine: Engine, protector: ProofProtector, *, limit: int = 50
) -> int:
    """Expire due requests atomically, releasing holds and enqueueing notices."""
    if not 1 <= limit <= 500:
        raise ValueError("finance_expiry_limit_invalid")
    expired = 0
    with Session(engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("finance_clock_unavailable")
        rows = session.scalars(
            select(FinanceRequest)
            .where(
                FinanceRequest.operation == "internal_transfer",
                FinanceRequest.state == "pending_approval",
                FinanceRequest.expires_at <= now,
            )
            .order_by(FinanceRequest.expires_at, FinanceRequest.id)
            .limit(limit)
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )
        for row in rows:
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.transfer.expired",
                resource_type="finance_request",
                resource_id=row.id,
                scope_id=row.source_organization_id,
                request_id=uuid4(),
                outcome="success",
            )
            hold = session.scalar(
                select(FinanceHold).where(
                    FinanceHold.source_type == "finance.request",
                    FinanceHold.source_id == row.id,
                )
            )
            if hold is not None:
                release_hold(session, hold_id=hold.id, state="expired")
            _finish_expiry(session, protector, row, audit.id, "finance.transfer.expired")
            expired += 1
    if expired < limit:
        with Session(engine) as session, session.begin():
            now = session.execute(select(func.clock_timestamp())).scalar_one()
            expired += expire_due_withdrawals(session, protector, now=now, limit=limit - expired)
    return expired


def _finish_expiry(
    session: Session,
    protector: ProofProtector,
    row: FinanceRequest,
    audit_id: UUID,
    notice_kind: str,
) -> None:
    row.state = "expired"
    row.settled_audit_id = audit_id
    row.revision += 1
    session.flush()
    event = NotificationEvent(
        event_id=audit_id,
        recipient_id=row.requester_id,
        audience=Audience(row.requester_audience),
        notice_kind=notice_kind,
        resource_type="finance_request",
        resource_id=row.id,
        organization_id=row.source_organization_id,
    )
    NotificationInboxService(session).enqueue(event, audit_record_id=audit_id)
    recipient = session.get(Identity, row.requester_id, populate_existing=True)
    if recipient is None:
        raise RuntimeError("finance_notification_recipient_unavailable")
    SqlEmailQueue(session, protector).enqueue_event_email(
        recipient=recipient.email,
        event=event,
        audit_record_id=audit_id,
    )


def _withdrawal_reservations() -> Select[FinancePayoutIntent, FinanceHold]:
    active_holds = (
        select(func.coalesce(func.sum(FinanceHold.amount_minor), 0))
        .where(
            FinanceHold.wallet_id == FinanceRequest.source_wallet_id,
            FinanceHold.state == "active",
        )
        .correlate(FinanceRequest)
        .scalar_subquery()
    )
    return (
        select(FinancePayoutIntent, FinanceHold)
        .join(FinanceRequest, FinanceRequest.id == FinancePayoutIntent.request_id)
        .join(FinanceQuote, FinanceQuote.id == FinanceRequest.quote_id)
        .join(AuditRecord, AuditRecord.id == FinanceRequest.created_audit_id)
        .join(
            FinanceWalletBalance, FinanceWalletBalance.wallet_id == FinanceRequest.source_wallet_id
        )
        .join(
            FinanceHold,
            (FinanceHold.source_type == "finance.request")
            & (FinanceHold.source_id == FinanceRequest.id),
        )
        .where(
            FinanceRequest.operation == "withdrawal",
            FinanceRequest.state.in_(("pending_approval", "approved")),
            FinanceRequest.settled_at.is_(None),
            FinanceRequest.settled_audit_id.is_(None),
            FinanceRequest.journal_batch_id.is_(None),
            FinanceQuote.operation == "withdrawal",
            FinanceQuote.state == "consumed",
            FinanceQuote.actor_id == FinanceRequest.requester_id,
            FinanceQuote.source_wallet_id == FinanceRequest.source_wallet_id,
            FinanceQuote.snapshot_digest == FinanceRequest.snapshot_digest,
            FinanceQuote.amount_minor == FinanceRequest.amount_minor,
            FinanceQuote.platform_fee_minor == FinanceRequest.platform_fee_minor,
            FinanceQuote.total_debit_minor == FinanceRequest.total_debit_minor,
            AuditRecord.action == "finance.withdrawal.requested",
            AuditRecord.resource_type == "finance_request",
            AuditRecord.resource_id == FinanceRequest.id,
            AuditRecord.actor_type == "user",
            AuditRecord.actor_id == FinanceRequest.requester_id,
            AuditRecord.scope_id.is_not_distinct_from(FinanceRequest.source_organization_id),
            AuditRecord.outcome == "success",
            FinancePayoutIntent.created_audit_id == FinanceRequest.created_audit_id,
            withdrawal_ready_for_first_dispatch(),
            FinanceHold.state == "active",
            FinanceHold.wallet_id == FinanceRequest.source_wallet_id,
            FinanceHold.amount_minor == FinanceRequest.total_debit_minor,
            FinanceHold.expires_at == FinanceRequest.expires_at,
            FinanceWalletBalance.held_minor == active_holds,
        )
    )


def _lock_reservation(
    session: Session, eligible: Select[FinancePayoutIntent, FinanceHold], row: FinanceRequest
) -> tuple[FinancePayoutIntent, FinanceHold] | None:
    wallet_id = session.scalar(
        select(FinanceWallet.id)
        .where(FinanceWallet.id == row.source_wallet_id)
        .with_for_update(skip_locked=True)
    )
    if wallet_id is None:
        return None
    balance = session.get(FinanceWalletBalance, wallet_id, with_for_update={"skip_locked": True})
    if balance is None:
        return None
    custody = session.execute(
        eligible.where(FinanceRequest.id == row.id)
        .with_for_update(skip_locked=True, of=FinanceHold)
        .execution_options(populate_existing=True)
    ).one_or_none()
    if custody is None:
        return None
    return custody[0], custody[1]


def lock_never_dispatched_withdrawal(
    session: Session, row: FinanceRequest
) -> tuple[FinancePayoutIntent, FinanceHold] | None:
    """Acquire exact custody without waiting on an intent while holding its request."""
    eligible = _withdrawal_reservations().where(FinanceRequest.id == row.id)
    intent = session.scalar(eligible.with_for_update(skip_locked=True, of=FinancePayoutIntent))
    if intent is None:
        return None
    return _lock_reservation(session, eligible, row)


def expire_due_withdrawals(
    session: Session,
    protector: ProofProtector,
    *,
    now: datetime,
    limit: int,
    requester_id: UUID | None = None,
    organization_id: UUID | None = None,
    withdrawal_id: UUID | None = None,
    audit_request_id: UUID | None = None,
    audit_actor_id: UUID | None = None,
) -> int:
    """Expire exact reservations for payouts with no provider handoff evidence."""
    if not 1 <= limit <= 500:
        raise ValueError("finance_expiry_limit_invalid")
    eligible = _withdrawal_reservations().where(FinanceRequest.expires_at <= now)
    if requester_id is not None:
        eligible = eligible.where(FinanceRequest.requester_id == requester_id)
    if organization_id is not None:
        eligible = eligible.where(FinanceRequest.source_organization_id == organization_id)
    if withdrawal_id is not None:
        eligible = eligible.where(FinanceRequest.id == withdrawal_id)
    intents = list(
        session.scalars(
            eligible.order_by(FinanceRequest.expires_at, FinancePayoutIntent.id)
            .limit(limit)
            .with_for_update(skip_locked=True, of=FinancePayoutIntent)
        )
    )
    expired = 0
    for intent in intents:
        if intent.request_id is None:
            continue
        # Dispatch locks intent then request. All claims here skip locked rows,
        # including an HTTP review that already holds its request lock.
        row = session.get(
            FinanceRequest,
            intent.request_id,
            with_for_update={"skip_locked": True},
            populate_existing=True,
        )
        if row is None:
            continue
        custody = _lock_reservation(session, eligible, row)
        if custody is None:
            continue
        intent, hold = custody
        if not release_hold(session, hold_id=hold.id, state="expired"):
            continue
        audit = append_audit(
            session,
            actor_type="user" if audit_actor_id is not None else "system",
            actor_id=audit_actor_id,
            action="finance.withdrawal.expired",
            resource_type="finance_request",
            resource_id=row.id,
            scope_id=row.source_organization_id,
            request_id=audit_request_id or uuid4(),
            outcome="success",
        )
        intent.state = "cancelled"
        intent.failure_code = "request_expired_before_dispatch"
        intent.settled_audit_id = audit.id
        intent.revision += 1
        _finish_expiry(session, protector, row, audit.id, "finance.withdrawal.expired")
        expired += 1
    return expired
