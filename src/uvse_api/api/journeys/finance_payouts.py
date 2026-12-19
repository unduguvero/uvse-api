"""One-shot external payout dispatch and outcome settlement services."""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from uuid import UUID

from sqlalchemy import ColumnElement, Select, and_, func, or_, select, text
from sqlalchemy.orm import Session, sessionmaker

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import consume_hold, release_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.models import FinanceQuote
from uvse_api.domains.finance.requests.models import (
    FinancePayoutIntent,
    FinanceProviderEvent,
    FinanceRequest,
    FinanceStatusQuery,
)
from uvse_api.domains.finance.wallets.destinations import active_withdrawal_destination
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.integrations.payments.providers import (
    PayoutAcceptance,
    PayoutProvider,
    ProviderOperationError,
    StatusQueryAcceptance,
    StatusQueryInstruction,
    StatusQueryProvider,
    WithdrawalInstruction,
)

_STALE_WITHDRAWAL_DISPATCH = "provider_dispatch_stale"
_WITHDRAWAL_REJECTION_AFTER_PENDING = "provider_rejection_after_pending"


@dataclass(frozen=True, slots=True)
class CallbackResult:
    result_type: int
    result_code: int
    originator_conversation_id: str
    conversation_id: str
    transaction_id: str | None
    amount_minor: int | None
    receipt_id: str | None


def mpesa_amount_minor(value: object) -> int | None:
    """Parse a provider amount without rounding or accepting exponent notation."""
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return None
    rendered = str(value)
    if not rendered.isascii() or not rendered.replace(".", "", 1).isdigit():
        return None
    if rendered.count(".") > 1 or ("." in rendered and len(rendered.partition(".")[2]) > 2):
        return None
    try:
        amount = Decimal(rendered)
    except InvalidOperation:
        return None
    minor = amount * 100
    if not amount.is_finite() or minor != minor.to_integral_value():
        return None
    value_minor = int(minor)
    return value_minor if value_minor > 0 else None


def _notify(
    session: Session,
    protector: ProofProtector,
    *,
    row: FinanceRequest,
    audit_id: UUID,
    notice_kind: str,
) -> None:
    event = NotificationEvent(
        event_id=audit_id,
        recipient_id=row.requester_id,
        audience=Audience.CLIENT,
        notice_kind=notice_kind,
        resource_type="finance_request",
        resource_id=row.id,
        organization_id=row.source_organization_id,
    )
    NotificationInboxService(session).enqueue(event, audit_record_id=audit_id)
    identity = session.get(Identity, row.requester_id, populate_existing=True)
    if identity is None:
        raise ValueError("finance_notification_recipient_unavailable")
    SqlEmailQueue(session, protector).enqueue_event_email(
        recipient=identity.email,
        event=event,
        audit_record_id=audit_id,
    )


def _failure_transition(
    session: Session,
    protector: ProofProtector,
    *,
    intent: FinancePayoutIntent,
    row: FinanceRequest,
    now: datetime,
    outcome: str,
    ambiguous: bool,
) -> None:
    audit = append_audit(
        session,
        actor_type="system",
        action=(
            "finance.withdrawal.reconciliation_required"
            if ambiguous
            else "finance.withdrawal.failed"
        ),
        resource_type="finance_request",
        resource_id=row.id,
        scope_id=row.source_organization_id,
        request_id=row.id,
        outcome="success" if ambiguous else "failure",
        details={
            "purpose": "mpesa_withdrawal_reconciliation"
            if ambiguous
            else "mpesa_withdrawal_failed",
            "reason_code": outcome,
        },
    )
    if ambiguous:
        intent.state = "needs_reconciliation"
    else:
        intent.state = "failed" if intent.dispatch_attempts else "cancelled"
    intent.failure_code = outcome
    intent.settled_audit_id = audit.id if not ambiguous else None
    intent.revision += 1
    row.state = "needs_reconciliation" if ambiguous else "failed"
    row.settled_audit_id = audit.id if not ambiguous else None
    row.revision += 1
    if not ambiguous:
        hold = session.scalar(
            select(FinanceHold).where(
                FinanceHold.source_type == "finance.request", FinanceHold.source_id == row.id
            )
        )
        if hold is None:
            raise LookupError("finance_withdrawal_hold_missing")
        release_hold(session, hold_id=hold.id)
    session.flush()
    _notify(
        session,
        protector,
        row=row,
        audit_id=audit.id,
        notice_kind="finance.withdrawal.reconciliation"
        if ambiguous
        else "finance.withdrawal.failed",
    )
    del now


def _withdrawal_dispatch_evidence() -> ColumnElement[bool]:
    """Recognize retained attempt or settlement evidence even after mutable state drifts."""
    return or_(
        select(AuditRecord.id)
        .where(
            AuditRecord.action == "finance.withdrawal.dispatch_started",
            AuditRecord.resource_type == "finance_request",
            AuditRecord.resource_id == FinanceRequest.id,
        )
        .correlate(FinanceRequest)
        .exists(),
        select(FinanceProviderEvent.id)
        .where(FinanceProviderEvent.payout_intent_id == FinancePayoutIntent.id)
        .exists(),
        select(FinanceStatusQuery.id)
        .where(FinanceStatusQuery.payout_intent_id == FinancePayoutIntent.id)
        .exists(),
        select(FinanceJournalBatch.id)
        .where(
            FinanceJournalBatch.source_type == "finance.withdrawal",
            FinanceJournalBatch.source_id == FinanceRequest.id,
        )
        .exists(),
    )


def withdrawal_ready_for_first_dispatch() -> ColumnElement[bool]:
    """Require an untouched intent and absence of retained provider handoff evidence."""
    return and_(
        FinancePayoutIntent.state == "ready",
        FinancePayoutIntent.dispatch_attempts == 0,
        FinancePayoutIntent.dispatch_started_at.is_(None),
        FinancePayoutIntent.failure_code.is_(None),
        FinancePayoutIntent.originator_conversation_id.is_(None),
        FinancePayoutIntent.conversation_id.is_(None),
        FinancePayoutIntent.provider_receipt_id.is_(None),
        FinancePayoutIntent.settled_audit_id.is_(None),
        FinancePayoutIntent.settled_at.is_(None),
        ~_withdrawal_dispatch_evidence(),
    )


def _funded_withdrawal_hold() -> Select[UUID]:
    active_total = (
        select(func.coalesce(func.sum(FinanceHold.amount_minor), 0))
        .where(
            FinanceHold.wallet_id == FinanceRequest.source_wallet_id, FinanceHold.state == "active"
        )
        .correlate(FinanceRequest)
        .scalar_subquery()
    )
    return (
        select(FinanceHold.id)
        .join(FinanceWallet, FinanceWallet.id == FinanceHold.wallet_id)
        .join(FinanceWalletBalance, FinanceWalletBalance.wallet_id == FinanceWallet.id)
        .where(
            FinanceHold.source_type == "finance.request",
            FinanceHold.source_id == FinanceRequest.id,
            FinanceHold.wallet_id == FinanceRequest.source_wallet_id,
            FinanceHold.amount_minor == FinanceRequest.total_debit_minor,
            FinanceHold.expires_at == FinanceRequest.expires_at,
            FinanceHold.state == "active",
            FinanceWallet.state == "active",
            FinanceWalletBalance.held_minor == active_total,
            FinanceWalletBalance.held_minor >= FinanceHold.amount_minor,
            FinanceWalletBalance.posted_minor >= FinanceWalletBalance.held_minor,
        )
        .correlate(FinanceRequest)
    )


def _lock_funded_withdrawal_hold(session: Session, row: FinanceRequest) -> bool:
    wallet_id = session.scalar(
        select(FinanceWallet.id).where(FinanceWallet.id == row.source_wallet_id).with_for_update()
    )
    if wallet_id is None:
        return False
    balance_wallet_id = session.scalar(
        select(FinanceWalletBalance.wallet_id)
        .where(FinanceWalletBalance.wallet_id == wallet_id)
        .with_for_update()
    )
    if balance_wallet_id is None:
        return False
    return (
        session.scalar(
            _funded_withdrawal_hold()
            .where(FinanceRequest.id == row.id)
            .with_for_update(of=FinanceHold)
        )
        is not None
    )


def recover_stale_withdrawal_dispatches(
    sessions: sessionmaker[Session],
    protector: ProofProtector,
    *,
    stale_after: timedelta = timedelta(minutes=5),
    limit: int = 50,
) -> int:
    """Route unresolved provider handoffs to reconciliation, preserving custody."""
    if stale_after <= timedelta(0) or not 1 <= limit <= 50:
        raise ValueError("finance_withdrawal_recovery_arguments_invalid")
    with sessions() as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        processing_withdrawal = (
            FinanceRequest.operation == "withdrawal",
            FinanceRequest.state == "processing",
            FinanceRequest.settled_at.is_(None),
            FinanceRequest.settled_audit_id.is_(None),
            FinanceRequest.journal_batch_id.is_(None),
        )
        intents = session.scalars(
            select(FinancePayoutIntent)
            .join(FinanceRequest, FinanceRequest.id == FinancePayoutIntent.request_id)
            .where(
                FinancePayoutIntent.state == "dispatching",
                FinancePayoutIntent.dispatch_attempts == 1,
                FinancePayoutIntent.dispatch_started_at < now - stale_after,
                FinancePayoutIntent.settled_at.is_(None),
                FinancePayoutIntent.settled_audit_id.is_(None),
                FinancePayoutIntent.provider_receipt_id.is_(None),
                *processing_withdrawal,
            )
            .order_by(FinancePayoutIntent.dispatch_started_at, FinancePayoutIntent.id)
            .with_for_update(skip_locked=True, of=FinancePayoutIntent)
            .limit(limit)
            .execution_options(populate_existing=True)
        ).all()
        recovered = 0
        for intent in intents:
            row = session.scalar(
                select(FinanceRequest)
                .where(FinanceRequest.id == intent.request_id, *processing_withdrawal)
                .with_for_update(skip_locked=True)
                .execution_options(populate_existing=True)
            )
            if row is None:
                continue
            _failure_transition(
                session,
                protector,
                intent=intent,
                row=row,
                now=now,
                outcome=_STALE_WITHDRAWAL_DISPATCH,
                ambiguous=True,
            )
            recovered += 1
        return recovered


def dispatch_next_payout(
    sessions: sessionmaker[Session],
    provider: PayoutProvider,
    protector: ProofProtector,
) -> UUID | None:
    """Claim and dispatch one payout. Network I/O is outside both database transactions.

    Dispatch attempts are permanently limited to one because Daraja B2C has no
    caller-supplied idempotency key. Any lost response must be reconciled, never retried.
    """
    with sessions() as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("finance_clock_unavailable")
        intent = session.scalar(
            select(FinancePayoutIntent)
            .join(FinanceRequest, FinanceRequest.id == FinancePayoutIntent.request_id)
            .where(
                withdrawal_ready_for_first_dispatch(),
                FinanceRequest.operation == "withdrawal",
                FinanceRequest.state == "approved",
                FinanceRequest.expires_at > now,
                FinanceRequest.settled_audit_id.is_(None),
                FinanceRequest.journal_batch_id.is_(None),
                _funded_withdrawal_hold().exists(),
            )
            .order_by(FinancePayoutIntent.created_at, FinancePayoutIntent.id)
            .with_for_update(skip_locked=True, of=FinancePayoutIntent)
            .limit(1)
            .execution_options(populate_existing=True)
        )
        if intent is None:
            return None
        row = session.scalar(
            select(FinanceRequest)
            .where(FinanceRequest.id == intent.request_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if (
            row is None
            or row.operation != "withdrawal"
            or row.state != "approved"
            or row.destination_wallet_id is not None
            or row.settled_audit_id is not None
            or row.journal_batch_id is not None
            or not _lock_funded_withdrawal_hold(session, row)
        ):
            return None
        recipient_context = f"finance.payout.recipient:{row.id}"
        callback_context = f"finance.payout.callback:{row.id}"
        phone = protector.open(intent.recipient_ciphertext, recipient_context)
        callback_token = protector.open(intent.callback_token_ciphertext, callback_context)
        if (
            protector.digest(phone, recipient_context) != intent.recipient_digest
            or protector.digest(callback_token, "finance.payout.callback")
            != intent.callback_token_digest
            or row.amount_minor % 100 != 0
        ):
            raise RuntimeError("finance_withdrawal_snapshot_invalid")
        quote = session.get(FinanceQuote, row.quote_id)
        destination = (
            active_withdrawal_destination(
                session,
                protector,
                wallet_id=row.source_wallet_id,
                phone=phone,
                destination_id=quote.withdrawal_destination_id,
            )
            if quote is not None
            and quote.operation == "withdrawal"
            and quote.source_wallet_id == row.source_wallet_id
            and quote.snapshot_digest == row.snapshot_digest
            and quote.withdrawal_destination_id is not None
            else None
        )
        if (
            session.scalar(
                select(FinancePayoutIntent.id)
                .join(FinanceRequest, FinanceRequest.id == FinancePayoutIntent.request_id)
                .where(FinancePayoutIntent.id == intent.id, withdrawal_ready_for_first_dispatch())
            )
            is None
        ):
            return None
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        if row.expires_at <= now:
            return None
        if destination is None:
            _failure_transition(
                session,
                protector,
                intent=intent,
                row=row,
                now=now,
                outcome="destination_unverified",
                ambiguous=False,
            )
            return intent.id
        intent.state = "dispatching"
        intent.dispatch_attempts = 1
        intent.dispatch_started_at = now
        intent.revision += 1
        row.state = "processing"
        row.revision += 1
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.withdrawal.dispatch_started",
            resource_type="finance_request",
            resource_id=row.id,
            scope_id=row.source_organization_id,
            request_id=row.id,
            outcome="success",
            details={"purpose": "mpesa_withdrawal_dispatch"},
        )
        _notify(
            session,
            protector,
            row=row,
            audit_id=audit.id,
            notice_kind="finance.withdrawal.processing",
        )
        payout_id = intent.id
        request_id = row.id
        instruction = WithdrawalInstruction(
            request_id=str(row.id),
            amount_minor=row.amount_minor,
            phone_number=phone.removeprefix("+"),
            callback_token=callback_token,
        )

    try:
        acceptance = provider.initiate_payout(instruction)
    except ProviderOperationError as error:
        ambiguous = error.code == "provider_ambiguous"
        _record_dispatch_failure(
            sessions,
            protector,
            payout_id=payout_id,
            request_id=request_id,
            outcome=error.code,
            ambiguous=ambiguous,
        )
        return payout_id
    except Exception:
        _record_dispatch_failure(
            sessions,
            protector,
            payout_id=payout_id,
            request_id=request_id,
            outcome="provider_ambiguous",
            ambiguous=True,
        )
        return payout_id
    _record_dispatch_acceptance(
        sessions,
        protector,
        payout_id=payout_id,
        request_id=request_id,
        acceptance=acceptance,
    )
    return payout_id


def dispatch_next_status_query(
    sessions: sessionmaker[Session],
    provider: StatusQueryProvider,
    protector: ProofProtector,
) -> UUID | None:
    """Submit one queued status query; callback results remain the settlement authority."""
    with sessions() as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("finance_clock_unavailable")
        query = session.scalar(
            select(FinanceStatusQuery)
            .where(FinanceStatusQuery.state == "queued", FinanceStatusQuery.dispatch_attempts == 0)
            .order_by(FinanceStatusQuery.created_at, FinanceStatusQuery.id)
            .with_for_update(skip_locked=True)
            .limit(1)
            .execution_options(populate_existing=True)
        )
        if query is None:
            return None
        intent = session.scalar(
            select(FinancePayoutIntent)
            .where(FinancePayoutIntent.id == query.payout_intent_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        row = (
            session.scalar(
                select(FinanceRequest)
                .where(FinanceRequest.id == intent.request_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if intent is not None
            else None
        )
        if (
            intent is None
            or row is None
            or intent.state != "needs_reconciliation"
            or row.state not in {"needs_reconciliation", "posted"}
        ):
            raise RuntimeError("finance_status_query_request_unavailable")
        callback_context = f"finance.payout.callback:{row.id}"
        callback_token = protector.open(intent.callback_token_ciphertext, callback_context)
        if (
            protector.digest(callback_token, "finance.payout.callback")
            != intent.callback_token_digest
            or query.original_conversation_id != intent.originator_conversation_id
        ):
            raise RuntimeError("finance_status_query_snapshot_invalid")
        query.state = "dispatching"
        query.dispatch_attempts = 1
        query.dispatch_started_at = now
        query.revision += 1
        append_audit(
            session,
            actor_type="system",
            action="finance.withdrawal.status_query_started",
            resource_type="finance_request",
            resource_id=row.id,
            scope_id=row.source_organization_id,
            request_id=query.id,
            outcome="success",
            details={"purpose": "mpesa_withdrawal_status_query"},
        )
        query_id = query.id
        intent_id = intent.id
        instruction = StatusQueryInstruction(
            payout_intent_id=str(intent.id),
            original_conversation_id=query.original_conversation_id,
            callback_token=callback_token,
        )

    try:
        acceptance = provider.query_status(instruction)
    except ProviderOperationError as error:
        _record_status_query_failure(
            sessions,
            query_id=query_id,
            intent_id=intent_id,
            state="query_rejected" if error.code == "provider_rejected" else "query_ambiguous",
        )
        return query_id
    except Exception:
        _record_status_query_failure(
            sessions,
            query_id=query_id,
            intent_id=intent_id,
            state="query_ambiguous",
        )
        return query_id
    _record_status_query_acceptance(
        sessions,
        query_id=query_id,
        intent_id=intent_id,
        acceptance=acceptance,
    )
    return query_id


def _record_status_query_failure(
    sessions: sessionmaker[Session], *, query_id: UUID, intent_id: UUID, state: str
) -> None:
    with sessions() as session, session.begin():
        query = session.scalar(
            select(FinanceStatusQuery)
            .where(FinanceStatusQuery.id == query_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        intent = session.scalar(
            select(FinancePayoutIntent)
            .where(FinancePayoutIntent.id == intent_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if query is None or intent is None or query.state != "dispatching":
            return
        row = session.scalar(
            select(FinanceRequest)
            .where(FinanceRequest.id == intent.request_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        now = session.scalar(select(func.clock_timestamp()))
        if row is None or now is None:
            raise RuntimeError("finance_status_query_request_unavailable")
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.withdrawal.status_query_unavailable",
            resource_type="finance_request",
            resource_id=row.id,
            scope_id=row.source_organization_id,
            request_id=query.id,
            outcome="failure",
            details={"purpose": "mpesa_withdrawal_status_query", "state": state},
        )
        query.state = "needs_reconciliation"
        query.provider_status = state
        query.completed_audit_id = audit.id
        query.completed_at = now
        query.revision += 1


def _record_status_query_acceptance(
    sessions: sessionmaker[Session],
    *,
    query_id: UUID,
    intent_id: UUID,
    acceptance: StatusQueryAcceptance,
) -> None:
    with sessions() as session, session.begin():
        query = session.scalar(
            select(FinanceStatusQuery)
            .where(FinanceStatusQuery.id == query_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        intent = session.scalar(
            select(FinancePayoutIntent)
            .where(FinancePayoutIntent.id == intent_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if query is None or intent is None or query.state != "dispatching":
            return
        row = session.scalar(
            select(FinanceRequest)
            .where(FinanceRequest.id == intent.request_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if row is None:
            raise RuntimeError("finance_status_query_request_unavailable")
        if not _safe_provider_identifier(
            acceptance.originator_conversation_id
        ) or not _safe_provider_identifier(acceptance.conversation_id):
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise RuntimeError("finance_clock_unavailable")
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.withdrawal.status_query_unavailable",
                resource_type="finance_request",
                resource_id=row.id,
                scope_id=row.source_organization_id,
                request_id=query.id,
                outcome="failure",
                details={"purpose": "mpesa_withdrawal_status_query", "state": "bad_correlation"},
            )
            query.state = "needs_reconciliation"
            query.provider_status = "bad_correlation"
            query.completed_audit_id = audit.id
            query.completed_at = now
        else:
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.withdrawal.status_query_dispatched",
                resource_type="finance_request",
                resource_id=row.id,
                scope_id=row.source_organization_id,
                request_id=query.id,
                outcome="success",
                details={"purpose": "mpesa_withdrawal_status_query", "state": "processing"},
            )
            query.state = "processing"
            query.query_originator_conversation_id = acceptance.originator_conversation_id
            query.query_conversation_id = acceptance.conversation_id
        query.revision += 1


def _safe_provider_identifier(value: str) -> bool:
    return (
        bool(value)
        and len(value) <= 80
        and value.isascii()
        and all(character.isalnum() or character in "_-" for character in value)
    )


def _retain_withdrawal_correlation(
    intent: FinancePayoutIntent, *, originator_id: str, conversation_id: str
) -> None:
    """Fill missing provider identifiers without replacing retained evidence."""
    if (
        _safe_provider_identifier(originator_id)
        and _safe_provider_identifier(conversation_id)
        and intent.originator_conversation_id in {None, originator_id}
        and intent.conversation_id in {None, conversation_id}
        and (intent.originator_conversation_id is None or intent.conversation_id is None)
    ):
        intent.originator_conversation_id = originator_id
        intent.conversation_id = conversation_id
        intent.revision += 1


def _record_dispatch_failure(
    sessions: sessionmaker[Session],
    protector: ProofProtector,
    *,
    payout_id: UUID,
    request_id: UUID,
    outcome: str,
    ambiguous: bool,
) -> None:
    with sessions() as session, session.begin():
        intent = session.scalar(
            select(FinancePayoutIntent)
            .where(FinancePayoutIntent.id == payout_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        row = session.scalar(
            select(FinanceRequest)
            .where(FinanceRequest.id == request_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if intent is None or row is None or intent.state != "dispatching":
            return
        if (
            outcome == "provider_rejected"
            and session.scalar(
                select(FinanceProviderEvent.id)
                .where(
                    FinanceProviderEvent.payout_intent_id == intent.id,
                    FinanceProviderEvent.event_kind == "result",
                    FinanceProviderEvent.outcome_code == "awaiting_result",
                )
                .limit(1)
            )
            is not None
        ):
            outcome = _WITHDRAWAL_REJECTION_AFTER_PENDING
            ambiguous = True
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("finance_clock_unavailable")
        _failure_transition(
            session,
            protector,
            intent=intent,
            row=row,
            now=now,
            outcome=outcome,
            ambiguous=ambiguous,
        )


def _record_dispatch_acceptance(
    sessions: sessionmaker[Session],
    protector: ProofProtector,
    *,
    payout_id: UUID,
    request_id: UUID,
    acceptance: PayoutAcceptance,
) -> None:
    with sessions() as session, session.begin():
        intent = session.scalar(
            select(FinancePayoutIntent)
            .where(FinancePayoutIntent.id == payout_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        row = session.scalar(
            select(FinanceRequest)
            .where(FinanceRequest.id == request_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if intent is None or row is None:
            raise LookupError("finance_withdrawal_not_found")
        if intent.request_id != row.id:
            raise RuntimeError("finance_withdrawal_acceptance_binding_invalid")
        recovered = row.state == "needs_reconciliation" and withdrawal_handoff_requires_review(
            session, intent
        )
        if not recovered and intent.state not in {"dispatching", "processing"}:
            return
        if recovered:
            if (
                intent.dispatch_attempts == 1
                and intent.provider_receipt_id is None
                and intent.settled_audit_id is None
                and row.settled_audit_id is None
                and row.journal_batch_id is None
            ):
                _retain_withdrawal_correlation(
                    intent,
                    originator_id=acceptance.originator_conversation_id,
                    conversation_id=acceptance.conversation_id,
                )
            return
        if intent.originator_conversation_id not in {
            None,
            acceptance.originator_conversation_id,
        } or intent.conversation_id not in {None, acceptance.conversation_id}:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise RuntimeError("finance_clock_unavailable")
            _failure_transition(
                session,
                protector,
                intent=intent,
                row=row,
                now=now,
                outcome="provider_correlation_mismatch",
                ambiguous=True,
            )
            return
        intent.originator_conversation_id = acceptance.originator_conversation_id
        intent.conversation_id = acceptance.conversation_id
        if intent.state == "dispatching":
            intent.state = "processing"
            intent.revision += 1
        if row.state == "approved":
            row.state = "processing"
            row.revision += 1


def withdrawal_handoff_requires_review(session: Session, intent: FinancePayoutIntent) -> bool:
    """Use the original immutable handoff finding even when later callbacks change the reason."""
    if intent.state != "needs_reconciliation" or intent.dispatch_attempts != 1:
        return False
    return (
        session.scalar(
            select(AuditRecord.id)
            .where(
                AuditRecord.actor_type == "system",
                AuditRecord.action == "finance.withdrawal.reconciliation_required",
                AuditRecord.resource_type == "finance_request",
                AuditRecord.resource_id == intent.request_id,
                AuditRecord.request_id == intent.request_id,
                AuditRecord.outcome == "success",
                AuditRecord.details["reason_code"]
                .as_string()
                .in_((_STALE_WITHDRAWAL_DISPATCH, _WITHDRAWAL_REJECTION_AFTER_PENDING)),
            )
            .limit(1)
        )
        is not None
    )


def settle_verified_payout(
    session: Session,
    protector: ProofProtector,
    *,
    intent: FinancePayoutIntent,
    row: FinanceRequest,
    result: CallbackResult,
    event_digest: str,
    body_digest: str,
    now: datetime,
    request_id: UUID,
    provider_event_kind: str = "result",
    govern_correction: bool = False,
) -> str:
    """Record one provider event and settle only an exact successful B2C result."""
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
        {"key": f"{intent.provider_key}:{event_digest}"},
    )
    prior = session.scalar(
        select(FinanceProviderEvent).where(
            FinanceProviderEvent.provider_key == intent.provider_key,
            FinanceProviderEvent.event_digest == event_digest,
        )
    )
    if prior is not None:
        return "duplicate"
    receipt_owner = (
        session.scalar(
            select(FinanceProviderEvent.payout_intent_id).where(
                FinanceProviderEvent.provider_key == intent.provider_key,
                FinanceProviderEvent.provider_receipt_id == result.receipt_id,
            )
        )
        if result.receipt_id is not None
        else None
    )
    receipt_conflict = receipt_owner is not None and receipt_owner != intent.id
    event_receipt_id = None if receipt_owner is not None else result.receipt_id
    code = str(result.result_code)
    outcome = (
        "awaiting_result" if result.result_type != 0 else ("success" if code == "0" else "failed")
    )
    if receipt_conflict:
        outcome = "provider_receipt_reused"
    event_audit = append_audit(
        session,
        actor_type="system",
        action="finance.withdrawal.provider_event",
        resource_type="finance_request",
        resource_id=row.id,
        scope_id=row.source_organization_id,
        request_id=request_id,
        outcome="failure" if receipt_conflict else "success",
        details={"purpose": "mpesa_withdrawal_provider_event", "state": outcome},
    )
    session.add(
        FinanceProviderEvent(
            payout_intent_id=intent.id,
            provider_key=intent.provider_key,
            event_digest=event_digest,
            body_digest=body_digest,
            event_kind=provider_event_kind,
            outcome_code=outcome,
            provider_receipt_id=event_receipt_id,
            audit_record_id=event_audit.id,
        )
    )
    session.flush()
    if receipt_conflict:
        _failure_transition(
            session,
            protector,
            intent=intent,
            row=row,
            now=now,
            outcome="provider_receipt_reused",
            ambiguous=True,
        )
        return "needs_reconciliation"
    if intent.state in {"settled", "failed", "cancelled"}:
        prior_state = intent.state
        if (
            prior_state == "settled"
            and code == "0"
            and result.amount_minor == row.amount_minor
            and result.receipt_id == intent.provider_receipt_id
            and result.originator_conversation_id == intent.originator_conversation_id
            and result.conversation_id == intent.conversation_id
        ):
            return "duplicate"
        if prior_state == "failed" and code == "0":
            source = session.scalar(
                select(FinanceWallet)
                .where(FinanceWallet.id == row.source_wallet_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if source is None:
                raise LookupError("finance_withdrawal_wallet_missing")
            if source.state == "active":
                source.state = "frozen"
                source.version += 1
                append_audit(
                    session,
                    actor_type="system",
                    action="finance.wallet.frozen",
                    resource_type="finance_wallet",
                    resource_id=source.id,
                    scope_id=row.source_organization_id,
                    request_id=request_id,
                    outcome="success",
                    details={
                        "purpose": "late_mpesa_success_after_failure",
                        "reason_code": "provider_outcome_conflict",
                    },
                )
            intent.state = "needs_reconciliation"
            intent.revision += 1
            row.state = "needs_reconciliation"
            row.revision += 1
        late_audit = append_audit(
            session,
            actor_type="system",
            action="finance.withdrawal.late_provider_event",
            resource_type="finance_request",
            resource_id=row.id,
            scope_id=row.source_organization_id,
            request_id=request_id,
            outcome="success",
            details={"purpose": "late_mpesa_withdrawal_event", "previous_state": prior_state},
        )
        _notify(
            session,
            protector,
            row=row,
            audit_id=late_audit.id,
            notice_kind="finance.withdrawal.reconciliation",
        )
        return "needs_reconciliation"
    if row.state == "posted" and row.journal_batch_id is not None:
        if (
            code == "0"
            and result.amount_minor == row.amount_minor
            and result.receipt_id == intent.provider_receipt_id
            and result.originator_conversation_id == intent.originator_conversation_id
            and result.conversation_id == intent.conversation_id
        ):
            restored_audit = append_audit(
                session,
                actor_type="system",
                action="finance.withdrawal.reconciliation_confirmed",
                resource_type="finance_request",
                resource_id=row.id,
                scope_id=row.source_organization_id,
                request_id=request_id,
                outcome="success",
                details={"purpose": "mpesa_withdrawal_reconciliation", "state": "settled"},
            )
            intent.state = "settled"
            intent.settled_audit_id = restored_audit.id
            intent.settled_at = now
            intent.revision += 1
            return "duplicate"
        conflict_audit = append_audit(
            session,
            actor_type="system",
            action="finance.withdrawal.reconciliation_required",
            resource_type="finance_request",
            resource_id=row.id,
            scope_id=row.source_organization_id,
            request_id=request_id,
            outcome="failure",
            details={
                "purpose": "mpesa_withdrawal_reconciliation",
                "reason_code": "posted_conflict",
            },
        )
        source = session.scalar(
            select(FinanceWallet)
            .where(FinanceWallet.id == row.source_wallet_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if source is None:
            raise LookupError("finance_withdrawal_wallet_missing")
        if source.state == "active":
            source.state = "frozen"
            source.version += 1
        intent.state = "needs_reconciliation"
        intent.settled_at = None
        intent.revision += 1
        _notify(
            session,
            protector,
            row=row,
            audit_id=conflict_audit.id,
            notice_kind="finance.withdrawal.reconciliation",
        )
        return "needs_reconciliation"
    retained_handoff = withdrawal_handoff_requires_review(session, intent)
    if result.result_type == 1 and (
        (retained_handoff and row.state == "needs_reconciliation")
        or (intent.state == "dispatching" and row.state == "processing")
    ):
        _retain_withdrawal_correlation(
            intent,
            originator_id=result.originator_conversation_id,
            conversation_id=result.conversation_id,
        )
        # A pending callback can supply correlation before the handoff
        # acknowledgment returns. Keep this intent eligible for recovery.
        return "needs_reconciliation" if retained_handoff else "processing"
    if (
        intent.state == "needs_reconciliation"
        and (govern_correction or retained_handoff)
        and (result.result_type != 0 or code != "0")
    ):
        return "needs_reconciliation"
    if result.result_type != 0:
        if intent.state not in {"settled", "failed", "cancelled"}:
            intent.state = "processing"
            row.state = "processing"
            intent.revision += 1
            row.revision += 1
        return "processing"
    if intent.originator_conversation_id is None and intent.conversation_id is None:
        intent.originator_conversation_id = result.originator_conversation_id
        intent.conversation_id = result.conversation_id
        intent.revision += 1
    if (
        result.originator_conversation_id != intent.originator_conversation_id
        or result.conversation_id != intent.conversation_id
    ):
        _failure_transition(
            session,
            protector,
            intent=intent,
            row=row,
            now=now,
            outcome="provider_correlation_mismatch",
            ambiguous=True,
        )
        return "needs_reconciliation"
    if code == "0":
        if result.amount_minor != row.amount_minor or result.receipt_id is None:
            _failure_transition(
                session,
                protector,
                intent=intent,
                row=row,
                now=now,
                outcome="provider_result_mismatch",
                ambiguous=True,
            )
            return "needs_reconciliation"
        if intent.state == "settled" and row.journal_batch_id is not None:
            return "duplicate"
        if intent.state not in {"processing", "dispatching", "needs_reconciliation"}:
            _failure_transition(
                session,
                protector,
                intent=intent,
                row=row,
                now=now,
                outcome="unexpected_provider_success",
                ambiguous=True,
            )
            return "needs_reconciliation"
        source = session.scalar(
            select(FinanceWallet)
            .where(FinanceWallet.id == row.source_wallet_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if source is None:
            raise LookupError("finance_withdrawal_wallet_missing")
        hold = session.scalar(
            select(FinanceHold)
            .where(FinanceHold.source_type == "finance.request", FinanceHold.source_id == row.id)
            .with_for_update()
        )
        if hold is None:
            raise LookupError("finance_withdrawal_hold_missing")
        settled_audit = append_audit(
            session,
            actor_type="system",
            action="finance.withdrawal.settled",
            resource_type="finance_request",
            resource_id=row.id,
            scope_id=row.source_organization_id,
            request_id=request_id,
            outcome="success",
            details={"purpose": "mpesa_withdrawal_settled", "state": "settled"},
        )
        clearing = ensure_account(
            session,
            code="finance.mpesa.b2c_clearing",
            name="M-Pesa B2C clearing",
            account_type="asset",
            normal_side="debit",
        )
        fee_income = ensure_account(
            session,
            code="finance.withdrawal.fee_income",
            name="Withdrawal fee income",
            account_type="income",
            normal_side="credit",
        )
        consume_hold(session, hold_id=hold.id)
        lines = [
            JournalLine(source.ledger_account_id, "debit", row.total_debit_minor),
            JournalLine(clearing, "credit", row.amount_minor),
        ]
        if row.platform_fee_minor:
            lines.append(JournalLine(fee_income, "credit", row.platform_fee_minor))
        batch_id = post_journal(
            session,
            source_type="finance.withdrawal",
            source_id=row.id,
            audit_record_id=settled_audit.id,
            lines=tuple(lines),
        )
        intent.state = "settled"
        intent.provider_receipt_id = result.receipt_id
        intent.settled_audit_id = settled_audit.id
        intent.settled_at = now
        intent.revision += 1
        row.state = "posted"
        row.journal_batch_id = batch_id
        row.settled_audit_id = settled_audit.id
        row.settled_at = now
        row.revision += 1
        _notify(
            session,
            protector,
            row=row,
            audit_id=settled_audit.id,
            notice_kind="finance.withdrawal.completed",
        )
        return "settled"
    if intent.state not in {"failed", "settled", "cancelled"}:
        _failure_transition(
            session,
            protector,
            intent=intent,
            row=row,
            now=now,
            outcome=f"provider_code_{code[:20]}",
            ambiguous=False,
        )
    return "failed"


def provider_event_digest(intent_id: UUID, result: CallbackResult) -> str:
    canonical = {
        "intent": str(intent_id),
        "type": result.result_type,
        "code": result.result_code,
        "originator": result.originator_conversation_id,
        "conversation": result.conversation_id,
        "transaction": result.transaction_id,
        "amount_minor": result.amount_minor,
        "receipt": result.receipt_id,
    }
    return hashlib.sha256(
        b"uvse.finance.mpesa.event.v1\0"
        + json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def record_payout_timeout(
    session: Session,
    protector: ProofProtector,
    *,
    intent: FinancePayoutIntent,
    row: FinanceRequest,
    body_digest: str,
    now: datetime,
    request_id: UUID,
) -> str:
    event_digest = hashlib.sha256(
        f"uvse.finance.mpesa.timeout.v1\0{intent.id}\0{body_digest}".encode()
    ).hexdigest()
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
        {"key": f"{intent.provider_key}:{event_digest}"},
    )
    prior = session.scalar(
        select(FinanceProviderEvent).where(
            FinanceProviderEvent.provider_key == intent.provider_key,
            FinanceProviderEvent.event_digest == event_digest,
        )
    )
    if prior is not None:
        return "duplicate"
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.withdrawal.provider_timeout",
        resource_type="finance_request",
        resource_id=row.id,
        scope_id=row.source_organization_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "mpesa_withdrawal_timeout"},
    )
    session.add(
        FinanceProviderEvent(
            payout_intent_id=intent.id,
            provider_key=intent.provider_key,
            event_digest=event_digest,
            body_digest=body_digest,
            event_kind="timeout",
            outcome_code="needs_reconciliation",
            audit_record_id=audit.id,
        )
    )
    if intent.state not in {"settled", "failed", "cancelled"}:
        intent.state = "needs_reconciliation"
        intent.revision += 1
        row.state = "needs_reconciliation"
        row.revision += 1
    session.flush()
    _notify(
        session,
        protector,
        row=row,
        audit_id=audit.id,
        notice_kind="finance.withdrawal.reconciliation",
    )
    return "needs_reconciliation"
