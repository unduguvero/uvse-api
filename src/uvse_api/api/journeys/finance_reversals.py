"""Member-owned, one-shot Daraja reversals for settled personal withdrawals."""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from secrets import token_urlsafe
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session, sessionmaker

from uvse_api.api.journeys.application import Workflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_provider_correction_evidence import (
    doubled_withdrawal_lines,
    record_evidence,
    reversal_terms,
)
from uvse_api.api.journeys.finance_provider_correction_evidence import (
    enabled as corrections_enabled,
)
from uvse_api.api.journeys.transport import JourneyError, execute
from uvse_api.core.config import Settings
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.member_exit.models import MemberExitCompletion
from uvse_api.domains.finance.reconciliation.models import FinanceProviderCorrection
from uvse_api.domains.finance.requests.models import (
    FinancePayoutIntent,
    FinancePayoutReversalEvent,
    FinancePayoutReversalIntent,
    FinanceRequest,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.integrations.payments.providers import (
    ProviderOperationError,
    ReversalAcceptance,
    ReversalInstruction,
    ReversalProvider,
    configured_daraja_sandbox_provider,
)

router = APIRouter(
    tags=["Finance reversals"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
RequestKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
ReversalState = Literal[
    "ready", "dispatching", "processing", "needs_reconciliation", "settled", "failed"
]
_REVERSAL_CALLBACK_CONTEXT = "finance.payout.reversal.callback"
_REVERSAL_SETTLEABLE_STATES = {"dispatching", "processing", "needs_reconciliation", "failed"}


class ReversalView(Contract):
    reversal_id: UUID
    withdrawal_request_id: UUID
    state: ReversalState
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]*$")]
    platform_fee_minor: Annotated[str, Field(pattern=r"^(0|[1-9][0-9]*)$")]
    total_debit_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]*$")]
    provider_receipt_id: str | None
    created_at: datetime
    settled_at: datetime | None


class ReversalEligibilityView(Contract):
    eligible: bool
    reason: Literal["ready", "already_requested", "not_eligible"]
    reversal: ReversalView | None


@dataclass(frozen=True, slots=True)
class ReversalCallbackResult:
    result_type: int
    result_code: int
    originator_conversation_id: str
    conversation_id: str
    reversal_receipt_id: str | None
    original_transaction_id: str | None
    amount_minor: int | None


def _view(intent: FinancePayoutReversalIntent) -> ReversalView:
    return ReversalView(
        reversal_id=intent.id,
        withdrawal_request_id=intent.request_id,
        state=cast(ReversalState, intent.state),
        amount_minor=str(intent.amount_minor),
        platform_fee_minor=str(intent.platform_fee_minor),
        total_debit_minor=str(intent.total_debit_minor),
        provider_receipt_id=intent.provider_receipt_id,
        created_at=intent.created_at,
        settled_at=intent.settled_at,
    )


def _notify_member(
    session: Session,
    protector: ProofProtector,
    *,
    intent: FinancePayoutReversalIntent,
    audit_id: UUID,
    notice_kind: str,
) -> None:
    event = NotificationEvent(
        event_id=audit_id,
        recipient_id=intent.member_id,
        audience=Audience.CLIENT,
        notice_kind=notice_kind,
        resource_type="finance_payout_reversal",
        resource_id=intent.id,
    )
    NotificationInboxService(session).enqueue(event, audit_record_id=audit_id)
    identity = session.get(Identity, intent.member_id, populate_existing=True)
    if identity is None:
        raise ValueError("finance_notification_recipient_unavailable")
    SqlEmailQueue(session, protector).enqueue_event_email(
        recipient=identity.email,
        event=event,
        audit_record_id=audit_id,
    )


def _owned_withdrawal(
    session: Session, *, request_id: UUID, member_id: UUID, lock: bool
) -> tuple[FinanceRequest, FinancePayoutIntent, FinanceWallet] | None:
    if lock:
        payout = session.scalar(
            select(FinancePayoutIntent)
            .join(FinanceRequest, FinanceRequest.id == FinancePayoutIntent.request_id)
            .where(
                FinanceRequest.id == request_id,
                FinanceRequest.requester_id == member_id,
                FinanceRequest.requester_audience == Audience.CLIENT.value,
            )
            .with_for_update(of=FinancePayoutIntent)
            .execution_options(populate_existing=True)
        )
        if payout is None:
            return None
        withdrawal = session.scalar(
            select(FinanceRequest)
            .where(FinanceRequest.id == payout.request_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    else:
        withdrawal = session.scalar(
            select(FinanceRequest).where(
                FinanceRequest.id == request_id,
                FinanceRequest.requester_id == member_id,
                FinanceRequest.requester_audience == Audience.CLIENT.value,
            )
        )
        payout = (
            session.scalar(
                select(FinancePayoutIntent).where(FinancePayoutIntent.request_id == withdrawal.id)
            )
            if withdrawal is not None
            else None
        )
    if withdrawal is None or payout is None:
        return None
    wallet_statement = select(FinanceWallet).where(FinanceWallet.id == withdrawal.source_wallet_id)
    if lock:
        wallet_statement = wallet_statement.with_for_update().execution_options(
            populate_existing=True
        )
    wallet = session.scalar(wallet_statement)
    if wallet is None:
        return None
    return withdrawal, payout, wallet


def _eligible(
    session: Session,
    withdrawal: FinanceRequest,
    payout: FinancePayoutIntent,
    wallet: FinanceWallet,
    *,
    settings: Settings | None,
) -> bool:
    return (
        withdrawal.operation == "withdrawal"
        and withdrawal.state == "posted"
        and withdrawal.journal_batch_id is not None
        and withdrawal.source_organization_id is None
        and withdrawal.source_kind is None
        and withdrawal.requester_appointment_id is None
        and withdrawal.requester_assignment_id is None
        and withdrawal.requester_audience == Audience.CLIENT.value
        and withdrawal.destination_wallet_id is None
        and payout.state == "settled"
        and payout.provider_key == "mpesa_daraja_b2c"
        and payout.provider_receipt_id is not None
        and wallet.identity_id == withdrawal.requester_id
        and wallet.organization_id is None
        and wallet.purpose == "personal"
        # Both creation paths hold the payout lock until commit.
        and session.scalar(
            select(FinanceProviderCorrection.id)
            .where(
                FinanceProviderCorrection.payout_intent_id == payout.id,
                FinanceProviderCorrection.kind == "duplicate_internal_posting",
            )
            .limit(1)
        )
        is None
        # Inside the sandbox, prove the immutable doubled posting even before a case exists.
        and (
            settings is None
            or not corrections_enabled(settings)
            or doubled_withdrawal_lines(session, withdrawal, wallet) is None
        )
    )


@router.get(
    "/client/finance/withdrawals/{withdrawal_request_id}/reversal",
    response_model=ReversalEligibilityView,
)
def read_reversal_eligibility(
    withdrawal_request_id: UUID, request: Request, response: Response
) -> ReversalEligibilityView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> ReversalEligibilityView | JSONResponse:
        workflow = Workflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_reversal_read", str(actor.user_id), limit=30)
        owned = _owned_withdrawal(
            session, request_id=withdrawal_request_id, member_id=actor.user_id, lock=False
        )
        if owned is None:
            raise JourneyError("finance_withdrawal_unavailable", 404)
        withdrawal, payout, wallet = owned
        reversal = session.scalar(
            select(FinancePayoutReversalIntent).where(
                FinancePayoutReversalIntent.payout_intent_id == payout.id
            )
        )
        if reversal is not None:
            return ReversalEligibilityView(
                eligible=False, reason="already_requested", reversal=_view(reversal)
            )
        eligible = (
            _eligible(session, withdrawal, payout, wallet, settings=workflow.settings)
            and wallet.state == "active"
        )
        return ReversalEligibilityView(
            eligible=eligible,
            reason="ready" if eligible else "not_eligible",
            reversal=None,
        )

    return execute(request, run)


@router.post(
    "/client/finance/withdrawals/{withdrawal_request_id}/reversal",
    response_model=ReversalView,
    status_code=201,
)
def create_reversal(
    withdrawal_request_id: UUID, request: Request, response: Response, key: RequestKey
) -> ReversalView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> ReversalView | JSONResponse:
        workflow = Workflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_reversal_create", str(actor.user_id), limit=5)

        def create(current: Session) -> StoredResult:
            owned = _owned_withdrawal(
                current, request_id=withdrawal_request_id, member_id=actor.user_id, lock=True
            )
            if owned is None:
                raise JourneyError("finance_withdrawal_unavailable", 404)
            withdrawal, payout, wallet = owned
            # A voluntary exit can win while this request waits for the wallet.
            workflow.actor(Audience.CLIENT, business=True)
            existing = current.scalar(
                select(FinancePayoutReversalIntent).where(
                    FinancePayoutReversalIntent.payout_intent_id == payout.id
                )
            )
            if existing is not None:
                raise JourneyError("finance_withdrawal_reversal_already_requested", 409)
            if (
                not _eligible(current, withdrawal, payout, wallet, settings=workflow.settings)
                or wallet.state != "active"
            ):
                raise JourneyError("finance_withdrawal_reversal_not_eligible", 409)
            try:
                provider = configured_daraja_sandbox_provider(workflow.settings)
            except ValueError:
                raise JourneyError("daraja_sandbox_configuration_required", 503) from None
            if provider is None:
                raise JourneyError("daraja_sandbox_is_disabled", 503)
            protector = workflow.protector
            reversal_id = uuid4()
            callback_token = token_urlsafe(48)
            callback_context = f"{_REVERSAL_CALLBACK_CONTEXT}:{reversal_id}"
            callback_digest = protector.digest(callback_token, _REVERSAL_CALLBACK_CONTEXT)
            audit = append_audit(
                current,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.withdrawal.reversal.requested",
                resource_type="finance_payout_reversal",
                resource_id=reversal_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "mpesa_withdrawal_reversal", "state": "ready"},
            )
            intent = FinancePayoutReversalIntent(
                id=reversal_id,
                request_id=withdrawal.id,
                payout_intent_id=payout.id,
                member_id=actor.user_id,
                source_wallet_id=wallet.id,
                provider_key="mpesa_daraja_b2c",
                currency="KES",
                amount_minor=withdrawal.amount_minor,
                platform_fee_minor=withdrawal.platform_fee_minor,
                total_debit_minor=withdrawal.total_debit_minor,
                callback_token_ciphertext=protector.seal(callback_token, callback_context),
                callback_token_digest=callback_digest,
                created_audit_id=audit.id,
                state="ready",
                dispatch_attempts=0,
                revision=1,
            )
            current.add(intent)
            current.flush()
            _notify_member(
                current,
                protector,
                intent=intent,
                audit_id=audit.id,
                notice_kind="finance.withdrawal.reversal.requested",
            )
            return StoredResult(201, _view(intent).model_dump(mode="json"))

        try:
            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="finance.withdrawal.reversal.create",
                key=key,
                payload={"withdrawal_request_id": str(withdrawal_request_id)},
                command=create,
            )
        except IdempotencyConflict:
            raise JourneyError("idempotency_payload_conflict", 409) from None
        return ReversalView.model_validate(stored.body)

    return execute(request, run)


def _record_dispatch_failure(
    sessions: sessionmaker[Session],
    *,
    reversal_id: UUID,
    state: Literal["failed", "needs_reconciliation"],
    protector: ProofProtector,
) -> None:
    with sessions() as session, session.begin():
        intent = session.scalar(
            select(FinancePayoutReversalIntent)
            .where(FinancePayoutReversalIntent.id == reversal_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if intent is None or intent.state != "dispatching":
            return
        audit = append_audit(
            session,
            actor_type="system",
            action=(
                "finance.withdrawal.reversal.failed"
                if state == "failed"
                else "finance.withdrawal.reversal.reconciliation_required"
            ),
            resource_type="finance_payout_reversal",
            resource_id=intent.id,
            request_id=intent.request_id,
            outcome="failure",
            details={"purpose": "mpesa_withdrawal_reversal", "state": state},
        )
        intent.state = state
        intent.failure_code = "provider_rejected" if state == "failed" else "provider_ambiguous"
        intent.revision += 1
        _notify_member(
            session,
            protector,
            intent=intent,
            audit_id=audit.id,
            notice_kind=(
                "finance.withdrawal.reversal.failed"
                if state == "failed"
                else "finance.withdrawal.reversal.reconciliation"
            ),
        )


def _record_dispatch_acceptance(
    sessions: sessionmaker[Session],
    *,
    reversal_id: UUID,
    acceptance: ReversalAcceptance,
    protector: ProofProtector,
) -> None:
    with sessions() as session, session.begin():
        intent = session.scalar(
            select(FinancePayoutReversalIntent)
            .where(FinancePayoutReversalIntent.id == reversal_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if intent is None or intent.state != "dispatching":
            return
        if intent.originator_conversation_id not in {
            None,
            acceptance.originator_conversation_id,
        } or intent.conversation_id not in {None, acceptance.conversation_id}:
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.withdrawal.reversal.reconciliation_required",
                resource_type="finance_payout_reversal",
                resource_id=intent.id,
                request_id=intent.request_id,
                outcome="failure",
                details={
                    "purpose": "mpesa_withdrawal_reversal",
                    "reason_code": "provider_correlation_mismatch",
                },
            )
            intent.state = "needs_reconciliation"
            intent.failure_code = "provider_correlation_mismatch"
            intent.revision += 1
            _notify_member(
                session,
                protector,
                intent=intent,
                audit_id=audit.id,
                notice_kind="finance.withdrawal.reversal.reconciliation",
            )
            return
        intent.originator_conversation_id = acceptance.originator_conversation_id
        intent.conversation_id = acceptance.conversation_id
        intent.state = "processing"
        intent.revision += 1


def dispatch_next_reversal(
    sessions: sessionmaker[Session],
    provider: ReversalProvider,
    protector: ProofProtector,
    *,
    settings: Settings | None = None,
) -> UUID | None:
    """Dispatch one reversal exactly once; ambiguous external outcomes are never retried."""
    with sessions() as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("finance_clock_unavailable")
        intent = session.scalar(
            select(FinancePayoutReversalIntent)
            .join(
                FinancePayoutIntent,
                FinancePayoutIntent.id == FinancePayoutReversalIntent.payout_intent_id,
            )
            .join(FinanceRequest, FinanceRequest.id == FinancePayoutReversalIntent.request_id)
            .join(FinanceWallet, FinanceWallet.id == FinancePayoutReversalIntent.source_wallet_id)
            .where(
                FinancePayoutReversalIntent.state == "ready",
                FinancePayoutReversalIntent.dispatch_attempts == 0,
                FinancePayoutIntent.state == "settled",
                FinanceRequest.state == "posted",
                FinanceWallet.state == "active",
                ~select(MemberExitCompletion.case_id)
                .where(
                    MemberExitCompletion.wallet_id == FinancePayoutReversalIntent.source_wallet_id
                )
                .exists(),
            )
            .order_by(FinancePayoutReversalIntent.created_at, FinancePayoutReversalIntent.id)
            .with_for_update(skip_locked=True, of=FinancePayoutReversalIntent)
            .limit(1)
            .execution_options(populate_existing=True)
        )
        if intent is None:
            return None
        payout = session.scalar(
            select(FinancePayoutIntent)
            .where(FinancePayoutIntent.id == intent.payout_intent_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        withdrawal = session.scalar(
            select(FinanceRequest)
            .where(FinanceRequest.id == intent.request_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if payout is None or withdrawal is None or payout.provider_receipt_id is None:
            raise RuntimeError("finance_reversal_snapshot_invalid")
        wallet = session.scalar(
            select(FinanceWallet)
            .where(FinanceWallet.id == intent.source_wallet_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if (
            session.scalar(
                select(MemberExitCompletion.case_id).where(
                    MemberExitCompletion.wallet_id == intent.source_wallet_id
                )
            )
            is not None
        ):
            return None
        if (
            wallet is None
            or not _eligible(session, withdrawal, payout, wallet, settings=settings)
            or wallet.state != "active"
        ):
            raise RuntimeError("finance_reversal_snapshot_invalid")
        callback_context = f"{_REVERSAL_CALLBACK_CONTEXT}:{intent.id}"
        callback_token = protector.open(intent.callback_token_ciphertext, callback_context)
        if (
            protector.digest(callback_token, _REVERSAL_CALLBACK_CONTEXT)
            != intent.callback_token_digest
        ):
            raise RuntimeError("finance_reversal_callback_snapshot_invalid")
        intent.state = "dispatching"
        intent.dispatch_attempts = 1
        intent.dispatch_started_at = now
        intent.revision += 1
        append_audit(
            session,
            actor_type="system",
            action="finance.withdrawal.reversal.dispatch_started",
            resource_type="finance_payout_reversal",
            resource_id=intent.id,
            request_id=intent.request_id,
            outcome="success",
            details={"purpose": "mpesa_withdrawal_reversal"},
        )
        reversal_id = intent.id
        instruction = ReversalInstruction(
            reversal_id=str(intent.id),
            original_transaction_id=payout.provider_receipt_id,
            amount_minor=intent.amount_minor,
            callback_token=callback_token,
        )

    try:
        acceptance = provider.initiate_reversal(instruction)
    except ProviderOperationError as error:
        _record_dispatch_failure(
            sessions,
            reversal_id=reversal_id,
            state="failed" if error.code == "provider_rejected" else "needs_reconciliation",
            protector=protector,
        )
        return reversal_id
    except Exception:
        _record_dispatch_failure(
            sessions,
            reversal_id=reversal_id,
            state="needs_reconciliation",
            protector=protector,
        )
        return reversal_id
    _record_dispatch_acceptance(
        sessions, reversal_id=reversal_id, acceptance=acceptance, protector=protector
    )
    return reversal_id


def post_verified_reversal(
    session: Session,
    protector: ProofProtector,
    *,
    intent: FinancePayoutReversalIntent,
    provider_receipt_id: str,
    now: datetime,
    audit_id: UUID,
    lines: tuple[JournalLine, ...],
) -> UUID:
    batch_id = post_journal(
        session,
        source_type="finance.withdrawal.reversal",
        source_id=intent.id,
        audit_record_id=audit_id,
        lines=lines,
    )
    intent.state = "settled"
    intent.provider_receipt_id = provider_receipt_id
    intent.settled_audit_id = audit_id
    intent.journal_batch_id = batch_id
    intent.settled_at = now
    intent.failure_code = None
    intent.revision += 1
    session.flush()
    _notify_member(
        session,
        protector,
        intent=intent,
        audit_id=audit_id,
        notice_kind="finance.withdrawal.reversal.completed",
    )
    return batch_id


def record_reversal_callback(
    session: Session,
    *,
    protector: ProofProtector,
    token_digest: str,
    body_digest: str,
    result: ReversalCallbackResult | None,
    timed_out: bool,
    request_id: UUID,
    govern_correction: bool = False,
) -> None:
    """Persist a capability callback and credit only an exact successful reversal."""
    intent_id = session.scalar(
        select(FinancePayoutReversalIntent.id).where(
            FinancePayoutReversalIntent.callback_token_digest == token_digest
        )
    )
    if intent_id is None:
        return
    intent = session.scalar(
        select(FinancePayoutReversalIntent)
        .where(FinancePayoutReversalIntent.id == intent_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if intent is None:
        return
    payout = session.scalar(
        select(FinancePayoutIntent)
        .where(FinancePayoutIntent.id == intent.payout_intent_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    withdrawal = session.scalar(
        select(FinanceRequest)
        .where(FinanceRequest.id == intent.request_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    wallet = session.scalar(
        select(FinanceWallet)
        .where(FinanceWallet.id == intent.source_wallet_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    now = session.scalar(select(func.clock_timestamp()))
    if payout is None or withdrawal is None or wallet is None or now is None:
        return
    event_kind = "timeout" if timed_out or result is None else "result"
    canonical = {
        "intent_id": str(intent.id),
        "event_kind": event_kind,
        "body_digest": body_digest,
        "result_type": result.result_type if result else None,
        "result_code": result.result_code if result else None,
        "originator": result.originator_conversation_id if result else None,
        "conversation": result.conversation_id if result else None,
        "reversal_receipt": result.reversal_receipt_id if result else None,
        "original_receipt": result.original_transaction_id if result else None,
        "amount_minor": result.amount_minor if result else None,
    }
    event_digest = hashlib.sha256(
        b"uvse.finance.mpesa.reversal-event.v1\0"
        + json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
        {"key": f"mpesa-reversal:{event_digest}"},
    )
    prior = session.scalar(
        select(FinancePayoutReversalEvent.id).where(
            FinancePayoutReversalEvent.event_digest == event_digest
        )
    )
    if prior is not None:
        return
    if intent.state == "settled":
        event_audit = append_audit(
            session,
            actor_type="system",
            action="finance.withdrawal.reversal.provider_event",
            resource_type="finance_payout_reversal",
            resource_id=intent.id,
            request_id=request_id,
            outcome="failure",
            details={"purpose": "mpesa_withdrawal_reversal", "state": "late_duplicate"},
        )
        session.add(
            FinancePayoutReversalEvent(
                reversal_intent_id=intent.id,
                event_digest=event_digest,
                body_digest=body_digest,
                event_kind=event_kind,
                outcome_code="late_duplicate",
                provider_receipt_id=None,
                audit_record_id=event_audit.id,
            )
        )
        return

    successful = result is not None and result.result_type == 0 and result.result_code == 0
    correlation_established = bool(intent.originator_conversation_id and intent.conversation_id)
    ordinary_early_success = (
        govern_correction
        and event_kind == "result"
        and successful
        and intent.state == "dispatching"
        and intent.originator_conversation_id is None
        and intent.conversation_id is None
    )
    correlation_matches = False
    if result is not None:
        if intent.originator_conversation_id is None and intent.conversation_id is None:
            if not govern_correction and intent.state in {"dispatching", "needs_reconciliation"}:
                intent.originator_conversation_id = result.originator_conversation_id
                intent.conversation_id = result.conversation_id
                intent.revision += 1
        correlation_matches = (
            result.originator_conversation_id == intent.originator_conversation_id
            and result.conversation_id == intent.conversation_id
        )
    receipt_owner = None
    if result is not None and result.reversal_receipt_id is not None:
        session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": f"mpesa-reversal-receipt:{result.reversal_receipt_id}"},
        )
        receipt_owner = session.scalar(
            select(FinancePayoutReversalIntent.id).where(
                FinancePayoutReversalIntent.provider_key == intent.provider_key,
                FinancePayoutReversalIntent.provider_receipt_id == result.reversal_receipt_id,
                FinancePayoutReversalIntent.id != intent.id,
            )
        )
    if govern_correction and receipt_owner is None and result is not None:
        receipt_owner = session.scalar(
            select(FinancePayoutReversalEvent.reversal_intent_id)
            .where(
                FinancePayoutReversalEvent.provider_key == intent.provider_key,
                FinancePayoutReversalEvent.provider_receipt_id == result.reversal_receipt_id,
                FinancePayoutReversalEvent.outcome_code == "verified_pending_approval",
                FinancePayoutReversalEvent.reversal_intent_id != intent.id,
            )
            .limit(1)
        )
    callback_matches = (
        result is not None
        and (correlation_matches or ordinary_early_success)
        and payout.provider_receipt_id is not None
        and result.original_transaction_id == payout.provider_receipt_id
        and result.amount_minor == withdrawal.amount_minor
        and result.reversal_receipt_id is not None
        and receipt_owner is None
        and wallet.state == "active"
    )
    if govern_correction and intent.state in {"needs_reconciliation", "failed"} and successful:
        if result is None or not callback_matches or not correlation_established:
            # A first callback can supply dispatch correlation for the normal flow.
            # A correction requires the previously established correlation.
            callback_matches = False
        else:
            prior_receipt = session.scalar(
                select(FinancePayoutReversalEvent.provider_receipt_id)
                .where(
                    FinancePayoutReversalEvent.reversal_intent_id == intent.id,
                    FinancePayoutReversalEvent.outcome_code == "verified_pending_approval",
                )
                .limit(1)
            )
            if prior_receipt == result.reversal_receipt_id:
                return
            event_audit = append_audit(
                session,
                actor_type="system",
                action="finance.withdrawal.reversal.provider_event",
                resource_type="finance_payout_reversal",
                resource_id=intent.id,
                request_id=request_id,
                outcome="success",
                details={
                    "purpose": "mpesa_withdrawal_reversal",
                    "state": "verified_pending_approval",
                },
            )
            intent.revision += 1
            intent.state = "needs_reconciliation"
            event = FinancePayoutReversalEvent(
                reversal_intent_id=intent.id,
                event_digest=event_digest,
                body_digest=body_digest,
                event_kind=event_kind,
                outcome_code="verified_pending_approval",
                provider_receipt_id=result.reversal_receipt_id,
                audit_record_id=event_audit.id,
            )
            session.add(event)
            session.flush()
            if prior_receipt is None:
                terms = reversal_terms(session, payout, withdrawal, wallet, intent, event)
                if terms is not None:
                    record_evidence(
                        session, payout, terms, source_id=intent.id, request_id=request_id
                    )
            return
    if (
        successful
        and result is not None
        and callback_matches
        and result.reversal_receipt_id is not None
        and intent.state in _REVERSAL_SETTLEABLE_STATES
    ):
        # Before dispatch acceptance arrives, persist correlation only at the
        # ordinary settlement edge, after all exact success checks have passed.
        if ordinary_early_success:
            intent.originator_conversation_id = result.originator_conversation_id
            intent.conversation_id = result.conversation_id
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.withdrawal.reversal.settled",
            resource_type="finance_payout_reversal",
            resource_id=intent.id,
            request_id=request_id,
            outcome="success",
            details={"purpose": "mpesa_withdrawal_reversal", "state": "settled"},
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
        lines = [
            JournalLine(wallet.ledger_account_id, "credit", intent.total_debit_minor),
            JournalLine(clearing, "debit", intent.amount_minor),
        ]
        if intent.platform_fee_minor:
            lines.append(JournalLine(fee_income, "debit", intent.platform_fee_minor))
        session.add(
            FinancePayoutReversalEvent(
                reversal_intent_id=intent.id,
                event_digest=event_digest,
                body_digest=body_digest,
                event_kind=event_kind,
                outcome_code="success",
                provider_receipt_id=result.reversal_receipt_id,
                audit_record_id=audit.id,
            )
        )
        post_verified_reversal(
            session,
            protector,
            intent=intent,
            provider_receipt_id=result.reversal_receipt_id,
            now=now,
            audit_id=audit.id,
            lines=tuple(lines),
        )
        return

    if successful:
        next_state = "needs_reconciliation"
        reason = (
            "provider_receipt_reused" if receipt_owner is not None else "provider_result_mismatch"
        )
    elif (
        timed_out
        or result is None
        or (result is not None and (result.result_type != 0 or not correlation_matches))
    ):
        next_state = "needs_reconciliation"
        reason = "provider_timeout" if timed_out or result is None else "provider_result_pending"
    else:
        next_state = "failed"
        reason = "provider_rejected"
    audit = append_audit(
        session,
        actor_type="system",
        action=(
            "finance.withdrawal.reversal.failed"
            if next_state == "failed"
            else "finance.withdrawal.reversal.reconciliation_required"
        ),
        resource_type="finance_payout_reversal",
        resource_id=intent.id,
        request_id=request_id,
        outcome="failure",
        details={"purpose": "mpesa_withdrawal_reversal", "reason_code": reason},
    )
    session.add(
        FinancePayoutReversalEvent(
            reversal_intent_id=intent.id,
            event_digest=event_digest,
            body_digest=body_digest,
            event_kind=event_kind,
            outcome_code=reason,
            provider_receipt_id=(
                result.reversal_receipt_id if result is not None and receipt_owner is None else None
            ),
            audit_record_id=audit.id,
        )
    )
    if intent.state in _REVERSAL_SETTLEABLE_STATES:
        intent.state = next_state
        intent.failure_code = reason
        intent.revision += 1
    session.flush()
    _notify_member(
        session,
        protector,
        intent=intent,
        audit_id=audit.id,
        notice_kind=(
            "finance.withdrawal.reversal.failed"
            if next_state == "failed"
            else "finance.withdrawal.reversal.reconciliation"
        ),
    )
