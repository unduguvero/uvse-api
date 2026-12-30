"""Capability-authenticated, idempotent Daraja B2C callbacks."""

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Path, Request
from fastapi.responses import Response
from pydantic import ConfigDict, Field, ValidationError
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys import finance_provider_correction_evidence as correction_evidence
from uvse_api.api.journeys.application import Workflow
from uvse_api.api.journeys.contracts import Contract
from uvse_api.api.journeys.finance_payouts import (
    CallbackResult,
    _failure_transition,
    _notify,
    mpesa_amount_minor,
    provider_event_digest,
    record_payout_timeout,
    settle_verified_payout,
    withdrawal_handoff_requires_review,
)
from uvse_api.api.journeys.finance_reversals import (
    ReversalCallbackResult,
    record_reversal_callback,
)
from uvse_api.api.journeys.transport import execute, request_id
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.requests.models import (
    FinanceDepositCallbackReceipt,
    FinanceDepositIntent,
    FinancePayoutIntent,
    FinanceProviderEvent,
    FinanceRequest,
    FinanceStatusQuery,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.infrastructure.security.proofs import ProofProtector

router = APIRouter(tags=["Payment Integrations"])
_CALLBACK_ACK = b'{"ResultCode":0,"ResultDesc":"Accepted"}'
_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{43,128}\Z", re.ASCII)


class MpesaResultParameter(Contract):
    model_config = ConfigDict(extra="ignore")
    Key: Annotated[str, Field(min_length=1, max_length=80)]
    Value: str | int | float | None = None


class MpesaResultParameters(Contract):
    model_config = ConfigDict(extra="ignore")
    ResultParameter: list[MpesaResultParameter] = Field(default_factory=list, max_length=64)


class MpesaResult(Contract):
    model_config = ConfigDict(extra="ignore")
    ResultType: int | str
    ResultCode: int | str
    OriginatorConversationID: Annotated[str, Field(min_length=1, max_length=80)]
    ConversationID: Annotated[str, Field(min_length=1, max_length=80)]
    TransactionID: Annotated[str | None, Field(max_length=80)] = None
    ResultParameters: MpesaResultParameters | None = None


class MpesaResultEnvelope(Contract):
    model_config = ConfigDict(extra="ignore")
    Result: MpesaResult


class MpesaStkMetadataItem(Contract):
    model_config = ConfigDict(extra="ignore")
    Name: Annotated[str, Field(min_length=1, max_length=80)]
    Value: str | int | float | None = None


class MpesaStkCallback(Contract):
    model_config = ConfigDict(extra="ignore")
    MerchantRequestID: Annotated[str, Field(min_length=1, max_length=80)]
    CheckoutRequestID: Annotated[str, Field(min_length=1, max_length=80)]
    ResultCode: int | str
    CallbackMetadata: dict[str, list[MpesaStkMetadataItem]] | None = None


class MpesaStkCallbackEnvelope(Contract):
    model_config = ConfigDict(extra="ignore")
    Body: dict[str, MpesaStkCallback]


@dataclass(frozen=True, slots=True)
class StatusCallbackResult:
    query_originator_conversation_id: str
    query_conversation_id: str
    result_type: int
    result_code: int
    transaction_status: Literal["completed", "failed", "pending", "unknown"]
    original_originator_conversation_id: str | None
    original_conversation_id: str | None
    amount_minor: int | None
    receipt_id: str | None
    failure_fields_valid: bool


def _integer_code(value: int | str) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value if 0 <= value <= 2_147_483_647 else None
    if not isinstance(value, str):
        return None
    if not value.isascii() or not value.isdigit() or len(value) > 10:
        return None
    return int(value)


def _clean_identifier(value: str | None) -> str | None:
    if value is None or len(value) > 80 or not value.isascii():
        return None
    if not re.fullmatch(r"[A-Za-z0-9_-]+", value, re.ASCII):
        return None
    return value


def _extract_result(payload: MpesaResultEnvelope) -> CallbackResult | None:
    result = payload.Result
    result_type = _integer_code(result.ResultType)
    result_code = _integer_code(result.ResultCode)
    originator = _clean_identifier(result.OriginatorConversationID)
    conversation = _clean_identifier(result.ConversationID)
    transaction = _clean_identifier(result.TransactionID)
    if (
        result_type not in {0, 1}
        or result_code is None
        or originator is None
        or conversation is None
    ):
        return None
    values: dict[str, object] = {}
    if result.ResultParameters is not None:
        for item in result.ResultParameters.ResultParameter:
            if item.Key in {"Amount", "ReceiptNo"}:
                if item.Key in values:
                    return None
                values[item.Key] = item.Value
    amount = mpesa_amount_minor(values.get("Amount")) if "Amount" in values else None
    receipt_value = values.get("ReceiptNo")
    receipt = _clean_identifier(receipt_value) if isinstance(receipt_value, str) else transaction
    return CallbackResult(
        result_type=result_type,
        result_code=result_code,
        originator_conversation_id=originator,
        conversation_id=conversation,
        transaction_id=transaction,
        amount_minor=amount,
        receipt_id=receipt,
    )


def _extract_status_result(payload: MpesaResultEnvelope) -> StatusCallbackResult | None:
    result = payload.Result
    result_type = _integer_code(result.ResultType)
    result_code = _integer_code(result.ResultCode)
    query_originator = _clean_identifier(result.OriginatorConversationID)
    query_conversation = _clean_identifier(result.ConversationID)
    if (
        result_type not in {0, 1}
        or result_code is None
        or query_originator is None
        or query_conversation is None
    ):
        return None
    values: dict[str, object] = {}
    if result.ResultParameters is not None:
        for item in result.ResultParameters.ResultParameter:
            if item.Key in {
                "TransactionStatus",
                "Amount",
                "ReceiptNo",
                "OriginatorConversationID",
                "ConversationID",
            }:
                if item.Key in values:
                    return None
                values[item.Key] = item.Value
    raw_status = values.get("TransactionStatus")
    status = raw_status.strip().casefold() if isinstance(raw_status, str) else ""
    status = {
        "completed": "completed",
        "cancelled": "failed",
        "declined": "failed",
        "expired": "failed",
        "initiated": "pending",
        "authorized": "pending",
        "authorized/pending authorized": "pending",
        "pending authorized": "pending",
        "pending": "pending",
    }.get(status, "unknown")
    original_originator = values.get("OriginatorConversationID")
    original_conversation = values.get("ConversationID")
    receipt_value = values.get("ReceiptNo")
    amount_value = values.get("Amount")
    amount_minor = mpesa_amount_minor(amount_value)
    return StatusCallbackResult(
        query_originator_conversation_id=query_originator,
        query_conversation_id=query_conversation,
        result_type=result_type,
        result_code=result_code,
        transaction_status=cast(Literal["completed", "failed", "pending", "unknown"], status),
        original_originator_conversation_id=(
            _clean_identifier(original_originator) if isinstance(original_originator, str) else None
        ),
        original_conversation_id=(
            _clean_identifier(original_conversation)
            if isinstance(original_conversation, str)
            else None
        ),
        amount_minor=amount_minor,
        receipt_id=_clean_identifier(receipt_value) if isinstance(receipt_value, str) else None,
        failure_fields_valid=(
            ("Amount" not in values or (isinstance(amount_value, str) and amount_minor is not None))
            and "ReceiptNo" not in values
            and "TransactionID" not in result.model_fields_set
        ),
    )


def _extract_reversal_result(payload: MpesaResultEnvelope) -> ReversalCallbackResult | None:
    result = payload.Result
    result_type = _integer_code(result.ResultType)
    result_code = _integer_code(result.ResultCode)
    originator = _clean_identifier(result.OriginatorConversationID)
    conversation = _clean_identifier(result.ConversationID)
    reversal_receipt = _clean_identifier(result.TransactionID)
    if (
        result_type not in {0, 1}
        or result_code is None
        or originator is None
        or conversation is None
    ):
        return None
    values: dict[str, object] = {}
    if result.ResultParameters is not None:
        for item in result.ResultParameters.ResultParameter:
            if item.Key in {"Amount", "OriginalTransactionID"}:
                if item.Key in values:
                    return None
                values[item.Key] = item.Value
    original_transaction_id = values.get("OriginalTransactionID")
    return ReversalCallbackResult(
        result_type=result_type,
        result_code=result_code,
        originator_conversation_id=originator,
        conversation_id=conversation,
        reversal_receipt_id=reversal_receipt,
        original_transaction_id=(
            _clean_identifier(original_transaction_id)
            if isinstance(original_transaction_id, str)
            else None
        ),
        amount_minor=mpesa_amount_minor(values.get("Amount")) if "Amount" in values else None,
    )


def _status_event_digest(query_id: UUID, result: StatusCallbackResult) -> str:
    canonical = {
        "query_id": str(query_id),
        "query_originator": result.query_originator_conversation_id,
        "query_conversation": result.query_conversation_id,
        "type": result.result_type,
        "code": result.result_code,
        "status": result.transaction_status,
        "original_originator": result.original_originator_conversation_id,
        "original_conversation": result.original_conversation_id,
        "amount_minor": result.amount_minor,
        "receipt": result.receipt_id,
    }
    if result.transaction_status == "failed" and not result.failure_fields_valid:
        canonical["invalid_failure_fields"] = True
    return hashlib.sha256(
        b"uvse.finance.mpesa.status-event.v1\0"
        + json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _protector(workflow: Workflow) -> ProofProtector:
    return workflow.protector


@router.post(
    "/integrations/payments/mpesa/reversal/callback/{callback_token}/{event_kind}",
    status_code=200,
)
async def mpesa_reversal_callback(
    callback_token: Annotated[str, Path(min_length=43, max_length=128)],
    event_kind: Literal["result", "timeout"],
    request: Request,
) -> Response:
    """Record a capability-protected reversal callback without storing its raw body."""
    response = Response(_CALLBACK_ACK, status_code=200, media_type="application/json")
    raw_body = await request.body()
    body_digest = hashlib.sha256(raw_body).hexdigest()
    payload: MpesaResultEnvelope | None = None
    if event_kind == "result" and _TOKEN_PATTERN.fullmatch(callback_token):
        try:
            payload = MpesaResultEnvelope.model_validate_json(raw_body)
        except ValidationError:
            payload = None

    def persist(session: Session) -> Response:
        workflow = Workflow(session, request)
        if not _TOKEN_PATTERN.fullmatch(callback_token):
            return response
        protector = _protector(workflow)
        token_digest = protector.digest(callback_token, "finance.payout.reversal.callback")
        record_reversal_callback(
            session,
            protector=protector,
            token_digest=token_digest,
            body_digest=body_digest,
            result=_extract_reversal_result(payload) if payload is not None else None,
            timed_out=event_kind == "timeout",
            request_id=request_id(request),
            govern_correction=correction_evidence.enabled(workflow.settings),
        )
        return response

    return execute(request, persist)


@router.post("/integrations/payments/mpesa/callback/{callback_token}/{event_kind}", status_code=200)
async def mpesa_b2c_callback(
    callback_token: Annotated[str, Path(min_length=43, max_length=128)],
    event_kind: Literal["result", "timeout", "status-result", "status-timeout"],
    request: Request,
) -> Response:
    """The path token is a high-entropy callback capability; callback bodies are never stored."""
    response = Response(_CALLBACK_ACK, status_code=200, media_type="application/json")
    raw_body = await request.body()
    body_digest = hashlib.sha256(raw_body).hexdigest()
    payload: MpesaResultEnvelope | None = None
    if event_kind in {"result", "status-result"} and _TOKEN_PATTERN.fullmatch(callback_token):
        try:
            payload = MpesaResultEnvelope.model_validate_json(raw_body)
        except ValidationError:
            payload = None

    def persist(session: Session) -> Response:
        workflow = Workflow(session, request)
        if not _TOKEN_PATTERN.fullmatch(callback_token):
            return response
        protector = _protector(workflow)
        token_digest = protector.digest(callback_token, "finance.payout.callback")
        if event_kind in {"status-result", "status-timeout"}:
            status_result = _extract_status_result(payload) if payload is not None else None
            return _persist_status_event(
                session,
                request=request,
                token_digest=token_digest,
                body_digest=body_digest,
                result=status_result,
                timed_out=event_kind == "status-timeout",
            )
        intent = session.scalar(
            select(FinancePayoutIntent)
            .where(
                FinancePayoutIntent.callback_token_digest == token_digest,
                FinancePayoutIntent.request_id.is_not(None),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if intent is None:
            return response
        row = session.scalar(
            select(FinanceRequest)
            .where(FinanceRequest.id == intent.request_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        now = session.scalar(select(func.clock_timestamp()))
        if row is None or now is None:
            return response
        if event_kind == "timeout" or payload is None:
            record_payout_timeout(
                session,
                protector,
                intent=intent,
                row=row,
                body_digest=body_digest,
                now=now,
                request_id=request_id(request),
            )
            return response
        result = _extract_result(payload)
        if result is None:
            record_payout_timeout(
                session,
                protector,
                intent=intent,
                row=row,
                body_digest=body_digest,
                now=now,
                request_id=request_id(request),
            )
            return response
        digest = provider_event_digest(intent.id, result)
        settle_verified_payout(
            session,
            protector,
            intent=intent,
            row=row,
            result=result,
            event_digest=digest,
            body_digest=body_digest,
            now=now,
            request_id=request_id(request),
            govern_correction=correction_evidence.enabled(workflow.settings),
        )
        return response

    return execute(request, persist)


@dataclass(frozen=True, slots=True)
class _StkCallbackFacts:
    merchant_request_id: str | None
    checkout_request_id: str | None
    result_code: int | None
    amount_minor: int | None
    receipt_id: str | None


def _stk_callback_facts(callback: MpesaStkCallback | None) -> _StkCallbackFacts:
    if callback is None:
        return _StkCallbackFacts(None, None, None, None, None)
    result_values: dict[str, object] = {}
    if callback.CallbackMetadata is not None:
        for item in callback.CallbackMetadata.get("Item", []):
            if item.Name in {"Amount", "MpesaReceiptNumber"}:
                if item.Name in result_values:
                    result_values[item.Name] = None
                    break
                result_values[item.Name] = item.Value
    receipt_raw = result_values.get("MpesaReceiptNumber")
    receipt = (
        _clean_identifier(receipt_raw)
        if isinstance(receipt_raw, str) and len(receipt_raw) <= 40
        else None
    )
    return _StkCallbackFacts(
        merchant_request_id=_clean_identifier(callback.MerchantRequestID),
        checkout_request_id=_clean_identifier(callback.CheckoutRequestID),
        result_code=_integer_code(callback.ResultCode),
        amount_minor=mpesa_amount_minor(result_values.get("Amount")),
        receipt_id=receipt,
    )


def _stk_event_digest(deposit_id: UUID, body_digest: str) -> str:
    return hashlib.sha256(
        f"uvse.finance.mpesa.stk-event.v1\0{deposit_id}\0{body_digest}".encode()
    ).hexdigest()


def _lock_stk_receipt(session: Session, receipt_id: str) -> None:
    lock_id = int.from_bytes(hashlib.sha256(receipt_id.encode()).digest()[:8], "big", signed=True)
    session.execute(select(func.pg_advisory_xact_lock(lock_id)))


def _apply_stk_callback(
    session: Session,
    protector: ProofProtector,
    *,
    intent: FinanceDepositIntent,
    facts: _StkCallbackFacts,
    event_digest: str,
    body_digest: str,
    now: datetime,
) -> None:
    if intent.state not in {"processing", "needs_reconciliation"}:
        return
    checkout_matches = (
        facts.checkout_request_id is not None
        and facts.merchant_request_id is not None
        and facts.checkout_request_id == intent.checkout_request_id
        and facts.merchant_request_id == intent.merchant_request_id
    )
    valid_success = (
        checkout_matches
        and facts.result_code == 0
        and facts.amount_minor == intent.amount_minor
        and facts.receipt_id is not None
    )
    if valid_success and facts.receipt_id is not None:
        _lock_stk_receipt(session, facts.receipt_id)
        duplicate_receipt = session.scalar(
            select(FinanceProviderEvent.id).where(
                FinanceProviderEvent.provider_key == "mpesa_daraja_stk",
                FinanceProviderEvent.provider_receipt_id == facts.receipt_id,
            )
        )
        duplicate_deposit = session.scalar(
            select(FinanceDepositIntent.id).where(
                FinanceDepositIntent.provider_key == "mpesa_daraja_stk",
                FinanceDepositIntent.provider_receipt_id == facts.receipt_id,
                FinanceDepositIntent.id != intent.id,
            )
        )
        if duplicate_receipt is not None or duplicate_deposit is not None:
            valid_success = False
    is_failed = checkout_matches and facts.result_code not in {None, 0}

    if valid_success:
        audit_action = "finance.deposit.completed"
        notice_kind = "finance.deposit.completed"
        outcome: Literal["success", "denied", "failure"] = "success"
        next_state = "settled"
        failure_code = None
    elif is_failed:
        audit_action = "finance.deposit.failed"
        notice_kind = "finance.deposit.failed"
        outcome = "failure"
        next_state = "failed"
        failure_code = "provider_declined"
    else:
        audit_action = "finance.deposit.reconciliation_required"
        notice_kind = "finance.deposit.reconciliation"
        outcome = "success"
        next_state = "needs_reconciliation"
        failure_code = "callback_mismatch"

    audit = append_audit(
        session,
        actor_type="system",
        action=audit_action,
        resource_type="finance_deposit",
        resource_id=intent.id,
        request_id=intent.id,
        outcome=outcome,
        details={
            "purpose": "mpesa_stk_deposit",
            "state": next_state,
            "reason_code": failure_code,
        },
    )
    batch_id = None
    if valid_success:
        clearing_id = ensure_account(
            session,
            code="finance:mpesa:stk-deposit-clearing",
            name="M-Pesa STK deposit clearing",
            account_type="asset",
            normal_side="debit",
        )
        wallet = session.get(FinanceWallet, intent.wallet_id)
        if wallet is None or wallet.identity_id != intent.member_id:
            raise RuntimeError("finance_deposit_wallet_scope_invalid")
        batch_id = post_journal(
            session,
            source_type="finance.mpesa.stk_deposit",
            source_id=intent.id,
            audit_record_id=audit.id,
            lines=(
                JournalLine(
                    account_id=clearing_id,
                    direction="debit",
                    amount_minor=intent.amount_minor,
                ),
                JournalLine(
                    account_id=wallet.ledger_account_id,
                    direction="credit",
                    amount_minor=intent.amount_minor,
                ),
            ),
        )
    intent.state = next_state
    intent.failure_code = failure_code
    intent.revision += 1
    if valid_success:
        intent.provider_receipt_id = facts.receipt_id
        intent.journal_batch_id = batch_id
        intent.settled_audit_id = audit.id
        intent.settled_at = now
    session.add(
        FinanceProviderEvent(
            deposit_intent_id=intent.id,
            provider_key="mpesa_daraja_stk",
            event_digest=event_digest,
            body_digest=body_digest,
            event_kind="deposit_result",
            outcome_code="success" if valid_success else "failed" if is_failed else "ambiguous",
            provider_receipt_id=facts.receipt_id if valid_success else None,
            audit_record_id=audit.id,
        )
    )
    session.flush()
    notification = NotificationEvent(
        event_id=audit.id,
        recipient_id=intent.member_id,
        audience=Audience.CLIENT,
        notice_kind=notice_kind,
        resource_type="finance_deposit",
        resource_id=intent.id,
    )
    NotificationInboxService(session).enqueue(notification, audit_record_id=audit.id)
    identity = session.get(Identity, intent.member_id, populate_existing=True)
    if identity is not None:
        SqlEmailQueue(session, protector).enqueue_event_email(
            recipient=identity.email,
            event=notification,
            audit_record_id=audit.id,
        )


def apply_early_stk_deposit_callbacks(
    session: Session,
    protector: ProofProtector,
    *,
    intent: FinanceDepositIntent,
    now: datetime,
) -> None:
    """Apply durable early callback facts after the provider acceptance IDs are known."""
    if intent.merchant_request_id is None or intent.checkout_request_id is None:
        return
    receipts = session.scalars(
        select(FinanceDepositCallbackReceipt)
        .where(FinanceDepositCallbackReceipt.deposit_intent_id == intent.id)
        .order_by(FinanceDepositCallbackReceipt.received_at, FinanceDepositCallbackReceipt.id)
        .with_for_update()
    ).all()
    for receipt in receipts:
        already_applied = session.scalar(
            select(FinanceProviderEvent.id).where(
                FinanceProviderEvent.provider_key == receipt.provider_key,
                FinanceProviderEvent.event_digest == receipt.event_digest,
            )
        )
        if already_applied is not None:
            continue
        _apply_stk_callback(
            session,
            protector,
            intent=intent,
            facts=_StkCallbackFacts(
                merchant_request_id=receipt.merchant_request_id,
                checkout_request_id=receipt.checkout_request_id,
                result_code=receipt.result_code,
                amount_minor=receipt.amount_minor,
                receipt_id=receipt.receipt_id,
            ),
            event_digest=receipt.event_digest,
            body_digest=receipt.body_digest,
            now=now,
        )
        if intent.state in {"settled", "failed"}:
            break


def _record_early_stk_callback(
    session: Session,
    *,
    intent: FinanceDepositIntent,
    facts: _StkCallbackFacts,
    event_digest: str,
    body_digest: str,
    request_id_value: UUID,
) -> None:
    existing_receipt = session.scalar(
        select(FinanceDepositCallbackReceipt.id).where(
            FinanceDepositCallbackReceipt.provider_key == "mpesa_daraja_stk",
            FinanceDepositCallbackReceipt.event_digest == event_digest,
        )
    )
    if existing_receipt is not None:
        return
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.deposit.callback_received",
        resource_type="finance_deposit",
        resource_id=intent.id,
        request_id=request_id_value,
        outcome="success",
        details={
            "purpose": "mpesa_stk_deposit",
            "state": intent.state,
            "reason_code": "acceptance_pending",
        },
    )
    session.add(
        FinanceDepositCallbackReceipt(
            deposit_intent_id=intent.id,
            provider_key="mpesa_daraja_stk",
            event_digest=event_digest,
            body_digest=body_digest,
            merchant_request_id=facts.merchant_request_id,
            checkout_request_id=facts.checkout_request_id,
            result_code=facts.result_code,
            amount_minor=facts.amount_minor,
            receipt_id=facts.receipt_id,
            audit_record_id=audit.id,
        )
    )
    session.flush()


@router.post("/integrations/payments/mpesa/stk/callback/{callback_token}", status_code=200)
async def mpesa_stk_callback(
    callback_token: Annotated[str, Path(min_length=43, max_length=128)], request: Request
) -> Response:
    """Credit a member wallet only after a matching, successful Daraja STK callback."""
    response = Response(_CALLBACK_ACK, status_code=200, media_type="application/json")
    raw_body = await request.body()
    body_digest = hashlib.sha256(raw_body[:65_536]).hexdigest()
    callback: MpesaStkCallback | None = None
    if len(raw_body) <= 65_536 and _TOKEN_PATTERN.fullmatch(callback_token):
        try:
            envelope = MpesaStkCallbackEnvelope.model_validate_json(raw_body)
            callback = envelope.Body.get("stkCallback")
        except ValidationError:
            callback = None
    facts = _stk_callback_facts(callback)

    def persist(session: Session) -> Response:
        workflow = Workflow(session, request)
        if not _TOKEN_PATTERN.fullmatch(callback_token):
            return response
        protector = _protector(workflow)
        token_digest = protector.digest(callback_token, "finance.deposit.callback")
        intent = session.scalar(
            select(FinanceDepositIntent)
            .where(FinanceDepositIntent.callback_token_digest == token_digest)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if intent is None:
            return response
        event_digest = _stk_event_digest(intent.id, body_digest)
        existing_event = session.scalar(
            select(FinanceProviderEvent.id).where(
                FinanceProviderEvent.provider_key == "mpesa_daraja_stk",
                FinanceProviderEvent.event_digest == event_digest,
            )
        )
        if existing_event is not None:
            return response
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            return response

        if intent.merchant_request_id is None or intent.checkout_request_id is None:
            if intent.state not in {"ready", "dispatching", "needs_reconciliation"}:
                return response
            _record_early_stk_callback(
                session,
                intent=intent,
                facts=facts,
                event_digest=event_digest,
                body_digest=body_digest,
                request_id_value=request_id(request),
            )
            return response
        if intent.state not in {"processing", "needs_reconciliation"}:
            return response
        _apply_stk_callback(
            session,
            protector,
            intent=intent,
            facts=facts,
            event_digest=event_digest,
            body_digest=body_digest,
            now=now,
        )
        return response

    return execute(request, persist)


def _persist_status_event(
    session: Session,
    *,
    request: Request,
    token_digest: str,
    body_digest: str,
    result: StatusCallbackResult | None,
    timed_out: bool,
) -> Response:
    response = Response(_CALLBACK_ACK, status_code=200, media_type="application/json")
    intent_id = session.scalar(
        select(FinancePayoutIntent.id).where(
            FinancePayoutIntent.callback_token_digest == token_digest,
            FinancePayoutIntent.request_id.is_not(None),
        )
    )
    if intent_id is None:
        return response
    query_statement = select(FinanceStatusQuery).where(
        FinanceStatusQuery.payout_intent_id == intent_id
    )
    if result is not None:
        query_statement = query_statement.where(
            or_(
                and_(
                    FinanceStatusQuery.query_originator_conversation_id
                    == result.query_originator_conversation_id,
                    FinanceStatusQuery.query_conversation_id == result.query_conversation_id,
                ),
                and_(
                    FinanceStatusQuery.state == "dispatching",
                    FinanceStatusQuery.query_originator_conversation_id.is_(None),
                    FinanceStatusQuery.query_conversation_id.is_(None),
                ),
            )
        )
    else:
        query_statement = query_statement.where(
            FinanceStatusQuery.state.in_(("dispatching", "processing"))
        )
    query = session.scalar(
        query_statement.order_by(FinanceStatusQuery.created_at.desc(), FinanceStatusQuery.id.desc())
        .with_for_update()
        .limit(1)
        .execution_options(populate_existing=True)
    )
    if query is None:
        return response
    intent = session.scalar(
        select(FinancePayoutIntent)
        .where(FinancePayoutIntent.id == intent_id)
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
    now = session.scalar(select(func.clock_timestamp()))
    if intent is None or row is None or now is None:
        return response
    workflow = Workflow(session, request)
    governed_hold_release = intent.state == "needs_reconciliation" and correction_evidence.enabled(
        workflow.settings
    )
    retain_handoff_hold = withdrawal_handoff_requires_review(session, intent)
    previously_correlated_query = (
        result is not None
        and query.query_originator_conversation_id == result.query_originator_conversation_id
        and query.query_conversation_id == result.query_conversation_id
    )
    retained_status_query = previously_correlated_query and query.state == "processing"
    if result is not None:
        if query.query_originator_conversation_id is None:
            query.query_originator_conversation_id = result.query_originator_conversation_id
            query.query_conversation_id = result.query_conversation_id
        elif (
            query.query_originator_conversation_id != result.query_originator_conversation_id
            or query.query_conversation_id != result.query_conversation_id
        ):
            return response
    is_status_timeout = timed_out or result is None
    event_kind = "status_timeout" if is_status_timeout else "status_result"
    if is_status_timeout:
        event_digest = hashlib.sha256(
            f"uvse.finance.mpesa.status-timeout.v1\0{query.id}\0{body_digest}".encode()
        ).hexdigest()
    else:
        if result is None:
            return response
        event_digest = _status_event_digest(query.id, result)
    prior = session.scalar(
        select(FinanceProviderEvent.id).where(
            FinanceProviderEvent.provider_key == intent.provider_key,
            FinanceProviderEvent.event_digest == event_digest,
        )
    )
    if prior is not None:
        return response
    if event_kind == "status_timeout":
        outcome_code = "status_timeout"
        normalized_state = "callback_timeout"
    elif result is None:
        outcome_code = "status_invalid"
        normalized_state = "query_unavailable"
    elif result.result_type != 0:
        outcome_code = "status_waiting"
        normalized_state = "pending"
    elif result.result_code != 0:
        outcome_code = "status_query_failed"
        normalized_state = "query_unavailable"
    else:
        outcome_code = f"transaction_{result.transaction_status}"
        normalized_state = result.transaction_status
        if result.transaction_status in {"completed", "failed"} and (
            result.original_originator_conversation_id != intent.originator_conversation_id
            or result.original_conversation_id != intent.conversation_id
        ):
            outcome_code = "status_result_mismatch"
            normalized_state = "result_mismatch"
    invalid_failure_evidence = (
        result is not None
        and (governed_hold_release or retain_handoff_hold)
        and result.result_type == 0
        and result.result_code == 0
        and result.transaction_status == "failed"
        and (not result.failure_fields_valid or result.amount_minor not in {None, row.amount_minor})
    )
    if invalid_failure_evidence:
        outcome_code = "status_result_mismatch"
        normalized_state = "result_mismatch"
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.withdrawal.status_query_callback",
        resource_type="finance_request",
        resource_id=row.id,
        scope_id=row.source_organization_id,
        request_id=request_id(request),
        outcome="failure"
        if normalized_state in {"query_unavailable", "unknown", "result_mismatch"}
        else "success",
        details={"purpose": "mpesa_withdrawal_status_query", "state": normalized_state},
    )
    completed_status = (
        result is not None
        and event_kind == "status_result"
        and result.result_type == 0
        and result.result_code == 0
        and result.transaction_status == "completed"
        and normalized_state == "completed"
    )
    # An authoritative query can identify a possible completion even when
    # the result omits the original transaction's own fields. Retain only the
    # contradictory outcome and digests so a later failure cannot release funds.
    incomplete_completion = (
        result is not None
        and (completed_status or previously_correlated_query)
        and result.result_type == 0
        and result.result_code == 0
        and result.transaction_status == "completed"
        and result.original_originator_conversation_id in {None, intent.originator_conversation_id}
        and result.original_conversation_id in {None, intent.conversation_id}
        and (
            result.original_originator_conversation_id is None
            or result.original_conversation_id is None
            or result.amount_minor is None
            or result.receipt_id is None
        )
    )
    event = None
    if not completed_status or incomplete_completion:
        event = FinanceProviderEvent(
            payout_intent_id=intent.id,
            provider_key=intent.provider_key,
            event_digest=event_digest,
            body_digest=body_digest,
            event_kind=event_kind,
            outcome_code="status_completion_incomplete" if incomplete_completion else outcome_code,
            provider_receipt_id=(
                result.receipt_id
                if result and not (incomplete_completion or invalid_failure_evidence)
                else None
            ),
            audit_record_id=audit.id,
        )
        session.add(event)
    if is_status_timeout or result is None:
        query.state = "needs_reconciliation"
        query.provider_status = normalized_state
        query.completed_audit_id = audit.id
        query.completed_at = now
        query.revision += 1
        _notify(
            session,
            Workflow(session, request).protector,
            row=row,
            audit_id=audit.id,
            notice_kind="finance.withdrawal.reconciliation",
        )
        return response
    if result.result_type != 0:
        query.provider_status = "pending"
        query.revision += 1
        return response
    query.state = (
        "needs_reconciliation"
        if result.result_code != 0 or normalized_state == "result_mismatch"
        else "result_received"
    )
    query.provider_status = normalized_state
    query.completed_audit_id = audit.id
    query.completed_at = now
    query.revision += 1
    if result.result_code != 0 or normalized_state == "result_mismatch":
        _notify(
            session,
            Workflow(session, request).protector,
            row=row,
            audit_id=audit.id,
            notice_kind="finance.withdrawal.reconciliation",
        )
        return response
    if result.transaction_status == "completed":
        if (
            result.original_originator_conversation_id is None
            or result.original_conversation_id is None
            or result.amount_minor is None
            or result.receipt_id is None
        ):
            _failure_transition(
                session,
                Workflow(session, request).protector,
                intent=intent,
                row=row,
                now=now,
                outcome="status_result_mismatch",
                ambiguous=True,
            )
            return response
        callback_result = CallbackResult(
            result_type=0,
            result_code=0,
            originator_conversation_id=result.original_originator_conversation_id,
            conversation_id=result.original_conversation_id,
            transaction_id=result.receipt_id,
            amount_minor=result.amount_minor,
            receipt_id=result.receipt_id,
        )
        settle_verified_payout(
            session,
            Workflow(session, request).protector,
            intent=intent,
            row=row,
            result=callback_result,
            event_digest=event_digest,
            body_digest=body_digest,
            now=now,
            request_id=request_id(request),
            provider_event_kind="status_result",
        )
        return response
    if result.transaction_status == "failed":
        if intent.state == "settled":
            source = session.scalar(
                select(FinanceWallet)
                .where(FinanceWallet.id == row.source_wallet_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if source is None:
                return response
            if source.state == "active":
                source.state = "frozen"
                source.version += 1
            conflict_audit = append_audit(
                session,
                actor_type="system",
                action="finance.withdrawal.reconciliation_required",
                resource_type="finance_request",
                resource_id=row.id,
                scope_id=row.source_organization_id,
                request_id=request_id(request),
                outcome="failure",
                details={
                    "purpose": "mpesa_withdrawal_reconciliation",
                    "reason_code": "settlement_status_conflict",
                },
            )
            intent.state = "needs_reconciliation"
            intent.settled_at = None
            intent.revision += 1
            query.state = "needs_reconciliation"
            query.provider_status = "settlement_status_conflict"
            query.completed_audit_id = conflict_audit.id
            query.revision += 1
            _notify(
                session,
                Workflow(session, request).protector,
                row=row,
                audit_id=conflict_audit.id,
                notice_kind="finance.withdrawal.reconciliation",
            )
            return response
        if intent.state in {"failed", "cancelled"}:
            return response
        if governed_hold_release or retain_handoff_hold:
            if governed_hold_release and retained_status_query and event is not None:
                wallet = session.scalar(
                    select(FinanceWallet)
                    .where(FinanceWallet.id == row.source_wallet_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                session.flush()
                if wallet is not None:
                    terms = correction_evidence.terminal_failure_terms(
                        session, intent, row, wallet, query, event
                    )
                    if terms is not None:
                        correction_evidence.record_evidence(
                            session,
                            intent,
                            terms,
                            source_id=query.id,
                            request_id=request_id(request),
                        )
            return response
        _failure_transition(
            session,
            Workflow(session, request).protector,
            intent=intent,
            row=row,
            now=now,
            outcome="provider_terminal_failure",
            ambiguous=False,
        )
    else:
        _notify(
            session,
            Workflow(session, request).protector,
            row=row,
            audit_id=audit.id,
            notice_kind="finance.withdrawal.reconciliation",
        )
    return response
