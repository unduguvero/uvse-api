"""Member initiated M-Pesa STK deposits with callback-authoritative crediting."""

from datetime import datetime, timedelta
from secrets import token_urlsafe
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.sql.selectable import Exists

from uvse_api.api.journeys.application import Workflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, execute
from uvse_api.core.config import get_settings
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.requests.models import (
    FinanceDepositCallbackReceipt,
    FinanceDepositIntent,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.contracts import (
    Audience,
    WalletOwnerAdmissionBusy,
    WalletOwnerAdmissionError,
    lock_wallet_owner_status,
)
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.integrations.payments.providers import (
    ProviderOperationError,
    StkDepositAcceptance,
    StkDepositInstruction,
    StkDepositProvider,
    configured_daraja_stk_provider,
)

router = APIRouter(
    tags=["Finance deposits"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
DepositKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


class DepositCreate(Contract):
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,8}$")]
    payer_phone: Annotated[str, Field(pattern=r"^\+254[17][0-9]{8}$", max_length=13)]


class DepositView(Contract):
    deposit_id: UUID
    wallet_id: UUID
    amount_minor: str
    currency: Literal["KES"] = "KES"
    state: Literal[
        "ready", "dispatching", "processing", "needs_reconciliation", "settled", "failed"
    ]
    provider_receipt_id: str | None
    created_at: datetime
    settled_at: datetime | None


def _view(row: FinanceDepositIntent) -> DepositView:
    return DepositView(
        deposit_id=row.id,
        wallet_id=row.wallet_id,
        amount_minor=str(row.amount_minor),
        state=cast(
            Literal[
                "ready", "dispatching", "processing", "needs_reconciliation", "settled", "failed"
            ],
            row.state,
        ),
        provider_receipt_id=row.provider_receipt_id,
        created_at=row.created_at,
        settled_at=row.settled_at,
    )


def _protect(workflow: Workflow) -> ProofProtector:
    return workflow.protector


def _notify(
    session: Session,
    protector: ProofProtector,
    *,
    row: FinanceDepositIntent,
    audit_id: UUID,
    kind: str,
) -> None:
    event = NotificationEvent(
        event_id=audit_id,
        recipient_id=row.member_id,
        audience=Audience.CLIENT,
        notice_kind=kind,
        resource_type="finance_deposit",
        resource_id=row.id,
    )
    NotificationInboxService(session).enqueue(event, audit_record_id=audit_id)
    identity = session.get(Identity, row.member_id, populate_existing=True)
    if identity is None:
        raise ValueError("finance_notification_recipient_unavailable")
    SqlEmailQueue(session, protector).enqueue_event_email(
        recipient=identity.email,
        event=event,
        audit_record_id=audit_id,
    )


def _transition_after_dispatch(
    sessions: sessionmaker[Session],
    protector: ProofProtector,
    *,
    deposit_id: UUID,
    acceptance: StkDepositAcceptance | None,
    error: ProviderOperationError | None,
) -> None:
    with sessions() as session, session.begin():
        row = session.scalar(
            select(FinanceDepositIntent)
            .where(FinanceDepositIntent.id == deposit_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if row is None or row.dispatch_attempts != 1:
            return
        failure_code: str | None = None
        if acceptance is not None:
            if row.state not in {"dispatching", "needs_reconciliation"}:
                return
            if row.merchant_request_id is not None or row.checkout_request_id is not None:
                return
            row.state = "processing"
            row.merchant_request_id = acceptance.merchant_request_id
            row.checkout_request_id = acceptance.checkout_request_id
            row.failure_code = None
            action = "finance.deposit.prompt_sent"
            notice = "finance.deposit.requested"
            outcome: Literal["success", "failure"] = "success"
            failure_code = None
        else:
            if row.state != "dispatching":
                return
            has_early_callback = (
                session.scalar(
                    select(FinanceDepositCallbackReceipt.id)
                    .where(FinanceDepositCallbackReceipt.deposit_intent_id == row.id)
                    .limit(1)
                )
                is not None
            )
            if error is not None and error.code == "provider_rejected" and not has_early_callback:
                row.state = "failed"
                action = "finance.deposit.failed"
                notice = "finance.deposit.failed"
                outcome = "failure"
                failure_code = error.code
            else:
                row.state = "needs_reconciliation"
                action = "finance.deposit.reconciliation_required"
                notice = "finance.deposit.reconciliation"
                outcome = "success"
                failure_code = (
                    "callback_before_acceptance" if has_early_callback else "provider_ambiguous"
                )
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("finance_clock_unavailable")
        row.failure_code = failure_code
        row.revision += 1
        audit = append_audit(
            session,
            actor_type="system",
            action=action,
            resource_type="finance_deposit",
            resource_id=row.id,
            request_id=row.id,
            outcome=outcome,
            details={"purpose": "mpesa_stk_deposit", "state": row.state},
        )
        session.flush()
        _notify(session, protector, row=row, audit_id=audit.id, kind=notice)
        if acceptance is not None:
            from uvse_api.api.journeys.payment_callbacks import apply_early_stk_deposit_callbacks

            apply_early_stk_deposit_callbacks(session, protector, intent=row, now=now)


def _recorded_callback_exists() -> Exists:
    return (
        select(FinanceDepositCallbackReceipt.id)
        .where(FinanceDepositCallbackReceipt.deposit_intent_id == FinanceDepositIntent.id)
        .exists()
    )


def dispatch_stk_deposit(
    sessions: sessionmaker[Session],
    provider: StkDepositProvider,
    protector: ProofProtector,
    *,
    deposit_id: UUID,
) -> bool:
    """Claim once, call Daraja outside the transaction and persist acceptance safely."""
    with sessions() as session, session.begin():
        row = session.scalar(
            select(FinanceDepositIntent)
            .where(FinanceDepositIntent.id == deposit_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if row is None or row.state != "ready" or row.dispatch_attempts != 0:
            return False
        # The provider receives the callback capability only after a committed attempt.
        # Read any contradictory evidence after locking the intent, which callbacks also lock.
        if session.scalar(
            select(_recorded_callback_exists()).where(FinanceDepositIntent.id == row.id)
        ):
            return False
        # Closure may hold wallet or identity first and need to inspect the intent.
        # Defer on contention without recording an attempt or a terminal failure.
        try:
            with session.begin_nested():
                wallet = session.get(
                    FinanceWallet,
                    row.wallet_id,
                    with_for_update={"nowait": True},
                    populate_existing=True,
                )
        except DBAPIError as error:
            if getattr(error.orig, "sqlstate", None) == "55P03":
                return False
            raise
        if wallet is None or wallet.identity_id != row.member_id or wallet.purpose != "personal":
            return False
        failure_code: str | None
        if wallet.state == "closed":
            failure_code = "wallet_closed_before_dispatch"
        else:
            try:
                owner_status = lock_wallet_owner_status(session, identity_id=row.member_id)
            except WalletOwnerAdmissionBusy:
                return False
            if owner_status is None:
                return False
            failure_code = "member_closed_before_dispatch" if owner_status == "closed" else None

        if failure_code is not None:
            if any(
                identifier is not None
                for identifier in (
                    row.merchant_request_id,
                    row.checkout_request_id,
                    row.provider_receipt_id,
                    row.settled_audit_id,
                )
            ):
                return False
            row.state = "failed"
            row.failure_code = failure_code
            row.revision += 1
            append_audit(
                session,
                actor_type="system",
                action="finance.deposit.failed",
                resource_type="finance_deposit",
                resource_id=row.id,
                request_id=row.id,
                outcome="failure",
                details={"state": row.state, "reason_code": row.failure_code},
            )
            return False
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("finance_clock_unavailable")
        phone_context = f"finance.deposit.payer:{row.id}"
        token_context = f"finance.deposit.callback:{row.id}"
        phone = protector.open(row.payer_ciphertext, phone_context)
        token = protector.open(row.callback_token_ciphertext, token_context)
        if (
            protector.digest(phone, phone_context) != row.payer_digest
            or protector.digest(token, "finance.deposit.callback") != row.callback_token_digest
        ):
            raise RuntimeError("finance_deposit_snapshot_invalid")
        row.state = "dispatching"
        row.dispatch_attempts = 1
        row.dispatch_started_at = now
        row.revision += 1
        amount_minor = row.amount_minor
        row_id = str(row.id)

    try:
        acceptance = provider.initiate_deposit(
            StkDepositInstruction(
                deposit_id=row_id,
                amount_minor=amount_minor,
                phone_number=phone,
                callback_token=token,
            )
        )
    except ProviderOperationError as error:
        _transition_after_dispatch(
            sessions, protector, deposit_id=deposit_id, acceptance=None, error=error
        )
        return True
    except Exception:
        _transition_after_dispatch(
            sessions,
            protector,
            deposit_id=deposit_id,
            acceptance=None,
            error=ProviderOperationError("provider_ambiguous"),
        )
        return True
    _transition_after_dispatch(
        sessions, protector, deposit_id=deposit_id, acceptance=acceptance, error=None
    )
    return True


def dispatch_ready_stk_deposits(
    sessions: sessionmaker[Session],
    provider: StkDepositProvider,
    protector: ProofProtector,
    *,
    limit: int = 10,
) -> int:
    """Dispatch a bounded batch of persisted ready intents, each with its one allowed attempt."""
    if not 1 <= limit <= 50:
        raise ValueError("finance_deposit_dispatch_limit_invalid")
    with sessions() as session, session.begin():
        deposit_ids = session.scalars(
            select(FinanceDepositIntent.id)
            .where(
                FinanceDepositIntent.state == "ready",
                FinanceDepositIntent.dispatch_attempts == 0,
                ~_recorded_callback_exists(),
            )
            .order_by(FinanceDepositIntent.created_at, FinanceDepositIntent.id)
            .with_for_update(skip_locked=True)
            .limit(limit)
        ).all()
    return sum(
        dispatch_stk_deposit(sessions, provider, protector, deposit_id=deposit_id)
        for deposit_id in deposit_ids
    )


def recover_stale_stk_deposits(
    sessions: sessionmaker[Session],
    protector: ProofProtector,
    *,
    stale_after: timedelta = timedelta(minutes=5),
    limit: int = 50,
) -> int:
    """Hold stale dispatches for reconciliation without ever retrying the provider call."""
    if stale_after <= timedelta(0) or not 1 <= limit <= 50:
        raise ValueError("finance_deposit_recovery_arguments_invalid")
    with sessions() as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("finance_clock_unavailable")
        cutoff = now - stale_after
        stale_rows = session.scalars(
            select(FinanceDepositIntent)
            .where(
                FinanceDepositIntent.state == "dispatching",
                FinanceDepositIntent.dispatch_started_at < cutoff,
            )
            .order_by(FinanceDepositIntent.dispatch_started_at, FinanceDepositIntent.id)
            .with_for_update(skip_locked=True)
            .limit(limit)
            .execution_options(populate_existing=True)
        ).all()
        for row in stale_rows:
            row.state = "needs_reconciliation"
            row.failure_code = "provider_dispatch_stale"
            row.revision += 1
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.deposit.reconciliation_required",
                resource_type="finance_deposit",
                resource_id=row.id,
                request_id=row.id,
                outcome="success",
                details={
                    "purpose": "mpesa_stk_deposit",
                    "state": row.state,
                    "reason_code": row.failure_code,
                },
            )
            session.flush()
            _notify(
                session,
                protector,
                row=row,
                audit_id=audit.id,
                kind="finance.deposit.reconciliation",
            )
        return len(stale_rows)


@router.post("/client/finance/deposits", response_model=DepositView, status_code=202)
def create_client_deposit(
    body: DepositCreate, request: Request, response: Response, key: DepositKey
) -> DepositView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    settings = get_settings()
    try:
        provider = configured_daraja_stk_provider(settings)
    except ValueError:
        return JSONResponse(
            status_code=503,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            content={"error": {"code": "provider_unavailable"}},
        )
    maximum_amount_minor = settings.daraja_maximum_amount_minor
    if provider is None or maximum_amount_minor is None:
        return JSONResponse(
            status_code=503,
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            content={"error": {"code": "provider_unavailable"}},
        )

    def run(session: Session) -> DepositView | JSONResponse:
        workflow = Workflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        try:
            amount = int(body.amount_minor)
        except ValueError:
            raise JourneyError("finance_deposit_amount_invalid", 422) from None
        if amount < 100 or amount % 100 != 0 or amount > maximum_amount_minor:
            raise JourneyError("finance_deposit_amount_invalid", 422)
        wallet = session.scalar(
            select(FinanceWallet)
            .where(
                FinanceWallet.identity_id == actor.user_id,
                FinanceWallet.purpose == "personal",
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if wallet is None:
            try:
                created = ensure_personal_wallet(session, identity_id=actor.user_id)
            except WalletOwnerAdmissionError as error:
                retry_after = 1 if isinstance(error, WalletOwnerAdmissionBusy) else None
                raise JourneyError(
                    "finance_wallet_unavailable", 409, retry_after=retry_after
                ) from None
            wallet = session.get_one(
                FinanceWallet, created.id, with_for_update=True, populate_existing=True
            )
        balance = session.get(FinanceWalletBalance, wallet.id)
        if balance is None or wallet.identity_id != actor.user_id:
            raise JourneyError("finance_wallet_unavailable", 409)
        protector = _protect(workflow)
        phone = body.payer_phone
        payer_digest = protector.digest(phone, "finance.deposit.idempotency")

        def create() -> DepositView:
            if wallet.state == "closed":
                raise JourneyError("finance_wallet_unavailable", 409)
            # Business authentication may have finished before owner closure.
            # Apply the admission fence only when persisting a new command.
            try:
                owner_status = lock_wallet_owner_status(session, identity_id=actor.user_id)
            except WalletOwnerAdmissionBusy:
                raise JourneyError("finance_wallet_unavailable", 409, retry_after=1) from None
            if owner_status in {None, "closed"}:
                raise JourneyError("finance_wallet_unavailable", 409)
            deposit_id = uuid4()
            callback_token = token_urlsafe(32)
            phone_context = f"finance.deposit.payer:{deposit_id}"
            token_context = f"finance.deposit.callback:{deposit_id}"
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.deposit.requested",
                resource_type="finance_wallet",
                resource_id=wallet.id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "mpesa_stk_deposit"},
            )
            row = FinanceDepositIntent(
                id=deposit_id,
                provider_key=provider.provider_key,
                member_id=actor.user_id,
                wallet_id=wallet.id,
                amount_minor=amount,
                payer_ciphertext=protector.seal(phone, phone_context),
                payer_digest=protector.digest(phone, phone_context),
                callback_token_ciphertext=protector.seal(callback_token, token_context),
                callback_token_digest=protector.digest(callback_token, "finance.deposit.callback"),
                created_audit_id=audit.id,
            )
            session.add(row)
            session.flush()
            return _view(row)

        try:
            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="finance.deposit.create",
                key=key,
                payload={
                    "amount_minor": amount,
                    "wallet_id": str(wallet.id),
                    "payer_digest": payer_digest,
                },
                command=lambda _current: StoredResult(202, create().model_dump(mode="json")),
            )
        except IdempotencyConflict:
            raise JourneyError("idempotency_payload_conflict", 409) from None
        return DepositView.model_validate(stored.body)

    result = execute(request, run)
    if isinstance(result, JSONResponse):
        return result

    protector_settings = get_settings()
    if (
        protector_settings.proof_encryption_key is None
        or protector_settings.proof_integrity_key is None
    ):
        return result
    protector = ProofProtector(
        protector_settings.proof_encryption_key.get_secret_value(),
        protector_settings.proof_integrity_key.get_secret_value(),
    )
    dispatch_stk_deposit(
        sessionmaker(get_engine()), provider, protector, deposit_id=result.deposit_id
    )
    with Session(get_engine()) as session:
        current = session.get(FinanceDepositIntent, result.deposit_id)
        return _view(current) if current is not None else result


@router.get("/client/finance/deposits/{deposit_id}", response_model=DepositView)
def get_client_deposit(
    deposit_id: UUID, request: Request, response: Response
) -> DepositView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> DepositView:
        workflow = Workflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        row = session.scalar(
            select(FinanceDepositIntent).where(
                FinanceDepositIntent.id == deposit_id,
                FinanceDepositIntent.member_id == actor.user_id,
            )
        )
        if row is None:
            raise JourneyError("finance_deposit_unavailable", 404)
        return _view(row)

    return execute(request, run)
