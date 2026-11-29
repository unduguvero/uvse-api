"""Member-facing activation-fee status and wallet-funded installment API."""

from datetime import datetime
from typing import Annotated, Literal, NoReturn
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, JsonValue, SecretStr, StrictInt, field_validator
from sqlalchemy import func, select, tuple_
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.transport import (
    JourneyError,
    command,
    error_response,
    execute,
)
from uvse_api.domains.finance.activation.models import (
    ACTIVATION_FEE_MINOR,
    FinanceActivationFee,
    FinanceActivationFeeRecovery,
)
from uvse_api.domains.finance.activation.service import (
    activation_fee_for_membership,
    activation_fee_window,
    fund_activation_fee_installment,
    lock_activation_fee_membership,
    total_activation_fee_payments,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.organizations.contracts import MembershipSnapshot, OrganizationKind
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Finance activation"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


class ActivationFeePaymentReview(Contract):
    membership_id: UUID
    expected_version: Annotated[StrictInt, Field(ge=1)] | None


class ActivationFeePaymentRequest(Contract):
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]
    review: ActivationFeePaymentReview | None = None

    @field_validator("wallet_pin")
    @classmethod
    def pin_is_ascii_digits(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().isascii() or not value.get_secret_value().isdigit():
            raise ValueError("wallet_pin_invalid")
        return value


class ActivationFeeStatusResponse(Contract):
    branch_organization_id: UUID
    required: bool
    payment_available: bool
    effective_at: datetime | None
    fee_minor: str
    funded_minor: str
    remaining_minor: str
    satisfied: bool
    version: int | None


class ActivationFeePaymentResponse(ActivationFeeStatusResponse):
    payment_id: UUID


class ActivationFeeRecoveryView(Contract):
    recovery_id: UUID
    state: Literal["refunded", "under_review"]
    amount_minor: str
    journal_batch_id: UUID | None
    recorded_at: datetime


class ActivationFeeRecoveryPage(Contract):
    items: list[ActivationFeeRecoveryView]
    next_before: UUID | None


def list_member_activation_fee_recoveries(
    session: Session, *, member_id: UUID, limit: int, before: UUID | None
) -> ActivationFeeRecoveryPage:
    recovery = FinanceActivationFeeRecovery
    statement = select(recovery).where(recovery.member_user_id == member_id)
    if before is not None:
        cursor = session.scalar(statement.where(recovery.activation_fee_id == before))
        if cursor is None:
            raise JourneyError("finance_activation_fee_recovery_cursor_invalid", 422)
        statement = statement.where(
            tuple_(recovery.created_at, recovery.activation_fee_id)
            < tuple_(cursor.created_at, cursor.activation_fee_id)
        )
    rows = session.scalars(
        statement.order_by(recovery.created_at.desc(), recovery.activation_fee_id.desc()).limit(
            limit + 1
        )
    ).all()
    items = [
        ActivationFeeRecoveryView(
            recovery_id=row.activation_fee_id,
            state="refunded" if row.journal_batch_id is not None else "under_review",
            amount_minor=str(row.amount_minor),
            journal_batch_id=row.journal_batch_id,
            recorded_at=row.created_at,
        )
        for row in rows[:limit]
    ]
    return ActivationFeeRecoveryPage(
        items=items,
        next_before=items[-1].recovery_id if len(rows) > limit else None,
    )


def _branch_for_membership(workflow: RequestWorkflow, member_scope: MembershipSnapshot) -> UUID:
    scope = workflow.organizations.scope(member_scope.cbo_id, lock=True)
    if scope is None or scope.kind != OrganizationKind.CBO or len(scope.ancestry) < 2:
        raise JourneyError("finance_activation_fee_scope_unavailable", 404)
    branch_id = scope.ancestry[1]
    branch_scope = workflow.organizations.scope(branch_id, lock=True)
    if branch_scope is None or branch_scope.kind != OrganizationKind.BRANCH:
        raise JourneyError("finance_activation_fee_scope_unavailable", 404)
    return branch_id


def _load_status(
    session: Session,
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    *,
    now: datetime,
    lock: bool = False,
) -> tuple[UUID, ActivationFeeStatusResponse, FinanceActivationFee | None]:
    membership = _selected_member_scope(workflow, actor, now, lock=lock)
    branch_id = _branch_for_membership(workflow, membership)
    window = activation_fee_window(session, branch_organization_id=branch_id, now=now)
    fee = activation_fee_for_membership(
        session,
        membership=membership,
        branch_organization_id=branch_id,
        lock=lock,
    )
    funded_minor = fee.funded_minor if fee is not None else 0
    if fee is not None and total_activation_fee_payments(session, fee.id) != funded_minor:
        raise JourneyError("finance_activation_fee_reconciliation_required", 503)
    satisfied = fee is not None and fee.completed_at is not None
    payment_available = not satisfied and (window.payment_available or funded_minor > 0)
    return (
        branch_id,
        ActivationFeeStatusResponse(
            branch_organization_id=branch_id,
            required=window.required_now,
            payment_available=payment_available,
            effective_at=window.effective_at,
            fee_minor=str(ACTIVATION_FEE_MINOR),
            funded_minor=str(funded_minor),
            remaining_minor=str(ACTIVATION_FEE_MINOR - funded_minor),
            satisfied=satisfied,
            version=fee.version if fee is not None else None,
        ),
        fee,
    )


def _raise_payment_error(error: ValueError) -> NoReturn:
    code = str(error)
    status_by_code = {
        "finance_activation_fee_not_required": 409,
        "finance_activation_fee_payment_invalid": 422,
        "finance_activation_fee_overpayment": 422,
        "finance_activation_fee_already_satisfied": 409,
        "finance_activation_fee_unavailable": 503,
        "finance_activation_fee_policy_unavailable": 503,
        "finance_activation_fee_journal_missing": 503,
        "finance_insufficient_available_funds": 409,
        "finance_wallet_unavailable": 409,
    }
    raise JourneyError(
        code if code in status_by_code else "finance_activation_fee_unavailable",
        status_by_code.get(code, 503),
    ) from None


@router.get("/client/finance/activation-fee/recoveries", response_model=ActivationFeeRecoveryPage)
def read_own_activation_fee_recoveries(
    request: Request,
    response: Response,
    before: UUID | None = None,
    limit: int = Query(default=20, ge=1, le=50),
) -> ActivationFeeRecoveryPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> ActivationFeeRecoveryPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        return command(
            request,
            session,
            lambda: list_member_activation_fee_recoveries(
                session, member_id=actor.user_id, limit=limit, before=before
            ),
        )

    return execute(request, run)


@router.get("/client/finance/activation-fee", response_model=ActivationFeeStatusResponse)
def read_activation_fee_status(
    request: Request, response: Response
) -> ActivationFeeStatusResponse | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> ActivationFeeStatusResponse | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)

        def read() -> ActivationFeeStatusResponse:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            _, status, _ = _load_status(session, workflow, actor, now=now)
            return status

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/client/finance/activation-fee/payments",
    response_model=ActivationFeePaymentResponse,
    status_code=201,
)
def pay_activation_fee_installment(
    body: ActivationFeePaymentRequest,
    request: Request,
    response: Response,
    idempotency_key: IdempotencyKey,
) -> ActivationFeePaymentResponse | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> ActivationFeePaymentResponse | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_activation_fee_payment", str(actor.user_id), limit=10)

        def pay() -> ActivationFeePaymentResponse | JSONResponse:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership = _selected_member_scope(workflow, actor, now, lock=True)
            lock_activation_fee_membership(session, membership.id)
            branch_id, status, _ = _load_status(session, workflow, actor, now=now, lock=True)
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            if not workflow.pin.verify(
                actor,
                pin=body.wallet_pin.get_secret_value(),
                request_id=workflow.request_id,
            ):
                return error_response(request, JourneyError("wallet_pin_invalid", 422))
            wallet = session.scalar(
                select(FinanceWallet)
                .where(FinanceWallet.identity_id == actor.user_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if wallet is None:
                raise JourneyError("finance_wallet_unavailable", 409)
            try:
                amount_minor = int(body.amount_minor)
            except ValueError:
                raise JourneyError("finance_amount_invalid", 422) from None
            if not 1 <= amount_minor <= ACTIVATION_FEE_MINOR:
                raise JourneyError("finance_amount_invalid", 422)

            def mutate(_current: Session) -> StoredResult:
                if body.review is not None and (
                    body.review.membership_id != membership.id
                    or body.review.expected_version != status.version
                ):
                    raise JourneyError("finance_activation_fee_review_stale", 409)
                if status.satisfied:
                    raise JourneyError("finance_activation_fee_already_satisfied", 409)
                if not status.payment_available:
                    raise JourneyError("finance_activation_fee_not_required", 409)
                try:
                    fee, payment = fund_activation_fee_installment(
                        session,
                        membership=membership,
                        branch_organization_id=branch_id,
                        source_wallet=wallet,
                        amount_minor=amount_minor,
                        actor_id=actor.user_id,
                        request_id=workflow.request_id,
                        now=now,
                    )
                except ValueError as error:
                    _raise_payment_error(error)
                response_body = ActivationFeePaymentResponse(
                    branch_organization_id=branch_id,
                    required=status.required,
                    payment_available=(status.payment_available and fee.completed_at is None),
                    effective_at=status.effective_at,
                    fee_minor=str(ACTIVATION_FEE_MINOR),
                    funded_minor=str(fee.funded_minor),
                    remaining_minor=str(ACTIVATION_FEE_MINOR - fee.funded_minor),
                    satisfied=fee.completed_at is not None,
                    version=fee.version,
                    payment_id=payment.id,
                )
                return StoredResult(201, response_body.model_dump(mode="json"))

            payload: dict[str, JsonValue] = {
                "amount_minor": body.amount_minor,
                "branch_id": str(branch_id),
            }
            if body.review is not None:
                payload["review"] = body.review.model_dump(mode="json")
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.activation_fee.pay:{membership.id}",
                    key=idempotency_key,
                    payload=payload,
                    command=mutate,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return ActivationFeePaymentResponse.model_validate(stored.body)

        return command(request, session, pay)

    return execute(request, run)
