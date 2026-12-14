"""Scoped Client statements and wallet-funded personal savings in the local sandbox."""

from datetime import datetime
from typing import Annotated, Literal, NoReturn
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr, StrictInt, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_restrictions import member_eligibility_for_membership
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.savings.personal import (
    PersonalSavingsReceipt,
    SavingsMovement,
    SavingsState,
    move_personal_savings,
    read_personal_savings_statement,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Personal savings"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
_PATH = "/client/finance/personal-savings"
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


class PersonalSavingsMovementRequest(Contract):
    amount_minor: Annotated[StrictInt, Field(gt=0, le=MAX_MINOR_UNITS)]
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]

    @field_validator("wallet_pin")
    @classmethod
    def validate_pin(cls, value: SecretStr) -> SecretStr:
        pin = value.get_secret_value()
        if not pin.isascii() or not pin.isdigit():
            raise ValueError("wallet_pin_invalid")
        return value


class PersonalSavingsReceiptView(Contract):
    journal_batch_id: UUID
    amount_minor: str
    posted_at: datetime
    movement: SavingsMovement


class PersonalSavingsMovementView(PersonalSavingsReceiptView):
    principal_minor: str
    currency: Literal["KES"]


class PersonalSavingsStatementView(Contract):
    state: SavingsState
    currency: Literal["KES"]
    principal_minor: str
    items: list[PersonalSavingsReceiptView]
    next_before: UUID | None


def _receipt_view(receipt: PersonalSavingsReceipt) -> PersonalSavingsReceiptView:
    return PersonalSavingsReceiptView(
        journal_batch_id=receipt.journal_batch_id,
        amount_minor=str(receipt.amount_minor),
        posted_at=receipt.posted_at,
        movement=receipt.movement,
    )


def _sandbox(workflow: RequestWorkflow) -> None:
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_personal_savings_sandbox_unavailable", 503)


def _raise_savings_error(error: ValueError) -> NoReturn:
    status_by_code = {
        "finance_personal_savings_receipt_unavailable": 404,
        "finance_personal_savings_amount_invalid": 422,
        "finance_savings_insufficient_available_principal": 409,
        "finance_personal_savings_reconciliation_required": 409,
        "finance_savings_account_unavailable": 409,
        "finance_wallet_unavailable": 409,
        "finance_insufficient_available_funds": 409,
        "finance_debit_limit_policy_unavailable": 503,
        "finance_debit_transaction_limit_exceeded": 409,
        "finance_debit_daily_limit_exceeded": 409,
        "finance_debit_monthly_limit_exceeded": 409,
    }
    code = str(error)
    if code not in status_by_code:
        raise JourneyError("finance_personal_savings_sandbox_unavailable", 503) from None
    raise JourneyError(code, status_by_code[code]) from None


@router.get(_PATH, response_model=PersonalSavingsStatementView)
def read_member_personal_savings(
    request: Request,
    before: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> PersonalSavingsStatementView | JSONResponse:
    def run(session: Session) -> PersonalSavingsStatementView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _sandbox(workflow)
        workflow.budget("finance_personal_savings_statement", str(actor.user_id), limit=30)

        def read() -> PersonalSavingsStatementView:
            try:
                position, entries = read_personal_savings_statement(
                    session,
                    owner_identity_id=actor.user_id,
                    before=before,
                    limit=limit + 1,
                )
            except ValueError as error:
                _raise_savings_error(error)
            page = entries[:limit]
            return PersonalSavingsStatementView(
                state=position.state,
                currency="KES",
                principal_minor=str(position.principal_minor),
                items=[_receipt_view(entry) for entry in page],
                next_before=page[-1].journal_batch_id if len(entries) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(f"{_PATH}/funding", response_model=PersonalSavingsMovementView, status_code=201)
def fund_member_personal_savings(
    request: Request,
    body: PersonalSavingsMovementRequest,
    key: IdempotencyKey,
) -> PersonalSavingsMovementView | JSONResponse:
    return _move_member_savings(request, body, key, movement="funding")


@router.post(f"{_PATH}/withdrawals", response_model=PersonalSavingsMovementView, status_code=201)
def withdraw_member_personal_savings(
    request: Request,
    body: PersonalSavingsMovementRequest,
    key: IdempotencyKey,
) -> PersonalSavingsMovementView | JSONResponse:
    return _move_member_savings(request, body, key, movement="withdrawal")


def _move_member_savings(
    request: Request,
    body: PersonalSavingsMovementRequest,
    key: IdempotencyKey,
    *,
    movement: SavingsMovement,
) -> PersonalSavingsMovementView | JSONResponse:
    def run(session: Session) -> PersonalSavingsMovementView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _sandbox(workflow)
        workflow.budget(f"finance_personal_savings_{movement}", str(actor.user_id), limit=10)

        def charge() -> PersonalSavingsMovementView | JSONResponse:
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            if not workflow.pin.verify(
                actor,
                pin=body.wallet_pin.get_secret_value(),
                request_id=workflow.request_id,
            ):
                return error_response(request, JourneyError("wallet_pin_invalid", 422))
            now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
            membership = _selected_member_scope(workflow, actor, now, lock=True)

            def persist(current: Session) -> StoredResult:
                eligibility = member_eligibility_for_membership(
                    workflow,
                    membership,
                    now=now,
                    lock=True,
                )
                if eligibility.status.restricted:
                    raise JourneyError(
                        "finance_member_restricted",
                        403,
                        blockers=list(eligibility.status.pending_requirements),
                    )
                position, receipt = move_personal_savings(
                    current,
                    membership=membership,
                    amount_minor=body.amount_minor,
                    movement=movement,
                    environment=workflow.settings.environment,
                    request_id=workflow.request_id,
                )
                result = PersonalSavingsMovementView(
                    **_receipt_view(receipt).model_dump(),
                    principal_minor=str(position.principal_minor),
                    currency="KES",
                )
                return StoredResult(201, result.model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.savings.personal.fund"
                    if movement == "funding"
                    else "finance.savings.personal.withdraw",
                    key=key,
                    payload={
                        "amount_minor": body.amount_minor,
                        "membership_id": str(membership.id),
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_savings_error(error)
            return PersonalSavingsMovementView.model_validate(stored.body)

        return command(request, session, charge)

    return execute(request, run)
