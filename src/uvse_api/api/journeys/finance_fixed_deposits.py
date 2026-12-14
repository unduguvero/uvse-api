"""Local-only owner-scoped fixed-deposit terms, funding, receipts and history."""

from datetime import datetime
from typing import Annotated, Literal, NoReturn
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr, StrictInt, StringConstraints, field_validator
from sqlalchemy import func, select, tuple_
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_restrictions import member_eligibility_for_membership
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.savings.fixed_deposit_models import FinanceFixedDeposit
from uvse_api.domains.finance.savings.fixed_deposit_policy import (
    FixedDepositQuote,
    quote_sandbox_fixed_deposit,
)
from uvse_api.domains.finance.savings.fixed_deposits import fund_fixed_deposit
from uvse_api.domains.iam.contracts import Audience
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Fixed deposits"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
_PATH = "/client/finance/fixed-deposits"
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


class FixedDepositQuoteRequest(Contract):
    principal_minor: Annotated[StrictInt, Field(gt=0, le=MAX_MINOR_UNITS)]


class FixedDepositFundingRequest(FixedDepositQuoteRequest):
    terms_digest: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]

    @field_validator("wallet_pin")
    @classmethod
    def validate_pin(cls, value: SecretStr) -> SecretStr:
        pin = value.get_secret_value()
        if not pin.isascii() or not pin.isdigit():
            raise ValueError("wallet_pin_invalid")
        return value


class FixedDepositTermsView(Contract):
    policy_version: int
    currency: Literal["KES"]
    principal_minor: str
    term_days: int
    annual_rate_basis_points: int
    interest_minor: str
    maturity_amount_minor: str
    early_withdrawal_allowed: Literal[False]
    maturity_destination: Literal["source_wallet"]
    terms_digest: str


class FixedDepositView(FixedDepositTermsView):
    deposit_id: UUID
    state: Literal["funded", "matured"]
    funded_at: datetime
    matures_at: datetime
    matured_at: datetime | None
    funding_journal_id: UUID
    maturity_journal_id: UUID | None


class FixedDepositPage(Contract):
    items: list[FixedDepositView]
    next_before: UUID | None


def _terms(quote: FixedDepositQuote) -> FixedDepositTermsView:
    return FixedDepositTermsView(
        policy_version=quote.policy_version,
        currency="KES",
        principal_minor=str(quote.principal_minor),
        term_days=quote.term_days,
        annual_rate_basis_points=quote.annual_rate_basis_points,
        interest_minor=str(quote.interest_minor),
        maturity_amount_minor=str(quote.maturity_amount_minor),
        early_withdrawal_allowed=False,
        maturity_destination="source_wallet",
        terms_digest=quote.terms_digest,
    )


def _view(deposit: FinanceFixedDeposit) -> FixedDepositView:
    return FixedDepositView(
        deposit_id=deposit.id,
        policy_version=deposit.policy_version,
        currency="KES",
        principal_minor=str(deposit.principal_minor),
        term_days=deposit.term_days,
        annual_rate_basis_points=deposit.annual_rate_basis_points,
        interest_minor=str(deposit.interest_minor),
        maturity_amount_minor=str(deposit.principal_minor + deposit.interest_minor),
        early_withdrawal_allowed=False,
        maturity_destination="source_wallet",
        terms_digest=deposit.terms_digest,
        state="matured" if deposit.matured_at is not None else "funded",
        funded_at=deposit.funded_at,
        matures_at=deposit.matures_at,
        matured_at=deposit.matured_at,
        funding_journal_id=deposit.funding_journal_id,
        maturity_journal_id=deposit.maturity_journal_id,
    )


def _sandbox(workflow: RequestWorkflow) -> None:
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_fixed_deposit_sandbox_unavailable", 503)


def _raise_fixed_deposit_error(error: ValueError) -> NoReturn:
    status_by_code = {
        "finance_fixed_deposit_principal_invalid": 422,
        "finance_fixed_deposit_terms_changed": 409,
        "finance_wallet_unavailable": 409,
        "finance_insufficient_available_funds": 409,
        "finance_debit_limit_policy_unavailable": 503,
        "finance_debit_transaction_limit_exceeded": 409,
        "finance_debit_daily_limit_exceeded": 409,
        "finance_debit_monthly_limit_exceeded": 409,
    }
    code = str(error)
    if code not in status_by_code:
        raise JourneyError("finance_fixed_deposit_sandbox_unavailable", 503) from None
    raise JourneyError(code, status_by_code[code]) from None


@router.post(f"{_PATH}/quotes", response_model=FixedDepositTermsView)
def quote_member_fixed_deposit(
    request: Request, body: FixedDepositQuoteRequest
) -> FixedDepositTermsView | JSONResponse:
    def run(session: Session) -> FixedDepositTermsView:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _sandbox(workflow)
        workflow.budget("finance_fixed_deposit_quote", str(actor.user_id), limit=20)
        try:
            return _terms(quote_sandbox_fixed_deposit(body.principal_minor))
        except ValueError as error:
            _raise_fixed_deposit_error(error)

    return execute(request, run)


@router.get(_PATH, response_model=FixedDepositPage)
def read_member_fixed_deposits(
    request: Request,
    before: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> FixedDepositPage | JSONResponse:
    def run(session: Session) -> FixedDepositPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _sandbox(workflow)
        workflow.budget("finance_fixed_deposit_history", str(actor.user_id), limit=30)

        def read() -> FixedDepositPage:
            row = FinanceFixedDeposit
            statement = select(row).where(row.owner_identity_id == actor.user_id)
            if before is not None:
                cursor = session.scalar(statement.where(row.id == before))
                if cursor is None:
                    raise JourneyError("finance_fixed_deposit_unavailable", 404)
                statement = statement.where(
                    tuple_(row.funded_at, row.id) < (cursor.funded_at, cursor.id)
                )
            rows = list(
                session.scalars(
                    statement.order_by(row.funded_at.desc(), row.id.desc()).limit(limit + 1)
                )
            )
            return FixedDepositPage(
                items=[_view(deposit) for deposit in rows[:limit]],
                next_before=rows[limit - 1].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(f"{_PATH}/funding", response_model=FixedDepositView, status_code=201)
def fund_member_fixed_deposit(
    request: Request, body: FixedDepositFundingRequest, key: IdempotencyKey
) -> FixedDepositView | JSONResponse:
    def run(session: Session) -> FixedDepositView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _sandbox(workflow)
        workflow.budget("finance_fixed_deposit_funding", str(actor.user_id), limit=10)

        def charge() -> FixedDepositView | JSONResponse:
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
                    workflow, membership, now=now, lock=True
                )
                if eligibility.status.restricted:
                    raise JourneyError(
                        "finance_member_restricted",
                        403,
                        blockers=list(eligibility.status.pending_requirements),
                    )
                deposit = fund_fixed_deposit(
                    current,
                    membership=membership,
                    principal_minor=body.principal_minor,
                    reviewed_terms_digest=body.terms_digest,
                    environment=workflow.settings.environment,
                    request_id=workflow.request_id,
                )
                return StoredResult(201, _view(deposit).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.savings.fixed_deposit.fund",
                    key=key,
                    payload={
                        "principal_minor": body.principal_minor,
                        "terms_digest": body.terms_digest,
                        "membership_id": str(membership.id),
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_fixed_deposit_error(error)
            return FixedDepositView.model_validate(stored.body)

        return command(request, session, charge)

    return execute(request, run)
