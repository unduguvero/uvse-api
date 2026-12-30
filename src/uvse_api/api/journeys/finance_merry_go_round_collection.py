"""Client disclosure, authorization and revocation for sandbox MGR collection."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_group_penalty_payments import GroupPenaltyPaymentRequest
from uvse_api.api.journeys.finance_mgr_installment_admission import (
    require_mgr_installment_admission,
)
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.finance.contribution_programs.models import ContributionPaymentAllocation
from uvse_api.domains.finance.merry_go_round.collection import (
    CONSENT_VERSION,
    CollectionSkipped,
    CollectionUnavailable,
    MandateQuote,
    authorize_mandate,
    database_clock,
    mandate_for_owner,
    mandate_quote,
    revoke_mandate,
    window_opens,
)
from uvse_api.domains.finance.merry_go_round.collection_models import MerryGoRoundWalletMandate
from uvse_api.domains.finance.policies.debit_limits import lock_wallet_debit_admission
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.contracts import MembershipSnapshot

router = APIRouter(
    prefix="/client/grow/merry-go-round/cycles/{cycle_id}/wallet-collection",
    tags=["Merry-go-round wallet collection"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
Amount = Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]


class WalletMandateQuoteRequest(Contract):
    maximum_minor: Amount


class WalletMandateRequest(GroupPenaltyPaymentRequest, WalletMandateQuoteRequest):
    consent_digest: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class WalletMandateQuote(Contract):
    cycle_id: UUID
    participation_id: UUID
    obligation_id: UUID
    group_id: UUID
    source_wallet_id: UUID
    currency: Literal["KES"] = "KES"
    source: Literal["personal_wallet"] = "personal_wallet"
    frequency: Literal["one_installment"] = "one_installment"
    consent_version: Literal[1] = CONSENT_VERSION
    consent_digest: str
    assigned_minor: str
    maximum_minor: str
    starts_at: datetime
    opens_at: datetime
    due_at: datetime


class WalletMandateView(WalletMandateQuote):
    state: str
    reason_code: str | None
    collected_minor: str | None
    authorized_at: datetime
    resolved_at: datetime | None


def _actor(workflow: RequestWorkflow) -> AuthenticatedActor:
    actor = workflow.actor(Audience.CLIENT, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("mgr_wallet_collection_sandbox_unavailable", 503)
    workflow.budget("finance_mgr_wallet_collection", str(actor.user_id), limit=20)
    return actor


def _scope(
    workflow: RequestWorkflow, actor: AuthenticatedActor, *, require_proof: bool = False
) -> MembershipSnapshot:
    if require_proof and not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    if workflow.actor(Audience.CLIENT, business=True) != actor:
        raise JourneyError("authentication_required", 401)
    selected = _selected_member_scope(workflow, actor, database_clock(workflow.session), lock=True)
    hierarchy = workflow.organizations.scope(selected.scope.organization_id, lock=True)
    if workflow.actor(Audience.CLIENT, business=True) != actor:
        raise JourneyError("authentication_required", 401)
    if require_proof and not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    # A held membership row can also expire while a hierarchy lock is acquired.
    current = workflow.organizations.membership(
        selected.id, actor.user_id, now=database_clock(workflow.session)
    )
    if (
        current is None
        or current.group_id is None
        or current != selected
        or current.scope != hierarchy
    ):
        raise JourneyError("mgr_wallet_mandate_unavailable", 404)
    return current


def _security_version(workflow: RequestWorkflow, actor: AuthenticatedActor) -> int:
    identity = workflow.session.get(Identity, actor.user_id, populate_existing=True)
    if identity is None or identity.status != "active":
        raise JourneyError("authentication_required", 401)
    return identity.security_version


def _quote(quote: MandateQuote) -> WalletMandateQuote:
    return WalletMandateQuote(
        cycle_id=quote.cycle_id,
        participation_id=quote.participation_id,
        obligation_id=quote.obligation_id,
        group_id=quote.group_id,
        source_wallet_id=quote.wallet_id,
        consent_digest=quote.digest,
        assigned_minor=str(quote.assigned_minor),
        maximum_minor=str(quote.maximum_minor),
        starts_at=quote.starts_at,
        opens_at=window_opens(quote.starts_at, quote.due_at),
        due_at=quote.due_at,
    )


def _view(workflow: RequestWorkflow, row: MerryGoRoundWalletMandate) -> WalletMandateView:
    allocation = (
        workflow.session.get(ContributionPaymentAllocation, row.allocation_id)
        if row.allocation_id is not None
        else None
    )
    return WalletMandateView(
        cycle_id=row.cycle_id,
        participation_id=row.participation_id,
        obligation_id=row.id,
        group_id=row.group_id,
        source_wallet_id=row.wallet_id,
        consent_digest=row.consent_digest,
        assigned_minor=str(row.assigned_minor),
        maximum_minor=str(row.maximum_minor),
        starts_at=row.starts_at,
        opens_at=window_opens(row.starts_at, row.due_at),
        due_at=row.due_at,
        state=row.state,
        reason_code=row.reason_code,
        collected_minor=str(allocation.amount_minor) if allocation is not None else None,
        authorized_at=row.authorized_at,
        resolved_at=row.resolved_at,
    )


def _translate(error: CollectionUnavailable) -> JourneyError:
    code = str(error)
    return JourneyError(code, 404 if code == "mgr_wallet_mandate_unavailable" else 409)


def _check_admission(
    workflow: RequestWorkflow, quote: MandateQuote, membership: MembershipSnapshot
) -> None:
    try:
        require_mgr_installment_admission(
            workflow.session,
            enrollment_id=quote.obligation_id,
            cycle_id=quote.cycle_id,
            membership=membership,
        )
    except CollectionSkipped as error:
        raise JourneyError(f"finance_{error}", 403) from error


@router.post("/quote", response_model=WalletMandateQuote)
def quote_wallet_mandate(
    cycle_id: UUID,
    body: WalletMandateQuoteRequest,
    request: Request,
    response: Response,
) -> WalletMandateQuote | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def operation(workflow: RequestWorkflow) -> WalletMandateQuote:
        actor = _actor(workflow)
        try:
            quote = mandate_quote(
                workflow.session,
                cycle_id=cycle_id,
                membership=_scope(workflow, actor),
                maximum_minor=int(body.maximum_minor),
                security_version=_security_version(workflow, actor),
            )
        except CollectionUnavailable as error:
            raise _translate(error) from error
        _check_admission(workflow, quote, _scope(workflow, actor))
        _scope(workflow, actor)
        return _quote(quote)

    return execute(
        request,
        lambda session: command(
            request, session, lambda: operation(RequestWorkflow(session, request))
        ),
    )


@router.get("", response_model=WalletMandateView)
def read_wallet_mandate(
    cycle_id: UUID, request: Request, response: Response
) -> WalletMandateView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def operation(workflow: RequestWorkflow) -> WalletMandateView:
        actor = _actor(workflow)
        membership = _scope(workflow, actor)
        row = mandate_for_owner(workflow.session, cycle_id=cycle_id, membership=membership)
        if row is None or _scope(workflow, actor) != membership:
            raise JourneyError("mgr_wallet_mandate_unavailable", 404)
        return _view(workflow, row)

    return execute(
        request,
        lambda session: command(
            request, session, lambda: operation(RequestWorkflow(session, request))
        ),
    )


@router.put("", response_model=WalletMandateView)
def accept_wallet_mandate(
    cycle_id: UUID, body: WalletMandateRequest, request: Request
) -> WalletMandateView | JSONResponse:
    def operation(workflow: RequestWorkflow) -> WalletMandateView | JSONResponse:
        actor = _actor(workflow)
        # MFA obtains the strongest identity lock before reading the selected Business scope.
        if not workflow.mfa.require_recent(actor):
            raise JourneyError("mfa_recent_proof_required", 403)
        if not workflow.pin.verify(
            actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
        ):
            return error_response(request, JourneyError("wallet_pin_invalid", 422))

        def reauthorize() -> MembershipSnapshot:
            return _scope(workflow, actor, require_proof=True)

        try:
            membership = reauthorize()
            existing = mandate_for_owner(
                workflow.session, cycle_id=cycle_id, membership=membership, lock=True
            )
            if existing is not None:
                if reauthorize() != membership:
                    raise CollectionUnavailable("mgr_wallet_mandate_unavailable")
                if existing.consent_digest != body.consent_digest or existing.maximum_minor != int(
                    body.maximum_minor
                ):
                    raise CollectionUnavailable("mgr_wallet_mandate_already_recorded")
                return _view(workflow, existing)
            selected = mandate_quote(
                workflow.session,
                cycle_id=cycle_id,
                membership=membership,
                maximum_minor=int(body.maximum_minor),
                security_version=_security_version(workflow, actor),
            )
            lock_wallet_debit_admission(workflow.session, selected.wallet_id)
            quote = mandate_quote(
                workflow.session,
                cycle_id=cycle_id,
                membership=reauthorize(),
                maximum_minor=int(body.maximum_minor),
                security_version=_security_version(workflow, actor),
                lock=True,
            )
            if quote != selected:
                raise CollectionUnavailable("mgr_wallet_mandate_quote_changed")

            def admit() -> MembershipSnapshot:
                current = reauthorize()
                _check_admission(workflow, quote, current)
                return reauthorize()

            return _view(
                workflow,
                authorize_mandate(
                    workflow.session,
                    quote=quote,
                    consent_digest=body.consent_digest,
                    reauthorize=admit,
                    request_id=workflow.request_id,
                ),
            )
        except CollectionUnavailable as error:
            raise _translate(error) from error

    return execute(
        request,
        lambda session: command(
            request, session, lambda: operation(RequestWorkflow(session, request))
        ),
    )


@router.delete("", response_model=WalletMandateView)
def revoke_wallet_collection(cycle_id: UUID, request: Request) -> WalletMandateView | JSONResponse:
    def operation(workflow: RequestWorkflow) -> WalletMandateView:
        actor = _actor(workflow)
        try:
            return _view(
                workflow,
                revoke_mandate(
                    workflow.session,
                    cycle_id=cycle_id,
                    reauthorize=lambda: _scope(workflow, actor),
                    request_id=workflow.request_id,
                ),
            )
        except CollectionUnavailable as error:
            raise _translate(error) from error

    return execute(
        request,
        lambda session: command(
            request, session, lambda: operation(RequestWorkflow(session, request))
        ),
    )
