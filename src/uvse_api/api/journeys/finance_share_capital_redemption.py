"""Member quotes and independent sandbox share redemption review."""

from collections.abc import Callable
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, JsonValue, SecretStr, StrictBool, StrictInt
from sqlalchemy import func, select, text, tuple_
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_restrictions import (
    SelectedMemberEligibility,
    member_eligibility_for_membership,
    member_finance_branch_scope,
)
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.finance_share_capital_issuer_terms import Digest, _selected_custody
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.share_capital.models import SHARE_UNIT_PRICE_MINOR
from uvse_api.domains.finance.share_capital.policy_models import FinanceShareCapitalIssuerTerms
from uvse_api.domains.finance.share_capital.redemption import (
    RedemptionState,
    active_redemption_terms,
    redemption_decisions,
    redemption_quote_digest,
    redemption_state,
    select_redemption_lots,
)
from uvse_api.domains.finance.share_capital.redemption_funding_models import (
    FinanceCapitalRedemptionFunding,
    FinanceCapitalRedemptionFundingVote,
    FinanceCapitalRedemptionPosting,
)
from uvse_api.domains.finance.share_capital.redemption_models import (
    CAPITAL_REDEMPTION_RESOURCE,
    FinanceShareCapitalRedemptionDecision,
    FinanceShareCapitalRedemptionLot,
    FinanceShareCapitalRedemptionQuote,
    RedemptionDecision,
    RedemptionLane,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import ScopedRole
from uvse_api.domains.organizations.models import Organization
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Sandbox voluntary share redemption"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
_CLIENT = "/client/finance/share-capital/redemptions"
_ADMIN = "/admin/finance/share-capital/issuers/{branch_id}/redemptions"
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


class RedemptionQuoteRequest(Contract):
    custody_branch_id: UUID
    class_code: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{1,31}$")]
    units: Annotated[StrictInt, Field(gt=0, le=MAX_MINOR_UNITS // SHARE_UNIT_PRICE_MINOR)]


class RedemptionAcceptanceRequest(Contract):
    quote_sha256: Digest
    confirm_redemption: StrictBool
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]


class RedemptionReviewRequest(Contract):
    quote_sha256: Digest
    decision: Literal["approved", "rejected"]
    confirm_unencumbered: StrictBool


class RedemptionLotView(Contract):
    purchase_id: UUID
    units: int


class RedemptionQuoteView(Contract):
    quote_id: UUID
    issuer_id: UUID
    custody_branch_id: UUID
    issuer_terms_id: UUID
    class_code: str
    units: int
    price_minor: str
    gross_minor: str
    deductions_minor: Literal["0"] = "0"
    net_minor: str
    currency: Literal["KES"] = "KES"
    opened_at: datetime
    expires_at: datetime
    settled_at: datetime | None = None
    quote_sha256: Digest
    state: RedemptionState
    lots: list[RedemptionLotView]


class RedemptionHistory(Contract):
    items: list[RedemptionQuoteView]
    next_after: UUID | None


class MemberRedemptionQuoteView(RedemptionQuoteView):
    issuer_name: str


class MemberRedemptionHistory(Contract):
    items: list[MemberRedemptionQuoteView]
    next_after: UUID | None


def _clock(session: Session) -> datetime:
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return now


def _actor(workflow: CompletionWorkflow, audience: Audience) -> AuthenticatedActor:
    actor = workflow.actor(audience, business=True)
    settings = workflow.settings
    if settings.environment != "test" and not is_local_sandbox(settings):
        raise JourneyError("capital_redemption_sandbox_required", 503)
    workflow.budget("finance_share_capital_redemption", str(actor.user_id), limit=25)
    return actor


def _member(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, quote_branch_id: UUID
) -> SelectedMemberEligibility:
    session = workflow.session
    prospective = _selected_member_scope(workflow, actor, _clock(session))
    scope = workflow.organizations.scope(quote_branch_id)
    if scope is None or prospective.scope.foundation_id != scope.foundation_id:
        raise JourneyError("capital_redemption_unavailable", 404)
    member_branch_id = member_finance_branch_scope(workflow, prospective).organization_id
    branch_ids = {quote_branch_id, member_branch_id}
    locked = set(
        session.scalars(
            select(Organization.id)
            .where(Organization.id.in_(branch_ids))
            .order_by(Organization.id)
            .with_for_update(nowait=True)
        )
    )
    if locked != branch_ids:
        raise JourneyError("capital_redemption_unavailable", 404)
    membership = _selected_member_scope(workflow, actor, _clock(session), lock=True)
    if membership != prospective:
        raise JourneyError("capital_redemption_member_scope_changed", 409)
    selected = member_eligibility_for_membership(workflow, membership, now=None, lock=True)
    if selected.branch_organization_id != member_branch_id:
        raise JourneyError("capital_redemption_member_scope_changed", 409)
    if selected.status.restricted:
        raise JourneyError(
            "finance_member_restricted", 403, blockers=list(selected.status.pending_requirements)
        )
    return selected


def _require_current_holder(
    session: Session, quote: FinanceShareCapitalRedemptionQuote, now: datetime
) -> None:
    if (
        session.scalar(
            select(
                func.uvse_capital_redemption_holder_current(
                    quote.holder_id, quote.membership_id, quote.branch_id, now
                )
            )
        )
        is not True
    ):
        raise JourneyError("capital_redemption_holder_review_required", 409)


def _holder_eligibility(
    workflow: CompletionWorkflow, quote: FinanceShareCapitalRedemptionQuote
) -> SelectedMemberEligibility:
    session = workflow.session
    membership = workflow.organizations.membership(
        quote.membership_id, quote.holder_id, now=_clock(session), lock=True
    )
    scope = workflow.organizations.scope(quote.branch_id, lock=True)
    if membership is None or scope is None or membership.scope.foundation_id != scope.foundation_id:
        raise JourneyError("capital_redemption_holder_review_required", 409)
    member_branch_id = member_finance_branch_scope(workflow, membership).organization_id
    if member_branch_id != quote.branch_id:
        # Acquire the current policy Branch without waiting while custody is locked.
        locked = session.scalar(
            select(Organization.id)
            .where(Organization.id == member_branch_id)
            .with_for_update(nowait=True)
        )
        if locked is None:
            raise JourneyError("capital_redemption_holder_review_required", 409)
    eligibility = member_eligibility_for_membership(workflow, membership, now=None, lock=True)
    if eligibility.branch_organization_id != member_branch_id:
        raise JourneyError("capital_redemption_holder_review_required", 409)
    _require_current_holder(session, quote, eligibility.evaluated_at)
    return eligibility


def _original_wallet(session: Session, holder_id: UUID) -> FinanceWallet:
    row = session.scalar(
        select(FinanceWallet).where(
            FinanceWallet.identity_id == holder_id,
            FinanceWallet.organization_id.is_(None),
            FinanceWallet.purpose == "personal",
            FinanceWallet.currency == "KES",
            FinanceWallet.state == "active",
        )
    )
    if row is None:
        raise JourneyError("capital_redemption_original_wallet_unavailable", 409)
    return row


def _require_admin_scope(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    branch_id: UUID,
    role: ScopedRole,
) -> None:
    scope = workflow.organizations.scope(branch_id)
    assignment_id = workflow.session.scalar(
        select(IdentitySession.assignment_id).where(
            IdentitySession.id == actor.session_id,
            IdentitySession.user_id == actor.user_id,
        )
    )
    assignment = (
        workflow.organizations.assignment(
            assignment_id, actor.user_id, now=_clock(workflow.session)
        )
        if assignment_id is not None
        else None
    )
    if (
        scope is None
        or assignment is None
        or assignment.role != role
        or (
            assignment.scope.organization_id
            != (branch_id if role == ScopedRole.BRANCH_ADMIN else scope.foundation_id)
        )
    ):
        raise JourneyError("capital_redemption_unavailable", 404)


def _quote(
    session: Session,
    quote_id: UUID,
    *,
    holder_id: UUID | None = None,
    branch_id: UUID | None = None,
) -> FinanceShareCapitalRedemptionQuote:
    statement = select(FinanceShareCapitalRedemptionQuote).where(
        FinanceShareCapitalRedemptionQuote.id == quote_id
    )
    if holder_id is not None:
        statement = statement.where(FinanceShareCapitalRedemptionQuote.holder_id == holder_id)
    if branch_id is not None:
        statement = statement.where(FinanceShareCapitalRedemptionQuote.branch_id == branch_id)
    quote = session.scalar(statement)
    if quote is None:
        raise JourneyError("capital_redemption_unavailable", 404)
    return quote


def _require_bound_custody(quote: FinanceShareCapitalRedemptionQuote, foundation_id: UUID) -> None:
    if quote.custody_foundation_id != foundation_id:
        raise JourneyError("capital_redemption_unavailable", 404)


def _view(session: Session, quote: FinanceShareCapitalRedemptionQuote) -> RedemptionQuoteView:
    policy = session.get_one(FinanceShareCapitalIssuerTerms, quote.issuer_terms_id)
    lots = session.scalars(
        select(FinanceShareCapitalRedemptionLot)
        .where(FinanceShareCapitalRedemptionLot.quote_id == quote.id)
        .order_by(FinanceShareCapitalRedemptionLot.purchase_id)
    )
    now = _clock(session)
    state = redemption_state(quote, redemption_decisions(session, quote.id), now)
    payment = session.get(FinanceCapitalRedemptionPosting, quote.id)
    if payment is not None:
        state = "settled"
    elif (
        session.scalar(
            select(FinanceCapitalRedemptionFundingVote.quote_id)
            .where(
                FinanceCapitalRedemptionFundingVote.quote_id == quote.id,
                FinanceCapitalRedemptionFundingVote.decision == "rejected",
            )
            .limit(1)
        )
        is not None
    ):
        state = "rejected"
    else:
        funding = session.get(FinanceCapitalRedemptionFunding, quote.id)
        if funding is not None and funding.expires_at <= now:
            state = "expired"
    return RedemptionQuoteView(
        quote_id=quote.id,
        issuer_id=policy.issuer_id,
        custody_branch_id=quote.branch_id,
        issuer_terms_id=policy.id,
        class_code=policy.class_code,
        units=quote.units,
        price_minor=str(quote.price_minor),
        gross_minor=str(quote.gross_minor),
        net_minor=str(quote.net_minor),
        opened_at=quote.opened_at,
        expires_at=quote.expires_at,
        settled_at=payment.posted_at if payment else None,
        quote_sha256=quote.quote_sha256,
        state=state,
        lots=[RedemptionLotView(purchase_id=lot.purchase_id, units=lot.units) for lot in lots],
    )


def _member_view(
    session: Session, quote: FinanceShareCapitalRedemptionQuote
) -> MemberRedemptionQuoteView:
    view = _view(session, quote)
    issuer_name = session.scalar(select(Organization.name).where(Organization.id == view.issuer_id))
    if issuer_name is None:
        raise JourneyError("capital_redemption_unavailable", 404)
    return MemberRedemptionQuoteView(**view.model_dump(), issuer_name=issuer_name)


def _lock_governance(
    workflow: CompletionWorkflow, quote: FinanceShareCapitalRedemptionQuote, actor_id: UUID
) -> dict[RedemptionLane, FinanceShareCapitalRedemptionDecision]:
    session = workflow.session
    session.execute(select(func.uvse_capital_redemption_lock(quote.issuer_terms_id)))
    decisions = redemption_decisions(session, quote.id)
    workflow.person_links.lock_identities(
        (quote.holder_id, actor_id, *(row.actor_id for row in decisions.values()))
    )
    session.get_one(FinanceShareCapitalRedemptionQuote, quote.id, with_for_update=True)
    return decisions


def _known_conflicts(error: DBAPIError) -> None:
    orig = error.orig
    if getattr(orig, "sqlstate", None) in {"55P03", "40P01", "40001"}:
        raise JourneyError("capital_redemption_busy", 409, retry_after=1) from None
    constraint = getattr(getattr(orig, "diag", None), "constraint_name", None)
    if constraint == "succession_capital_asset_held":
        raise JourneyError("capital_redemption_asset_unavailable", 409) from None
    if constraint in {
        "capital_redemption_quote_proof",
        "capital_redemption_lot_proof",
        "capital_redemption_decision_proof",
        "pk_uvse_finance_capital_redemption_decision",
    }:
        raise JourneyError("capital_redemption_evidence_changed", 409) from None
    raise error


def _once(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    *,
    operation: str,
    key: str,
    payload: dict[str, JsonValue],
    save: Callable[[Session], StoredResult],
) -> UUID:
    try:
        result = execute_once(
            workflow.session,
            principal_id=actor.user_id,
            operation=operation,
            key=key,
            payload=payload,
            command=save,
        )
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    return UUID(str(result.body["quote_id"]))


def _record_decision(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    quote: FinanceShareCapitalRedemptionQuote,
    *,
    lane: RedemptionLane,
    disposition: RedemptionDecision,
    decided_at: datetime,
    assignment_id: UUID | None = None,
    pin_audit_id: UUID | None = None,
) -> None:
    session = workflow.session
    details: dict[str, str | int | bool | None] = {
        "state": disposition,
        "terms_sha256": f"sha256:{quote.quote_sha256}",
    }
    if assignment_id is not None:
        details["assignment_id"] = str(assignment_id)
    if disposition == "approved":
        details["purpose"] = "capital_redemption_unencumbered_review"
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action=(
            "finance.share_capital.redemption_accepted"
            if lane == "holder"
            else "finance.share_capital.redemption_rejected"
            if disposition == "rejected"
            else "finance.share_capital.redemption_approved"
        ),
        resource_type=CAPITAL_REDEMPTION_RESOURCE,
        resource_id=quote.id,
        scope_id=quote.branch_id,
        request_id=workflow.request_id,
        outcome="success",
        details=details,
    )
    session.add(
        FinanceShareCapitalRedemptionDecision(
            quote_id=quote.id,
            lane=lane,
            disposition=disposition,
            actor_id=actor.user_id,
            session_id=actor.session_id,
            assignment_id=assignment_id,
            quote_sha256=quote.quote_sha256,
            pin_audit_id=pin_audit_id,
            audit_id=audit.id,
            decided_at=decided_at,
        )
    )
    session.flush()


@router.post(_CLIENT, response_model=MemberRedemptionQuoteView, status_code=201)
def quote_capital_redemption(
    body: RedemptionQuoteRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> MemberRedemptionQuoteView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MemberRedemptionQuoteView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.CLIENT)

        def create() -> MemberRedemptionQuoteView:
            def save(current: Session) -> StoredResult:
                preflight = active_redemption_terms(
                    current,
                    branch_id=body.custody_branch_id,
                    class_code=body.class_code,
                    now=_clock(current),
                )
                if preflight is None:
                    raise JourneyError("capital_redemption_unavailable", 404)
                current.execute(select(func.uvse_capital_redemption_lock(preflight.id)))
                workflow.person_links.lock_identities((actor.user_id,))
                holder = _member(workflow, actor, body.custody_branch_id)
                now = holder.evaluated_at
                terms = active_redemption_terms(
                    current, branch_id=body.custody_branch_id, class_code=body.class_code, now=now
                )
                if (
                    terms is None
                    or terms.id != preflight.id
                    or current.scalar(
                        select(func.uvse_capital_redemption_policy_live(terms.id, now))
                    )
                    is not True
                ):
                    raise JourneyError("capital_redemption_policy_unavailable", 409)
                wallet = _original_wallet(current, actor.user_id)
                usable = select_redemption_lots(
                    current,
                    terms=terms,
                    holder_id=actor.user_id,
                    wallet_id=wallet.id,
                    units=body.units,
                    now=now,
                )
                expires: datetime = current.execute(
                    select(func.uvse_capital_redemption_expiry(now))
                ).scalar_one()
                gross = body.units * SHARE_UNIT_PRICE_MINOR
                quote = FinanceShareCapitalRedemptionQuote(
                    id=uuid4(),
                    issuer_terms_id=terms.id,
                    branch_id=body.custody_branch_id,
                    custody_foundation_id=holder.membership.scope.foundation_id,
                    holder_id=actor.user_id,
                    membership_id=holder.membership.id,
                    wallet_id=wallet.id,
                    units=body.units,
                    price_minor=SHARE_UNIT_PRICE_MINOR,
                    gross_minor=gross,
                    net_minor=gross,
                    opened_at=now,
                    expires_at=expires,
                )
                quote.quote_sha256 = redemption_quote_digest(current, quote, usable)
                audit = append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.share_capital.redemption_quoted",
                    resource_type=CAPITAL_REDEMPTION_RESOURCE,
                    resource_id=quote.id,
                    scope_id=quote.branch_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"terms_sha256": f"sha256:{quote.quote_sha256}", "units": quote.units},
                )
                quote.audit_id = audit.id
                current.add(quote)
                current.flush()
                current.add_all(
                    FinanceShareCapitalRedemptionLot(
                        quote_id=quote.id, purchase_id=lot.purchase_id, units=lot.units
                    )
                    for lot in usable
                )
                current.flush()
                current.execute(
                    text(
                        "SET CONSTRAINTS capital_redemption_quote_proof, capital_redemption_lot_proof, "
                        "estate_redemption_lot_fence IMMEDIATE"
                    )
                )
                return StoredResult(201, {"quote_id": str(quote.id)})

            try:
                result = _once(
                    workflow,
                    actor,
                    operation="finance.share_capital.redemption.quote",
                    key=key,
                    payload=body.model_dump(mode="json"),
                    save=save,
                )
            except DBAPIError as error:
                _known_conflicts(error)
                raise
            except ValueError as error:
                if str(error) in {
                    "capital_redemption_annual_limit",
                    "capital_redemption_insufficient_issued_units",
                    "capital_redemption_evidence_unavailable",
                }:
                    raise JourneyError(str(error), 409) from None
                raise
            return _member_view(session, _quote(session, result, holder_id=actor.user_id))

        return command(request, session, create)

    return execute(request, run)


@router.get(_CLIENT, response_model=MemberRedemptionHistory)
def list_own_capital_redemptions(
    request: Request,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=50)] = 25,
    after: UUID | None = None,
) -> MemberRedemptionHistory | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MemberRedemptionHistory | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.CLIENT)

        def read() -> MemberRedemptionHistory:
            query = select(FinanceShareCapitalRedemptionQuote).where(
                FinanceShareCapitalRedemptionQuote.holder_id == actor.user_id
            )
            cursor = None
            if after is not None:
                cursor = session.scalar(
                    select(FinanceShareCapitalRedemptionQuote).where(
                        FinanceShareCapitalRedemptionQuote.id == after,
                        FinanceShareCapitalRedemptionQuote.holder_id == actor.user_id,
                    )
                )
                if cursor is None:
                    raise JourneyError("capital_redemption_unavailable", 404)
                query = query.where(
                    tuple_(
                        FinanceShareCapitalRedemptionQuote.opened_at,
                        FinanceShareCapitalRedemptionQuote.id,
                    )
                    < tuple_(cursor.opened_at, cursor.id)
                )
            quotes = session.scalars(
                query.order_by(
                    FinanceShareCapitalRedemptionQuote.opened_at.desc(),
                    FinanceShareCapitalRedemptionQuote.id.desc(),
                ).limit(limit + 1)
            ).all()
            items = [_member_view(session, quote) for quote in quotes[:limit]]
            return MemberRedemptionHistory(
                items=items,
                next_after=items[-1].quote_id if len(quotes) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(_CLIENT + "/{quote_id}", response_model=MemberRedemptionQuoteView)
def read_own_capital_redemption(
    quote_id: UUID, request: Request, response: Response
) -> MemberRedemptionQuoteView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MemberRedemptionQuoteView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.CLIENT)
        return command(
            request,
            session,
            lambda: _member_view(session, _quote(session, quote_id, holder_id=actor.user_id)),
        )

    return execute(request, run)


@router.post(_CLIENT + "/{quote_id}/accept", response_model=MemberRedemptionQuoteView)
def accept_capital_redemption(
    quote_id: UUID,
    body: RedemptionAcceptanceRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> MemberRedemptionQuoteView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MemberRedemptionQuoteView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.CLIENT)

        def accept() -> MemberRedemptionQuoteView | JSONResponse:
            quote = _quote(session, quote_id, holder_id=actor.user_id)
            if not body.confirm_redemption or body.quote_sha256 != quote.quote_sha256:
                raise JourneyError("capital_redemption_exact_confirmation_required", 409)
            try:
                decisions = _lock_governance(workflow, quote, actor.user_id)
                if not workflow.mfa.require_recent(actor):
                    raise JourneyError("mfa_recent_proof_required", 403)
                if not workflow.pin.verify(
                    actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
                ):
                    return error_response(request, JourneyError("wallet_pin_invalid", 422))
                pin_audit_id = session.scalar(
                    select(AuditRecord.id).where(
                        AuditRecord.actor_id == actor.user_id,
                        AuditRecord.action == "wallet_pin.verified",
                        AuditRecord.request_id == workflow.request_id,
                        AuditRecord.outcome == "success",
                    )
                )
                if pin_audit_id is None:
                    raise JourneyError("capital_redemption_pin_evidence_missing", 503)

                def save(current: Session) -> StoredResult:
                    member = _member(workflow, actor, quote.branch_id)
                    if (
                        member.membership.id != quote.membership_id
                        or redemption_state(quote, decisions, member.evaluated_at) != "quoted"
                    ):
                        raise JourneyError("capital_redemption_acceptance_unavailable", 409)
                    _record_decision(
                        workflow,
                        actor,
                        quote,
                        lane="holder",
                        disposition="accepted",
                        decided_at=member.evaluated_at,
                        pin_audit_id=pin_audit_id,
                    )
                    return StoredResult(200, {"quote_id": str(quote.id)})

                result = _once(
                    workflow,
                    actor,
                    operation="finance.share_capital.redemption.accept",
                    key=key,
                    payload={
                        "quote_id": str(quote.id),
                        **body.model_dump(mode="json", exclude={"wallet_pin"}),
                    },
                    save=save,
                )
            except DBAPIError as error:
                _known_conflicts(error)
                raise
            return _member_view(session, _quote(session, result, holder_id=actor.user_id))

        return command(request, session, accept)

    return execute(request, run)


@router.get(_ADMIN, response_model=RedemptionHistory)
def list_admin_capital_redemptions(
    branch_id: UUID,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=50)] = 25,
    after: UUID | None = None,
) -> RedemptionHistory | JSONResponse:
    def run(session: Session) -> RedemptionHistory | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)

        def read() -> RedemptionHistory:
            foundation_id, _ = _selected_custody(
                workflow, actor, branch_id=branch_id, role=None, lock_for_change=False
            )
            statement = (
                select(FinanceShareCapitalRedemptionQuote)
                .where(
                    FinanceShareCapitalRedemptionQuote.branch_id == branch_id,
                    FinanceShareCapitalRedemptionQuote.custody_foundation_id == foundation_id,
                )
                .order_by(FinanceShareCapitalRedemptionQuote.id)
                .limit(limit + 1)
            )
            if after is not None:
                statement = statement.where(FinanceShareCapitalRedemptionQuote.id > after)
            quotes = session.scalars(statement).all()
            return RedemptionHistory(
                items=[_view(session, quote) for quote in quotes[:limit]],
                next_after=quotes[limit - 1].id if len(quotes) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(_ADMIN + "/{quote_id}/review/{side}", response_model=RedemptionQuoteView)
def review_capital_redemption(
    branch_id: UUID,
    quote_id: UUID,
    side: Literal["branch", "foundation"],
    body: RedemptionReviewRequest,
    key: IdempotencyKey,
    request: Request,
) -> RedemptionQuoteView | JSONResponse:
    def run(session: Session) -> RedemptionQuoteView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)

        def review() -> RedemptionQuoteView:
            expected_role = (
                ScopedRole.BRANCH_ADMIN if side == "branch" else ScopedRole.FOUNDATION_ADMIN
            )
            _require_admin_scope(workflow, actor, branch_id, expected_role)
            quote = _quote(session, quote_id, branch_id=branch_id)
            try:
                decisions = _lock_governance(workflow, quote, actor.user_id)
                foundation_id, authority = _selected_custody(
                    workflow, actor, branch_id=branch_id, role=expected_role, lock_for_change=True
                )
                _require_bound_custody(quote, foundation_id)
                branch_vote = decisions.get("branch")
                conflicts = (
                    (quote.holder_id, branch_vote.actor_id)
                    if side == "foundation" and branch_vote
                    else (quote.holder_id,)
                )
                for other in conflicts:
                    if (
                        session.scalar(
                            select(func.uvse_finance_group_same_person(actor.user_id, other))
                        )
                        is not False
                    ):
                        raise JourneyError("capital_redemption_independent_reviewer_required", 403)
                if body.quote_sha256 != quote.quote_sha256 or (
                    body.decision == "approved" and not body.confirm_unencumbered
                ):
                    raise JourneyError("capital_redemption_exact_confirmation_required", 409)

                def save(current: Session) -> StoredResult:
                    expected = "branch_review" if side == "branch" else "foundation_review"
                    decided_at = _clock(current)
                    if redemption_state(quote, decisions, decided_at) != expected:
                        raise JourneyError("capital_redemption_review_unavailable", 409)
                    if body.decision == "approved":
                        eligibility = _holder_eligibility(workflow, quote)
                        if eligibility.status.restricted:
                            raise JourneyError("capital_redemption_holder_review_required", 409)
                        # Use the same post-lock clock for policy and durable approval evidence.
                        decided_at = eligibility.evaluated_at
                    _record_decision(
                        workflow,
                        actor,
                        quote,
                        lane=side,
                        disposition=body.decision,
                        decided_at=decided_at,
                        assignment_id=authority.id,
                    )
                    return StoredResult(200, {"quote_id": str(quote.id)})

                result = _once(
                    workflow,
                    actor,
                    operation=f"finance.share_capital.redemption.review.{side}",
                    key=key,
                    payload={"quote_id": str(quote.id), **body.model_dump(mode="json")},
                    save=save,
                )
            except DBAPIError as error:
                _known_conflicts(error)
                raise
            return _view(session, _quote(session, result, branch_id=branch_id))

        return command(request, session, review)

    return execute(request, run)


class CapitalRedemptionIssuerView(Contract):
    issuer_id: UUID
    issuer_name: str


@router.get(_ADMIN + "/{quote_id}/issuer", response_model=CapitalRedemptionIssuerView)
def read_admin_capital_redemption_issuer(
    branch_id: UUID,
    quote_id: UUID,
    request: Request,
    response: Response,
) -> CapitalRedemptionIssuerView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> CapitalRedemptionIssuerView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)

        def read() -> CapitalRedemptionIssuerView:
            foundation_id, _ = _selected_custody(
                workflow, actor, branch_id=branch_id, role=None, lock_for_change=False
            )
            quote = _quote(session, quote_id, branch_id=branch_id)
            _require_bound_custody(quote, foundation_id)
            terms = session.get_one(FinanceShareCapitalIssuerTerms, quote.issuer_terms_id)
            issuer_name = session.scalar(
                select(Organization.name).where(
                    Organization.id == terms.issuer_id,
                    Organization.id.in_((branch_id, foundation_id)),
                )
            )
            if terms.custody_branch_id != branch_id or issuer_name is None:
                raise JourneyError("capital_redemption_unavailable", 404)
            return CapitalRedemptionIssuerView(issuer_id=terms.issuer_id, issuer_name=issuer_name)

        return command(request, session, read)

    return execute(request, run)
