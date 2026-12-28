"""Private sandbox authorization for the recurring savings terms of a Grow program."""

from datetime import datetime
from hmac import compare_digest
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr, StrictBool, StringConstraints
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_grow_program_catalogue import (
    _catalogue_now,
    _lock_member_program,
)
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_restrictions import member_eligibility_for_membership
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.programs.contracts import (
    evaluate_grow_program_membership_eligibility,
    grow_program_recurring_from_storage,
    grow_program_terms_digest,
)
from uvse_api.domains.finance.programs.contribution_mandate_models import (
    FinanceGrowContributionMandate,
)
from uvse_api.domains.finance.programs.contribution_schedule_models import (
    FinanceGrowContributionObligation,
)
from uvse_api.domains.finance.programs.models import (
    FinanceGrowProgramEnrollment,
    FinanceGrowProgramTermsAcceptance,
    FinanceGrowProgramVersion,
)
from uvse_api.domains.finance.programs.savings_funding import (
    GrowFundingOutcome,
    grow_savings_account,
)
from uvse_api.domains.finance.programs.savings_funding_models import FinanceGrowSavingsFunding
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.contracts import MembershipSnapshot
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

_PATH = "/client/grow/program-catalogue/{program_id}/contribution-mandates"
_RESOURCE = "finance_grow_contribution_mandate"
router = APIRouter(
    tags=["Grow contribution mandates"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
type IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=100)]


class GrowContributionMandateRequest(Contract):
    authorize_recurring_debit: StrictBool
    version_id: UUID
    wallet_id: UUID
    terms_sha256: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]


class GrowContributionMandateView(Contract):
    mandate_id: UUID
    program_id: UUID
    version_id: UUID
    wallet_id: UUID
    terms_sha256: str
    state: Literal["authorized", "revoked"]
    authorized_at: datetime
    revoked_at: datetime | None


class GrowContributionFundingView(Contract):
    outcome: GrowFundingOutcome
    decided_at: datetime
    journal_batch_id: UUID | None


class GrowContributionObligationView(Contract):
    obligation_id: UUID
    installment: int
    amount_minor: str
    due_at: datetime
    recorded_at: datetime
    funding: GrowContributionFundingView | None = Field(
        default=None, exclude_if=lambda value: value is None
    )


class GrowContributionObligationPage(Contract):
    items: list[GrowContributionObligationView]
    next_after: int | None


def _view(row: FinanceGrowContributionMandate) -> GrowContributionMandateView:
    return GrowContributionMandateView(
        mandate_id=row.id,
        program_id=row.program_id,
        version_id=row.version_id,
        wallet_id=row.wallet_id,
        terms_sha256=row.terms_sha256,
        state="revoked" if row.revoked_at is not None else "authorized",
        authorized_at=row.authorized_at,
        revoked_at=row.revoked_at,
    )


def _owner(workflow: RequestWorkflow) -> AuthenticatedActor:
    actor = workflow.actor(Audience.CLIENT, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("grow_program_contribution_mandate_unavailable", 503)
    workflow.budget("finance_grow_contribution_mandate", str(actor.user_id), limit=20)
    return actor


def _owned_mandate(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    program_id: UUID,
    mandate_id: UUID,
    *,
    lock: bool = False,
) -> FinanceGrowContributionMandate:
    if lock:
        workflow.session_view(actor)
    query = select(FinanceGrowContributionMandate).where(
        FinanceGrowContributionMandate.id == mandate_id,
        FinanceGrowContributionMandate.program_id == program_id,
        FinanceGrowContributionMandate.identity_id == actor.user_id,
    )
    if lock:
        query = query.with_for_update()
    row = workflow.session.scalar(query.execution_options(populate_existing=True))
    workflow.session_view(actor)
    if row is None:
        raise JourneyError("grow_program_contribution_mandate_not_found", 404)
    return row


def _record_effect(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    *,
    mandate_id: UUID,
    program_id: UUID,
    revoking: bool = False,
) -> UUID:
    action = (
        "finance.grow.program_contribution_mandate.revoked"
        if revoking
        else "finance.grow.program_contribution_mandate.authorized"
    )
    audit = append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor.user_id,
        action=action,
        resource_type=_RESOURCE,
        resource_id=mandate_id,
        scope_id=program_id,
        request_id=workflow.request_id,
        outcome="success",
    )
    enqueue(
        workflow.session,
        audit=audit,
        event_type=action,
        resource_type=_RESOURCE,
        resource_id=mandate_id,
    )
    return audit.id


def _require_recurring_scope(
    workflow: RequestWorkflow,
    membership: MembershipSnapshot,
    publisher_id: UUID,
    version: FinanceGrowProgramVersion,
) -> None:
    permitted, _ = evaluate_grow_program_membership_eligibility(
        publisher_organization_id=publisher_id,
        membership=membership,
        stored_rules=version.eligibility_rules,
    )
    if not permitted:
        raise JourneyError("grow_program_contribution_scope_denied", 403)
    eligibility = member_eligibility_for_membership(workflow, membership, now=None, lock=True)
    if eligibility.status.restricted:
        raise JourneyError("finance_member_restricted", 403)


def _grant(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    program_id: UUID,
    body: GrowContributionMandateRequest,
) -> FinanceGrowContributionMandate:
    session = workflow.session
    program, membership = _lock_member_program(workflow, actor, program_id)
    version = session.scalar(
        select(FinanceGrowProgramVersion)
        .where(
            FinanceGrowProgramVersion.program_id == program_id,
            FinanceGrowProgramVersion.state == "published",
        )
        .order_by(FinanceGrowProgramVersion.version.desc())
        .limit(1)
    )
    enrollment = session.scalar(
        select(FinanceGrowProgramEnrollment)
        .where(
            FinanceGrowProgramEnrollment.program_id == program_id,
            FinanceGrowProgramEnrollment.identity_id == actor.user_id,
            FinanceGrowProgramEnrollment.membership_id == membership.id,
            FinanceGrowProgramEnrollment.state == "enrolled",
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if (
        version is None
        or enrollment is None
        or not version.id == enrollment.version_id == body.version_id
    ):
        raise JourneyError("grow_program_contribution_terms_unavailable", 409)
    try:
        terms = grow_program_recurring_from_storage(version.recurring_contribution)
        if terms is not None:
            terms.require_supported_schedule()
    except (ValueError, OverflowError):
        raise JourneyError("grow_program_contribution_terms_unavailable", 409) from None
    if terms is None or not compare_digest(
        body.terms_sha256, grow_program_terms_digest(version.terms, terms)
    ):
        raise JourneyError("grow_program_contribution_terms_unavailable", 409)
    if terms.purpose == "program_savings" and grow_savings_account(session, program_id) is None:
        raise JourneyError("grow_program_savings_custody_unavailable", 409)
    acceptance = session.scalar(
        select(FinanceGrowProgramTermsAcceptance).where(
            FinanceGrowProgramTermsAcceptance.enrollment_id == enrollment.id,
            FinanceGrowProgramTermsAcceptance.terms_sha256 == body.terms_sha256,
        )
    )
    if acceptance is None:
        raise JourneyError("grow_program_terms_acceptance_required", 409)
    exists = session.scalar(
        select(func.count())
        .select_from(FinanceGrowContributionMandate)
        .where(
            FinanceGrowContributionMandate.enrollment_id == enrollment.id,
            FinanceGrowContributionMandate.revoked_at.is_(None),
        )
    )
    if exists:
        raise JourneyError("grow_program_contribution_mandate_already_authorized", 409)
    wallet = session.scalar(
        select(FinanceWallet)
        .where(
            FinanceWallet.id == body.wallet_id,
            FinanceWallet.identity_id == actor.user_id,
            FinanceWallet.organization_id.is_(None),
            FinanceWallet.purpose == "personal",
            FinanceWallet.state == "active",
            FinanceWallet.currency == "KES",
        )
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    if wallet is None:
        raise JourneyError("finance_wallet_unavailable", 409)
    _require_recurring_scope(workflow, membership, program.publisher_organization_id, version)
    _, refreshed = _lock_member_program(workflow, actor, program_id)
    if refreshed != membership or not workflow.mfa.require_recent(actor):
        raise JourneyError("grow_program_contribution_authority_expired", 403)
    identity = session.get(Identity, actor.user_id, populate_existing=True)
    pin = workflow.pin.snapshot(actor.user_id)
    if identity is None or not pin.configured:
        raise JourneyError("grow_program_contribution_authority_expired", 403)

    mandate_id = uuid4()
    authorized_at = _catalogue_now(workflow)
    if terms.first_installment_at_or_after(authorized_at) is None:
        raise JourneyError("grow_program_contribution_window_closed", 409)
    row = FinanceGrowContributionMandate(
        id=mandate_id,
        enrollment_id=enrollment.id,
        program_id=program_id,
        version_id=version.id,
        identity_id=actor.user_id,
        membership_id=membership.id,
        acceptance_id=acceptance.id,
        wallet_id=wallet.id,
        terms_sha256=body.terms_sha256,
        security_version=identity.security_version,
        pin_revision=pin.revision,
        authorized_at=authorized_at,
        authorized_audit_id=_record_effect(
            workflow, actor, mandate_id=mandate_id, program_id=program_id
        ),
    )
    session.add(row)
    session.flush()
    _, current = _lock_member_program(workflow, actor, program_id)
    _require_recurring_scope(workflow, current, program.publisher_organization_id, version)
    if current != membership or not workflow.mfa.require_recent(actor):
        raise JourneyError("grow_program_contribution_authority_expired", 403)
    return row


@router.post(_PATH, response_model=GrowContributionMandateView, status_code=201)
def authorize_grow_contribution_mandate(
    program_id: UUID,
    body: GrowContributionMandateRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> GrowContributionMandateView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> GrowContributionMandateView | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def authorize() -> GrowContributionMandateView | JSONResponse:
            actor = _owner(workflow)
            if not body.authorize_recurring_debit:
                raise JourneyError("grow_program_contribution_explicit_authorization_required", 422)
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            if not workflow.pin.verify(
                actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
            ):
                return error_response(request, JourneyError("wallet_pin_invalid", 422))

            def persist(current: Session) -> StoredResult:
                row = _grant(workflow, actor, program_id, body)
                return StoredResult(201, {"mandate_id": str(row.id)})

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.grow.program_contribution_mandate.authorize:{program_id}",
                    key=key,
                    payload=body.model_dump(mode="json", exclude={"wallet_pin"}),
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            mandate_id = UUID(str(result.body["mandate_id"]))
            row = _owned_mandate(workflow, actor, program_id, mandate_id)
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            return _view(row)

        return command(request, session, authorize)

    return execute(request, run)


@router.get(_PATH + "/{mandate_id}", response_model=GrowContributionMandateView)
@router.delete(_PATH + "/{mandate_id}", response_model=GrowContributionMandateView)
def read_or_revoke_grow_contribution_mandate(
    program_id: UUID, mandate_id: UUID, request: Request, response: Response
) -> GrowContributionMandateView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> GrowContributionMandateView | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def inspect() -> GrowContributionMandateView:
            actor = _owner(workflow)
            revoke = request.method == "DELETE"
            row = _owned_mandate(workflow, actor, program_id, mandate_id, lock=revoke)
            if revoke and row.revoked_at is None:
                audit_id = _record_effect(
                    workflow, actor, mandate_id=row.id, program_id=program_id, revoking=True
                )
                row.revoked_at = _catalogue_now(workflow)
                row.revoked_audit_id = audit_id
                session.flush()
                workflow.session_view(actor)
            return _view(row)

        return command(request, session, inspect)

    return execute(request, run)


@router.get(_PATH, response_model=GrowContributionMandateView)
def read_latest_grow_contribution_mandate(
    program_id: UUID, request: Request, response: Response
) -> GrowContributionMandateView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> GrowContributionMandateView | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def read() -> GrowContributionMandateView:
            actor = _owner(workflow)
            row = session.scalar(
                select(FinanceGrowContributionMandate)
                .where(
                    FinanceGrowContributionMandate.program_id == program_id,
                    FinanceGrowContributionMandate.identity_id == actor.user_id,
                )
                .order_by(
                    FinanceGrowContributionMandate.authorized_at.desc(),
                    FinanceGrowContributionMandate.id.desc(),
                )
                .limit(1)
            )
            workflow.session_view(actor)
            if row is None:
                raise JourneyError("grow_program_contribution_mandate_not_found", 404)
            return _view(row)

        return command(request, session, read)

    return execute(request, run)


@router.get(_PATH + "/{mandate_id}/obligations", response_model=GrowContributionObligationPage)
def read_grow_contribution_obligations(
    program_id: UUID,
    mandate_id: UUID,
    request: Request,
    response: Response,
    after: int = Query(default=0, ge=0, le=2_147_483_647),
    limit: int = Query(default=20, ge=1, le=50),
) -> GrowContributionObligationPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> GrowContributionObligationPage | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def read() -> GrowContributionObligationPage:
            actor = _owner(workflow)
            _owned_mandate(workflow, actor, program_id, mandate_id)
            obligation = FinanceGrowContributionObligation
            funding = FinanceGrowSavingsFunding
            rows = session.execute(
                select(obligation, funding)
                .outerjoin(funding, funding.obligation_id == obligation.id)
                .where(obligation.mandate_id == mandate_id, obligation.installment > after)
                .order_by(obligation.installment)
                .limit(limit + 1)
            ).all()
            workflow.session_view(actor)
            return GrowContributionObligationPage(
                items=[
                    GrowContributionObligationView(
                        obligation_id=row.id,
                        installment=row.installment,
                        amount_minor=str(row.amount_minor),
                        due_at=row.due_at,
                        recorded_at=row.recorded_at,
                        funding=GrowContributionFundingView(
                            outcome=cast(GrowFundingOutcome, result.outcome),
                            decided_at=result.decided_at,
                            journal_batch_id=result.journal_batch_id,
                        )
                        if result is not None
                        else None,
                    )
                    for row, result in rows[:limit]
                ],
                next_after=rows[limit - 1][0].installment if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)
