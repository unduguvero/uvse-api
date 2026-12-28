"""Sandbox-only custody for the exact evidence committed by collective goal commands."""

from asyncio import timeout
from collections.abc import Callable
from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from uvse_api.api.journeys.contracts import ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_collective_goal_evidence_storage import (
    CollectiveGoalEvidenceView,
    EvidenceOwner,
    EvidenceReference,
    read_evidence,
    require_plan_evidence,
    store_evidence,
)
from uvse_api.api.journeys.finance_collective_goal_installment_service import (
    lock_installment_authority,
)
from uvse_api.api.journeys.finance_collective_goal_installments import _row
from uvse_api.api.journeys.finance_collective_goal_plan_service import (
    conflicts_for,
    current_plan,
    voter_may_sign,
)
from uvse_api.api.journeys.finance_collective_goal_plans import (
    Governance,
    _clock,
    _context,
    _goal,
    _plan_current,
    _potential_member,
    _sandbox,
    _self_seat,
)
from uvse_api.api.journeys.finance_contribution_programs import _admin_scope
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.collective_goal_models import CollectiveGoalPlan
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.organizations.contracts import ExecutiveAppointmentSnapshot, ExecutiveOffice
from uvse_api.integrations.private_storage.cipher import MAX_DOCUMENT_BYTES
from uvse_api.integrations.private_storage.images import canonical_image

router = APIRouter(
    tags=["Collective goal evidence"],
    responses={
        status: {"model": ErrorResponse}
        for status in (401, 403, 404, 408, 409, 413, 415, 422, 429, 503)
    },
)
_PLANS = "/grow/collective-goals/{goal_id}/business-plans"
_PLAN_EVIDENCE = _PLANS + "/{plan_id}/evidence/{reference_id}"
_INSTALLMENTS = _PLANS + "/{plan_id}/installments"
_INSTALLMENT_EVIDENCE = _INSTALLMENTS + "/{installment_id}/evidence/{reference_id}"
_MEDIA_TYPES = ("image/jpeg", "image/png")
_BINARY_CONTENT = {
    media_type: {"schema": {"type": "string", "format": "binary"}} for media_type in _MEDIA_TYPES
}
_UPLOAD_CONTRACT = {"requestBody": {"required": True, "content": _BINARY_CONTENT}}
_DOWNLOAD_CONTRACT: dict[int | str, dict[str, object]] = {
    200: {"description": "Verified private image", "content": _BINARY_CONTENT}
}


def _run[T](
    request: Request,
    audience: Audience,
    operation: str,
    action: Callable[[RequestWorkflow, AuthenticatedActor], T],
) -> T | JSONResponse:
    def run(session: Session) -> T | JSONResponse:
        workflow = RequestWorkflow(session, request)
        _sandbox(workflow)
        actor = workflow.actor(audience, business=True)
        workflow.budget(operation, str(actor.user_id), limit=15)
        return command(request, session, lambda: action(workflow, actor))

    return execute(request, run)


def _fresh_mfa(workflow: RequestWorkflow, actor: AuthenticatedActor) -> None:
    if workflow.actor(actor.audience, business=True) != actor:
        raise JourneyError("authentication_required", 401)
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)


def _unavailable() -> JourneyError:
    return JourneyError("finance_collective_evidence_unavailable", 404)


def _upload_authority(
    workflow: RequestWorkflow, actor: AuthenticatedActor, goal_id: UUID, plan_id: UUID | None
) -> tuple[ExecutiveAppointmentSnapshot, datetime]:
    if plan_id is None:
        context = _context(workflow, actor, goal_id, write=True)
        seat = _self_seat(context.member, context.seats)
        if (
            seat is None
            or set(context.seats) != set(ExecutiveOffice)
            or context.goal.state not in {"approved", "active", "paused"}
        ):
            raise _unavailable()
        return seat, context.now

    authority = lock_installment_authority(workflow, actor, goal_id, plan_id)
    assert authority.seat is not None
    require_plan_evidence(workflow.session, authority.plan)
    return authority.seat, authority.now


async def _upload(
    request: Request,
    goal_id: UUID,
    plan_id: UUID | None,
) -> CollectiveGoalEvidenceView | JSONResponse:
    def admit(
        workflow: RequestWorkflow, actor: AuthenticatedActor
    ) -> tuple[AuthenticatedActor, ExecutiveAppointmentSnapshot]:
        seat, _ = _upload_authority(workflow, actor, goal_id, plan_id)
        return actor, seat

    admitted = await run_in_threadpool(
        _run,
        request,
        Audience.CLIENT,
        "collective_goal_evidence_upload",
        admit,
    )
    if isinstance(admitted, JSONResponse):
        return admitted
    media_type = request.headers.get("content-type")
    if media_type is None or media_type not in _MEDIA_TYPES:
        return error_response(
            request, JourneyError("finance_collective_evidence_type_unsupported", 415)
        )
    content = bytearray()
    try:
        async with timeout(30):
            async for chunk in request.stream():
                if len(content) + len(chunk) > MAX_DOCUMENT_BYTES:
                    return error_response(
                        request, JourneyError("finance_collective_evidence_too_large", 413)
                    )
                content.extend(chunk)
    except TimeoutError:
        return error_response(request, JourneyError("request_timeout", 408))
    except ClientDisconnect:
        return error_response(request, JourneyError("finance_collective_evidence_invalid", 422))

    def save(workflow: RequestWorkflow, actor: AuthenticatedActor) -> CollectiveGoalEvidenceView:
        seat, now = _upload_authority(workflow, actor, goal_id, plan_id)
        if seat != admitted[1]:
            raise _unavailable()
        try:
            image = canonical_image(bytes(content), content_type=media_type)
        except ValueError:
            raise JourneyError("finance_collective_evidence_invalid", 422) from None
        _fresh_mfa(workflow, actor)
        if (
            _selected_member_scope(workflow, actor, _clock(workflow.session), lock=True).id
            != seat.membership_id
        ):
            raise _unavailable()
        return store_evidence(
            workflow,
            goal_id=goal_id,
            plan_id=plan_id,
            scope_id=seat.organization_id,
            owner=EvidenceOwner(actor.user_id, seat.membership_id, seat.id),
            image=image,
            now=now,
        )

    def persist(session: Session) -> CollectiveGoalEvidenceView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        _sandbox(workflow)
        actor = workflow.actor(Audience.CLIENT, business=True)
        if actor != admitted[0]:
            raise JourneyError("authentication_required", 401)
        return command(request, session, lambda: save(workflow, actor))

    return await run_in_threadpool(execute, request, persist)


@router.post(
    "/client" + _PLANS + "/evidence",
    response_model=CollectiveGoalEvidenceView,
    status_code=201,
    openapi_extra=_UPLOAD_CONTRACT,
)
async def upload_collective_plan_evidence(
    goal_id: UUID,
    request: Request,
    response: Response,
) -> CollectiveGoalEvidenceView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    return await _upload(request, goal_id, None)


@router.post(
    "/client" + _INSTALLMENTS + "/evidence",
    response_model=CollectiveGoalEvidenceView,
    status_code=201,
    openapi_extra=_UPLOAD_CONTRACT,
)
async def upload_collective_installment_evidence(
    goal_id: UUID,
    plan_id: UUID,
    request: Request,
    response: Response,
) -> CollectiveGoalEvidenceView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    return await _upload(request, goal_id, plan_id)


def _may_read_plan_as_voter(
    session: Session, plan: CollectiveGoalPlan, context: Governance
) -> bool:
    if context.prior is None or context.prior.id != plan.id:
        return False
    if not _plan_current(session, plan, context):
        return False
    member = context.member
    if any(
        vote.voter_id == member.user_id and vote.voter_membership_id == member.id
        for vote in context.votes
    ):
        return True
    if any(vote.decision == "decline" for vote in context.votes):
        return False
    conflicts = conflicts_for(session, plan)
    if any(conflicts.same_person(member.user_id, vote.voter_id) for vote in context.votes):
        return False
    voted_offices = {vote.office for vote in context.votes}
    return any(
        office not in voted_offices
        and voter_may_sign(member, office, context.seats, context.scope, conflicts)
        for office in ExecutiveOffice
    )


def _download(
    request: Request,
    audience: Audience,
    goal_id: UUID,
    plan_id: UUID,
    reference_id: UUID,
    *,
    installment_id: UUID | None = None,
) -> Response:
    def read(workflow: RequestWorkflow, actor: AuthenticatedActor) -> Response:
        session = workflow.session
        member = None
        if installment_id is None:
            if audience is Audience.CLIENT:
                context = _context(workflow, actor, goal_id, write=True)
                member = context.member
                plan = session.get(CollectiveGoalPlan, plan_id)
                if (
                    plan is None
                    or plan.goal_id != goal_id
                    or plan.organization_id != context.scope.organization_id
                ):
                    raise _unavailable()
                own = plan.proposer_id == actor.user_id and plan.proposer_membership_id == member.id
                if not own and not _may_read_plan_as_voter(session, plan, context):
                    raise _unavailable()
            else:
                _fresh_mfa(workflow, actor)
                _, scope = _goal(workflow, goal_id, lock=True, read=True)
                _admin_scope(workflow, actor, scope.organization_id)
                plan = current_plan(session, goal_id)
                if plan is None or plan.id != plan_id:
                    raise _unavailable()
            reference = next(
                (
                    EvidenceReference.model_validate(item)
                    for item in plan.evidence_refs
                    if item.get("reference_id") == str(reference_id)
                ),
                None,
            )
            if reference is None:
                raise _unavailable()
            evidence_plan = None
            scope_id = plan.organization_id
            owner = EvidenceOwner(
                plan.proposer_id, plan.proposer_membership_id, plan.proposer_appointment_id
            )
        else:
            item = _row(session, goal_id, plan_id, installment_id)
            if audience is Audience.ADMIN:
                authority = lock_installment_authority(
                    workflow, actor, goal_id, plan_id, installment=item
                )
                scope_id = authority.plan.organization_id
            else:
                _fresh_mfa(workflow, actor)
                member = _selected_member_scope(workflow, actor, _clock(session), lock=True)
                _, scope = _goal(workflow, goal_id, lock=True, read=True)
                plan = session.get(CollectiveGoalPlan, plan_id)
                if (
                    plan is None
                    or plan.goal_id != goal_id
                    or plan.organization_id != scope.organization_id
                    or not _potential_member(member, scope)
                    or workflow.organizations.scope(member.scope.organization_id, lock=True)
                    != member.scope
                    or item.requester_id != actor.user_id
                    or item.requester_membership_id != member.id
                ):
                    raise _unavailable()
                scope_id = scope.organization_id
            if item.evidence_reference_id != reference_id:
                raise _unavailable()
            reference = EvidenceReference(reference_id=reference_id, sha256=item.evidence_sha256)
            owner = EvidenceOwner(
                item.requester_id, item.requester_membership_id, item.requester_appointment_id
            )
            evidence_plan = plan_id

        content, media_type = read_evidence(
            workflow,
            goal_id=goal_id,
            plan_id=evidence_plan,
            owner=owner,
            reference=reference,
        )
        _fresh_mfa(workflow, actor)
        if member is not None:
            if _selected_member_scope(workflow, actor, _clock(session), lock=True) != member:
                raise _unavailable()
        else:
            _admin_scope(workflow, actor, scope_id)
        append_audit(
            session,
            actor_type="user",
            actor_id=actor.user_id,
            action="finance.collective_goal.evidence_read",
            resource_type="collective_goal_evidence",
            resource_id=reference_id,
            scope_id=scope_id,
            request_id=workflow.request_id,
            outcome="success",
        )
        return Response(
            content,
            media_type=media_type,
            headers={
                "Cache-Control": "no-store",
                "Content-Disposition": "attachment",
                "X-Content-Type-Options": "nosniff",
            },
        )

    return _run(request, audience, "collective_goal_evidence_download", read)


@router.get("/client" + _PLAN_EVIDENCE, response_class=Response, responses=_DOWNLOAD_CONTRACT)
def download_client_collective_plan_evidence(
    goal_id: UUID, plan_id: UUID, reference_id: UUID, request: Request
) -> Response:
    return _download(request, Audience.CLIENT, goal_id, plan_id, reference_id)


@router.get("/admin" + _PLAN_EVIDENCE, response_class=Response, responses=_DOWNLOAD_CONTRACT)
def download_admin_collective_plan_evidence(
    goal_id: UUID, plan_id: UUID, reference_id: UUID, request: Request
) -> Response:
    return _download(request, Audience.ADMIN, goal_id, plan_id, reference_id)


@router.get(
    "/client" + _INSTALLMENT_EVIDENCE, response_class=Response, responses=_DOWNLOAD_CONTRACT
)
def download_client_collective_installment_evidence(
    goal_id: UUID,
    plan_id: UUID,
    installment_id: UUID,
    reference_id: UUID,
    request: Request,
) -> Response:
    return _download(
        request, Audience.CLIENT, goal_id, plan_id, reference_id, installment_id=installment_id
    )


@router.get("/admin" + _INSTALLMENT_EVIDENCE, response_class=Response, responses=_DOWNLOAD_CONTRACT)
def download_admin_collective_installment_evidence(
    goal_id: UUID,
    plan_id: UUID,
    installment_id: UUID,
    reference_id: UUID,
    request: Request,
) -> Response:
    return _download(
        request, Audience.ADMIN, goal_id, plan_id, reference_id, installment_id=installment_id
    )
