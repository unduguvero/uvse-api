"""Authorize private evidence upload and delivery for welfare use cases."""

from asyncio import timeout
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import ErrorResponse
from uvse_api.api.journeys.finance_welfare_evidence_storage import (
    WelfareEvidenceView,
    read_evidence,
    record_evidence_delivery,
    store_evidence,
)
from uvse_api.api.journeys.finance_welfare_funds import _group_leader, _now, _operator
from uvse_api.api.journeys.finance_welfare_uses import (
    WELFARE_USES_PATH,
    UseKind,
    _decisions,
    _proposal_and_fund,
    _review_authority,
)
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.welfare.models import WelfareFundProposal
from uvse_api.domains.finance.welfare.use_models import WelfareUseCase
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.integrations.private_storage.cipher import MAX_DOCUMENT_BYTES
from uvse_api.integrations.private_storage.images import canonical_image

router = APIRouter(
    prefix=WELFARE_USES_PATH,
    tags=["Welfare use evidence"],
    responses={
        status: {"model": ErrorResponse}
        for status in (401, 403, 404, 408, 409, 413, 415, 422, 429, 503)
    },
)
_MEDIA_TYPES = ("image/jpeg", "image/png")
_BINARY_CONTENT = {
    media_type: {"schema": {"type": "string", "format": "binary"}} for media_type in _MEDIA_TYPES
}
_UPLOAD_CONTRACT = {"requestBody": {"required": True, "content": _BINARY_CONTENT}}
_DOWNLOAD_CONTRACT: dict[int | str, dict[str, object]] = {
    200: {"description": "Verified private image", "content": _BINARY_CONTENT}
}


def _leader(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, proposal: WelfareFundProposal
) -> UUID:
    leader = _group_leader(workflow, actor, proposal.group_id)
    if leader.scope.ancestry[1:3] != (proposal.cbo_id, proposal.branch_id):
        raise JourneyError("finance_welfare_scope_denied", 403)
    return leader.id


@router.post(
    "/evidence", response_model=WelfareEvidenceView, status_code=201, openapi_extra=_UPLOAD_CONTRACT
)
async def upload_welfare_use_evidence(
    group_id: UUID,
    proposal_id: UUID,
    kind: UseKind,
    amount_minor: Annotated[str, Query(pattern=r"^[1-9][0-9]{0,18}$")],
    request: Request,
    response: Response,
) -> WelfareEvidenceView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    amount = int(amount_minor)

    def admit(session: Session) -> tuple[AuthenticatedActor, UUID] | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def authorize() -> tuple[AuthenticatedActor, UUID]:
            actor = _operator(workflow, operation="finance_welfare_evidence_upload", limit=15)
            proposal, _ = _proposal_and_fund(workflow, group_id, proposal_id, lock=False)
            return actor, _leader(workflow, actor, proposal)

        return command(request, session, authorize)

    admitted = await run_in_threadpool(execute, request, admit)
    if isinstance(admitted, JSONResponse):
        return admitted
    if amount > MAX_MINOR_UNITS:
        return error_response(request, JourneyError("finance_welfare_evidence_amount_invalid", 422))
    media_type = request.headers.get("content-type")
    if media_type is None or media_type not in _MEDIA_TYPES:
        return error_response(
            request, JourneyError("finance_welfare_evidence_type_unsupported", 415)
        )
    content = bytearray()
    try:
        async with timeout(30):
            async for chunk in request.stream():
                if len(content) + len(chunk) > MAX_DOCUMENT_BYTES:
                    return error_response(
                        request, JourneyError("finance_welfare_evidence_too_large", 413)
                    )
                content.extend(chunk)
    except TimeoutError:
        return error_response(request, JourneyError("request_timeout", 408))
    except ClientDisconnect:
        return error_response(request, JourneyError("finance_welfare_evidence_invalid", 422))
    try:
        image = await run_in_threadpool(canonical_image, bytes(content), content_type=media_type)
    except ValueError:
        return error_response(request, JourneyError("finance_welfare_evidence_invalid", 422))

    def persist(session: Session) -> WelfareEvidenceView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def save() -> WelfareEvidenceView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            if actor != admitted[0]:
                raise JourneyError("authentication_required", 401)
            proposal, _ = _proposal_and_fund(workflow, group_id, proposal_id, lock=True)
            workflow.person_links.lock_identities((actor.user_id, proposal.beneficiary_id))
            assignment_id = _leader(workflow, actor, proposal)
            if assignment_id != admitted[1]:
                raise JourneyError("finance_welfare_scope_denied", 403)
            return store_evidence(
                workflow,
                proposal,
                actor,
                assignment_id,
                image,
                kind=kind,
                amount_minor=amount,
                now=_now(session),
            )

        return command(request, session, save)

    return await run_in_threadpool(execute, request, persist)


@router.get("/{case_id}/evidence", response_class=Response, responses=_DOWNLOAD_CONTRACT)
def download_welfare_use_evidence(
    group_id: UUID, proposal_id: UUID, case_id: UUID, request: Request
) -> Response:
    def run(session: Session) -> Response:
        workflow = CompletionWorkflow(session, request)

        def read() -> Response:
            actor = _operator(workflow, operation="finance_welfare_evidence_read", limit=25)
            proposal, _ = _proposal_and_fund(workflow, group_id, proposal_id, lock=True)
            case = session.get(WelfareUseCase, case_id)
            if case is None or case.fund_id != proposal.id:
                raise JourneyError("finance_welfare_use_not_found", 404)
            interested = {case.requester_id, proposal.proposer_id, proposal.beneficiary_id}
            choices = _decisions(session, case.id)
            workflow.person_links.lock_identities(
                {actor.user_id, *interested, *(choice.reviewer_id for choice in choices)}
            )
            if actor.user_id == case.requester_id:
                assignment_id = _leader(workflow, actor, proposal)
                if assignment_id != case.requester_assignment_id:
                    raise JourneyError("finance_welfare_scope_denied", 403)
                content, media_type = read_evidence(workflow, proposal, case)
                _leader(workflow, actor, proposal)
                append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.welfare.use.evidence_read",
                    resource_type="finance_welfare_use_case",
                    resource_id=case.id,
                    scope_id=proposal.group_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={
                        "assignment_id": str(assignment_id),
                        "terms_sha256": f"sha256:{case.case_sha256}",
                    },
                )
            else:
                authority = _review_authority(workflow, actor, proposal, lock=True)
                side, _ = authority
                conflicts = GroupDecisionConflicts(workflow.person_links, interested)
                if conflicts.interested(actor.user_id) or any(
                    choice.side != side and conflicts.same_person(actor.user_id, choice.reviewer_id)
                    for choice in choices
                ):
                    raise JourneyError("finance_welfare_review_independence_required", 403)
                content, media_type = read_evidence(workflow, proposal, case)
                if _review_authority(workflow, actor, proposal, lock=True) != authority:
                    raise JourneyError("finance_welfare_review_scope_denied", 403)
                record_evidence_delivery(workflow, proposal, case, actor, authority, _now(session))
            if workflow.actor(Audience.ADMIN, business=True) != actor:
                raise JourneyError("authentication_required", 401)
            return Response(
                content,
                media_type=media_type,
                headers={
                    "Cache-Control": "no-store",
                    "Pragma": "no-cache",
                    "Content-Disposition": "attachment",
                    "X-Content-Type-Options": "nosniff",
                },
            )

        return command(request, session, read)

    return execute(request, run)
