"""Local Grow matching milestone, claim and independent CBO verification journeys."""

from asyncio import timeout
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from hashlib import sha256
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, Field, StrictInt
from sqlalchemy import Select, func, or_, select
from sqlalchemy.engine import Row
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session, aliased
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_grow_matching_files import (
    CBO_EVIDENCE_READ,
    CLAIM_RESOURCE,
    MatchingClaimEvidenceView,
    MatchingClaimFileScope,
    open_claim_file,
    require_claim_file,
    require_evidence_review,
    store_claim_file,
)
from uvse_api.api.journeys.finance_grow_program_catalogue import (
    _active_grow_membership_by_id,
    _catalogue_now,
    _require_grow_program_member,
    _require_program_admin_scope,
)
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.programs.matching_models import (
    GrowMatchingClaim,
    GrowMatchingMilestone,
    GrowMatchingVerification,
)
from uvse_api.domains.finance.programs.models import (
    FinanceGrowProgram,
    FinanceGrowProgramEnrollment,
    FinanceGrowProgramTermsAcceptance,
    FinanceGrowProgramVersion,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.contracts import (
    AssignmentSnapshot,
    MembershipSnapshot,
    ScopedRole,
)
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.integrations.private_storage.cipher import MAX_DOCUMENT_BYTES
from uvse_api.integrations.private_storage.images import canonical_image

router = APIRouter(
    tags=["Grow matching milestones"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)

type Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
type PositiveMoney = Annotated[StrictInt, Field(gt=0, le=MAX_MINOR_UNITS)]
type IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
_PROGRAM = "/grow/programs/{program_id}"
_CLAIM_EVIDENCE = _PROGRAM + "/matching-claims/{claim_id}/evidence"
_MEDIA_TYPES = ("image/jpeg", "image/png")
_BINARY_CONTENT = {
    media: {"schema": {"type": "string", "format": "binary"}} for media in _MEDIA_TYPES
}
_EVIDENCE_DOWNLOAD: dict[int | str, dict[str, object]] = {
    200: {"description": "Verified private matching grant image", "content": _BINARY_CONTENT},
}


class MatchingMilestoneRequest(Contract):
    code: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{1,39}$")]
    opens_at: AwareDatetime
    closes_at: AwareDatetime
    cap_bps: Annotated[StrictInt, Field(gt=0, le=10_000)]
    maximum_award_minor: PositiveMoney


class MatchingMilestoneView(MatchingMilestoneRequest):
    milestone_id: UUID
    program_id: UUID
    version_id: UUID
    terms_sha256: Digest


class MatchingClaimRequest(Contract):
    terms_sha256: Digest
    expense_minor: PositiveMoney
    evidence_id: UUID
    evidence_sha256: Digest


class MatchingClaimView(Contract):
    claim_id: UUID
    milestone_id: UUID
    expense_minor: str
    evidence_id: UUID
    evidence_sha256: Digest
    claim_sha256: Digest
    state: Literal["submitted", "verified", "declined"]
    eligible_minor: str | None
    maximum_match_minor: str | None
    submitted_at: AwareDatetime


class MatchingClaimPage(Contract):
    items: list[MatchingClaimView]
    next_after: UUID | None


class MatchingClaimReviewItem(Contract):
    member_id: UUID
    claim: MatchingClaimView


class MatchingClaimReviewPage(Contract):
    items: list[MatchingClaimReviewItem]
    next_after: UUID | None


class VerifyMatchingClaimRequest(Contract):
    claim_sha256: Digest
    decision: Literal["verified", "declined"]
    eligible_minor: Annotated[StrictInt, Field(ge=0, le=MAX_MINOR_UNITS)]
    evidence_id: UUID
    evidence_sha256: Digest


def _digest(*parts: str) -> str:
    return sha256("\0".join(parts).encode("ascii")).hexdigest()


def _time(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds")


def _actor(workflow: CompletionWorkflow, audience: Audience) -> AuthenticatedActor:
    actor = workflow.actor(audience, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("grow_matching_sandbox_unavailable", 503)
    workflow.budget("finance_grow_matching", str(actor.user_id), limit=25)
    _require_live_actor(workflow, actor)
    return actor


def _require_live_actor(workflow: CompletionWorkflow, actor: AuthenticatedActor) -> None:
    if workflow.actor(actor.audience, business=True) != actor:
        raise JourneyError("authentication_required", 401)


def _lock_matching_identities(session: Session, *identity_ids: UUID) -> None:
    # Recurring authorization can hold an identity while waiting for this program.
    # Acquire the strongest required identity locks without waiting under the program lock.
    ordered_ids = tuple(sorted(set(identity_ids)))
    try:
        locked_ids = tuple(
            session.scalars(
                select(Identity.id)
                .where(Identity.id.in_(ordered_ids))
                .order_by(Identity.id)
                .with_for_update(nowait=True)
            )
        )
    except DBAPIError as error:
        if getattr(error.orig, "sqlstate", None) != "55P03":
            raise
        raise JourneyError("grow_matching_authority_busy", 409, retry_after=1) from None
    if locked_ids != ordered_ids:
        raise JourneyError("grow_matching_authority_denied", 403)


def _program(
    session: Session, program_id: UUID, *, missing_code: str = "grow_matching_program_not_found"
) -> FinanceGrowProgram:
    row = session.get(FinanceGrowProgram, program_id, with_for_update=True, populate_existing=True)
    if row is None:
        raise JourneyError(missing_code, 404)
    return row


def _member_program(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, program_id: UUID
) -> tuple[FinanceGrowProgram, MembershipSnapshot]:
    program = _program(
        workflow.session, program_id, missing_code="grow_program_catalogue_not_found"
    )
    _lock_matching_identities(workflow.session, actor.user_id)
    return program, _require_grow_program_member(workflow, actor, program)


def _accepted_enrollment(
    session: Session, milestone: GrowMatchingMilestone, member: MembershipSnapshot
) -> FinanceGrowProgramEnrollment:
    enrollment = session.scalar(
        select(FinanceGrowProgramEnrollment)
        .join(
            FinanceGrowProgramTermsAcceptance,
            FinanceGrowProgramTermsAcceptance.enrollment_id == FinanceGrowProgramEnrollment.id,
        )
        .where(
            FinanceGrowProgramEnrollment.program_id == milestone.program_id,
            FinanceGrowProgramEnrollment.version_id == milestone.version_id,
            FinanceGrowProgramEnrollment.identity_id == member.user_id,
            FinanceGrowProgramEnrollment.membership_id == member.id,
            FinanceGrowProgramEnrollment.state == "enrolled",
        )
        .with_for_update(of=FinanceGrowProgramEnrollment, read=True)
        .execution_options(populate_existing=True)
    )
    if enrollment is None:
        raise JourneyError("grow_matching_accepted_enrollment_required", 409)
    return enrollment


def _version(session: Session, program_id: UUID, version_id: UUID) -> FinanceGrowProgramVersion:
    row = session.get(FinanceGrowProgramVersion, version_id)
    if row is None or row.program_id != program_id or row.state != "published":
        raise JourneyError("grow_matching_version_not_published", 409)
    return row


def _milestone(session: Session, program_id: UUID, milestone_id: UUID) -> GrowMatchingMilestone:
    row = session.get(GrowMatchingMilestone, milestone_id)
    if row is None or row.program_id != program_id:
        raise JourneyError("grow_matching_milestone_not_found", 404)
    return row


def _milestone_view(row: GrowMatchingMilestone) -> MatchingMilestoneView:
    return MatchingMilestoneView(
        milestone_id=row.id,
        program_id=row.program_id,
        version_id=row.version_id,
        code=row.code,
        opens_at=row.opens_at,
        closes_at=row.closes_at,
        cap_bps=row.cap_bps,
        maximum_award_minor=row.maximum_award_minor,
        terms_sha256=row.terms_sha256,
    )


def _claim_view(
    row: GrowMatchingClaim,
    milestone: GrowMatchingMilestone,
    verification: GrowMatchingVerification | None,
) -> MatchingClaimView:
    verified = verification is not None and verification.decision == "verified"
    cap = (
        str(
            min(
                milestone.maximum_award_minor,
                verification.eligible_minor * milestone.cap_bps // 10_000,
            )
        )
        if verification is not None and verified
        else None
    )
    return MatchingClaimView(
        claim_id=row.id,
        milestone_id=milestone.id,
        expense_minor=str(row.expense_minor),
        evidence_id=row.evidence_id,
        evidence_sha256=row.evidence_sha256,
        claim_sha256=row.claim_sha256,
        state=("verified" if verified else "declined") if verification is not None else "submitted",
        eligible_minor=str(verification.eligible_minor) if verification is not None else None,
        maximum_match_minor=cap,
        submitted_at=row.submitted_at,
    )


def _selected_assignment(
    workflow: CompletionWorkflow, actor: AuthenticatedActor
) -> AssignmentSnapshot:
    selected = workflow.session_view(actor)
    assignment = (
        workflow.organizations.assignment(
            selected.assignment_id, actor.user_id, now=_catalogue_now(workflow), lock=True
        )
        if selected.assignment_id is not None
        else None
    )
    if assignment is None or assignment.id != workflow.session_view(actor).assignment_id:
        raise JourneyError("grow_matching_authority_denied", 403)
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    _require_live_actor(workflow, actor)
    return assignment


@router.put(
    "/admin/grow/programs/{program_id}/versions/{version_id}/matching-milestones/{code}",
    response_model=MatchingMilestoneView,
)
def approve_matching_milestone(
    program_id: UUID,
    version_id: UUID,
    code: str,
    body: MatchingMilestoneRequest,
    request: Request,
    response: Response,
) -> MatchingMilestoneView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingMilestoneView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def approve() -> MatchingMilestoneView:
            actor = _actor(workflow, Audience.ADMIN)
            program = _program(session, program_id)
            _lock_matching_identities(session, actor.user_id)
            sponsor = _require_program_admin_scope(workflow, actor, program)
            grant = _selected_assignment(workflow, actor)
            _version(session, program_id, version_id)
            if body.code != code or body.opens_at >= body.closes_at:
                raise JourneyError("grow_matching_milestone_terms_invalid", 422)
            digest = _digest(
                "uvse.grow.match.milestone.v1",
                str(program_id),
                str(version_id),
                code,
                _time(body.opens_at),
                _time(body.closes_at),
                str(body.cap_bps),
                str(body.maximum_award_minor),
            )
            existing = session.scalar(
                select(GrowMatchingMilestone).where(
                    GrowMatchingMilestone.program_id == program_id,
                    GrowMatchingMilestone.version_id == version_id,
                    GrowMatchingMilestone.code == code,
                )
            )
            if existing is not None:
                if existing.terms_sha256 != digest:
                    raise JourneyError("grow_matching_milestone_terms_immutable", 409)
                if _selected_assignment(workflow, actor) != grant:
                    raise JourneyError("grow_matching_authority_denied", 403)
                return _milestone_view(existing)
            now = _catalogue_now(workflow)
            if body.closes_at <= now:
                raise JourneyError("grow_matching_evidence_window_closed", 409)
            milestone_id = uuid4()
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.grow.matching.milestone_approved",
                resource_type="finance_grow_matching_milestone",
                resource_id=milestone_id,
                scope_id=sponsor.organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"terms_sha256": f"sha256:{digest}", "assignment_id": str(grant.id)},
            )
            row = GrowMatchingMilestone(
                id=milestone_id,
                program_id=program_id,
                version_id=version_id,
                code=code,
                opens_at=body.opens_at,
                closes_at=body.closes_at,
                cap_bps=body.cap_bps,
                maximum_award_minor=body.maximum_award_minor,
                terms_sha256=digest,
                approved_by=actor.user_id,
                approved_assignment_id=grant.id,
                approved_at=now,
                audit_id=audit.id,
            )
            session.add(row)
            session.flush()
            if _selected_assignment(workflow, actor) != grant:
                raise JourneyError("grow_matching_authority_denied", 403)
            return _milestone_view(row)

        return command(request, session, approve)

    return execute(request, run)


@router.get(
    "/client/grow/programs/{program_id}/matching-milestones",
    response_model=list[MatchingMilestoneView],
)
def read_member_matching_milestones(
    program_id: UUID, request: Request, response: Response
) -> list[MatchingMilestoneView] | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> list[MatchingMilestoneView] | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> list[MatchingMilestoneView]:
            actor = _actor(workflow, Audience.CLIENT)
            program, member = _member_program(workflow, actor, program_id)
            rows = session.scalars(
                select(GrowMatchingMilestone)
                .join(
                    FinanceGrowProgramEnrollment,
                    (
                        (
                            FinanceGrowProgramEnrollment.program_id
                            == GrowMatchingMilestone.program_id
                        )
                        & (
                            FinanceGrowProgramEnrollment.version_id
                            == GrowMatchingMilestone.version_id
                        )
                    ),
                )
                .where(
                    GrowMatchingMilestone.program_id == program_id,
                    FinanceGrowProgramEnrollment.identity_id == actor.user_id,
                    FinanceGrowProgramEnrollment.membership_id == member.id,
                    FinanceGrowProgramEnrollment.state == "enrolled",
                )
                .order_by(GrowMatchingMilestone.opens_at, GrowMatchingMilestone.id)
                .limit(100)
            ).all()
            if _require_grow_program_member(workflow, actor, program) != member:
                raise JourneyError("grow_matching_membership_changed", 409)
            _require_live_actor(workflow, actor)
            return [_milestone_view(row) for row in rows]

        return command(request, session, read)

    return execute(request, run)


def _matching_upload_scope(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, program_id: UUID, milestone_id: UUID
) -> MatchingClaimFileScope:
    _, member = _member_program(workflow, actor, program_id)
    milestone = _milestone(workflow.session, program_id, milestone_id)
    enrollment = _accepted_enrollment(workflow.session, milestone, member)
    now = _catalogue_now(workflow)
    if not milestone.opens_at <= now < milestone.closes_at:
        raise JourneyError("grow_matching_evidence_window_closed", 409)
    _require_live_actor(workflow, actor)
    return MatchingClaimFileScope(
        milestone.id,
        program_id,
        milestone.version_id,
        enrollment.id,
        actor.user_id,
        member.id,
        member.cbo_id,
    )


@router.post(
    "/client" + _PROGRAM + "/matching-milestones/{milestone_id}/evidence",
    response_model=MatchingClaimEvidenceView,
    status_code=201,
    openapi_extra={"requestBody": {"required": True, "content": _BINARY_CONTENT}},
    responses={413: {"model": ErrorResponse}, 415: {"model": ErrorResponse}},
)
async def upload_matching_claim_evidence(
    program_id: UUID, milestone_id: UUID, request: Request, response: Response
) -> MatchingClaimEvidenceView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def admit(session: Session) -> tuple[AuthenticatedActor, MatchingClaimFileScope] | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _actor(workflow, Audience.CLIENT)
        return command(
            request,
            session,
            lambda: (actor, _matching_upload_scope(workflow, actor, program_id, milestone_id)),
        )

    admitted = await run_in_threadpool(execute, request, admit)
    if isinstance(admitted, JSONResponse):
        return admitted
    media_type = request.headers.get("content-type")
    if media_type is None or media_type not in _MEDIA_TYPES:
        return error_response(request, JourneyError("grow_matching_evidence_type_unsupported", 415))
    content = bytearray()
    try:
        async with timeout(30):
            async for chunk in request.stream():
                if len(content) + len(chunk) > MAX_DOCUMENT_BYTES:
                    return error_response(
                        request, JourneyError("grow_matching_evidence_too_large", 413)
                    )
                content.extend(chunk)
    except TimeoutError:
        return error_response(request, JourneyError("request_timeout", 408))
    except ClientDisconnect:
        return error_response(request, JourneyError("grow_matching_evidence_invalid", 422))
    try:
        image = await run_in_threadpool(canonical_image, bytes(content), content_type=media_type)
    except ValueError:
        return error_response(request, JourneyError("grow_matching_evidence_invalid", 422))

    def persist(session: Session) -> MatchingClaimEvidenceView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def store() -> MatchingClaimEvidenceView:
            actor, scope = admitted
            _require_live_actor(workflow, actor)
            if _matching_upload_scope(workflow, actor, program_id, milestone_id) != scope:
                raise JourneyError("grow_matching_membership_changed", 409)
            return store_claim_file(workflow, scope, image, _catalogue_now(workflow))

        return command(request, session, store)

    return await run_in_threadpool(execute, request, persist)


@router.post(
    "/client/grow/programs/{program_id}/matching-milestones/{milestone_id}/claims",
    response_model=MatchingClaimView,
    status_code=201,
)
def submit_matching_claim(
    program_id: UUID,
    milestone_id: UUID,
    body: MatchingClaimRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> MatchingClaimView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingClaimView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def submit() -> MatchingClaimView:
            actor = _actor(workflow, Audience.CLIENT)
            program, member = _member_program(workflow, actor, program_id)
            milestone = _milestone(session, program_id, milestone_id)
            if milestone.terms_sha256 != body.terms_sha256:
                raise JourneyError("grow_matching_milestone_terms_changed", 409)
            enrollment_id = _accepted_enrollment(session, milestone, member).id
            claim_sha256 = _digest(
                "uvse.grow.match.claim.v1",
                str(milestone.id),
                milestone.terms_sha256,
                str(enrollment_id),
                str(member.cbo_id),
                str(body.expense_minor),
                str(body.evidence_id),
                body.evidence_sha256,
            )

            def require_current_claim_scope() -> None:
                _require_live_actor(workflow, actor)
                current_member = _require_grow_program_member(workflow, actor, program)
                if (
                    current_member != member
                    or _accepted_enrollment(session, milestone, current_member).id != enrollment_id
                ):
                    raise JourneyError("grow_matching_membership_changed", 409)
                _require_live_actor(workflow, actor)

            def persist(current: Session) -> StoredResult:
                require_current_claim_scope()
                now = _catalogue_now(workflow)
                if not milestone.opens_at <= now < milestone.closes_at:
                    raise JourneyError("grow_matching_evidence_window_closed", 409)
                require_claim_file(
                    current,
                    MatchingClaimFileScope(
                        milestone.id,
                        program_id,
                        milestone.version_id,
                        enrollment_id,
                        actor.user_id,
                        member.id,
                        member.cbo_id,
                    ),
                    body.evidence_id,
                    body.evidence_sha256,
                )
                if (
                    current.scalar(
                        select(GrowMatchingClaim.id).where(
                            GrowMatchingClaim.program_id == program_id,
                            or_(
                                GrowMatchingClaim.evidence_id == body.evidence_id,
                                GrowMatchingClaim.evidence_sha256 == body.evidence_sha256,
                            ),
                        )
                    )
                    is not None
                ):
                    raise JourneyError("grow_matching_expenditure_already_submitted", 409)
                claim_id = uuid4()
                audit = append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.grow.matching.claim_submitted",
                    resource_type="finance_grow_matching_claim",
                    resource_id=claim_id,
                    scope_id=member.cbo_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"terms_sha256": f"sha256:{claim_sha256}"},
                )
                claim = GrowMatchingClaim(
                    id=claim_id,
                    milestone_id=milestone.id,
                    program_id=program_id,
                    version_id=milestone.version_id,
                    enrollment_id=enrollment_id,
                    subject_id=actor.user_id,
                    membership_id=member.id,
                    review_cbo_id=member.cbo_id,
                    expense_minor=body.expense_minor,
                    evidence_id=body.evidence_id,
                    evidence_sha256=body.evidence_sha256,
                    claim_sha256=claim_sha256,
                    submitted_at=now,
                    audit_id=audit.id,
                )
                current.add(claim)
                current.flush()
                return StoredResult(
                    201, _claim_view(claim, milestone, None).model_dump(mode="json")
                )

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.grow.matching.claim:{milestone_id}",
                    key=key,
                    payload={"digest": claim_sha256},
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except IntegrityError as error:
                diagnostic = getattr(error.orig, "diag", None)
                if getattr(diagnostic, "constraint_name", None) not in {
                    "uq_grow_matching_program_evidence_id",
                    "uq_grow_matching_program_expense",
                }:
                    raise
                raise JourneyError("grow_matching_expenditure_already_submitted", 409) from None
            require_current_claim_scope()
            return MatchingClaimView.model_validate(stored.body)

        return command(request, session, submit)

    return execute(request, run)


def _claim(
    session: Session, program_id: UUID, claim_id: UUID, *, lock: bool
) -> tuple[GrowMatchingClaim, GrowMatchingMilestone]:
    row = session.get(GrowMatchingClaim, claim_id, with_for_update=lock, populate_existing=True)
    if row is None or row.program_id != program_id:
        raise JourneyError("grow_matching_claim_not_found", 404)
    return row, _milestone(session, program_id, row.milestone_id)


@router.get(
    "/client/grow/programs/{program_id}/matching-claims/{claim_id}",
    response_model=MatchingClaimView,
)
def read_own_matching_claim(
    program_id: UUID, claim_id: UUID, request: Request, response: Response
) -> MatchingClaimView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingClaimView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> MatchingClaimView:
            owner = _actor(workflow, Audience.CLIENT)
            row, milestone = _claim(session, program_id, claim_id, lock=False)
            if row.subject_id != owner.user_id:
                raise JourneyError("grow_matching_claim_not_found", 404)
            verification = session.get(GrowMatchingVerification, row.id)
            _require_live_actor(workflow, owner)
            return _claim_view(row, milestone, verification)

        return command(request, session, read)

    return execute(request, run)


@router.get(
    "/client/grow/programs/{program_id}/matching-claims",
    response_model=MatchingClaimPage,
)
def list_own_matching_claims(
    program_id: UUID,
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> MatchingClaimPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingClaimPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> MatchingClaimPage:
            owner = _actor(workflow, Audience.CLIENT)
            program = _program(session, program_id, missing_code="grow_program_catalogue_not_found")
            cursor = None
            if after is not None:
                cursor = session.scalar(
                    select(GrowMatchingClaim).where(
                        GrowMatchingClaim.id == after,
                        GrowMatchingClaim.program_id == program.id,
                        GrowMatchingClaim.subject_id == owner.user_id,
                    )
                )
                if cursor is None:
                    raise JourneyError("grow_matching_claim_cursor_invalid", 422)
            statement = (
                select(GrowMatchingClaim, GrowMatchingMilestone, GrowMatchingVerification)
                .join(
                    GrowMatchingMilestone,
                    GrowMatchingMilestone.id == GrowMatchingClaim.milestone_id,
                )
                .outerjoin(
                    GrowMatchingVerification,
                    GrowMatchingVerification.claim_id == GrowMatchingClaim.id,
                )
                .where(
                    GrowMatchingClaim.program_id == program.id,
                    GrowMatchingClaim.subject_id == owner.user_id,
                )
                .order_by(GrowMatchingClaim.id)
                .limit(limit + 1)
            )
            if cursor is not None:
                statement = statement.where(GrowMatchingClaim.id > cursor.id)
            rows = session.execute(statement).all()
            _require_live_actor(workflow, owner)
            return MatchingClaimPage(
                items=[
                    _claim_view(row, milestone, verification)
                    for row, milestone, verification in rows[:limit]
                ],
                next_after=rows[limit - 1][0].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


def _claim_verifier(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    program: FinanceGrowProgram,
    row: GrowMatchingClaim,
    milestone: GrowMatchingMilestone,
) -> AssignmentSnapshot:
    interested = (row.subject_id, milestone.approved_by)
    _lock_matching_identities(workflow.session, *interested, actor.user_id)
    grant = _matching_cbo_reviewer_assignment(workflow, actor)
    member = _active_grow_membership_by_id(
        workflow, row.membership_id, program.publisher_organization_id
    )
    if (
        not grant.scope.organization_id == member.cbo_id == row.review_cbo_id
        or member.user_id != row.subject_id
        or GroupDecisionConflicts(workflow.person_links, interested).interested(actor.user_id)
    ):
        raise JourneyError("grow_matching_verifier_denied", 403)
    if _selected_assignment(workflow, actor) != grant:
        raise JourneyError("grow_matching_verifier_denied", 403)
    return grant


def _matching_cbo_reviewer_assignment(
    workflow: CompletionWorkflow, actor: AuthenticatedActor
) -> AssignmentSnapshot:
    grant = _selected_assignment(workflow, actor)
    if grant.role is not ScopedRole.CBO_ADMIN or not workflow.authorizer.authorize(
        actor,
        "finance.contribution.manage",
        ResourceScope(
            "organization",
            resource_id=grant.scope.organization_id,
            organization_id=grant.scope.organization_id,
            tenant_id=grant.scope.foundation_id,
        ),
    ):
        raise JourneyError("grow_matching_verifier_denied", 403)
    return grant


def _matching_review_candidates(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, grant: AssignmentSnapshot
) -> Select[GrowMatchingClaim, GrowMatchingMilestone]:
    # Reduce candidates before applying the page bound. The locked verifier check
    # still decides whether a row or cursor can be disclosed.
    now = _catalogue_now(workflow)
    local_group = aliased(Organization)
    cbo_id = grant.scope.organization_id
    return (
        select(GrowMatchingClaim, GrowMatchingMilestone)
        .join(FinanceGrowProgram, FinanceGrowProgram.id == GrowMatchingClaim.program_id)
        .join(GrowMatchingMilestone, GrowMatchingMilestone.id == GrowMatchingClaim.milestone_id)
        .join(Membership, Membership.id == GrowMatchingClaim.membership_id)
        .outerjoin(local_group, local_group.id == Membership.group_id)
        .where(
            GrowMatchingClaim.review_cbo_id == cbo_id,
            FinanceGrowProgram.publisher_organization_id.in_({*grant.scope.ancestry, cbo_id}),
            Membership.user_id == GrowMatchingClaim.subject_id,
            Membership.cbo_id == cbo_id,
            Membership.state == "active",
            Membership.starts_at <= now,
            or_(Membership.expires_at.is_(None), Membership.expires_at > now),
            or_(
                Membership.group_id.is_(None),
                (local_group.parent_id == cbo_id)
                & (local_group.kind == "group")
                & (local_group.state == "active"),
            ),
            ~func.uvse_finance_group_same_person(actor.user_id, GrowMatchingClaim.subject_id),
            ~func.uvse_finance_group_same_person(actor.user_id, GrowMatchingMilestone.approved_by),
        )
    )


def _active_matching_review_candidates(
    statement: Select[GrowMatchingClaim, GrowMatchingMilestone], limit: int
) -> Select[GrowMatchingClaim, GrowMatchingMilestone]:
    return (
        statement.where(
            ~select(GrowMatchingVerification.claim_id)
            .where(GrowMatchingVerification.claim_id == GrowMatchingClaim.id)
            .exists()
        )
        .order_by(GrowMatchingClaim.id)
        # A small bounded lookahead absorbs candidates invalidated while waiting for locks.
        .limit(limit + 11)
    )


def _visible_matching_review_candidate(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    grant: AssignmentSnapshot,
    programs: Mapping[UUID, FinanceGrowProgram],
    row: GrowMatchingClaim,
    milestone: GrowMatchingMilestone,
) -> bool:
    program = programs.get(row.program_id)
    if program is None or program.publisher_organization_id not in {
        *grant.scope.ancestry,
        grant.scope.organization_id,
    }:
        return False
    try:
        return _claim_verifier(workflow, actor, program, row, milestone) == grant
    except JourneyError as error:
        if error.code in {
            "grow_matching_verifier_denied",
            "grow_program_catalogue_membership_required",
            "grow_program_enrollment_scope_unavailable",
        }:
            return False
        raise


def _matching_review_page(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    grant: AssignmentSnapshot,
    programs: Mapping[UUID, FinanceGrowProgram],
    cursor: Row[GrowMatchingClaim, GrowMatchingMilestone] | None,
    candidates: Sequence[Row[GrowMatchingClaim, GrowMatchingMilestone]],
    limit: int,
) -> tuple[list[tuple[GrowMatchingClaim, GrowMatchingMilestone]], UUID | None]:
    # A previously visible claim may be reviewed before its next page is read.
    # It remains a valid anchor while the same reviewer can still see the claim.
    if cursor is not None and not _visible_matching_review_candidate(
        workflow, actor, grant, programs, *cursor
    ):
        raise JourneyError("grow_matching_claim_cursor_invalid", 422)
    visible: list[tuple[GrowMatchingClaim, GrowMatchingMilestone]] = []
    for row, milestone in candidates:
        if _visible_matching_review_candidate(workflow, actor, grant, programs, row, milestone):
            if workflow.session.get(GrowMatchingVerification, row.id) is None:
                visible.append((row, milestone))
                if len(visible) > limit:
                    break
    # All candidate locks are held now. Recheck the time-sensitive eligibility
    # after earlier cases may have waited on a later candidate's locks.
    checked_ids = {row.id for row, _ in visible}
    if cursor is not None:
        checked_ids.add(cursor[0].id)
    current_ids = set(
        workflow.session.scalars(
            _matching_review_candidates(workflow, actor, grant)
            .with_only_columns(GrowMatchingClaim.id)
            .where(GrowMatchingClaim.id.in_(checked_ids))
        )
    )
    if cursor is not None and cursor[0].id not in current_ids:
        raise JourneyError("grow_matching_claim_cursor_invalid", 422)
    visible = [(row, milestone) for row, milestone in visible if row.id in current_ids]
    if _matching_cbo_reviewer_assignment(workflow, actor) != grant:
        raise JourneyError("grow_matching_verifier_denied", 403)
    _require_live_actor(workflow, actor)
    return visible[:limit], visible[limit - 1][0].id if len(visible) > limit else None


@router.get(
    "/admin/grow/programs/{program_id}/matching-claims",
    response_model=MatchingClaimReviewPage,
)
def list_matching_claims_for_cbo_verification(
    program_id: UUID,
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> MatchingClaimReviewPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingClaimReviewPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)

        def read() -> MatchingClaimReviewPage:
            program = _program(session, program_id, missing_code="grow_program_catalogue_not_found")
            grant = _matching_cbo_reviewer_assignment(workflow, actor)
            if program.publisher_organization_id not in {
                *grant.scope.ancestry,
                grant.scope.organization_id,
            }:
                raise JourneyError("grow_program_catalogue_not_found", 404)
            statement = _matching_review_candidates(workflow, actor, grant).where(
                GrowMatchingClaim.program_id == program.id
            )
            cursor = None
            if after is not None:
                cursor = session.execute(
                    statement.where(GrowMatchingClaim.id == after)
                ).one_or_none()
                if cursor is None:
                    raise JourneyError("grow_matching_claim_cursor_invalid", 422)
                statement = statement.where(GrowMatchingClaim.id > after)
            candidates = session.execute(_active_matching_review_candidates(statement, limit)).all()
            visible, next_after = _matching_review_page(
                workflow, actor, grant, {program.id: program}, cursor, candidates, limit
            )
            return MatchingClaimReviewPage(
                items=[
                    MatchingClaimReviewItem(
                        member_id=row.subject_id,
                        claim=_claim_view(row, milestone, None),
                    )
                    for row, milestone in visible
                ],
                next_after=next_after,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(
    "/admin/grow/programs/{program_id}/matching-claims/{claim_id}",
    response_model=MatchingClaimView,
)
def read_matching_claim_for_cbo_verification(
    program_id: UUID, claim_id: UUID, request: Request, response: Response
) -> MatchingClaimView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingClaimView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> MatchingClaimView:
            actor = _actor(workflow, Audience.ADMIN)
            program = _program(session, program_id)
            row, milestone = _claim(session, program_id, claim_id, lock=True)
            grant = _claim_verifier(workflow, actor, program, row, milestone)
            verification = session.get(GrowMatchingVerification, row.id)
            if _selected_assignment(workflow, actor) != grant:
                raise JourneyError("grow_matching_verifier_denied", 403)
            return _claim_view(row, milestone, verification)

        return command(request, session, read)

    return execute(request, run)


def _download_matching_claim_evidence(
    audience: Audience, program_id: UUID, claim_id: UUID, request: Request
) -> Response:
    def run(session: Session) -> Response:
        workflow = CompletionWorkflow(session, request)
        actor = _actor(workflow, audience)

        def read() -> Response:
            member = None
            try:
                program = _program(session, program_id)
                row, milestone = _claim(session, program_id, claim_id, lock=True)
                if audience is Audience.CLIENT:
                    if row.subject_id != actor.user_id:
                        raise JourneyError("grow_matching_evidence_unavailable", 404)
                    _lock_matching_identities(session, actor.user_id)
                    member = _require_grow_program_member(workflow, actor, program)
                    if member.id != row.membership_id or member.cbo_id != row.review_cbo_id:
                        raise JourneyError("grow_matching_evidence_unavailable", 404)
                    grant = None
                else:
                    grant = _matching_cbo_reviewer_assignment(workflow, actor)
                    if grant.scope.organization_id != row.review_cbo_id:
                        raise JourneyError("grow_matching_evidence_unavailable", 404)
                    if _claim_verifier(workflow, actor, program, row, milestone) != grant:
                        raise JourneyError("grow_matching_evidence_unavailable", 404)
            except JourneyError as error:
                if error.status == 404 or error.code in {
                    "grow_matching_verifier_denied",
                    "grow_matching_authority_denied",
                }:
                    raise JourneyError("grow_matching_evidence_unavailable", 404) from None
                raise
            content, media_type = open_claim_file(workflow, row)
            if grant is not None:
                if _claim_verifier(workflow, actor, program, row, milestone) != grant:
                    raise JourneyError("grow_matching_evidence_unavailable", 404)
            elif _require_grow_program_member(workflow, actor, program) != member:
                raise JourneyError("grow_matching_evidence_unavailable", 404)
            _require_live_actor(workflow, actor)
            append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action=CBO_EVIDENCE_READ
                if grant
                else "finance.grow.matching.own_claim_evidence_read",
                resource_type=CLAIM_RESOURCE,
                resource_id=row.id,
                scope_id=row.review_cbo_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "terms_sha256": f"sha256:{row.claim_sha256}",
                    **({"assignment_id": str(grant.id)} if grant else {}),
                },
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

        return command(request, session, read)

    return execute(request, run)


@router.get(
    "/client" + _CLAIM_EVIDENCE,
    responses=_EVIDENCE_DOWNLOAD,
    response_class=Response,
)
def read_own_matching_claim_evidence(
    program_id: UUID, claim_id: UUID, request: Request
) -> Response:
    return _download_matching_claim_evidence(Audience.CLIENT, program_id, claim_id, request)


@router.get(
    "/admin" + _CLAIM_EVIDENCE,
    responses=_EVIDENCE_DOWNLOAD,
    response_class=Response,
)
def read_matching_claim_evidence_for_review(
    program_id: UUID, claim_id: UUID, request: Request
) -> Response:
    return _download_matching_claim_evidence(Audience.ADMIN, program_id, claim_id, request)


@router.put(
    "/admin/grow/programs/{program_id}/matching-claims/{claim_id}/verification",
    response_model=MatchingClaimView,
)
def verify_matching_claim(
    program_id: UUID,
    claim_id: UUID,
    body: VerifyMatchingClaimRequest,
    request: Request,
    response: Response,
) -> MatchingClaimView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingClaimView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def verify() -> MatchingClaimView:
            actor = _actor(workflow, Audience.ADMIN)
            program = _program(session, program_id)
            row, milestone = _claim(session, program_id, claim_id, lock=True)
            grant = _claim_verifier(workflow, actor, program, row, milestone)
            if body.claim_sha256 != row.claim_sha256:
                raise JourneyError("grow_matching_claim_revision_conflict", 409)
            if (
                body.decision == "verified" and not 0 < body.eligible_minor <= row.expense_minor
            ) or (body.decision == "declined" and body.eligible_minor != 0):
                raise JourneyError("grow_matching_eligible_expense_invalid", 422)
            prior = session.get(GrowMatchingVerification, row.id)
            if prior is not None:
                if not (
                    prior.verified_by == actor.user_id
                    and prior.verified_assignment_id == grant.id
                    and prior.decision == body.decision
                    and prior.eligible_minor == body.eligible_minor
                    and prior.evidence_id == body.evidence_id
                    and prior.evidence_sha256 == body.evidence_sha256
                ):
                    raise JourneyError("grow_matching_verification_already_recorded", 409)
                if _selected_assignment(workflow, actor) != grant:
                    raise JourneyError("grow_matching_verifier_denied", 403)
                return _claim_view(row, milestone, prior)
            if body.evidence_id != row.evidence_id or body.evidence_sha256 != row.evidence_sha256:
                raise JourneyError("grow_matching_claim_revision_conflict", 409)
            require_claim_file(
                session,
                MatchingClaimFileScope.from_claim(row),
                row.evidence_id,
                row.evidence_sha256,
            )
            read_audit_id = require_evidence_review(session, row, actor.user_id, grant.id)
            proof_digest = _digest(
                "uvse.grow.match.verification.v1",
                row.claim_sha256,
                body.decision,
                str(body.eligible_minor),
                str(body.evidence_id),
                body.evidence_sha256,
            )
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.grow.matching.claim_verified",
                resource_type="finance_grow_matching_claim",
                resource_id=row.id,
                scope_id=row.review_cbo_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "terms_sha256": f"sha256:{proof_digest}",
                    "state": body.decision,
                    "assignment_id": str(grant.id),
                },
            )
            verification = GrowMatchingVerification(
                claim_id=row.id,
                verified_by=actor.user_id,
                verified_assignment_id=grant.id,
                decision=body.decision,
                eligible_minor=body.eligible_minor,
                claim_sha256=row.claim_sha256,
                evidence_id=body.evidence_id,
                evidence_sha256=body.evidence_sha256,
                verified_at=_catalogue_now(workflow),
                evidence_read_audit_id=read_audit_id,
                audit_id=audit.id,
            )
            session.add(verification)
            session.flush()
            if _selected_assignment(workflow, actor) != grant:
                raise JourneyError("grow_matching_verifier_denied", 403)
            return _claim_view(row, milestone, verification)

        return command(request, session, verify)

    return execute(request, run)
