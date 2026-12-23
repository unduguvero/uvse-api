"""Private CBO-wide queue for independently reviewing Grow matching claims."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_grow_matching import (
    MatchingClaimView,
    _active_matching_review_candidates,
    _actor,
    _claim_view,
    _matching_cbo_reviewer_assignment,
    _matching_review_candidates,
    _matching_review_page,
)
from uvse_api.api.journeys.finance_grow_program_catalogue import _catalogue_now
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.programs.matching_models import (
    GrowMatchingClaim,
    GrowMatchingMilestone,
)
from uvse_api.domains.finance.programs.models import (
    FinanceGrowProgram,
    FinanceGrowProgramVersion,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import AssignmentSnapshot, ScopedRole

router = APIRouter(
    tags=["Grow matching milestones"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)


class GrowMatchingCboQueueItem(Contract):
    program_id: UUID
    member_id: UUID
    claim: MatchingClaimView


class GrowMatchingCboQueuePage(Contract):
    items: list[GrowMatchingCboQueueItem]
    next_after: UUID | None


class GrowMatchingCboVerificationContext(Contract):
    program_title: str
    program_version: int
    eligibility: str
    milestone_code: str
    milestone_opens_at: AwareDatetime
    milestone_closes_at: AwareDatetime
    match_cap_bps: int
    maximum_award_minor: str


class GrowMatchingCboReviewQueueItem(Contract):
    program_id: UUID
    member_id: UUID
    claim: MatchingClaimView
    verification_context: GrowMatchingCboVerificationContext


class GrowMatchingCboReviewQueuePage(Contract):
    items: list[GrowMatchingCboReviewQueueItem]
    next_after: UUID | None


def _preselected_reviewer_assignment(
    workflow: CompletionWorkflow, actor: AuthenticatedActor
) -> AssignmentSnapshot:
    """Read the selected scope without locking it before program rows are locked."""
    selected_id = workflow.session.scalar(
        select(IdentitySession.assignment_id).where(
            IdentitySession.id == actor.session_id,
            IdentitySession.user_id == actor.user_id,
        )
    )
    assignment = (
        workflow.organizations.assignment(
            selected_id, actor.user_id, now=_catalogue_now(workflow), lock=False
        )
        if selected_id is not None
        else None
    )
    if assignment is None or assignment.role is not ScopedRole.CBO_ADMIN:
        raise JourneyError("grow_matching_verifier_denied", 403)
    if not workflow.authorizer.authorize(
        # This scope is preliminary only; `_matching_cbo_reviewer_assignment` locks
        # and rechecks it after candidate program locks are acquired.
        actor,
        "finance.contribution.manage",
        ResourceScope(
            "organization",
            resource_id=assignment.scope.organization_id,
            organization_id=assignment.scope.organization_id,
            tenant_id=assignment.scope.foundation_id,
        ),
    ):
        raise JourneyError("grow_matching_verifier_denied", 403)
    return assignment


def _selected_cbo_matching_page(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    *,
    after: UUID | None,
    limit: int,
) -> tuple[list[tuple[GrowMatchingClaim, GrowMatchingMilestone]], UUID | None]:
    session = workflow.session
    preliminary = _preselected_reviewer_assignment(workflow, actor)
    statement = _matching_review_candidates(workflow, actor, preliminary)

    cursor = None
    if after is not None:
        cursor = session.execute(statement.where(GrowMatchingClaim.id == after)).one_or_none()
        if cursor is None:
            raise JourneyError("grow_matching_claim_cursor_invalid", 422)
        statement = statement.where(GrowMatchingClaim.id > after)
    candidates = session.execute(_active_matching_review_candidates(statement, limit)).all()

    # Lock programs in stable order before taking claimant/approver identity locks.
    candidate_program_ids = {row.program_id for row, _ in candidates}
    if cursor is not None:
        candidate_program_ids.add(cursor[0].program_id)
    locked_programs = session.scalars(
        select(FinanceGrowProgram)
        .where(FinanceGrowProgram.id.in_(candidate_program_ids))
        .order_by(FinanceGrowProgram.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    programs = {program.id: program for program in locked_programs}

    grant = _matching_cbo_reviewer_assignment(workflow, actor)
    if grant != preliminary:
        raise JourneyError("grow_matching_verifier_denied", 403)

    return _matching_review_page(workflow, actor, grant, programs, cursor, candidates, limit)


def _load_verification_contexts(
    session: Session, visible: list[tuple[GrowMatchingClaim, GrowMatchingMilestone]]
) -> dict[UUID, GrowMatchingCboVerificationContext]:
    if not visible:
        return {}

    claims = {claim.id: claim for claim, _ in visible}
    rows = session.execute(
        select(
            GrowMatchingClaim.id,
            GrowMatchingClaim.program_id,
            GrowMatchingClaim.version_id,
            GrowMatchingClaim.milestone_id,
            FinanceGrowProgramVersion.title,
            FinanceGrowProgramVersion.version,
            FinanceGrowProgramVersion.eligibility,
            GrowMatchingMilestone.code,
            GrowMatchingMilestone.opens_at,
            GrowMatchingMilestone.closes_at,
            GrowMatchingMilestone.cap_bps,
            GrowMatchingMilestone.maximum_award_minor,
        )
        .join(
            FinanceGrowProgramVersion,
            (FinanceGrowProgramVersion.id == GrowMatchingClaim.version_id)
            & (FinanceGrowProgramVersion.program_id == GrowMatchingClaim.program_id),
        )
        .join(
            GrowMatchingMilestone,
            (GrowMatchingMilestone.id == GrowMatchingClaim.milestone_id)
            & (GrowMatchingMilestone.program_id == GrowMatchingClaim.program_id)
            & (GrowMatchingMilestone.version_id == GrowMatchingClaim.version_id),
        )
        .where(GrowMatchingClaim.id.in_(claims))
        .where(FinanceGrowProgramVersion.state == "published")
    ).all()

    contexts: dict[UUID, GrowMatchingCboVerificationContext] = {}
    for row in rows:
        claim = claims.get(row.id)
        if (
            claim is None
            or claim.program_id != row.program_id
            or claim.version_id != row.version_id
            or claim.milestone_id != row.milestone_id
        ):
            raise JourneyError("grow_matching_verification_context_unavailable", 503)
        contexts[row.id] = GrowMatchingCboVerificationContext(
            program_title=row.title,
            program_version=row.version,
            eligibility=row.eligibility,
            milestone_code=row.code,
            milestone_opens_at=row.opens_at,
            milestone_closes_at=row.closes_at,
            match_cap_bps=row.cap_bps,
            maximum_award_minor=str(row.maximum_award_minor),
        )
    if contexts.keys() != claims.keys():
        raise JourneyError("grow_matching_verification_context_unavailable", 503)
    return contexts


@router.get("/admin/grow/matching-claims", response_model=GrowMatchingCboQueuePage)
def list_matching_claims_for_selected_cbo(
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> GrowMatchingCboQueuePage | JSONResponse:
    """List pending claims from the selected CBO's authorized sponsor ancestry."""
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> GrowMatchingCboQueuePage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)

        def read() -> GrowMatchingCboQueuePage:
            visible, next_after = _selected_cbo_matching_page(
                workflow, actor, after=after, limit=limit
            )
            return GrowMatchingCboQueuePage(
                items=[
                    GrowMatchingCboQueueItem(
                        program_id=row.program_id,
                        member_id=row.subject_id,
                        claim=_claim_view(row, milestone, None),
                    )
                    for row, milestone in visible
                ],
                next_after=next_after,
            )

        return command(request, session, read)

    result = execute(request, run)
    if isinstance(result, JSONResponse):
        result.headers["Cache-Control"] = "no-store"
    return result


@router.get(
    "/admin/grow/matching-claims/review",
    response_model=GrowMatchingCboReviewQueuePage,
)
def list_matching_claims_for_selected_cbo_review(
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> GrowMatchingCboReviewQueuePage | JSONResponse:
    """List CBO claims with immutable programme and milestone review context."""
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> GrowMatchingCboReviewQueuePage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)

        def read() -> GrowMatchingCboReviewQueuePage:
            visible, next_after = _selected_cbo_matching_page(
                workflow, actor, after=after, limit=limit
            )
            contexts = _load_verification_contexts(session, visible)
            return GrowMatchingCboReviewQueuePage(
                items=[
                    GrowMatchingCboReviewQueueItem(
                        program_id=row.program_id,
                        member_id=row.subject_id,
                        claim=_claim_view(row, milestone, None),
                        verification_context=contexts[row.id],
                    )
                    for row, milestone in visible
                ],
                next_after=next_after,
            )

        return command(request, session, read)

    result = execute(request, run)
    if isinstance(result, JSONResponse):
        result.headers["Cache-Control"] = "no-store"
    return result
