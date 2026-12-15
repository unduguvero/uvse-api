"""Private CBO-wide queue for independently reviewing Grow matching claims."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_grow_matching import (
    MatchingClaimView,
    _actor,
    _claim_verifier,
    _claim_view,
    _matching_cbo_reviewer_assignment,
    _require_live_actor,
)
from uvse_api.api.journeys.finance_grow_program_catalogue import _catalogue_now
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.programs.matching_models import (
    GrowMatchingClaim,
    GrowMatchingMilestone,
    GrowMatchingVerification,
)
from uvse_api.domains.finance.programs.models import FinanceGrowProgram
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


def _authorized_publishers(grant: AssignmentSnapshot) -> set[UUID]:
    return {*grant.scope.ancestry, grant.scope.organization_id}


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

        def read() -> GrowMatchingCboQueuePage:
            actor = _actor(workflow, Audience.ADMIN)
            preliminary = _preselected_reviewer_assignment(workflow, actor)
            allowed_publishers = _authorized_publishers(preliminary)

            cursor = None
            if after is not None:
                cursor = session.scalar(
                    select(GrowMatchingClaim)
                    .join(
                        FinanceGrowProgram,
                        FinanceGrowProgram.id == GrowMatchingClaim.program_id,
                    )
                    .where(
                        GrowMatchingClaim.id == after,
                        GrowMatchingClaim.review_cbo_id == preliminary.scope.organization_id,
                        FinanceGrowProgram.publisher_organization_id.in_(allowed_publishers),
                    )
                )
                if cursor is None:
                    raise JourneyError("grow_matching_claim_cursor_invalid", 422)

            candidates_statement = (
                select(GrowMatchingClaim, GrowMatchingMilestone)
                .join(
                    FinanceGrowProgram,
                    FinanceGrowProgram.id == GrowMatchingClaim.program_id,
                )
                .join(
                    GrowMatchingMilestone,
                    GrowMatchingMilestone.id == GrowMatchingClaim.milestone_id,
                )
                .where(
                    GrowMatchingClaim.review_cbo_id == preliminary.scope.organization_id,
                    FinanceGrowProgram.publisher_organization_id.in_(allowed_publishers),
                    ~select(GrowMatchingVerification.claim_id)
                    .where(GrowMatchingVerification.claim_id == GrowMatchingClaim.id)
                    .exists(),
                )
                .order_by(GrowMatchingClaim.id)
                .limit(limit + 1)
            )
            if cursor is not None:
                candidates_statement = candidates_statement.where(GrowMatchingClaim.id > cursor.id)
            candidates = session.execute(candidates_statement).all()

            # Lock every candidate program in a stable order before the verifier takes
            # claimant/approver identity locks. This keeps the established
            # program-before-identity lock order across a multi-program queue page.
            candidate_program_ids = sorted({row.program_id for row, _ in candidates})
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

            visible: list[GrowMatchingCboQueueItem] = []
            for row, milestone in candidates[:limit]:
                program = programs.get(row.program_id)
                if program is None or program.publisher_organization_id not in allowed_publishers:
                    continue
                try:
                    _claim_verifier(workflow, actor, program, row, milestone)
                except JourneyError as error:
                    if error.code in {
                        "grow_matching_verifier_denied",
                        "grow_program_enrollment_scope_unavailable",
                    }:
                        continue
                    raise
                verification = session.get(GrowMatchingVerification, row.id)
                if verification is not None:
                    continue
                visible.append(
                    GrowMatchingCboQueueItem(
                        program_id=row.program_id,
                        member_id=row.subject_id,
                        claim=_claim_view(row, milestone, verification),
                    )
                )

            if _matching_cbo_reviewer_assignment(workflow, actor) != grant:
                raise JourneyError("grow_matching_verifier_denied", 403)
            _require_live_actor(workflow, actor)
            return GrowMatchingCboQueuePage(
                items=visible,
                next_after=candidates[limit - 1][0].id if len(candidates) > limit else None,
            )

        return command(request, session, read)

    result = execute(request, run)
    if isinstance(result, JSONResponse):
        result.headers["Cache-Control"] = "no-store"
    return result
