"""Sponsor-scoped read queue for Grow matching budget funding intents."""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_grow_matching import (
    _actor,
    _lock_matching_identities,
    _program,
)
from uvse_api.api.journeys.finance_grow_matching_budgets import (
    MatchingBudgetIntentView,
    _budget,
    _require_sponsor,
)
from uvse_api.api.journeys.finance_grow_program_catalogue import _catalogue_now
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.programs.matching_budget_models import (
    GrowMatchingBudgetDecision,
    GrowMatchingBudgetIntent,
    GrowMatchingBudgetPosting,
)
from uvse_api.domains.iam.contracts import Audience

router = APIRouter(
    prefix="/admin/grow/programs/{program_id}/versions/{version_id}/matching-budget",
    tags=["Grow matching budgets"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)


class MatchingBudgetFundingQueueItem(MatchingBudgetIntentView):
    can_decide: bool


class MatchingBudgetFundingQueuePage(Contract):
    items: list[MatchingBudgetFundingQueueItem]
    next_after: UUID | None


@router.get("/funding", response_model=MatchingBudgetFundingQueuePage)
def read_matching_budget_funding_queue(
    program_id: UUID,
    version_id: UUID,
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> MatchingBudgetFundingQueuePage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingBudgetFundingQueuePage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> MatchingBudgetFundingQueuePage:
            actor = _actor(workflow, Audience.ADMIN)
            program = _program(session, program_id)
            _lock_matching_identities(session, actor.user_id)
            budget = _budget(workflow, program_id, version_id)
            grant = _require_sponsor(workflow, actor, program)
            if budget is None:
                raise JourneyError("grow_matching_budget_funding_not_found", 404)
            if (
                grant.scope.organization_id != budget.sponsor_id
                or grant.role.value != f"{budget.sponsor_kind}_admin"
            ):
                raise JourneyError("grow_matching_sponsor_authority_denied", 403)

            cursor: GrowMatchingBudgetIntent | None = None
            if after is not None:
                cursor = session.scalar(
                    select(GrowMatchingBudgetIntent).where(
                        GrowMatchingBudgetIntent.id == after,
                        GrowMatchingBudgetIntent.budget_id == budget.id,
                    )
                )
                if cursor is None:
                    raise JourneyError("grow_matching_budget_funding_not_found", 404)

            query = (
                select(GrowMatchingBudgetIntent)
                .where(GrowMatchingBudgetIntent.budget_id == budget.id)
                .order_by(
                    GrowMatchingBudgetIntent.requested_at.desc(),
                    GrowMatchingBudgetIntent.id.desc(),
                )
            )
            if after is not None and cursor is not None:
                query = query.where(
                    or_(
                        GrowMatchingBudgetIntent.requested_at < cursor.requested_at,
                        and_(
                            GrowMatchingBudgetIntent.requested_at == cursor.requested_at,
                            GrowMatchingBudgetIntent.id < cursor.id,
                        ),
                    )
                )
            rows = list(session.scalars(query.limit(limit + 1)))
            has_more = len(rows) > limit
            rows = rows[:limit]
            if not rows:
                return MatchingBudgetFundingQueuePage(items=[], next_after=None)

            intent_ids = [row.id for row in rows]
            decisions: dict[UUID, list[GrowMatchingBudgetDecision]] = {}
            for choice in session.scalars(
                select(GrowMatchingBudgetDecision).where(
                    GrowMatchingBudgetDecision.intent_id.in_(intent_ids)
                )
            ):
                decisions.setdefault(choice.intent_id, []).append(choice)
            postings = {
                posting.intent_id: posting
                for posting in session.scalars(
                    select(GrowMatchingBudgetPosting).where(
                        GrowMatchingBudgetPosting.intent_id.in_(intent_ids)
                    )
                )
            }
            holds = {
                hold.id: hold
                for hold in session.scalars(
                    select(FinanceHold).where(FinanceHold.id.in_([row.hold_id for row in rows]))
                )
            }
            now = _catalogue_now(workflow)
            items: list[MatchingBudgetFundingQueueItem] = []
            for intent in rows:
                intent_decisions = decisions.get(intent.id, [])
                posting = postings.get(intent.id)
                hold = holds[intent.hold_id]
                state: Literal["pending", "funded", "declined", "expired"]
                if posting is not None:
                    state = "funded"
                elif any(choice.decision == "declined" for choice in intent_decisions):
                    state = "declined"
                elif hold.state == "expired":
                    state = "expired"
                else:
                    state = "pending"
                approved = sum(choice.decision == "approved" for choice in intent_decisions)
                interested = (
                    intent.requester_id,
                    *(choice.reviewer_id for choice in intent_decisions),
                )
                independent = not GroupDecisionConflicts(
                    workflow.person_links, interested
                ).interested(actor.user_id)
                can_decide = (
                    state == "pending"
                    and now < intent.expires_at
                    and approved < intent.approvals_required
                    and independent
                )
                items.append(
                    MatchingBudgetFundingQueueItem(
                        intent_id=intent.id,
                        request_sha256=intent.request_sha256,
                        amount_minor=str(intent.amount_minor),
                        state=state,
                        approvals_required=intent.approvals_required,
                        approvals_recorded=approved,
                        expires_at=intent.expires_at,
                        journal_batch_id=posting.journal_batch_id if posting is not None else None,
                        can_decide=can_decide,
                    )
                )
            return MatchingBudgetFundingQueuePage(
                items=items,
                next_after=rows[-1].id if has_more else None,
            )

        return command(request, session, read)

    return execute(request, run)
