"""Sandbox discovery of reviewed investment disclosures for members."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_restrictions import BlockerCode, selected_member_eligibility
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.investments.models import InvestmentScopeKind
from uvse_api.domains.finance.investments.service import read_investment_catalogue
from uvse_api.domains.iam.contracts import Audience

router = APIRouter(
    tags=["Grow investment catalogue"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 422, 429, 503)},
)


class InvestmentOpportunityView(Contract):
    opportunity_id: UUID
    version_id: UUID
    version: int
    scope_organization_id: UUID
    scope_kind: InvestmentScopeKind
    title: str
    sponsor_name: str
    provider_name: str
    terms: str
    terms_sha256: str
    risk_disclosure: str
    risk_sha256: str
    effective_at: datetime
    expires_at: datetime


class InvestmentCatalogueView(Contract):
    items: list[InvestmentOpportunityView]
    next_after: UUID | None
    member_financial_blockers: list[BlockerCode]
    investment_actions_enabled: Literal[False] = False


@router.get("/client/grow/investment-opportunities", response_model=InvestmentCatalogueView)
def list_client_investment_opportunities(
    request: Request,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=50)] = 25,
    after: UUID | None = None,
) -> InvestmentCatalogueView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> InvestmentCatalogueView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        settings = workflow.settings
        if settings.environment != "test" and not is_local_sandbox(settings):
            raise JourneyError("investment_catalogue_sandbox_unavailable", 503)
        workflow.budget("finance_investment_catalogue_read", str(actor.user_id), limit=30)

        def read() -> InvestmentCatalogueView:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            eligibility = selected_member_eligibility(workflow, actor, now=now, lock=True)
            rows = read_investment_catalogue(
                session,
                foundation_id=eligibility.membership.scope.foundation_id,
                branch_id=eligibility.branch_organization_id,
                now=now,
                limit=limit + 1,
                after=after,
            )
            items = [
                InvestmentOpportunityView(
                    opportunity_id=opportunity.id,
                    version_id=version.id,
                    version=version.version,
                    scope_organization_id=opportunity.scope_organization_id,
                    scope_kind=opportunity.scope_kind,
                    title=version.title,
                    sponsor_name=version.sponsor_name,
                    provider_name=version.provider_name,
                    terms=version.terms,
                    terms_sha256=version.terms_sha256,
                    risk_disclosure=version.risk_disclosure,
                    risk_sha256=version.risk_sha256,
                    effective_at=version.effective_at,
                    expires_at=version.expires_at,
                )
                for opportunity, version in rows[:limit]
            ]
            return InvestmentCatalogueView(
                items=items,
                next_after=items[-1].opportunity_id if len(rows) > limit else None,
                member_financial_blockers=list(eligibility.status.pending_requirements),
            )

        return command(request, session, read)

    return execute(request, run)
