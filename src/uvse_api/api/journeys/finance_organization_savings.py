"""Assignment-scoped statements for Group, CBO and reserve savings."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.savings.service import (
    OrganizationSavingsPurpose,
    OrganizationSavingsState,
    read_organization_savings_statement,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.organizations.contracts import OrganizationKind, ScopedRole

router = APIRouter(
    tags=["Organization savings"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 409, 422, 429)},
)

_OWNER_ROLES: dict[str, OrganizationKind] = {
    ScopedRole.GROUP_LEADER: OrganizationKind.GROUP,
    ScopedRole.CBO_ADMIN: OrganizationKind.CBO,
    ScopedRole.BRANCH_ADMIN: OrganizationKind.BRANCH,
    ScopedRole.FOUNDATION_ADMIN: OrganizationKind.FOUNDATION,
}


class OrganizationSavingsEntryView(Contract):
    entry_id: UUID
    posted_at: datetime
    direction: Literal["debit", "credit"]
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]*$")]


class OrganizationSavingsStatementView(Contract):
    organization_id: UUID
    organization_kind: OrganizationKind
    purpose: OrganizationSavingsPurpose
    state: OrganizationSavingsState
    currency: Literal["KES"] = "KES"
    posted_minor: Annotated[str, Field(pattern=r"^(0|[1-9][0-9]*)$")]
    items: list[OrganizationSavingsEntryView]
    next_before: UUID | None


@router.get(
    "/admin/finance/organizations/{organization_id}/savings",
    response_model=OrganizationSavingsStatementView,
)
def read_admin_organization_savings(
    organization_id: UUID,
    request: Request,
    response: Response,
    before: UUID | None = None,
    limit: int = Query(default=20, ge=1, le=50),
) -> OrganizationSavingsStatementView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> OrganizationSavingsStatementView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_organization_savings_read", str(actor.user_id), limit=30)

        def read() -> OrganizationSavingsStatementView:
            selected = workflow.session_view(actor)
            expected_kind = _OWNER_ROLES.get(selected.role)
            if selected.organization_id != organization_id or expected_kind is None:
                raise JourneyError("finance_organization_savings_scope_denied", 403)
            scope = workflow.organizations.scope(organization_id)
            if scope is None or scope.kind != expected_kind:
                raise JourneyError("finance_organization_savings_scope_denied", 403)
            try:
                statement = read_organization_savings_statement(
                    session, scope=scope, before=before, limit=limit
                )
            except ValueError as error:
                workflow.session_view(actor)
                code = str(error)
                if code == "finance_organization_savings_cursor_invalid":
                    raise JourneyError(code, 422) from None
                if code == "finance_organization_savings_reconciliation_required":
                    raise JourneyError(code, 409) from None
                raise
            workflow.session_view(actor)
            return OrganizationSavingsStatementView(
                organization_id=organization_id,
                organization_kind=scope.kind,
                purpose=statement.purpose,
                state=statement.state,
                posted_minor=str(statement.posted_minor),
                items=[
                    OrganizationSavingsEntryView(
                        entry_id=item.entry_id,
                        posted_at=item.posted_at,
                        direction=item.direction,
                        amount_minor=str(item.amount_minor),
                    )
                    for item in statement.entries
                ],
                next_before=statement.next_before,
            )

        return command(request, session, read)

    return execute(request, run)
