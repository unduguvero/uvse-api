"""Read-only audience and assignment scoped finance overview and statements."""

from datetime import datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import (
    ensure_organization_wallet,
    ensure_personal_wallet,
)
from uvse_api.domains.iam.contracts import Audience, ResourceScope
from uvse_api.domains.organizations.contracts import OrganizationKind

router = APIRouter(
    tags=["Finance"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 422, 429, 503)},
)


class FinanceWalletView(Contract):
    wallet_id: UUID
    owner_kind: Literal["personal", "cbo", "group"]
    organization_id: UUID | None
    organization_name: str | None
    currency: Literal["KES"]
    posted_minor: Annotated[str, Field(pattern=r"^(0|[1-9][0-9]*)$")]
    held_minor: Annotated[str, Field(pattern=r"^(0|[1-9][0-9]*)$")]
    available_minor: Annotated[str, Field(pattern=r"^(0|[1-9][0-9]*)$")]
    version: int


class FinanceStatementItem(Contract):
    entry_id: UUID
    posted_at: datetime
    direction: Literal["debit", "credit"]
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]*$")]
    operation: str


class FinanceMetricsView(Contract):
    period_days: Literal[30] = 30
    inflow_minor: Annotated[str, Field(pattern=r"^(0|[1-9][0-9]*)$")]
    outflow_minor: Annotated[str, Field(pattern=r"^(0|[1-9][0-9]*)$")]


class FinanceOverviewResponse(Contract):
    wallet: FinanceWalletView
    metrics: FinanceMetricsView
    items: list[FinanceStatementItem]
    next_cursor: UUID | None


def _overview(
    request: Request,
    response: Response,
    audience: Audience,
    cursor: UUID | None,
    limit: int,
    organization_id: UUID | None = None,
    search: str | None = None,
    direction: Literal["debit", "credit"] | None = None,
) -> FinanceOverviewResponse | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceOverviewResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(audience, business=True)
        workflow.budget("finance_read", str(actor.user_id), limit=60)

        def read() -> FinanceOverviewResponse:
            selected = workflow.session_view(actor)
            if audience == Audience.CLIENT:
                if selected.membership_id is None:
                    raise PermissionError("finance_wallet_scope_denied")
                wallet = session.scalar(
                    select(FinanceWallet).where(FinanceWallet.identity_id == actor.user_id)
                )
                if wallet is None:
                    wallet = ensure_personal_wallet(session, identity_id=actor.user_id)
                    append_audit(
                        session,
                        actor_type="user",
                        actor_id=actor.user_id,
                        action="finance.wallet.provisioned",
                        resource_type="finance_wallet",
                        resource_id=wallet.id,
                        request_id=workflow.request_id,
                        outcome="success",
                        details={"purpose": "personal"},
                    )
                owner_kind: Literal["personal", "cbo", "group"] = "personal"
                wallet_organization_id, organization_name = None, None
            else:
                target_id = organization_id or selected.organization_id
                if target_id is None:
                    raise PermissionError("finance_wallet_scope_denied")
                scope = workflow.organizations.scope(target_id, lock=True)
                if scope is None or scope.kind not in {
                    OrganizationKind.CBO,
                    OrganizationKind.GROUP,
                }:
                    raise PermissionError("finance_wallet_scope_denied")
                if not workflow.authorizer.authorize(
                    actor,
                    "organizations.read",
                    ResourceScope(
                        "organization",
                        resource_id=scope.organization_id,
                        organization_id=scope.organization_id,
                        tenant_id=scope.foundation_id,
                    ),
                ):
                    raise PermissionError("finance_wallet_scope_denied")
                wallet = session.scalar(
                    select(FinanceWallet).where(
                        FinanceWallet.organization_id == scope.organization_id,
                        FinanceWallet.purpose == "general",
                    )
                )
                if wallet is None:
                    wallet = ensure_organization_wallet(session, scope=scope)
                    append_audit(
                        session,
                        actor_type="user",
                        actor_id=actor.user_id,
                        action="finance.wallet.provisioned",
                        resource_type="finance_wallet",
                        resource_id=wallet.id,
                        scope_id=scope.organization_id,
                        request_id=workflow.request_id,
                        outcome="success",
                        details={"purpose": "general"},
                    )
                owner_kind = "cbo" if scope.kind == OrganizationKind.CBO else "group"
                wallet_organization_id, organization_name = scope.organization_id, scope.name

            balance = session.get(FinanceWalletBalance, wallet.id)
            if balance is None:
                raise JourneyError("finance_wallet_balance_unavailable", 503)
            statement = (
                select(FinanceJournalEntry, FinanceJournalBatch)
                .join(
                    FinanceJournalBatch,
                    FinanceJournalBatch.id == FinanceJournalEntry.journal_batch_id,
                )
                .where(FinanceJournalEntry.account_id == wallet.ledger_account_id)
                .order_by(FinanceJournalBatch.posted_at.desc(), FinanceJournalEntry.id.desc())
            )
            if cursor is not None:
                cursor_row = session.execute(
                    select(FinanceJournalEntry, FinanceJournalBatch)
                    .join(
                        FinanceJournalBatch,
                        FinanceJournalBatch.id == FinanceJournalEntry.journal_batch_id,
                    )
                    .where(
                        FinanceJournalEntry.id == cursor,
                        FinanceJournalEntry.account_id == wallet.ledger_account_id,
                    )
                ).one_or_none()
                if cursor_row is None:
                    raise JourneyError("finance_cursor_invalid", 422)
                cursor_entry, cursor_batch = cursor_row
                statement = statement.where(
                    (FinanceJournalBatch.posted_at < cursor_batch.posted_at)
                    | (
                        (FinanceJournalBatch.posted_at == cursor_batch.posted_at)
                        & (FinanceJournalEntry.id < cursor_entry.id)
                    )
                )
            if search:
                escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                statement = statement.where(
                    FinanceJournalBatch.source_type.ilike(f"%{escaped}%", escape="\\")
                )
            if direction is not None:
                statement = statement.where(FinanceJournalEntry.direction == direction)
            rows = session.execute(statement.limit(limit + 1)).all()
            has_more = len(rows) > limit
            rows = rows[:limit]
            observed_at = session.scalar(select(func.clock_timestamp()))
            if observed_at is None:
                raise JourneyError("finance_clock_unavailable", 503)
            period_start = observed_at - timedelta(days=30)
            metrics = session.execute(
                select(
                    func.coalesce(
                        func.sum(
                            case(
                                (
                                    FinanceJournalEntry.direction == "credit",
                                    FinanceJournalEntry.amount_minor,
                                ),
                                else_=0,
                            )
                        ),
                        0,
                    ),
                    func.coalesce(
                        func.sum(
                            case(
                                (
                                    FinanceJournalEntry.direction == "debit",
                                    FinanceJournalEntry.amount_minor,
                                ),
                                else_=0,
                            )
                        ),
                        0,
                    ),
                )
                .join(
                    FinanceJournalBatch,
                    FinanceJournalBatch.id == FinanceJournalEntry.journal_batch_id,
                )
                .where(
                    FinanceJournalEntry.account_id == wallet.ledger_account_id,
                    FinanceJournalBatch.posted_at >= period_start,
                )
            ).one()
            return FinanceOverviewResponse(
                wallet=FinanceWalletView(
                    wallet_id=wallet.id,
                    owner_kind=owner_kind,
                    organization_id=wallet_organization_id,
                    organization_name=organization_name,
                    currency="KES",
                    posted_minor=str(balance.posted_minor),
                    held_minor=str(balance.held_minor),
                    available_minor=str(balance.posted_minor - balance.held_minor),
                    version=balance.version,
                ),
                metrics=FinanceMetricsView(
                    inflow_minor=str(metrics[0]), outflow_minor=str(metrics[1])
                ),
                items=[
                    FinanceStatementItem(
                        entry_id=entry.id,
                        posted_at=batch.posted_at,
                        direction="debit" if entry.direction == "debit" else "credit",
                        amount_minor=str(entry.amount_minor),
                        operation=batch.source_type,
                    )
                    for entry, batch in rows
                ],
                next_cursor=rows[-1][0].id if has_more and rows else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get("/client/finance", response_model=FinanceOverviewResponse)
def read_client_finance(
    request: Request,
    response: Response,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    search: Annotated[str | None, Query(min_length=1, max_length=64)] = None,
    direction: Literal["debit", "credit"] | None = None,
) -> FinanceOverviewResponse | JSONResponse:
    return _overview(
        request, response, Audience.CLIENT, cursor, limit, search=search, direction=direction
    )


@router.get("/admin/finance", response_model=FinanceOverviewResponse)
def read_admin_finance(
    request: Request,
    response: Response,
    organization_id: UUID | None = None,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    search: Annotated[str | None, Query(min_length=1, max_length=64)] = None,
    direction: Literal["debit", "credit"] | None = None,
) -> FinanceOverviewResponse | JSONResponse:
    return _overview(
        request,
        response,
        Audience.ADMIN,
        cursor,
        limit,
        organization_id,
        search,
        direction,
    )
