"""Platform Finance ownership of discrepancies over immutable statement evidence."""

from datetime import datetime
from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, StrictInt
from sqlalchemy import Select, case, func, select, tuple_
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_provider_statements import (
    Finding,
    IdempotencyKey,
    ProviderStatementFindingView,
    _require_operator,
    _retain_operator_authority,
    provider_finding_view,
)
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.reconciliation.models import (
    FinanceProviderStatementCase,
    FinanceProviderStatementLine,
    FinanceProviderStatementResult,
    FinanceProviderStatementRun,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    prefix="/admin/finance/provider-statement-cases",
    tags=["Finance provider statements"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)

type CaseState = Literal["open", "investigating", "escalated"]
type CaseAction = Literal["claim", "release", "escalate"]
type Severity = Literal["medium", "high"]
type RecommendedAction = Literal[
    "trace_internal_intent",
    "trace_provider_receipt",
    "compare_source_amount",
    "check_currency",
    "check_direction",
    "check_duplicate_reference",
    "inspect_ledger_link",
    "inspect_provider_status",
]

_REVIEW_GUIDANCE: dict[Finding, tuple[Severity, RecommendedAction]] = {
    "missing_internal_intent": ("medium", "trace_internal_intent"),
    "missing_external_statement_record": ("medium", "trace_provider_receipt"),
    "amount_mismatch": ("high", "compare_source_amount"),
    "currency_mismatch": ("high", "check_currency"),
    "direction_mismatch": ("high", "check_direction"),
    "duplicate_statement_reference": ("medium", "check_duplicate_reference"),
    "ledger_mismatch": ("high", "inspect_ledger_link"),
    "unexpected_provider_success": ("high", "inspect_provider_status"),
}


class ProviderStatementCaseView(Contract):
    batch_id: UUID
    finding: ProviderStatementFindingView
    state: CaseState
    owner_id: UUID | None
    is_owned_by_you: bool
    version: int
    updated_at: datetime | None
    severity: Severity
    recommended_action: RecommendedAction


class ProviderStatementCasePage(Contract):
    items: list[ProviderStatementCaseView]
    next_before: UUID | None


class ProviderStatementCaseCommand(Contract):
    action: CaseAction
    expected_version: Annotated[StrictInt, Field(ge=0)]


def _cases() -> Select[
    FinanceProviderStatementResult, UUID, int, str | None, FinanceProviderStatementCase
]:
    finding = FinanceProviderStatementResult
    line = FinanceProviderStatementLine
    suffix = case(
        (func.length(line.provider_reference) >= 6, func.right(line.provider_reference, 4))
    )
    return (
        select(
            finding,
            FinanceProviderStatementRun.batch_id,
            line.source_line_number,
            suffix,
            FinanceProviderStatementCase,
        )
        .join(FinanceProviderStatementRun, FinanceProviderStatementRun.id == finding.run_id)
        .outerjoin(line, line.id == finding.statement_line_id)
        .outerjoin(
            FinanceProviderStatementCase, FinanceProviderStatementCase.finding_id == finding.id
        )
        .where(finding.outcome != "matched")
    )


def _view(
    finding: FinanceProviderStatementResult,
    batch_id: UUID,
    number: int | None,
    suffix: str | None,
    item: FinanceProviderStatementCase | None,
    actor_id: UUID,
) -> ProviderStatementCaseView:
    evidence = provider_finding_view(finding, number, suffix)
    severity, recommended = _REVIEW_GUIDANCE[evidence.outcome]
    owner = item.owner_id if item is not None else None
    return ProviderStatementCaseView(
        batch_id=batch_id,
        finding=evidence,
        state=cast(CaseState, item.state) if item is not None else "open",
        owner_id=owner,
        is_owned_by_you=owner == actor_id,
        version=item.version if item is not None else 0,
        updated_at=item.updated_at if item is not None else None,
        severity=severity,
        recommended_action=recommended,
    )


@router.get("", response_model=ProviderStatementCasePage)
def read_provider_statement_cases(
    request: Request,
    response: Response,
    state: CaseState | None = None,
    before: UUID | None = None,
    limit: int = Query(default=20, ge=1, le=50),
) -> ProviderStatementCasePage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> ProviderStatementCasePage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> ProviderStatementCasePage:
            _require_operator(workflow, actor)
            finding = FinanceProviderStatementResult
            statement = _cases()
            if state is not None:
                statement = statement.where(
                    func.coalesce(FinanceProviderStatementCase.state, "open") == state
                )
            if before is not None:
                cursor = session.get(finding, before)
                if cursor is None or cursor.outcome == "matched":
                    raise JourneyError("finance_provider_case_cursor_invalid", 422)
                statement = statement.where(
                    tuple_(finding.evaluated_at, finding.id)
                    < tuple_(cursor.evaluated_at, cursor.id)
                )
            rows = session.execute(
                statement.order_by(finding.evaluated_at.desc(), finding.id.desc()).limit(limit + 1)
            ).all()
            items = [
                _view(row, batch_id, number, suffix, item, actor.user_id)
                for row, batch_id, number, suffix, item in rows[:limit]
            ]
            _retain_operator_authority(workflow, actor)
            return ProviderStatementCasePage(
                items=items,
                next_before=items[-1].finding.finding_id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


def _transition(
    item: FinanceProviderStatementCase | None,
    body: ProviderStatementCaseCommand,
    actor_id: UUID,
) -> tuple[CaseState, UUID | None]:
    state = item.state if item is not None else "open"
    version = item.version if item is not None else 0
    if body.expected_version != version:
        raise JourneyError("finance_provider_case_revision_conflict", 409)
    if body.action == "claim":
        if state != "open":
            raise JourneyError("finance_provider_case_transition_invalid", 409)
        return "investigating", actor_id
    if item is None or state != "investigating":
        raise JourneyError("finance_provider_case_transition_invalid", 409)
    if item.owner_id != actor_id:
        raise JourneyError("finance_provider_case_owner_required", 403)
    return ("open", None) if body.action == "release" else ("escalated", actor_id)


@router.post("/{finding_id}/actions", response_model=ProviderStatementCaseView)
def change_provider_statement_case(
    finding_id: UUID,
    body: ProviderStatementCaseCommand,
    request: Request,
    response: Response,
    idempotency_key: IdempotencyKey,
) -> ProviderStatementCaseView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> ProviderStatementCaseView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def change() -> ProviderStatementCaseView:
            _require_operator(workflow, actor, write=True)

            def mutate(_current: Session) -> StoredResult:
                finding = FinanceProviderStatementResult
                exists = session.scalar(
                    select(finding.id)
                    .where(finding.id == finding_id, finding.outcome != "matched")
                    .with_for_update()
                )
                if exists is None:
                    raise JourneyError("finance_provider_case_unavailable", 404)
                item = session.get(FinanceProviderStatementCase, finding_id)
                state, owner_id = _transition(item, body, actor.user_id)
                clock = session.scalar(select(func.clock_timestamp()))
                if clock is None:
                    raise JourneyError("finance_clock_unavailable", 503)
                version = body.expected_version + 1
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.provider_statement_case.changed",
                    resource_type="finance_provider_statement_case",
                    resource_id=finding_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"purpose": body.action, "version": version},
                )
                if item is None:
                    item = FinanceProviderStatementCase(finding_id=finding_id)
                    session.add(item)
                item.state = state
                item.owner_id = owner_id
                item.version = version
                item.updated_at = clock
                item.audit_record_id = audit.id
                enqueue(
                    session,
                    audit=audit,
                    event_type="finance.provider_statement_case.changed",
                    resource_type="finance_provider_statement_case",
                    resource_id=finding_id,
                )
                session.flush()
                row, batch_id, number, suffix, current = session.execute(
                    _cases().where(finding.id == finding_id)
                ).one()
                view = _view(row, batch_id, number, suffix, current, actor.user_id)
                return StoredResult(200, view.model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.provider.case:{finding_id}",
                    key=idempotency_key,
                    payload=body.model_dump(mode="json"),
                    command=mutate,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            _retain_operator_authority(workflow, actor, write=True)
            return ProviderStatementCaseView.model_validate(stored.body)

        return command(request, session, change)

    return execute(request, run)
