"""Sandbox-only scoped case workflow for pre-payout MGR allocation reversals."""

from collections.abc import Callable
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse
from pydantic import Field, JsonValue
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_contribution_programs import _now, _release_authorizer
from uvse_api.api.journeys.finance_merry_go_round_enrollment_service import (
    mgr_enrollment_sandbox_enabled,
)
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionProgram,
)
from uvse_api.domains.finance.merry_go_round.reversal import (
    CurrentAuthority,
    Reason,
    Side,
    approve_reversal,
    read_reversal,
    request_reversal,
)
from uvse_api.domains.finance.merry_go_round.reversal_models import (
    MerryGoRoundReversalApproval,
    MerryGoRoundReversalCase,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import live_session
from uvse_api.domains.organizations.contracts import AssignmentSnapshot, ScopedRole
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Merry-go-round reversal cases"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


class ReversalRequest(Contract):
    reason_code: Reason


class ReversalApproval(Contract):
    snapshot_digest: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class ReversalView(Contract):
    case_id: UUID
    cycle_id: UUID
    state: str
    approved_sides: list[str]
    reason_code: str
    snapshot_digest: str
    amount_minor: str
    blocker: str | None
    posted_at: datetime | None


def _view(session: Session, row: MerryGoRoundReversalCase) -> ReversalView:
    return ReversalView(
        case_id=row.id,
        cycle_id=row.cycle_id,
        state=row.state,
        approved_sides=list(
            session.scalars(
                select(MerryGoRoundReversalApproval.side)
                .where(MerryGoRoundReversalApproval.case_id == row.id)
                .order_by(MerryGoRoundReversalApproval.side)
            )
        ),
        reason_code=row.reason_code,
        snapshot_digest=row.snapshot_digest,
        amount_minor=str(row.amount_minor),
        blocker=row.blocker,
        posted_at=row.posted_at,
    )


def _actor(workflow: CompletionWorkflow) -> AuthenticatedActor:
    actor = workflow.actor(Audience.ADMIN, business=True)
    if not mgr_enrollment_sandbox_enabled(workflow.settings):
        raise JourneyError("mgr_reversal_sandbox_unavailable", 503)
    return actor


def _authority(workflow: CompletionWorkflow, actor: AuthenticatedActor) -> CurrentAuthority:
    release_authorizer = _release_authorizer(workflow, actor)

    def authorize(side: str, scope_id: UUID) -> AssignmentSnapshot:
        record = workflow.session.get(IdentitySession, actor.session_id, populate_existing=True)
        assignment = None
        if record is not None and record.assignment_id is not None:
            assignment = workflow.organizations.assignment(
                record.assignment_id, actor.user_id, now=_now(workflow), lock=True
            )
        role = ScopedRole.GROUP_LEADER if side == "group" else ScopedRole.BRANCH_ADMIN
        if (
            assignment is None
            or assignment.role is not role
            or assignment.scope.organization_id != scope_id
            or not release_authorizer(
                actor.user_id, "owner_admin" if side == "group" else "branch_custodian", scope_id
            )
        ):
            raise JourneyError("mgr_reversal_unavailable", 404)
        live = live_session(workflow.session, actor.session_id)
        if (
            live is None
            or live[0].user_id != actor.user_id
            or live[0].credential_generation != actor.credential_generation
            or live[0].assignment_id != assignment.id
        ):
            raise JourneyError("authentication_required", 401)
        return assignment

    return authorize


def _once(
    session: Session,
    *,
    actor: AuthenticatedActor,
    operation: str,
    key: str,
    payload: dict[str, JsonValue],
    reauthorize: Callable[[], object],
    persist: Callable[[], ReversalView],
) -> ReversalView:
    try:
        result = execute_once(
            session,
            principal_id=actor.user_id,
            operation=operation,
            key=key,
            payload=payload,
            command=lambda _current: StoredResult(200, persist().model_dump(mode="json")),
        )
        reauthorize()
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    except PermissionError as failure:
        raise JourneyError(str(failure), 403) from None
    except ValueError as failure:
        match str(failure):
            case "mgr_reversal_unavailable":
                raise JourneyError("mgr_reversal_unavailable", 404) from None
            case "mgr_reversal_snapshot_conflict":
                raise JourneyError("mgr_reversal_snapshot_conflict", 409) from None
            case _:
                raise
    return ReversalView.model_validate(result.body)


@router.post(
    "/admin/grow/merry-go-round-cycles/{cycle_id}/reversal-cases", response_model=ReversalView
)
def open_reversal_case(
    cycle_id: UUID, body: ReversalRequest, request: Request, idempotency_key: IdempotencyKey
) -> ReversalView | JSONResponse:
    def operation(session: Session) -> ReversalView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ReversalView:
            actor = _actor(workflow)
            current = _authority(workflow, actor)
            group_id = session.scalar(
                select(ContributionProgram.scope_organization_id)
                .join(ContributionCycle, ContributionCycle.program_id == ContributionProgram.id)
                .where(
                    ContributionCycle.id == cycle_id,
                    ContributionProgram.program_type == "merry_go_round",
                )
            )
            if group_id is None:
                raise JourneyError("mgr_reversal_unavailable", 404)
            current("group", group_id)
            return _once(
                session,
                actor=actor,
                operation="admin.finance.mgr.reversal.open",
                key=idempotency_key,
                payload={"cycle_id": str(cycle_id), "reason_code": body.reason_code},
                reauthorize=lambda: current("group", group_id),
                persist=lambda: _view(
                    session,
                    request_reversal(
                        session,
                        cycle_id=cycle_id,
                        reason=body.reason_code,
                        authority=workflow.organizations,
                        current_authority=current,
                        request_id=workflow.request_id,
                    ),
                ),
            )

        return command(request, session, run)

    return execute(request, operation)


@router.get(
    "/admin/grow/merry-go-round-reversal-cases/{case_id}/{side}", response_model=ReversalView
)
def get_reversal_case(case_id: UUID, side: Side, request: Request) -> ReversalView | JSONResponse:
    def operation(session: Session) -> ReversalView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ReversalView:
            actor = _actor(workflow)
            try:
                row = read_reversal(
                    session,
                    case_id=case_id,
                    side=side,
                    current_authority=_authority(workflow, actor),
                )
            except ValueError:
                raise JourneyError("mgr_reversal_unavailable", 404) from None
            return _view(session, row)

        return command(request, session, run)

    return execute(request, operation)


@router.post(
    "/admin/grow/merry-go-round-reversal-cases/{case_id}/approve/{side}",
    response_model=ReversalView,
)
def approve_reversal_case(
    case_id: UUID,
    side: Side,
    body: ReversalApproval,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ReversalView | JSONResponse:
    def operation(session: Session) -> ReversalView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def active(identity_id: UUID) -> bool:
            identity = session.get(Identity, identity_id, populate_existing=True)
            return identity is not None and identity.status == "active"

        def same_person(first: UUID, second: UUID) -> bool:
            links = workflow.person_links
            return links.shared_person(first, second) is not None or links.ever_shared_person(
                first, second
            )

        def run() -> ReversalView:
            actor = _actor(workflow)
            current = _authority(workflow, actor)
            try:
                read_reversal(session, case_id=case_id, side=side, current_authority=current)
            except ValueError:
                raise JourneyError("mgr_reversal_unavailable", 404) from None
            return _once(
                session,
                actor=actor,
                operation="admin.finance.mgr.reversal.approve",
                key=idempotency_key,
                payload={
                    "case_id": str(case_id),
                    "side": side,
                    "snapshot_digest": body.snapshot_digest,
                },
                reauthorize=lambda: read_reversal(
                    session, case_id=case_id, side=side, current_authority=current
                ),
                persist=lambda: _view(
                    session,
                    approve_reversal(
                        session,
                        case_id=case_id,
                        side=side,
                        expected_digest=body.snapshot_digest,
                        authority=workflow.organizations,
                        current_authority=current,
                        approver_is_active=active,
                        lock_people=workflow.person_links.lock_identities,
                        same_person=same_person,
                        now=lambda: _now(workflow),
                        request_id=workflow.request_id,
                    ),
                ),
            )

        return command(request, session, run)

    return execute(request, operation)
