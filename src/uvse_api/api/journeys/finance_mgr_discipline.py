"""Private MGR disciplinary review and future-only exclusion decisions."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, StringConstraints
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_group_penalty_payments import IdempotencyKey
from uvse_api.api.journeys.finance_group_penalty_policy import _lock_memberships
from uvse_api.api.journeys.finance_group_penalty_waivers import _current_seats, _executives
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.merry_go_round.discipline import (
    current_discipline_vote,
    discipline_grace,
    discipline_office_open,
    discipline_votes,
    independent_discipline_reviewer,
    try_lock_discipline_roster,
)
from uvse_api.domains.finance.merry_go_round.discipline_models import DISCIPLINE_RESOURCE
from uvse_api.domains.finance.merry_go_round.discipline_models import (
    MerryGoRoundDisciplineCase as Case,
)
from uvse_api.domains.finance.merry_go_round.discipline_models import (
    MerryGoRoundDisciplineDecision as Decision,
)
from uvse_api.domains.finance.merry_go_round.discipline_models import (
    MerryGoRoundDisciplineNotice as Notice,
)
from uvse_api.domains.finance.merry_go_round.discipline_models import (
    MerryGoRoundDisciplineResponse as MemberResponse,
)
from uvse_api.domains.finance.merry_go_round.discipline_models import (
    MerryGoRoundDisciplineVote as Vote,
)
from uvse_api.domains.finance.merry_go_round.discipline_queue import discipline_review_queue
from uvse_api.domains.finance.merry_go_round.recovery import recovery_clock
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import (
    ExecutiveAppointmentSnapshot,
    ExecutiveOffice,
    OrganizationKind,
    ScopedRole,
)
from uvse_api.domains.organizations.models import AdminAssignment, ExecutiveAppointment
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

_AUDIT = "finance.contribution.mgr.discipline"
_CLIENT = "/client/finance/mgr/discipline/{case_id}"
_ADMIN = "/admin/finance/mgr/discipline/{case_id}"
router = APIRouter(
    tags=["MGR discipline"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)


class DisciplineResponseRequest(Contract):
    statement: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)
    ]


class DisciplineVoteRequest(Contract):
    office: ExecutiveOffice
    approve: Annotated[bool, Field(strict=True)]


class DisciplineDecisionRequest(Contract):
    confirm: Annotated[bool, Field(strict=True)]


DisciplineState = Literal[
    "awaiting_notice",
    "response_window",
    "group_review",
    "cbo_review",
    "group_refused",
    "cbo_refused",
    "confirmed",
]


class DisciplineReviewReceipt(Contract):
    case_id: UUID
    state: DisciplineState


class DisciplineView(Contract):
    case_id: UUID
    program_id: UUID
    group_id: UUID
    member_id: UUID
    rotation_number: int
    strike_count: Literal[3] = 3
    state: DisciplineState
    notice_available_at: datetime | None
    response_due_at: datetime | None
    response: str | None
    approved_offices: list[ExecutiveOffice]
    eligible_offices: list[ExecutiveOffice]


class DisciplineQueueItem(Contract):
    case_id: UUID
    program_id: UUID
    group_id: UUID
    rotation_number: int


class DisciplineQueuePage(Contract):
    items: list[DisciplineQueueItem]
    next_cursor: UUID | None


@dataclass(frozen=True, slots=True)
class _Context:
    workflow: RequestWorkflow
    actor: AuthenticatedActor
    case: Case
    notice: Notice
    votes: tuple[Vote, ...]
    executives: list[ExecutiveAppointment]
    mode: Literal["member", "group", "cbo"]


@dataclass(frozen=True, slots=True)
class _Authority:
    checked_at: datetime
    scope_record_id: UUID
    eligible_seats: dict[ExecutiveOffice, ExecutiveAppointmentSnapshot]


def _unavailable() -> JourneyError:
    return JourneyError("mgr_discipline_unavailable", 404)


def _check_authority(context: _Context, *, write: bool) -> _Authority:
    workflow, actor, case = context.workflow, context.actor, context.case
    session = workflow.session
    if write and context.mode != "member" and not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    if workflow.actor(actor.audience, business=True) != actor:
        raise JourneyError("authentication_required", 401)
    now = recovery_clock(session)
    target = workflow.organizations.membership(case.membership_id, case.member_id, now=now)
    if target is None or target.group_id != case.group_id or target.cbo_id != case.cbo_id:
        raise _unavailable()
    conflicts = GroupDecisionConflicts(workflow.person_links, (case.member_id,))
    if context.mode == "cbo":
        login = session.get(IdentitySession, actor.session_id, populate_existing=True)
        assignment = (
            workflow.organizations.assignment(login.assignment_id, actor.user_id, now=now)
            if login is not None and login.assignment_id is not None
            else None
        )
        if (
            assignment is None
            or assignment.scope.organization_id != case.cbo_id
            or assignment.role is not ScopedRole.CBO_ADMIN
        ):
            raise _unavailable()
        resource = ResourceScope(
            "organization",
            resource_id=case.cbo_id,
            organization_id=case.cbo_id,
            tenant_id=assignment.scope.foundation_id,
        )
        if not workflow.authorizer.authorize(
            actor, "finance.contribution.manage", resource
        ) or not independent_discipline_reviewer(
            session, case_id=case.id, reviewer_id=actor.user_id
        ):
            raise _unavailable()
        return _Authority(now, assignment.id, {})

    membership = _selected_member_scope(workflow, actor, now)
    if membership.group_id != case.group_id or membership.cbo_id != case.cbo_id:
        raise _unavailable()
    if context.mode == "member":
        if actor.user_id != case.member_id or membership.id != case.membership_id:
            raise _unavailable()
        return _Authority(now, membership.id, {})

    seats = _current_seats(workflow, context.executives, case.group_id, now, lock=False)
    eligible = {
        office: seat
        for office, seat in seats.items()
        if conflicts.may_vote(
            voter_id=actor.user_id, membership_id=membership.id, seat=seat, seats=seats.values()
        )
    }
    if not eligible or set(seats) != set(ExecutiveOffice):
        raise _unavailable()
    return _Authority(now, membership.id, eligible)


def _load_context(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    case_id: UUID,
    mode: Literal["member", "group", "cbo"],
) -> _Context:
    session = workflow.session
    login = session.get(IdentitySession, actor.session_id, populate_existing=True)
    hint = session.get(Case, case_id)
    if login is None or hint is None:
        raise _unavailable()
    if mode == "cbo":
        assignment = (
            session.get(AdminAssignment, login.assignment_id)
            if login.assignment_id is not None
            else None
        )
        if (
            assignment is None
            or assignment.organization_id != hint.cbo_id
            or assignment.role != ScopedRole.CBO_ADMIN
        ):
            raise _unavailable()
    else:
        # A hint must not take the ordinary business-session SHARE locks
        # before acquiring the case and ordered identity locks.
        selected = (
            workflow.organizations.membership(
                login.membership_id, actor.user_id, now=recovery_clock(session)
            )
            if login.membership_id is not None
            else None
        )
        if selected is None or selected.group_id != hint.group_id:
            raise _unavailable()
        if mode == "member" and (
            actor.user_id != hint.member_id or selected.id != hint.membership_id
        ):
            raise _unavailable()

    case = session.scalar(select(Case).where(Case.id == case_id).with_for_update(key_share=True))
    notice = session.get(Notice, case_id)
    if case is None or notice is None or mode != "member" and notice.observed_at is None:
        raise _unavailable()
    votes = discipline_votes(session, case.id)
    executives = _executives(session, case.group_id, lock=False) if mode != "member" else []
    ids = {
        actor.user_id,
        case.member_id,
        *(seat.member_user_id for seat in executives),
        *(vote.voter_id for vote in votes),
    }
    if mode == "cbo":
        # Independence includes the retained history. A link made through a
        # different account may not take the reviewer's own identity lock.
        ids.update(session.scalars(select(Vote.voter_id).where(Vote.case_id == case.id).distinct()))
    memberships = {
        case.membership_id,
        *(seat.membership_id for seat in executives),
        *(vote.membership_id for vote in votes),
    }
    if login.membership_id is not None:
        memberships.add(login.membership_id)

    try:
        people = set(
            session.scalars(
                select(Identity.id)
                .where(Identity.id.in_(ids))
                .order_by(Identity.id)
                .with_for_update(nowait=True)
            )
        )
        if people != ids:
            raise _unavailable()
        scope = workflow.organizations.scope(case.group_id, lock=True)
        if (
            scope is None
            or scope.kind is not OrganizationKind.GROUP
            or case.cbo_id not in scope.ancestry
        ):
            raise _unavailable()
        if _lock_memberships(session, memberships, nowait=True) != memberships:
            raise _unavailable()
        login = session.scalar(
            select(IdentitySession)
            .where(IdentitySession.id == actor.session_id)
            .with_for_update(read=True, nowait=True)
            .execution_options(populate_existing=True)
        )
        if login is None:
            raise _unavailable()
        if mode == "cbo":
            session.scalar(
                select(AdminAssignment.id)
                .where(AdminAssignment.id == login.assignment_id)
                .with_for_update(read=True, nowait=True)
            )
        if mode != "member":
            locked = list(
                session.scalars(
                    select(ExecutiveAppointment)
                    .where(
                        ExecutiveAppointment.organization_id == case.group_id,
                        ExecutiveAppointment.organization_kind == OrganizationKind.GROUP,
                        ExecutiveAppointment.state == "active",
                    )
                    .order_by(ExecutiveAppointment.id)
                    .with_for_update(read=True, nowait=True)
                    .execution_options(populate_existing=True)
                )
            )
            if {seat.id for seat in executives} != {seat.id for seat in locked}:
                raise JourneyError("mgr_discipline_seats_changed", 409)
            executives = locked
    except OperationalError as error:
        if getattr(error.orig, "sqlstate", None) != "55P03":
            raise
        raise JourneyError("mgr_discipline_scope_busy", 409) from None
    return _Context(workflow, actor, case, notice, votes, executives, mode)


def _status(context: _Context, authority: _Authority) -> DisciplineView:
    session, case, notice = context.workflow.session, context.case, context.notice
    response = session.get(MemberResponse, case.id)
    decision = session.get(Decision, case.id)
    deadline = discipline_grace(session, notice.observed_at)
    votes = discipline_votes(session, case.id)
    qualifying = [
        vote
        for vote in votes
        if vote.approved and current_discipline_vote(session, vote, authority.checked_at)
    ]
    conflicts = GroupDecisionConflicts(context.workflow.person_links, (case.member_id,))
    approved = [
        ExecutiveOffice(vote.office)
        for vote in qualifying
        if not any(
            peer.office != vote.office and conflicts.same_person(peer.voter_id, vote.voter_id)
            for peer in qualifying
        )
    ]
    state: DisciplineState
    if decision is not None:
        state = "confirmed" if decision.confirmed else "cbo_refused"
    elif any(not vote.approved for vote in votes):
        state = "group_refused"
    elif deadline is None:
        state = "awaiting_notice"
    elif response is None and authority.checked_at < deadline:
        state = "response_window"
    elif len(approved) < 3:
        state = "group_review"
    else:
        state = "cbo_review"
    return DisciplineView(
        case_id=case.id,
        program_id=case.program_id,
        group_id=case.group_id,
        member_id=case.member_id,
        rotation_number=case.rotation_number,
        state=state,
        notice_available_at=notice.observed_at,
        response_due_at=deadline,
        response=response.statement if response is not None else None,
        approved_offices=approved,
        eligible_offices=[
            office
            for office in authority.eligible_seats
            if state == "group_review"
            and discipline_office_open(
                session,
                case_id=case.id,
                office=office.value,
                voter_id=context.actor.user_id,
                now=authority.checked_at,
            )
        ],
    )


def _read_detail(context: _Context) -> DisciplineView:
    details = _status(context, _check_authority(context, write=False))
    if (
        context.mode == "group"
        and not details.eligible_offices
        or context.mode == "cbo"
        and details.state != "cbo_review"
    ):
        raise _unavailable()
    return details


def _run[T](
    request: Request,
    response: Response,
    case_id: UUID,
    mode: Literal["member", "group", "cbo"],
    *,
    effect: Callable[[_Context], T],
    write: bool = False,
    inbox: bool = False,
) -> T | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> T | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN if mode == "cbo" else Audience.CLIENT, business=True)
        if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
            raise _unavailable()
        workflow.budget(
            "mgr_discipline_write" if write else "mgr_discipline_read",
            str(actor.user_id),
            limit=20 if write else 60,
        )

        def action() -> T:
            target = case_id
            if inbox:
                resolved = session.scalar(
                    select(Notice.case_id)
                    .join(Case, Case.id == Notice.case_id)
                    .where(Notice.inbox_id == case_id, Case.member_id == actor.user_id)
                )
                if resolved is None:
                    raise _unavailable()
                target = resolved
            context = _load_context(workflow, actor, target, mode)
            return effect(context)

        return command(request, session, action)

    return execute(request, run)


def _record(context: _Context, event: str, details: dict[str, str | int | bool | None]) -> UUID:
    audit = append_audit(
        context.workflow.session,
        actor_type="user",
        actor_id=context.actor.user_id,
        action=f"{_AUDIT}.{event}",
        resource_type=DISCIPLINE_RESOURCE,
        resource_id=context.case.id,
        scope_id=context.case.group_id,
        request_id=context.workflow.request_id,
        outcome="success",
        details=details,
    )
    return audit.id


def _write(
    context: _Context,
    key: str,
    payload: Contract,
    operation: Callable[[_Authority, DisciplineView], None],
) -> DisciplineView:
    authority = _check_authority(context, write=True)
    session = context.workflow.session

    def apply(_session: Session) -> StoredResult:
        current = _check_authority(context, write=True)
        operation(current, _status(context, current))
        session.flush()
        return StoredResult(200, {"case_id": str(context.case.id)})

    try:
        execute_once(
            session,
            principal_id=context.actor.user_id,
            operation=f"{_AUDIT}.{context.mode}",
            key=key,
            payload={
                "case_id": str(context.case.id),
                "scope_record_id": str(authority.scope_record_id),
                **payload.model_dump(mode="json"),
            },
            command=apply,
        )
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    return _status(context, _check_authority(context, write=True))


@router.get("/client/finance/mgr/discipline/notices/{notice_id}", response_model=DisciplineView)
def resolve_mgr_discipline_notice(
    request: Request, response: Response, notice_id: UUID
) -> DisciplineView | JSONResponse:
    return _run(request, response, notice_id, "member", effect=_read_detail, inbox=True)


@router.get(_CLIENT, response_model=DisciplineView)
def read_mgr_discipline_case(
    request: Request, response: Response, case_id: UUID
) -> DisciplineView | JSONResponse:
    return _run(request, response, case_id, "member", effect=_read_detail)


@router.post(_CLIENT + "/response", response_model=DisciplineView)
def submit_mgr_discipline_response(
    request: Request,
    response: Response,
    case_id: UUID,
    body: DisciplineResponseRequest,
    idempotency_key: IdempotencyKey,
) -> DisciplineView | JSONResponse:
    def effect(context: _Context) -> DisciplineView:
        def operation(_authority: _Authority, view: DisciplineView) -> None:
            if (
                view.state in {"awaiting_notice", "group_refused", "cbo_refused", "confirmed"}
                or view.response is not None
            ):
                raise JourneyError("mgr_discipline_response_unavailable", 409)
            context.workflow.session.add(
                MemberResponse(
                    case_id=case_id,
                    statement=body.statement,
                    audit_id=_record(context, "response", {}),
                )
            )

        return _write(context, idempotency_key, body, operation)

    return _run(request, response, case_id, "member", effect=effect, write=True)


@router.get(_CLIENT + "/group-review", response_model=DisciplineView)
def read_mgr_discipline_group(
    request: Request, response: Response, case_id: UUID
) -> DisciplineView | JSONResponse:
    return _run(request, response, case_id, "group", effect=_read_detail)


@router.post(_CLIENT + "/group-review/vote", response_model=DisciplineReviewReceipt)
def submit_mgr_discipline_vote(
    request: Request,
    response: Response,
    case_id: UUID,
    body: DisciplineVoteRequest,
    idempotency_key: IdempotencyKey,
) -> DisciplineReviewReceipt | JSONResponse:
    def effect(context: _Context) -> DisciplineReviewReceipt:
        def operation(authority: _Authority, view: DisciplineView) -> None:
            seat = authority.eligible_seats.get(body.office)
            if seat is None:
                raise _unavailable()
            if body.office not in view.eligible_offices:
                raise JourneyError("mgr_discipline_vote_unavailable", 409)
            prior = next((ballot for ballot in context.votes if ballot.office == body.office), None)
            event = "group_approved" if body.approve else "group_refused"
            context.workflow.session.add(
                Vote(
                    case_id=case_id,
                    office=body.office,
                    appointment_id=seat.id,
                    voter_id=context.actor.user_id,
                    membership_id=authority.scope_record_id,
                    person_key=context.workflow.person_links.person_key(context.actor.user_id),
                    approved=body.approve,
                    supersedes_audit_id=prior.audit_id if prior is not None else None,
                    audit_id=_record(
                        context, event, {"rotation_number": context.case.rotation_number}
                    ),
                )
            )

        view = _write(context, idempotency_key, body, operation)
        return DisciplineReviewReceipt(case_id=view.case_id, state=view.state)

    return _run(request, response, case_id, "group", effect=effect, write=True)


@router.get(_ADMIN, response_model=DisciplineView)
def read_mgr_discipline_cbo(
    request: Request, response: Response, case_id: UUID
) -> DisciplineView | JSONResponse:
    return _run(request, response, case_id, "cbo", effect=_read_detail)


@router.post(_ADMIN + "/decision", response_model=DisciplineReviewReceipt)
def submit_mgr_discipline_decision(
    request: Request,
    response: Response,
    case_id: UUID,
    body: DisciplineDecisionRequest,
    idempotency_key: IdempotencyKey,
) -> DisciplineReviewReceipt | JSONResponse:
    def effect(context: _Context) -> DisciplineReviewReceipt:
        def operation(authority: _Authority, view: DisciplineView) -> None:
            if view.state != "cbo_review":
                raise JourneyError("mgr_discipline_group_unanimity_required", 409)
            if not try_lock_discipline_roster(context.workflow.session, context.case.group_id):
                raise JourneyError("mgr_discipline_roster_busy", 409)
            event = "cbo_confirmed" if body.confirm else "cbo_refused"
            context.workflow.session.add(
                Decision(
                    case_id=case_id,
                    reviewer_id=context.actor.user_id,
                    assignment_id=authority.scope_record_id,
                    confirmed=body.confirm,
                    audit_id=_record(context, event, {}),
                )
            )

        view = _write(context, idempotency_key, body, operation)
        return DisciplineReviewReceipt(case_id=view.case_id, state=view.state)

    return _run(request, response, case_id, "cbo", effect=effect, write=True)


def _queue_scope(
    workflow: RequestWorkflow, actor: AuthenticatedActor, organization_id: UUID
) -> UUID:
    session = workflow.session
    is_client = actor.audience is Audience.CLIENT
    hint = session.get(IdentitySession, actor.session_id, populate_existing=True)
    if hint is None:
        raise _unavailable()
    now = recovery_clock(session)
    if is_client:
        selected = (
            workflow.organizations.membership(hint.membership_id, actor.user_id, now=now)
            if hint.membership_id is not None
            else None
        )
        if (
            selected is None
            or selected.id != hint.membership_id
            or selected.group_id != organization_id
        ):
            raise _unavailable()
    else:
        assignment_hint = (
            workflow.organizations.assignment(hint.assignment_id, actor.user_id, now=now)
            if hint.assignment_id is not None
            else None
        )
        if (
            assignment_hint is None
            or assignment_hint.role is not ScopedRole.CBO_ADMIN
            or assignment_hint.scope.organization_id != organization_id
        ):
            raise _unavailable()
    scope = workflow.organizations.scope(organization_id, lock=True)
    if scope is None or scope.kind != (
        OrganizationKind.GROUP if is_client else OrganizationKind.CBO
    ):
        raise _unavailable()
    try:
        person = session.scalar(
            select(Identity.id)
            .where(Identity.id == actor.user_id)
            .with_for_update(read=True, nowait=True)
        )
        login = session.scalar(
            select(IdentitySession)
            .where(IdentitySession.id == actor.session_id)
            .with_for_update(read=True, nowait=True)
            .execution_options(populate_existing=True)
        )
        if person is None or login is None:
            raise _unavailable()
        if is_client:
            record = login.membership_id
            if record is None or _lock_memberships(session, {record}, nowait=True) != {record}:
                raise _unavailable()
        else:
            record = session.scalar(
                select(AdminAssignment.id)
                .where(AdminAssignment.id == login.assignment_id)
                .with_for_update(read=True, nowait=True)
            )
            if record is None:
                raise _unavailable()
    except OperationalError as error:
        if getattr(error.orig, "sqlstate", None) != "55P03":
            raise
        raise JourneyError("mgr_discipline_scope_busy", 409) from None
    if workflow.actor(actor.audience, business=True) != actor:
        raise JourneyError("authentication_required", 401)
    now = recovery_clock(session)
    if is_client:
        membership = _selected_member_scope(workflow, actor, now)
        if membership.id != record or membership.group_id != organization_id:
            raise _unavailable()
    else:
        assignment = workflow.organizations.assignment(record, actor.user_id, now=now)
        resource = ResourceScope(
            "organization",
            resource_id=scope.organization_id,
            organization_id=scope.organization_id,
            tenant_id=scope.foundation_id,
        )
        if (
            assignment is None
            or assignment.role is not ScopedRole.CBO_ADMIN
            or assignment.scope != scope
            or not workflow.authorizer.authorize(actor, "finance.contribution.manage", resource)
        ):
            raise _unavailable()
    return record


def _queue(
    request: Request,
    response: Response,
    organization_id: UUID,
    audience: Audience,
    after: UUID | None,
    limit: int,
) -> DisciplineQueuePage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> DisciplineQueuePage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(audience, business=True)
        if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
            raise _unavailable()
        workflow.budget("mgr_discipline_queue", str(actor.user_id), limit=30)

        def read() -> DisciplineQueuePage:
            record = _queue_scope(workflow, actor, organization_id)
            cases = discipline_review_queue(
                session,
                actor=actor,
                organization_id=organization_id,
                scope_record_id=record,
                after=after,
                limit=limit + 1,
            )
            return DisciplineQueuePage(
                items=[
                    DisciplineQueueItem.model_validate(case, from_attributes=True)
                    for case in cases[:limit]
                ],
                next_cursor=cases[limit - 1].case_id if len(cases) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get("/client/finance/groups/{group_id}/mgr-discipline", response_model=DisciplineQueuePage)
def list_mgr_discipline_group_cases(
    request: Request,
    response: Response,
    group_id: UUID,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> DisciplineQueuePage | JSONResponse:
    return _queue(request, response, group_id, Audience.CLIENT, after, limit)


@router.get("/admin/finance/cbos/{cbo_id}/mgr-discipline", response_model=DisciplineQueuePage)
def list_mgr_discipline_cbo_cases(
    request: Request,
    response: Response,
    cbo_id: UUID,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> DisciplineQueuePage | JSONResponse:
    return _queue(request, response, cbo_id, Audience.ADMIN, after, limit)
