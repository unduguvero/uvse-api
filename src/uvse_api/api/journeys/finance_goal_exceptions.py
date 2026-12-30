"""Sandbox case workflow for individually approved personal-goal exceptions."""

import hashlib
from datetime import datetime
from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator
from sqlalchemy import and_, func, or_, select, text
from sqlalchemy.orm import Session, aliased, defer

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_contribution_programs import (
    GoalWithdrawalRequest,
    IdempotencyKey,
    _goal_withdrawal_timezone,
    _member_belongs_to_scope,
    _notify,
    _now,
    _personal_goal_cycle,
)
from uvse_api.api.journeys.finance_goal_portability import portable_goal_branch
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_restrictions import member_eligibility_for_membership
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.finance.contribution_programs.goal_exceptions import (
    Decision,
    ExceptionKind,
    decide_goal_exception,
    lock_goal_cycle,
    request_goal_exception,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionEscrowAccount,
    ContributionGoalException,
    ContributionGoalWithdrawal,
    ContributionParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import personal_goal_withdrawal_year
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.service import live_session
from uvse_api.domains.organizations.contracts import (
    AssignmentSnapshot,
    MembershipSnapshot,
    OrganizationKind,
    ScopedRole,
)
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Personal-goal withdrawal exceptions"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
_CLIENT = "/client/grow/goal-withdrawal-exceptions"
_ADMIN = "/admin/grow/goal-withdrawal-exceptions"
_OPERATIONS = "finance.contribution.goal_exception"


class GoalExceptionRequest(GoalWithdrawalRequest):
    kind: ExceptionKind
    expected_cycle_version: Annotated[int, Field(strict=True, gt=0, le=2_147_483_647)]
    reason: Annotated[str, Field(min_length=1, max_length=300)]

    @field_validator("reason")
    @classmethod
    def normalize_reason(cls, value: str) -> str:
        reason = value.strip()
        if not reason or any(not character.isprintable() for character in reason):
            raise ValueError("finance_goal_exception_reason_invalid")
        return reason


class GoalExceptionDecision(Contract):
    decision: Decision
    terms_digest: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class GoalExceptionView(Contract):
    case_id: UUID
    program_id: UUID
    cycle_id: UUID
    cycle_version: int
    branch_id: UUID
    kind: ExceptionKind
    amount_minor: str
    original_balance_minor: str
    calendar_year: int
    timezone_name: str
    terms_digest: str
    state: Literal["pending", "approved", "declined"]
    requested_at: datetime
    decided_at: datetime | None
    withdrawal_id: UUID | None


class GoalExceptionReview(GoalExceptionView):
    reason: str


class GoalExceptionPage(Contract):
    items: list[GoalExceptionView]


def _sandbox(workflow: CompletionWorkflow) -> None:
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_goal_exception_sandbox_unavailable", 503)


def _case(
    session: Session, case_id: UUID, *, lock: Literal["read", "write"] | None = None
) -> ContributionGoalException:
    statement = select(ContributionGoalException).where(ContributionGoalException.id == case_id)
    if lock is not None:
        statement = statement.with_for_update(read=lock == "read")
    case = session.scalar(statement.execution_options(populate_existing=True))
    if case is None:
        raise JourneyError("finance_goal_exception_unavailable", 404)
    return case


def _membership(
    workflow: CompletionWorkflow, owner_id: UUID, membership_id: UUID, *, lock: bool
) -> MembershipSnapshot:
    found = workflow.organizations.membership(
        membership_id, owner_id, now=_now(workflow), lock=lock
    )
    if found is None:
        raise JourneyError("finance_goal_exception_unavailable", 404)
    return found


def _lock_membership_scope(
    workflow: CompletionWorkflow, owner_id: UUID, membership_id: UUID
) -> MembershipSnapshot:
    selected = _membership(workflow, owner_id, membership_id, lock=True)
    # Membership authority locks the membership only. Hold the selected Group, if
    # present, and its ancestors. Then recheck membership expiry after the wait.
    scope = workflow.organizations.scope(selected.scope.organization_id, lock=True)
    current = _membership(workflow, owner_id, membership_id, lock=False)
    if scope is None or scope != current.scope:
        raise JourneyError("finance_goal_exception_unavailable", 404)
    return current


def _lock_case_identities(
    session: Session, owner_id: UUID, *, reviewer_id: UUID | None = None
) -> None:
    # Person links lock in sorted identity order. MFA needs the reviewer
    # exclusively, so reserve that lock before locking the case.
    identities = {owner_id} if reviewer_id is None else {owner_id, reviewer_id}
    for identity_id in sorted(identities):
        locked = session.scalar(
            select(Identity.id)
            .where(Identity.id == identity_id)
            .with_for_update(read=identity_id != reviewer_id)
        )
        if locked is None:
            raise JourneyError("finance_goal_exception_unavailable", 404)


def _lock_case_program(session: Session, hint: ContributionGoalException) -> None:
    # Match the settlement lock order when holding the program for a case read.
    session.scalar(
        select(ContributionProgram.id)
        .where(ContributionProgram.id == hint.program_id)
        .with_for_update(read=True)
    )


def _selected_owner(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, membership_id: UUID
) -> MembershipSnapshot:
    if workflow.session_view(actor).membership_id != membership_id:
        raise JourneyError("finance_goal_exception_unavailable", 404)
    current = _lock_membership_scope(workflow, actor.user_id, membership_id)
    if workflow.actor(Audience.CLIENT, business=True) != actor:
        raise JourneyError("finance_goal_exception_unavailable", 404)
    return current


def _exception_goal_cycle(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    membership: MembershipSnapshot,
    cycle_id: UUID,
) -> tuple[ContributionCycle, ContributionProgram, UUID]:
    try:
        cycle, program = _personal_goal_cycle(workflow, actor, membership, cycle_id)
    except JourneyError as error:
        if error.code != "finance_goal_withdrawal_unavailable":
            raise
        fallback_cycle = workflow.session.get(ContributionCycle, cycle_id, populate_existing=True)
        fallback_program = (
            workflow.session.get(
                ContributionProgram, fallback_cycle.program_id, populate_existing=True
            )
            if fallback_cycle is not None
            else None
        )
        custody_branch_id = (
            portable_goal_branch(workflow.session, fallback_program, membership)
            if fallback_program is not None
            else None
        )
        if fallback_cycle is None or fallback_program is None or custody_branch_id is None:
            raise JourneyError("finance_goal_exception_unavailable", 404) from None
        return fallback_cycle, fallback_program, custody_branch_id
    custody_branch_id = portable_goal_branch(workflow.session, program, membership)
    return cycle, program, custody_branch_id or membership.scope.ancestry[-2]


def _original_case_membership_matches(
    workflow: CompletionWorkflow,
    case: ContributionGoalException,
    program: ContributionProgram,
    membership: MembershipSnapshot,
    custody_branch_id: UUID,
) -> bool:
    if (
        membership.id == case.membership_id
        and membership.scope.ancestry[-2] == case.branch_id
        and case.branch_id == custody_branch_id
        and membership.scope.organization_id == case.member_scope_id
        and _member_belongs_to_scope(
            workflow,
            case.member_identity_id,
            program.scope_organization_id,
            program_id=program.id,
            membership_id=membership.id,
        )
    ):
        return True

    original_group = aliased(Organization)
    original = workflow.session.scalar(
        select(Membership.id)
        .join(Organization, Organization.id == Membership.cbo_id)
        .outerjoin(original_group, original_group.id == Membership.group_id)
        .where(
            Membership.id == case.membership_id,
            Membership.user_id == case.member_identity_id,
            func.coalesce(Membership.group_id, Membership.cbo_id) == case.member_scope_id,
            Organization.kind == "cbo",
            Organization.parent_id == case.branch_id,
            Organization.state == "active",
            or_(
                Membership.group_id.is_(None),
                and_(
                    original_group.kind == "group",
                    original_group.parent_id == Membership.cbo_id,
                    original_group.state == "active",
                ),
            ),
        )
    )
    return (
        original is not None
        and portable_goal_branch(workflow.session, program, membership) == custody_branch_id
    )


def _current_case_membership_id(
    workflow: CompletionWorkflow,
    case: ContributionGoalException,
    program: ContributionProgram,
    custody_branch_id: UUID,
) -> UUID:
    now = _now(workflow)
    candidate_ids = list(
        workflow.session.scalars(
            select(Membership.id)
            .where(
                Membership.user_id == case.member_identity_id,
                Membership.state == "active",
                Membership.starts_at <= now,
                or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                or_(
                    Membership.id == case.membership_id,
                    func.uvse_member_portable_goal_branch(
                        program.id, Membership.id, case.member_identity_id
                    )
                    == custody_branch_id,
                ),
            )
            .order_by(Membership.id)
        )
    )
    matches = []
    for candidate_id in candidate_ids:
        current = _membership(workflow, case.member_identity_id, candidate_id, lock=False)
        if _original_case_membership_matches(workflow, case, program, current, custody_branch_id):
            matches.append(candidate_id)
    if len(matches) != 1:
        raise JourneyError("finance_goal_exception_unavailable", 404)
    return matches[0]


def _case_owner_current(
    workflow: CompletionWorkflow,
    case: ContributionGoalException,
    *,
    lock: bool,
    membership_id: UUID | None = None,
) -> MembershipSnapshot:
    program = workflow.session.get(ContributionProgram, case.program_id, populate_existing=True)
    cycle = workflow.session.get(ContributionCycle, case.cycle_id, populate_existing=True)
    if (
        program is None
        or cycle is None
        or cycle.program_id != program.id
        or program.program_type != "personal_goal"
        or program.owner_type != "member"
        or program.beneficiary_type != "member"
        or program.initiator_identity_id != case.member_identity_id
        or program.owner_identity_id != case.member_identity_id
        or program.beneficiary_identity_id != case.member_identity_id
    ):
        raise JourneyError("finance_goal_exception_unavailable", 404)
    escrow = workflow.session.get(ContributionEscrowAccount, case.escrow_id, populate_existing=True)
    if escrow is None or escrow.state != "active":
        raise JourneyError("finance_goal_exception_unavailable", 404)
    selected_id = membership_id or _current_case_membership_id(
        workflow, case, program, escrow.branch_organization_id
    )
    membership = (
        _lock_membership_scope(workflow, case.member_identity_id, selected_id)
        if lock
        else _membership(workflow, case.member_identity_id, selected_id, lock=False)
    )
    if not _original_case_membership_matches(
        workflow, case, program, membership, escrow.branch_organization_id
    ):
        raise JourneyError("finance_goal_exception_unavailable", 404)
    return membership


def _branch_assignment_hint(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, branch_id: UUID
) -> UUID:
    identity_session = live_session(workflow.session, actor.session_id)
    assignment_id = identity_session[0].assignment_id if identity_session is not None else None
    selected = (
        workflow.organizations.assignment(assignment_id, actor.user_id, now=_now(workflow))
        if assignment_id is not None
        else None
    )
    if (
        selected is None
        or selected.role is not ScopedRole.BRANCH_ADMIN
        or selected.scope.organization_id != branch_id
    ):
        raise JourneyError("finance_goal_exception_unavailable", 404)
    return selected.id


def _branch_admin(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    *,
    branch_id: UUID | None = None,
    assignment_id: UUID | None = None,
) -> AssignmentSnapshot:
    view = workflow.session_view(actor)
    selected = view.assignment_id
    current = (
        workflow.organizations.assignment(selected, actor.user_id, now=_now(workflow))
        if selected is not None
        else None
    )
    if (
        current is None
        or current.role is not ScopedRole.BRANCH_ADMIN
        or current.scope.kind is not OrganizationKind.BRANCH
        or (branch_id is not None and current.scope.organization_id != branch_id)
        or (assignment_id is not None and selected != assignment_id)
        or not workflow.authorizer.authorize(
            actor,
            "finance.contribution.manage",
            ResourceScope(
                "organization",
                resource_id=current.scope.organization_id,
                organization_id=current.scope.organization_id,
                tenant_id=current.scope.foundation_id,
            ),
        )
        or workflow.actor(Audience.ADMIN, business=True) != actor
    ):
        raise JourneyError("finance_goal_exception_unavailable", 404)
    return current


def _independent(
    workflow: CompletionWorkflow, case: ContributionGoalException, actor: AuthenticatedActor
) -> None:
    links = workflow.person_links
    if (
        actor.user_id == case.member_identity_id
        or links.shared_person(actor.user_id, case.member_identity_id) is not None
        or links.ever_shared_person(actor.user_id, case.member_identity_id)
    ):
        raise JourneyError("finance_goal_exception_independent_approval_required", 403)


def _eligible(workflow: CompletionWorkflow, membership: MembershipSnapshot) -> UUID:
    eligible = member_eligibility_for_membership(workflow, membership, now=None, lock=True)
    if eligible.status.restricted:
        raise JourneyError(
            "finance_member_restricted", 403, blockers=list(eligible.status.pending_requirements)
        )
    return eligible.branch_organization_id


def _recent_mfa(workflow: CompletionWorkflow, actor: AuthenticatedActor) -> None:
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)


def _view(
    case: ContributionGoalException, *, withdrawal_id: UUID | None = None
) -> GoalExceptionView:
    return GoalExceptionView(
        case_id=case.id,
        program_id=case.program_id,
        cycle_id=case.cycle_id,
        cycle_version=case.cycle_version,
        branch_id=case.branch_id,
        kind=cast(ExceptionKind, case.kind),
        amount_minor=str(case.amount_minor),
        original_balance_minor=str(case.original_balance_minor),
        calendar_year=case.calendar_year,
        timezone_name=case.timezone_name,
        terms_digest=case.terms_digest,
        state=cast(Literal["pending", "approved", "declined"], case.state),
        requested_at=case.requested_at,
        decided_at=case.decided_at,
        withdrawal_id=withdrawal_id,
    )


def _review(session: Session, case: ContributionGoalException) -> GoalExceptionReview:
    receipt_id = session.scalar(
        select(ContributionGoalWithdrawal.id).where(
            ContributionGoalWithdrawal.exception_id == case.id
        )
    )
    return GoalExceptionReview(
        **_view(case, withdrawal_id=receipt_id).model_dump(), reason=case.reason
    )


def _business_error(error: ValueError) -> JourneyError:
    code = str(error)
    if code.startswith(
        ("finance_goal_exception_", "finance_goal_withdrawal_", "contribution_cycle_")
    ):
        return JourneyError(code, 409)
    return JourneyError("finance_goal_exception_cannot_settle", 409)


@router.post(
    "/client/grow/contribution-cycles/{cycle_id}/withdrawal-exceptions",
    response_model=GoalExceptionView,
    status_code=201,
)
def propose_goal_exception(
    cycle_id: UUID, body: GoalExceptionRequest, request: Request, key: IdempotencyKey
) -> GoalExceptionView | JSONResponse:
    def execute_request(session: Session) -> GoalExceptionView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        _sandbox(workflow)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_goal_exception_request", str(actor.user_id), limit=12)

        def run() -> GoalExceptionView | JSONResponse:
            identity_session = live_session(session, actor.session_id)
            membership_id = (
                identity_session[0].membership_id if identity_session is not None else None
            )
            if membership_id is None:
                raise JourneyError("finance_goal_exception_unavailable", 404)
            indicated_scope = _membership(workflow, actor.user_id, membership_id, lock=False)
            _exception_goal_cycle(workflow, actor, indicated_scope, cycle_id)
            _recent_mfa(workflow, actor)
            if not workflow.pin.verify(
                actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
            ):
                return error_response(request, JourneyError("wallet_pin_invalid", 422))

            def persist(current: Session) -> StoredResult:
                try:
                    program, cycle = lock_goal_cycle(current, cycle_id)
                except LookupError:
                    raise JourneyError("finance_goal_exception_unavailable", 404) from None
                membership = _selected_owner(workflow, actor, membership_id)
                _, _, custody_branch_id = _exception_goal_cycle(
                    workflow, actor, membership, cycle_id
                )
                branch_id = _eligible(workflow, membership)
                if branch_id != membership.scope.ancestry[-2]:
                    raise JourneyError("finance_goal_exception_unavailable", 404)

                def recheck_owner() -> datetime:
                    latest = _selected_owner(workflow, actor, membership_id)
                    _recent_mfa(workflow, actor)
                    _, _, current_custody_branch_id = _exception_goal_cycle(
                        workflow, actor, latest, cycle_id
                    )
                    if (
                        latest.scope.organization_id != membership.scope.organization_id
                        or _eligible(workflow, latest) != branch_id
                        or current_custody_branch_id != custody_branch_id
                    ):
                        raise JourneyError("finance_goal_exception_unavailable", 404)
                    _selected_owner(workflow, actor, membership_id)
                    return _now(workflow)

                try:
                    case = request_goal_exception(
                        current,
                        program=program,
                        cycle=cycle,
                        owner_id=actor.user_id,
                        membership_id=membership_id,
                        member_scope_id=membership.scope.organization_id,
                        branch_id=branch_id,
                        custody_branch_id=custody_branch_id,
                        kind=body.kind,
                        amount_minor=int(body.amount_minor),
                        expected_cycle_version=body.expected_cycle_version,
                        timezone_name=_goal_withdrawal_timezone(),
                        reason=body.reason,
                        request_id=workflow.request_id,
                        authority=workflow.organizations,
                        recheck_owner=recheck_owner,
                    )
                except ValueError as error:
                    raise _business_error(error) from None
                return StoredResult(201, _view(case).model_dump(mode="json"))

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"{_OPERATIONS}.request",
                    key=key,
                    payload={
                        "cycle_id": str(cycle_id),
                        "membership_id": str(membership_id),
                        "kind": body.kind,
                        "version": body.expected_cycle_version,
                        "amount_minor": body.amount_minor,
                        "reason_digest": hashlib.sha256(body.reason.encode()).hexdigest(),
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            receipt = GoalExceptionView.model_validate(result.body)
            hint = _case(session, receipt.case_id)
            if hint.member_identity_id != actor.user_id or hint.membership_id != membership_id:
                raise JourneyError("finance_goal_exception_unavailable", 404)
            _lock_case_program(session, hint)
            row = _case(session, receipt.case_id, lock="read")
            _selected_owner(workflow, actor, membership_id)
            _recent_mfa(workflow, actor)
            _case_owner_current(workflow, row, lock=False)
            return receipt

        return command(request, session, run)

    return execute(request, execute_request)


@router.get(_CLIENT + "/{case_id}", response_model=GoalExceptionReview)
def read_owner_goal_exception(
    case_id: UUID, request: Request, response: Response
) -> GoalExceptionReview | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def read(session: Session) -> GoalExceptionReview | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        _sandbox(workflow)
        actor = workflow.actor(Audience.CLIENT, business=True)

        def run() -> GoalExceptionReview:
            hint = _case(session, case_id)
            if hint.member_identity_id != actor.user_id:
                raise JourneyError("finance_goal_exception_unavailable", 404)
            _lock_case_identities(session, actor.user_id)
            _lock_case_program(session, hint)
            case = _case(session, case_id, lock="read")
            identity_session = live_session(session, actor.session_id)
            membership_id = (
                identity_session[0].membership_id if identity_session is not None else None
            )
            if membership_id is None:
                raise JourneyError("finance_goal_exception_unavailable", 404)
            _selected_owner(workflow, actor, membership_id)
            _case_owner_current(workflow, case, lock=False, membership_id=membership_id)
            return _review(session, case)

        return command(request, session, run)

    return execute(request, read)


@router.get(_ADMIN, response_model=GoalExceptionPage)
def list_branch_goal_exceptions(
    request: Request, limit: Annotated[int, Query(ge=1, le=100)] = 50
) -> GoalExceptionPage | JSONResponse:
    def read(session: Session) -> GoalExceptionPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        _sandbox(workflow)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def run() -> GoalExceptionPage:
            assignment = _branch_admin(workflow, actor)
            case = ContributionGoalException
            owner_membership = aliased(Membership)
            owner_cbo = aliased(Organization)
            owner_group = aliased(Organization)
            request_membership = aliased(Membership)
            request_cbo = aliased(Organization)
            request_group = aliased(Organization)
            escrow = aliased(ContributionEscrowAccount)
            program = ContributionProgram
            participating_group = (
                select(ContributionParticipation.id)
                .where(
                    ContributionParticipation.program_id == case.program_id,
                    ContributionParticipation.target_type == "organization",
                    ContributionParticipation.organization_id == owner_membership.group_id,
                    ContributionParticipation.state == "accepted",
                )
                .exists()
            )
            now = _now(workflow)
            direct_membership = (
                select(owner_membership.id)
                .join(owner_cbo, owner_cbo.id == owner_membership.cbo_id)
                .outerjoin(owner_group, owner_group.id == owner_membership.group_id)
                .where(
                    owner_membership.id == case.membership_id,
                    owner_membership.user_id == case.member_identity_id,
                    owner_membership.state == "active",
                    owner_membership.starts_at <= now,
                    or_(
                        owner_membership.expires_at.is_(None),
                        owner_membership.expires_at > now,
                    ),
                    owner_cbo.parent_id == case.branch_id,
                    owner_cbo.kind == "cbo",
                    owner_cbo.state == "active",
                    func.coalesce(owner_membership.group_id, owner_membership.cbo_id)
                    == case.member_scope_id,
                    or_(
                        owner_membership.group_id.is_(None),
                        and_(
                            owner_group.kind == "group",
                            owner_group.state == "active",
                            owner_group.parent_id == owner_membership.cbo_id,
                        ),
                    ),
                    or_(
                        program.scope_organization_id == owner_membership.group_id,
                        and_(
                            program.scope_organization_id == owner_membership.cbo_id,
                            or_(owner_membership.group_id.is_(None), participating_group),
                        ),
                    ),
                )
                .exists()
            )
            portable_membership = (
                select(Membership.id)
                .join(escrow, escrow.id == case.escrow_id)
                .where(
                    Membership.user_id == case.member_identity_id,
                    Membership.state == "active",
                    Membership.starts_at <= now,
                    or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                    func.uvse_member_portable_goal_branch(
                        program.id, Membership.id, case.member_identity_id
                    )
                    == escrow.branch_organization_id,
                    select(request_membership.id)
                    .join(request_cbo, request_cbo.id == request_membership.cbo_id)
                    .outerjoin(request_group, request_group.id == request_membership.group_id)
                    .where(
                        request_membership.id == case.membership_id,
                        request_membership.user_id == case.member_identity_id,
                        func.coalesce(request_group.id, request_cbo.id) == case.member_scope_id,
                        request_cbo.kind == "cbo",
                        request_cbo.state == "active",
                        request_cbo.parent_id == case.branch_id,
                        or_(
                            request_membership.group_id.is_(None),
                            and_(
                                request_group.kind == "group",
                                request_group.state == "active",
                                request_group.parent_id == request_membership.cbo_id,
                            ),
                        ),
                    )
                    .exists(),
                )
                .exists()
            )
            rows = list(
                session.scalars(
                    select(case)
                    .options(defer(case.reason))
                    .join(program, program.id == case.program_id)
                    .join(ContributionCycle, ContributionCycle.id == case.cycle_id)
                    .join(Identity, Identity.id == case.member_identity_id)
                    .where(
                        case.branch_id == assignment.scope.organization_id,
                        or_(direct_membership, portable_membership),
                        ContributionCycle.program_id == program.id,
                        program.program_type == "personal_goal",
                        program.owner_type == "member",
                        program.beneficiary_type == "member",
                        program.initiator_identity_id == case.member_identity_id,
                        program.owner_identity_id == case.member_identity_id,
                        program.beneficiary_identity_id == case.member_identity_id,
                        Identity.status == "active",
                        case.state == "pending",
                    )
                    .order_by(case.requested_at.desc(), case.id.desc())
                    .limit(limit)
                )
            )
            _branch_admin(workflow, actor, branch_id=assignment.scope.organization_id)
            return GoalExceptionPage(items=[_view(row) for row in rows])

        return command(request, session, run)

    return execute(request, read)


@router.get(_ADMIN + "/{case_id}", response_model=GoalExceptionReview)
def read_branch_goal_exception(
    case_id: UUID, request: Request, response: Response
) -> GoalExceptionReview | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def read(session: Session) -> GoalExceptionReview | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        _sandbox(workflow)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def run() -> GoalExceptionReview:
            hint = _case(session, case_id)
            assignment_id = _branch_assignment_hint(workflow, actor, hint.branch_id)
            _lock_case_identities(session, hint.member_identity_id, reviewer_id=actor.user_id)
            _lock_case_program(session, hint)
            case = _case(session, case_id, lock="read")
            if case.state != "pending" and (
                case.decided_by != actor.user_id or case.assignment_id != assignment_id
            ):
                raise JourneyError("finance_goal_exception_unavailable", 404)
            _case_owner_current(workflow, case, lock=True)
            _branch_admin(workflow, actor, branch_id=case.branch_id, assignment_id=assignment_id)
            _recent_mfa(workflow, actor)
            _independent(workflow, case, actor)
            _case_owner_current(workflow, case, lock=False)
            _branch_admin(workflow, actor, branch_id=case.branch_id, assignment_id=assignment_id)
            return _review(session, case)

        return command(request, session, run)

    return execute(request, read)


@router.post(_ADMIN + "/{case_id}/decision", response_model=GoalExceptionView)
def review_goal_exception(
    case_id: UUID, body: GoalExceptionDecision, request: Request, key: IdempotencyKey
) -> GoalExceptionView | JSONResponse:
    def execute_decision(session: Session) -> GoalExceptionView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        _sandbox(workflow)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_goal_exception_approval", str(actor.user_id), limit=12)

        def run() -> GoalExceptionView:
            hint = _case(session, case_id)
            assignment_id = _branch_assignment_hint(workflow, actor, hint.branch_id)
            _lock_case_identities(session, hint.member_identity_id, reviewer_id=actor.user_id)
            fresh_approval = False

            def recheck_approval(
                case: ContributionGoalException, *, check_owner_eligibility: bool
            ) -> datetime:
                owner = _case_owner_current(workflow, case, lock=True)
                _branch_admin(
                    workflow, actor, branch_id=case.branch_id, assignment_id=assignment_id
                )
                _recent_mfa(workflow, actor)
                _independent(workflow, case, actor)
                if check_owner_eligibility:
                    workflow.require_current_legal(case.member_identity_id)
                    if _eligible(workflow, owner) != owner.scope.ancestry[-2]:
                        raise JourneyError("finance_goal_exception_unavailable", 404)
                _case_owner_current(workflow, case, lock=False)
                _branch_admin(
                    workflow, actor, branch_id=case.branch_id, assignment_id=assignment_id
                )
                _recent_mfa(workflow, actor)
                return _now(workflow)

            def persist(current: Session) -> StoredResult:
                nonlocal fresh_approval
                try:
                    program, cycle = lock_goal_cycle(current, hint.cycle_id)
                except LookupError:
                    raise JourneyError("finance_goal_exception_unavailable", 404) from None
                case = _case(current, case_id, lock="write")
                try:
                    withdrawal = decide_goal_exception(
                        current,
                        program=program,
                        cycle=cycle,
                        case=case,
                        decision=body.decision,
                        expected_digest=body.terms_digest,
                        approver_id=actor.user_id,
                        assignment_id=assignment_id,
                        timezone_name=(
                            _goal_withdrawal_timezone()
                            if body.decision == "approve"
                            else case.timezone_name
                        ),
                        request_id=workflow.request_id,
                        authority=workflow.organizations,
                        recheck_approval=lambda: recheck_approval(
                            case, check_owner_eligibility=body.decision == "approve"
                        ),
                    )
                except ValueError as error:
                    raise _business_error(error) from None
                if withdrawal is not None:
                    fresh_approval = True
                    _notify(
                        workflow,
                        recipient_id=case.member_identity_id,
                        audience=Audience.CLIENT,
                        notice_kind="finance.contribution.goal_withdrawal_posted",
                        resource_type="contribution_goal_withdrawal",
                        resource_id=withdrawal.id,
                        scope_id=program.scope_organization_id,
                        audit_id=withdrawal.audit_record_id,
                    )
                return StoredResult(
                    200,
                    _view(
                        case, withdrawal_id=withdrawal.id if withdrawal is not None else None
                    ).model_dump(mode="json"),
                )

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"{_OPERATIONS}.decision",
                    key=key,
                    payload={
                        "case_id": str(case_id),
                        "assignment_id": str(assignment_id),
                        **body.model_dump(mode="json"),
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            _lock_case_program(session, hint)
            case = _case(session, case_id, lock="read")
            if case.decided_by != actor.user_id or case.assignment_id != assignment_id:
                raise JourneyError("finance_goal_exception_unavailable", 404)
            clock = recheck_approval(case, check_owner_eligibility=fresh_approval)
            if fresh_approval and (
                case.timezone_name != _goal_withdrawal_timezone()
                or case.calendar_year
                != personal_goal_withdrawal_year(
                    session, now=clock, timezone_name=case.timezone_name
                )
            ):
                raise JourneyError("finance_goal_exception_terms_changed", 409)
            # Execute the deferred proof inside the command savepoint before returning a receipt.
            session.execute(
                text(
                    "SET CONSTRAINTS uvse_goal_exception_decision_receipt, uvse_goal_withdrawal_exception_receipt IMMEDIATE"
                )
            )
            return GoalExceptionView.model_validate(result.body)

        return command(request, session, run)

    return execute(request, execute_decision)
