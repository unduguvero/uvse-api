"""Sandbox case workflow for individually approved personal-goal exceptions."""

import hashlib
from datetime import datetime
from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator
from sqlalchemy import func, or_, select, text
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_contribution_programs import (
    GoalWithdrawalRequest,
    IdempotencyKey,
    _goal_withdrawal_timezone,
    _notify,
    _now,
    _personal_goal_cycle,
)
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
    ContributionGoalException,
    ContributionGoalWithdrawal,
    ContributionProgram,
)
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


def _branch(workflow: CompletionWorkflow, membership: MembershipSnapshot, *, lock: bool) -> UUID:
    scope = workflow.organizations.scope(membership.cbo_id, lock=lock)
    if scope is None or scope.kind is not OrganizationKind.CBO or len(scope.ancestry) < 2:
        raise JourneyError("finance_goal_exception_unavailable", 404)
    return scope.ancestry[1]


def _selected_owner(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, membership_id: UUID
) -> MembershipSnapshot:
    if workflow.session_view(actor).membership_id != membership_id:
        raise JourneyError("finance_goal_exception_unavailable", 404)
    _membership(workflow, actor.user_id, membership_id, lock=True)
    current = _membership(workflow, actor.user_id, membership_id, lock=False)
    if workflow.actor(Audience.CLIENT, business=True) != actor:
        raise JourneyError("finance_goal_exception_unavailable", 404)
    return current


def _case_owner_current(
    workflow: CompletionWorkflow, case: ContributionGoalException, *, lock: bool
) -> MembershipSnapshot:
    if lock:
        _membership(workflow, case.member_identity_id, case.membership_id, lock=True)
    membership = _membership(workflow, case.member_identity_id, case.membership_id, lock=False)
    branch_id = _branch(workflow, membership, lock=lock)
    program = workflow.session.get(ContributionProgram, case.program_id, populate_existing=True)
    owner = workflow.session.get(Identity, case.member_identity_id, populate_existing=True)
    # A scope lock may have waited past natural membership expiry.
    membership = _membership(workflow, case.member_identity_id, case.membership_id, lock=False)
    if (
        program is None
        or owner is None
        or owner.status != "active"
        or program.owner_identity_id != case.member_identity_id
        or program.scope_organization_id not in {membership.cbo_id, membership.group_id}
        or branch_id != case.branch_id
        or membership.scope.organization_id != case.member_scope_id
    ):
        raise JourneyError("finance_goal_exception_unavailable", 404)
    return membership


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
            _personal_goal_cycle(workflow, actor, indicated_scope, cycle_id)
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
                _personal_goal_cycle(workflow, actor, membership, cycle_id)
                branch_id = _eligible(workflow, membership)

                def recheck_owner() -> datetime:
                    latest = _selected_owner(workflow, actor, membership_id)
                    _recent_mfa(workflow, actor)
                    if (
                        latest.scope.organization_id != membership.scope.organization_id
                        or _eligible(workflow, latest) != branch_id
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
            row = _case(session, receipt.case_id, lock="read")
            _selected_owner(workflow, actor, membership_id)
            if row.member_identity_id != actor.user_id or row.membership_id != membership_id:
                raise JourneyError("finance_goal_exception_unavailable", 404)
            _case_owner_current(workflow, row, lock=True)
            _selected_owner(workflow, actor, membership_id)
            _recent_mfa(workflow, actor)
            return receipt

        return command(request, session, run)

    return execute(request, execute_request)


@router.get(_CLIENT + "/{case_id}", response_model=GoalExceptionReview)
def read_owner_goal_exception(
    case_id: UUID, request: Request
) -> GoalExceptionReview | JSONResponse:
    def read(session: Session) -> GoalExceptionReview | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        _sandbox(workflow)
        actor = workflow.actor(Audience.CLIENT, business=True)

        def run() -> GoalExceptionReview:
            case = _case(session, case_id, lock="read")
            if case.member_identity_id != actor.user_id:
                raise JourneyError("finance_goal_exception_unavailable", 404)
            _case_owner_current(workflow, case, lock=True)
            _selected_owner(workflow, actor, case.membership_id)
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
            now = _now(workflow)
            rows = list(
                session.scalars(
                    select(case)
                    .join(Membership, Membership.id == case.membership_id)
                    .join(Organization, Organization.id == Membership.cbo_id)
                    .join(ContributionProgram, ContributionProgram.id == case.program_id)
                    .join(Identity, Identity.id == case.member_identity_id)
                    .where(
                        case.branch_id == assignment.scope.organization_id,
                        Organization.parent_id == case.branch_id,
                        Organization.state == "active",
                        Membership.state == "active",
                        func.coalesce(Membership.group_id, Membership.cbo_id)
                        == case.member_scope_id,
                        Membership.starts_at <= now,
                        or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                        ContributionProgram.scope_organization_id.in_(
                            (Membership.cbo_id, Membership.group_id)
                        ),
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
    case_id: UUID, request: Request
) -> GoalExceptionReview | JSONResponse:
    def read(session: Session) -> GoalExceptionReview | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        _sandbox(workflow)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def run() -> GoalExceptionReview:
            hint = _case(session, case_id)
            _branch_admin(workflow, actor, branch_id=hint.branch_id)
            _recent_mfa(workflow, actor)
            case = _case(session, case_id, lock="read")
            _case_owner_current(workflow, case, lock=True)
            _branch_admin(workflow, actor, branch_id=case.branch_id)
            _recent_mfa(workflow, actor)
            _independent(workflow, case, actor)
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
            identity_session = live_session(session, actor.session_id)
            assignment_id = (
                identity_session[0].assignment_id if identity_session is not None else None
            )
            if assignment_id is None:
                raise JourneyError("finance_goal_exception_unavailable", 404)
            hint = _case(session, case_id)
            selected = workflow.organizations.assignment(
                assignment_id, actor.user_id, now=_now(workflow)
            )
            if (
                selected is None
                or selected.role is not ScopedRole.BRANCH_ADMIN
                or selected.scope.organization_id != hint.branch_id
            ):
                raise JourneyError("finance_goal_exception_unavailable", 404)
            # Identity links take ordered exclusive locks. Shared locks keep the pair stable
            # while remaining compatible with foreign-key checks on ordinary postings.
            identities = {hint.member_identity_id, actor.user_id}
            locked = set(
                session.scalars(
                    select(Identity.id)
                    .where(Identity.id.in_(identities))
                    .order_by(Identity.id)
                    .with_for_update(read=True)
                )
            )
            if locked != identities:
                raise JourneyError("finance_goal_exception_unavailable", 404)

            def recheck_approval(case: ContributionGoalException) -> datetime:
                _branch_admin(
                    workflow, actor, branch_id=case.branch_id, assignment_id=assignment_id
                )
                owner = _case_owner_current(workflow, case, lock=True)
                _independent(workflow, case, actor)
                if body.decision == "approve" and case.state == "pending":
                    workflow.require_current_legal(case.member_identity_id)
                    if _eligible(workflow, owner) != case.branch_id:
                        raise JourneyError("finance_goal_exception_unavailable", 404)
                _branch_admin(
                    workflow, actor, branch_id=case.branch_id, assignment_id=assignment_id
                )
                _recent_mfa(workflow, actor)
                return _now(workflow)

            def persist(current: Session) -> StoredResult:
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
                        recheck_approval=lambda: recheck_approval(case),
                    )
                except ValueError as error:
                    raise _business_error(error) from None
                if withdrawal is not None:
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
            case = _case(session, case_id, lock="read")
            recheck_approval(case)
            if case.decided_by != actor.user_id or case.assignment_id != assignment_id:
                raise JourneyError("finance_goal_exception_unavailable", 404)
            # Execute the deferred proof inside the command savepoint before returning a receipt.
            session.execute(
                text(
                    "SET CONSTRAINTS uvse_goal_exception_decision_receipt, uvse_goal_withdrawal_exception_receipt IMMEDIATE"
                )
            )
            return GoalExceptionView.model_validate(result.body)

        return command(request, session, run)

    return execute(request, execute_decision)
