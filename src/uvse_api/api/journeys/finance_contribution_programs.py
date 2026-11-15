"""Client Grow proposals and scoped administration of contribution escrow."""

from collections.abc import Callable
from datetime import datetime
from hashlib import sha256
from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionParticipation,
    ContributionPaymentCommand,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import (
    approve_contribution_payout,
    approve_contribution_refund,
    ensure_branch_escrow,
    post_contribution_payment,
    request_contribution_payout,
    request_contribution_refunds,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.contracts import (
    ExecutiveOffice,
    MembershipSnapshot,
    OrganizationKind,
    OrganizationScope,
    ScopedRole,
)
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    tags=["Grow contribution programs"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


class ProgramProposal(Contract):
    scope_organization_id: UUID
    program_type: Literal["personal_goal", "organization_goal", "welfare"]
    funding_mode: Literal["fixed_total", "matched_per_participant"] = "fixed_total"
    title: Annotated[str, Field(min_length=3, max_length=160)]
    description: Annotated[str, Field(max_length=2000)] = ""
    category: Annotated[str, Field(min_length=1, max_length=48)] = "general"
    target_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]
    due_at: datetime


class ProgramView(Contract):
    program_id: UUID
    scope_organization_id: UUID
    program_type: Literal["personal_goal", "organization_goal", "welfare"]
    funding_mode: Literal["fixed_total", "matched_per_participant"]
    title: str
    target_minor: str
    due_at: datetime
    state: str
    version: int
    cycle_id: UUID | None = None
    participation_id: UUID | None = None


class ProgramPage(Contract):
    items: list[ProgramView]


class ContributionPaymentRequest(Contract):
    participation_id: UUID
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]


class CycleCommandView(Contract):
    cycle_id: UUID
    state: str
    collected_minor: str
    target_minor: str


class ApprovalView(Contract):
    record_id: UUID
    state: str


def _amount(raw: str) -> int:
    value = int(raw)
    if value > MAX_MINOR_UNITS:
        raise ValueError("contribution_amount_invalid")
    return value


def _now(workflow: CompletionWorkflow) -> datetime:
    value = workflow.session.scalar(select(func.clock_timestamp()))
    if value is None:
        raise JourneyError("clock_unavailable", 503)
    return cast(datetime, value)


def _notify(
    workflow: CompletionWorkflow,
    *,
    recipient_id: UUID,
    audience: Audience,
    notice_kind: str,
    resource_type: str,
    resource_id: UUID,
    scope_id: UUID,
    audit_id: UUID,
) -> None:
    event = NotificationEvent(
        event_id=audit_id,
        recipient_id=recipient_id,
        audience=audience,
        notice_kind=notice_kind,
        resource_type=resource_type,
        resource_id=resource_id,
        organization_id=scope_id,
    )
    NotificationInboxService(workflow.session).enqueue(event, audit_record_id=audit_id)
    recipient = workflow.session.get(Identity, recipient_id, populate_existing=True)
    if recipient is None:
        raise JourneyError("contribution_notification_recipient_unavailable", 503)
    workflow.email_queue.enqueue_event_email(
        recipient=recipient.email, event=event, audit_record_id=audit_id
    )


def _business_member(
    workflow: CompletionWorkflow,
    *,
    action: Literal[
        "finance.contribution.read", "finance.contribution.propose"
    ] = "finance.contribution.read",
) -> tuple[AuthenticatedActor, MembershipSnapshot]:
    actor = workflow.actor(Audience.CLIENT, business=True)
    membership = workflow.organizations.current_membership(
        actor.user_id, now=_now(workflow), lock=True
    )
    if membership is None:
        raise JourneyError("contribution_membership_unavailable", 403)
    resource = ResourceScope(
        "membership",
        resource_id=membership.id,
        organization_id=membership.scope.organization_id,
        tenant_id=membership.scope.foundation_id,
    )
    if not workflow.authorizer.authorize(actor, action, resource):
        raise JourneyError("contribution_access_denied", 403)
    return actor, membership


def _admin_scope(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, organization_id: UUID
) -> OrganizationScope:
    scope = workflow.organizations.scope(organization_id, lock=True)
    if scope is None or scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}:
        raise JourneyError("contribution_scope_unavailable", 404)
    record = workflow.session.scalar(
        select(IdentitySession)
        .where(IdentitySession.id == actor.session_id, IdentitySession.user_id == actor.user_id)
        .with_for_update(read=True)
    )
    if record is None or record.assignment_id is None:
        raise JourneyError("contribution_access_denied", 403)
    assignment = workflow.organizations.assignment(
        record.assignment_id, actor.user_id, now=_now(workflow), lock=True
    )
    allowed_role = (
        ScopedRole.CBO_ADMIN if scope.kind is OrganizationKind.CBO else ScopedRole.GROUP_LEADER
    )
    if (
        assignment is None
        or assignment.scope.organization_id != scope.organization_id
        or assignment.role is not allowed_role
    ):
        raise JourneyError("contribution_access_denied", 403)
    resource = ResourceScope(
        "organization",
        resource_id=scope.organization_id,
        organization_id=scope.organization_id,
        tenant_id=scope.foundation_id,
    )
    if not workflow.authorizer.authorize(actor, "finance.contribution.manage", resource):
        raise JourneyError("contribution_access_denied", 403)
    return scope


def _view(
    program: ContributionProgram,
    cycle: ContributionCycle | None = None,
    participation: ContributionParticipation | None = None,
) -> ProgramView:
    target = cycle.target_minor if cycle is not None else program.proposed_target_minor
    due = cycle.due_at if cycle is not None else program.proposed_due_at
    if target is None or due is None:
        raise JourneyError("contribution_program_state_invalid", 503)
    return ProgramView(
        program_id=program.id,
        scope_organization_id=program.scope_organization_id,
        program_type=cast(
            Literal["personal_goal", "organization_goal", "welfare"], program.program_type
        ),
        funding_mode=cast(Literal["fixed_total", "matched_per_participant"], program.funding_mode),
        title=program.title,
        target_minor=str(target),
        due_at=due,
        state=program.state,
        version=program.version,
        cycle_id=cycle.id if cycle else None,
        participation_id=participation.id if participation else None,
    )


def _latest_cycle(session: Session, program_id: UUID) -> ContributionCycle | None:
    return session.scalar(
        select(ContributionCycle)
        .where(ContributionCycle.program_id == program_id)
        .order_by(ContributionCycle.cycle_number.desc())
        .limit(1)
    )


@router.get("/client/grow/contribution-programs", response_model=ProgramPage)
def list_client_programs(
    request: Request, limit: Annotated[int, Query(ge=1, le=100)] = 50
) -> ProgramPage | JSONResponse:
    def operation(session: Session) -> ProgramPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> ProgramPage:
            actor, membership = _business_member(workflow)
            visible_scopes = [membership.cbo_id]
            if membership.group_id is not None:
                visible_scopes.append(membership.group_id)
            rows = list(
                session.scalars(
                    select(ContributionProgram)
                    .where(
                        ContributionProgram.scope_organization_id.in_(visible_scopes),
                        (ContributionProgram.state == "active")
                        | (ContributionProgram.initiator_identity_id == actor.user_id),
                    )
                    .order_by(ContributionProgram.created_at.desc(), ContributionProgram.id)
                    .limit(limit)
                )
            )
            items: list[ProgramView] = []
            for row in rows:
                participation = session.scalar(
                    select(ContributionParticipation).where(
                        ContributionParticipation.program_id == row.id,
                        ContributionParticipation.target_type == "member",
                        ContributionParticipation.identity_id == actor.user_id,
                    )
                )
                items.append(_view(row, _latest_cycle(session, row.id), participation))
            return ProgramPage(items=items)

        return command(request, session, read)

    return execute(request, operation)


@router.get("/admin/grow/contribution-programs", response_model=ProgramPage)
def list_admin_programs(
    request: Request,
    organization_id: UUID,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> ProgramPage | JSONResponse:
    def operation(session: Session) -> ProgramPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> ProgramPage:
            actor = workflow.actor(Audience.ADMIN, business=True)
            scope = _admin_scope(workflow, actor, organization_id)
            rows = list(
                session.scalars(
                    select(ContributionProgram)
                    .where(ContributionProgram.scope_organization_id == scope.organization_id)
                    .order_by(ContributionProgram.created_at.desc(), ContributionProgram.id)
                    .limit(limit)
                )
            )
            return ProgramPage(items=[_view(row, _latest_cycle(session, row.id)) for row in rows])

        return command(request, session, read)

    return execute(request, operation)


@router.post("/client/grow/contribution-programs", response_model=ProgramView, status_code=201)
def propose_program(
    body: ProgramProposal, request: Request, idempotency_key: IdempotencyKey
) -> ProgramView | JSONResponse:
    def run(workflow: CompletionWorkflow) -> ProgramView:
        actor, membership = _business_member(workflow, action="finance.contribution.propose")
        scope = workflow.organizations.scope(body.scope_organization_id, lock=True)
        if scope is None or scope.organization_id not in {membership.cbo_id, membership.group_id}:
            raise JourneyError("contribution_scope_unavailable", 403)
        target = _amount(body.target_minor)
        if body.due_at.tzinfo is None or body.due_at.utcoffset() is None:
            raise JourneyError("contribution_deadline_timezone_required", 422)
        if body.due_at <= _now(workflow):
            raise JourneyError("contribution_deadline_invalid", 422)
        if body.program_type == "personal_goal":
            owner_type = "member"
            owner_identity_id = actor.user_id
            owner_organization_id = None
            beneficiary_type = "member"
            beneficiary_identity_id = actor.user_id
            beneficiary_organization_id = None
        else:
            appointment = workflow.organizations.executive_appointment(
                membership.id,
                actor.user_id,
                scope.organization_id,
                now=_now(workflow),
                lock=True,
            )
            if appointment is None or appointment.office not in set(ExecutiveOffice):
                raise JourneyError("contribution_executive_appointment_required", 403)
            owner_type = "organization"
            owner_identity_id = None
            owner_organization_id = scope.organization_id
            beneficiary_type = "organization"
            beneficiary_identity_id = None
            beneficiary_organization_id = scope.organization_id
        program = ContributionProgram(
            owner_type=owner_type,
            owner_identity_id=owner_identity_id,
            owner_organization_id=owner_organization_id,
            scope_organization_id=scope.organization_id,
            initiator_identity_id=actor.user_id,
            program_type=body.program_type,
            funding_mode=body.funding_mode,
            title=body.title.strip(),
            description=body.description.strip(),
            category=body.category.strip(),
            beneficiary_type=beneficiary_type,
            beneficiary_identity_id=beneficiary_identity_id,
            beneficiary_organization_id=beneficiary_organization_id,
            proposed_target_minor=target,
            proposed_due_at=body.due_at,
            state="proposed",
        )
        workflow.session.add(program)
        workflow.session.flush()
        participation = ContributionParticipation(
            program_id=program.id,
            target_type="member",
            identity_id=actor.user_id,
            state="requested",
        )
        workflow.session.add(participation)
        audit = append_audit(
            workflow.session,
            actor_type="user",
            actor_id=actor.user_id,
            action="finance.contribution.program_proposed",
            resource_type="finance_contribution_program",
            resource_id=program.id,
            scope_id=scope.organization_id,
            request_id=workflow.request_id,
            outcome="success",
            details={"purpose": "contribution_program", "state": "proposed"},
        )
        enqueue(
            workflow.session,
            audit=audit,
            event_type=audit.action,
            resource_type="finance_contribution_program",
            resource_id=program.id,
        )
        _notify(
            workflow,
            recipient_id=actor.user_id,
            audience=Audience.CLIENT,
            notice_kind="finance.contribution.program_submitted",
            resource_type="finance_contribution_program",
            resource_id=program.id,
            scope_id=scope.organization_id,
            audit_id=audit.id,
        )
        review_role = (
            ScopedRole.GROUP_LEADER
            if scope.kind is OrganizationKind.GROUP
            else ScopedRole.CBO_ADMIN
        )
        for assignment in workflow.organizations.assignments_for_scope(
            scope.organization_id, review_role, now=_now(workflow)
        ):
            _notify(
                workflow,
                recipient_id=assignment.user_id,
                audience=Audience.ADMIN,
                notice_kind="finance.contribution.program_review_required",
                resource_type="finance_contribution_program",
                resource_id=program.id,
                scope_id=scope.organization_id,
                audit_id=audit.id,
            )
        return _view(program, participation=participation)

    def execute_command(session: Session) -> ProgramView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def persist() -> ProgramView:
            return run(workflow)

        def save_once() -> ProgramView:
            actor = workflow.actor(Audience.CLIENT, business=True)
            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.program.propose",
                    key=idempotency_key,
                    payload=body.model_dump(mode="json"),
                    command=lambda _current: StoredResult(201, persist().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return ProgramView.model_validate(result.body)

        return command(request, session, save_once)

    return execute(request, execute_command)


@router.post("/admin/grow/contribution-programs/{program_id}/approve", response_model=ProgramView)
def approve_program(
    program_id: UUID, request: Request, idempotency_key: IdempotencyKey
) -> ProgramView | JSONResponse:
    def operation(session: Session) -> ProgramView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ProgramView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == program_id)
                .with_for_update()
            )
            if program is None:
                raise JourneyError("contribution_program_unavailable", 404)
            scope = _admin_scope(workflow, actor, program.scope_organization_id)
            if program.state == "active":
                cycle = session.scalar(
                    select(ContributionCycle)
                    .where(ContributionCycle.program_id == program.id)
                    .order_by(ContributionCycle.cycle_number.desc())
                    .limit(1)
                )
                participation = session.scalar(
                    select(ContributionParticipation).where(
                        ContributionParticipation.program_id == program.id,
                        ContributionParticipation.target_type == "member",
                        ContributionParticipation.identity_id == program.initiator_identity_id,
                    )
                )
                return _view(program, cycle, participation)
            if (
                program.state != "proposed"
                or program.proposed_target_minor is None
                or program.proposed_due_at is None
            ):
                raise JourneyError("contribution_program_not_approvable", 409)
            branch_id = next(
                (
                    candidate_id
                    for candidate_id in scope.ancestry
                    if (candidate := workflow.organizations.scope(candidate_id, lock=True))
                    is not None
                    and candidate.kind is OrganizationKind.BRANCH
                ),
                None,
            )
            if branch_id is None:
                raise JourneyError("contribution_branch_unavailable", 409)
            escrow = ensure_branch_escrow(
                session,
                authority=workflow.organizations,
                branch_organization_id=branch_id,
            )
            clock = _now(workflow)
            program.state = "active"
            program.approved_by = actor.user_id
            program.approved_at = clock
            program.version += 1
            cycle = ContributionCycle(
                program_id=program.id,
                cycle_number=1,
                program_version=program.version,
                target_minor=program.proposed_target_minor,
                collected_minor=0,
                state="active",
                escrow_account_id=escrow.id,
                starts_at=clock,
                due_at=program.proposed_due_at,
            )
            session.add(cycle)
            participation = session.scalar(
                select(ContributionParticipation)
                .where(
                    ContributionParticipation.program_id == program.id,
                    ContributionParticipation.target_type == "member",
                    ContributionParticipation.identity_id == program.initiator_identity_id,
                )
                .with_for_update()
            )
            if participation is None:
                raise JourneyError("contribution_initiator_participation_missing", 409)
            participation.state = "approved"
            participation.assigned_minor = program.proposed_target_minor
            participation.approved_by = actor.user_id
            participation.approved_at = clock
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.contribution.program_approved",
                resource_type="finance_contribution_program",
                resource_id=program.id,
                scope_id=scope.organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "contribution_program", "state": "active"},
            )
            enqueue(
                session,
                audit=audit,
                event_type=audit.action,
                resource_type="finance_contribution_program",
                resource_id=program.id,
            )
            _notify(
                workflow,
                recipient_id=program.initiator_identity_id,
                audience=Audience.CLIENT,
                notice_kind="finance.contribution.program_approved",
                resource_type="finance_contribution_program",
                resource_id=program.id,
                scope_id=scope.organization_id,
                audit_id=audit.id,
            )
            session.flush()
            return _view(program, cycle, participation)

        return command(request, session, run)

    return execute(request, operation)


@router.post(
    "/client/grow/contribution-cycles/{cycle_id}/payments",
    response_model=CycleCommandView,
    status_code=201,
)
def pay_contribution(
    cycle_id: UUID,
    body: ContributionPaymentRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> CycleCommandView | JSONResponse:
    def operation(session: Session) -> CycleCommandView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> CycleCommandView:
            actor, _membership = _business_member(workflow, action="finance.contribution.read")
            digest = sha256(idempotency_key.encode("utf-8")).digest()
            key = UUID(bytes=digest[:16])
            cycle = session.get(ContributionCycle, cycle_id, populate_existing=True)
            if cycle is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            participation = session.get(
                ContributionParticipation, body.participation_id, populate_existing=True
            )
            if participation is None or participation.identity_id != actor.user_id:
                raise JourneyError("contribution_participation_unavailable", 404)
            from uvse_api.domains.finance.wallets.models import FinanceWallet

            wallet = session.scalar(
                select(FinanceWallet).where(
                    FinanceWallet.identity_id == actor.user_id,
                    FinanceWallet.purpose == "personal",
                    FinanceWallet.state == "active",
                    FinanceWallet.currency == "KES",
                )
            )
            if wallet is None:
                raise JourneyError("personal_wallet_unavailable", 409)
            allocation = post_contribution_payment(
                session,
                payer_identity_id=actor.user_id,
                source_wallet_id=wallet.id,
                participation_id=participation.id,
                cycle_id=cycle_id,
                amount_minor=_amount(body.amount_minor),
                idempotency_key=key,
                request_id=workflow.request_id,
            )
            program = session.get(ContributionProgram, cycle.program_id)
            payment_command = session.get(ContributionPaymentCommand, allocation.payment_command_id)
            if program is None or payment_command is None:
                raise JourneyError("contribution_payment_state_invalid", 503)
            _notify(
                workflow,
                recipient_id=actor.user_id,
                audience=Audience.CLIENT,
                notice_kind="finance.contribution.paid",
                resource_type="contribution_cycle",
                resource_id=cycle.id,
                scope_id=program.scope_organization_id,
                audit_id=payment_command.audit_record_id,
            )
            return CycleCommandView(
                cycle_id=cycle.id,
                state=cycle.state,
                collected_minor=str(cycle.collected_minor),
                target_minor=str(cycle.target_minor),
            )

        return command(request, session, run)

    return execute(request, operation)


@router.post("/admin/grow/contribution-cycles/{cycle_id}/payout", response_model=ApprovalView)
def request_payout(
    cycle_id: UUID, request: Request, idempotency_key: IdempotencyKey
) -> ApprovalView | JSONResponse:
    def operation(session: Session) -> ApprovalView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ApprovalView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            cycle = session.scalar(
                select(ContributionCycle).where(ContributionCycle.id == cycle_id).with_for_update()
            )
            if cycle is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            program = session.get(ContributionProgram, cycle.program_id)
            if program is None:
                raise JourneyError("contribution_program_unavailable", 404)
            _admin_scope(workflow, actor, program.scope_organization_id)
            payout = request_contribution_payout(
                session, cycle_id=cycle.id, actor_id=actor.user_id, request_id=workflow.request_id
            )
            return ApprovalView(record_id=payout.id, state=payout.state)

        return command(request, session, run)

    return execute(request, operation)


def _release_authorizer(
    workflow: CompletionWorkflow, actor: AuthenticatedActor
) -> Callable[[UUID, str, UUID], bool]:
    def authorize(user_id: UUID, side: str, scope_id: UUID) -> bool:
        if user_id != actor.user_id:
            return False
        scope = workflow.organizations.scope(scope_id, lock=True)
        if scope is None:
            return False
        record = workflow.session.scalar(
            select(IdentitySession)
            .where(IdentitySession.id == actor.session_id, IdentitySession.user_id == actor.user_id)
            .with_for_update(read=True)
        )
        if record is None or record.assignment_id is None:
            return False
        assignment = workflow.organizations.assignment(
            record.assignment_id, actor.user_id, now=_now(workflow), lock=True
        )
        if assignment is None or assignment.scope.organization_id != scope.organization_id:
            return False
        if side == "branch_custodian":
            if (
                scope.kind is not OrganizationKind.BRANCH
                or assignment.role is not ScopedRole.BRANCH_ADMIN
            ):
                return False
        elif (scope.kind, assignment.role) not in {
            (OrganizationKind.CBO, ScopedRole.CBO_ADMIN),
            (OrganizationKind.GROUP, ScopedRole.GROUP_LEADER),
        }:
            return False
        return workflow.authorizer.authorize(
            actor,
            "finance.contribution.manage",
            ResourceScope(
                "organization",
                resource_id=scope.organization_id,
                organization_id=scope.organization_id,
                tenant_id=scope.foundation_id,
            ),
        )

    return authorize


@router.post(
    "/admin/grow/contribution-payouts/{payout_id}/approve/{approval_side}",
    response_model=ApprovalView,
)
def approve_payout(
    payout_id: UUID,
    approval_side: Literal["branch_custodian", "owner_admin"],
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ApprovalView | JSONResponse:
    def operation(session: Session) -> ApprovalView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ApprovalView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            payout = approve_contribution_payout(
                session,
                payout_id=payout_id,
                approver_id=actor.user_id,
                approval_side=approval_side,
                authority=workflow.organizations,
                authorize=_release_authorizer(workflow, actor),
                request_id=workflow.request_id,
            )
            return ApprovalView(record_id=payout.id, state=payout.state)

        return command(request, session, run)

    return execute(request, operation)


@router.post(
    "/admin/grow/contribution-cycles/{cycle_id}/refunds", response_model=list[ApprovalView]
)
def request_refunds(
    cycle_id: UUID, request: Request, idempotency_key: IdempotencyKey
) -> list[ApprovalView] | JSONResponse:
    def operation(session: Session) -> list[ApprovalView] | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> list[ApprovalView]:
            actor = workflow.actor(Audience.ADMIN, business=True)
            cycle = session.scalar(
                select(ContributionCycle).where(ContributionCycle.id == cycle_id).with_for_update()
            )
            if cycle is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            program = session.get(ContributionProgram, cycle.program_id)
            if program is None:
                raise JourneyError("contribution_program_unavailable", 404)
            _admin_scope(workflow, actor, program.scope_organization_id)
            refunds = request_contribution_refunds(
                session, cycle_id=cycle.id, actor_id=actor.user_id, request_id=workflow.request_id
            )
            return [ApprovalView(record_id=refund.id, state=refund.state) for refund in refunds]

        return command(request, session, run)

    return execute(request, operation)


@router.post(
    "/admin/grow/contribution-refunds/{refund_id}/approve/{approval_side}",
    response_model=ApprovalView,
)
def approve_refund(
    refund_id: UUID,
    approval_side: Literal["branch_custodian", "owner_admin"],
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ApprovalView | JSONResponse:
    def operation(session: Session) -> ApprovalView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ApprovalView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            refund = approve_contribution_refund(
                session,
                refund_id=refund_id,
                approver_id=actor.user_id,
                approval_side=approval_side,
                authority=workflow.organizations,
                authorize=_release_authorizer(workflow, actor),
                request_id=workflow.request_id,
            )
            return ApprovalView(record_id=refund.id, state=refund.state)

        return command(request, session, run)

    return execute(request, operation)
