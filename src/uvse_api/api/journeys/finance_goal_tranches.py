"""Start a separate personal goal on the owner's explicit instruction."""

from datetime import UTC, datetime
from typing import Annotated, Self
from uuid import UUID, uuid4

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, Field, SecretStr, StrictInt, model_validator
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_contribution_programs import IdempotencyKey, _now
from uvse_api.api.journeys.finance_goal_continuation import (
    _require_eligible,
    _require_goal_owner,
    _selected_owner,
)
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.goal_exceptions import lock_goal_cycle
from uvse_api.domains.finance.contribution_programs.goal_tranche_models import (
    ContributionGoalTranche,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import (
    ensure_branch_escrow,
    has_personal_goal_capacity,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.organizations.contracts import MembershipSnapshot
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    prefix="/client/grow/contribution-cycles",
    tags=["Personal goal tranches"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 503)},
)


class GoalTrancheRequest(Contract):
    expected_source_version: Annotated[StrictInt, Field(ge=1, le=2_147_483_647)]
    target_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]
    due_at: AwareDatetime
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]

    @model_validator(mode="after")
    def valid_deadline(self) -> Self:
        try:
            self.due_at = self.due_at.astimezone(UTC)
        except (OverflowError, ValueError):
            raise ValueError("Unsupported UTC deadline") from None
        return self


class GoalTrancheReceipt(Contract):
    tranche_id: UUID
    source_cycle_id: UUID
    program_id: UUID
    cycle_id: UUID
    participation_id: UUID
    program_version: int
    target_minor: str
    due_at: datetime


def _open_tranche(
    workflow: RequestWorkflow,
    membership: MembershipSnapshot,
    source_goal: ContributionProgram,
    source_cycle: ContributionCycle,
    body: GoalTrancheRequest,
    *,
    capacity_available: bool,
) -> GoalTrancheReceipt:
    session = workflow.session
    if source_cycle.version != body.expected_source_version:
        raise JourneyError("finance_goal_tranche_revision_conflict", 409)
    if (
        source_goal.state not in {"active", "completed"}
        or source_cycle.state
        not in {"active", "completion_requested", "release_pending", "completed"}
        or source_cycle.collected_minor != source_cycle.target_minor
    ):
        raise JourneyError("finance_goal_tranche_source_target_not_met", 409)
    branch_id = _require_eligible(workflow, membership)
    if not capacity_available:
        raise JourneyError("personal_goal_creation_limit_reached", 409)
    try:
        escrow = ensure_branch_escrow(
            session, authority=workflow.organizations, branch_organization_id=branch_id
        )
    except ValueError:
        raise JourneyError("finance_goal_tranche_escrow_unavailable", 409) from None
    opened_at = _now(workflow)
    if body.due_at <= opened_at:
        raise JourneyError("finance_goal_tranche_deadline_invalid", 422)

    goal_id, cycle_id, participant_id, tranche_id = uuid4(), uuid4(), uuid4(), uuid4()
    target = int(body.target_minor)
    new_scope_id = membership.scope.organization_id
    session.add(
        ContributionProgram(
            id=goal_id,
            owner_type="member",
            owner_identity_id=membership.user_id,
            scope_organization_id=new_scope_id,
            initiator_identity_id=membership.user_id,
            program_type="personal_goal",
            funding_mode="fixed_total",
            title=source_goal.title,
            description=source_goal.description,
            category=source_goal.category,
            beneficiary_type="member",
            beneficiary_identity_id=membership.user_id,
            proposed_target_minor=target,
            proposed_due_at=body.due_at,
            state="active",
            version=1,
        )
    )
    session.flush()
    session.add_all(
        [
            ContributionCycle(
                id=cycle_id,
                program_id=goal_id,
                cycle_number=1,
                program_version=1,
                target_minor=target,
                collected_minor=0,
                state="active",
                escrow_account_id=escrow.id,
                starts_at=opened_at,
                due_at=body.due_at,
            ),
            ContributionParticipation(
                id=participant_id,
                program_id=goal_id,
                target_type="member",
                identity_id=membership.user_id,
                state="approved",
                assigned_minor=target,
            ),
        ]
    )
    session.flush()
    session.add(
        ContributionCycleParticipation(
            cycle_id=cycle_id,
            participation_id=participant_id,
            assigned_minor=target,
            state="enrolled",
        )
    )
    session.flush()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=membership.user_id,
        action="finance.contribution.goal_tranche_opened",
        resource_type="contribution_goal_tranche",
        resource_id=tranche_id,
        scope_id=new_scope_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "purpose": "personal_goal_tranche",
            "amount_minor": target,
            "version": source_cycle.version,
        },
    )
    session.add(
        ContributionGoalTranche(
            id=tranche_id,
            source_cycle_id=source_cycle.id,
            tranche_cycle_id=cycle_id,
            owner_id=membership.user_id,
            membership_id=membership.id,
            source_version=source_cycle.version,
            target_minor=target,
            due_at=body.due_at,
            opened_at=opened_at,
            audit_id=audit.id,
        )
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="contribution_goal_tranche",
        resource_id=tranche_id,
    )
    session.flush()
    return GoalTrancheReceipt(
        tranche_id=tranche_id,
        source_cycle_id=source_cycle.id,
        program_id=goal_id,
        cycle_id=cycle_id,
        participation_id=participant_id,
        program_version=1,
        target_minor=body.target_minor,
        due_at=body.due_at,
    )


@router.post("/{cycle_id}/goal-tranches", response_model=GoalTrancheReceipt, status_code=201)
def open_personal_goal_tranche(
    cycle_id: UUID, body: GoalTrancheRequest, request: Request, idempotency_key: IdempotencyKey
) -> GoalTrancheReceipt | JSONResponse:
    def run(session: Session) -> GoalTrancheReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def operation() -> GoalTrancheReceipt | JSONResponse:
            actor = workflow.actor(Audience.CLIENT, business=True)
            if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
                raise JourneyError("finance_goal_tranche_sandbox_unavailable", 503)
            # Ordinary goal creation acquires the capacity lock before inserting
            # its owner FK. Take that lock before MFA acquires the identity.
            limit = workflow.settings.finance_max_open_personal_goals
            capacity_available = limit is None or has_personal_goal_capacity(
                session, owner_id=actor.user_id, limit=limit
            )
            membership = _selected_owner(workflow, actor)
            try:
                source_goal, source_cycle = lock_goal_cycle(session, cycle_id)
            except LookupError:
                raise JourneyError("finance_goal_tranche_unavailable", 404) from None
            _require_goal_owner(workflow, source_goal, membership)
            if not workflow.pin.verify(
                actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
            ):
                return error_response(request, JourneyError("wallet_pin_invalid", 422))
            fresh = False

            def persist(_session: Session) -> StoredResult:
                nonlocal fresh
                fresh = True
                opened = _open_tranche(
                    workflow,
                    membership,
                    source_goal,
                    source_cycle,
                    body,
                    capacity_available=capacity_available,
                )
                return StoredResult(201, opened.model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.goal.tranche.open:{cycle_id}",
                    key=idempotency_key,
                    payload={
                        "membership_id": str(membership.id),
                        "expected_source_version": body.expected_source_version,
                        "target_minor": body.target_minor,
                        "due_at": body.due_at.isoformat(),
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            if fresh:
                _require_eligible(workflow, membership)
            if _selected_owner(workflow, actor) != membership:
                raise JourneyError("finance_goal_tranche_unavailable", 404)
            _require_goal_owner(workflow, source_goal, membership)
            if fresh and body.due_at <= _now(workflow):
                raise JourneyError("finance_goal_tranche_deadline_invalid", 422)
            return GoalTrancheReceipt.model_validate(stored.body)

        return command(request, session, operation)

    return execute(request, run)
