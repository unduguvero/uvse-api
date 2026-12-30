"""Owner-authorized target or deadline changes for funded personal goals."""

from datetime import UTC, datetime
from typing import Annotated, Literal, Self
from uuid import UUID, uuid4

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, Field, SecretStr, StrictInt, model_validator
from sqlalchemy import exists, func, select, text
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_contribution_programs import (
    IdempotencyKey,
    _member_belongs_to_scope,
    _now,
)
from uvse_api.api.journeys.finance_goal_exceptions import _lock_membership_scope
from uvse_api.api.journeys.finance_goal_portability import portable_goal_branch
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_restrictions import member_eligibility_for_membership
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.goal_continuation_models import (
    ContributionGoalContinuation,
)
from uvse_api.domains.finance.contribution_programs.goal_exceptions import lock_goal_cycle
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCloseoutRequest,
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionEscrowAccount,
    ContributionExtensionRequest,
    ContributionGoalException,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionProgram,
    ContributionRefund,
)
from uvse_api.domains.finance.contribution_programs.service import reconcile_contribution_cycle
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.organizations.contracts import MembershipSnapshot
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    prefix="/client/grow/contribution-cycles",
    tags=["Personal goal continuation"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 503)},
)


class GoalContinuationRequest(Contract):
    action: Literal["extend", "rollover"]
    expected_version: Annotated[StrictInt, Field(ge=1, lt=2_147_483_647)]
    due_at: AwareDatetime
    target_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,18}$")] | None = None
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]

    @model_validator(mode="after")
    def exact_terms(self) -> Self:
        if (self.target_minor is not None) != (self.action == "rollover"):
            raise ValueError("Specify a revised target only when rolling over")
        if self.target_minor is not None and int(self.target_minor) > MAX_MINOR_UNITS:
            raise ValueError("Target exceeds supported minor units")
        try:
            self.due_at = self.due_at.astimezone(UTC)
        except (OverflowError, ValueError):
            raise ValueError("Unsupported UTC deadline") from None
        return self


class GoalContinuationReceipt(Contract):
    continuation_id: UUID
    cycle_id: UUID
    action: Literal["extend", "rollover"]
    cycle_version: int
    previous_due_at: datetime
    due_at: datetime
    retained_minor: str
    target_minor: str


def _selected_owner(workflow: CompletionWorkflow, actor: AuthenticatedActor) -> MembershipSnapshot:
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    membership_id = workflow.session_view(actor).membership_id
    if membership_id is None:
        raise JourneyError("finance_goal_continuation_unavailable", 404)
    return _lock_membership_scope(workflow, actor.user_id, membership_id)


def _require_goal_owner(
    workflow: CompletionWorkflow, program: ContributionProgram, membership: MembershipSnapshot
) -> None:
    if (
        program.program_type != "personal_goal"
        or program.owner_type != "member"
        or program.beneficiary_type != "member"
        or program.owner_identity_id != membership.user_id
        or program.initiator_identity_id != membership.user_id
        or program.beneficiary_identity_id != membership.user_id
        or not (
            _member_belongs_to_scope(
                workflow,
                membership.user_id,
                program.scope_organization_id,
                program_id=program.id,
                membership_id=membership.id,
            )
            or portable_goal_branch(workflow.session, program, membership) is not None
        )
    ):
        raise JourneyError("finance_goal_continuation_unavailable", 404)


def _require_eligible(workflow: CompletionWorkflow, membership: MembershipSnapshot) -> UUID:
    eligibility = member_eligibility_for_membership(workflow, membership, now=None, lock=True)
    if eligibility.status.restricted:
        raise JourneyError(
            "finance_member_restricted", 403, blockers=list(eligibility.status.pending_requirements)
        )
    return eligibility.branch_organization_id


def _editable_assignment(
    session: Session, cycle: ContributionCycle, owner_id: UUID
) -> tuple[ContributionParticipation, ContributionCycleParticipation]:
    participant, snapshot = ContributionParticipation, ContributionCycleParticipation
    row = session.execute(
        select(participant, snapshot)
        .join(snapshot, snapshot.participation_id == participant.id)
        .where(
            participant.program_id == cycle.program_id,
            participant.identity_id == owner_id,
            participant.target_type == "member",
            participant.state == "approved",
            participant.assigned_minor == cycle.target_minor,
            snapshot.cycle_id == cycle.id,
            snapshot.state == "enrolled",
            snapshot.assigned_minor == cycle.target_minor,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one_or_none()
    if row is None:
        raise JourneyError("finance_goal_continuation_claims_pending", 409)
    pending_claim = session.scalar(
        select(
            exists().where(
                participant.program_id == cycle.program_id,
                participant.id != row[0].id,
                participant.state.not_in(("removed", "declined")),
            )
            | exists().where(
                ContributionPaymentAllocation.cycle_id == cycle.id,
                ContributionPaymentAllocation.payer_identity_id != owner_id,
            )
            | exists().where(ContributionPayout.cycle_id == cycle.id)
            | exists().where(
                ContributionCloseoutRequest.cycle_id == cycle.id,
                ContributionCloseoutRequest.state.in_(("pending", "approved")),
            )
            | exists().where(
                ContributionExtensionRequest.cycle_id == cycle.id,
                ContributionExtensionRequest.state == "pending",
            )
            | exists().where(
                ContributionPaymentAllocation.cycle_id == cycle.id,
                ContributionRefund.payment_allocation_id == ContributionPaymentAllocation.id,
                ContributionRefund.state.in_(("pending_approval", "approved")),
            )
            | exists().where(
                ContributionGoalException.cycle_id == cycle.id,
                ContributionGoalException.state == "pending",
            )
        )
    )
    if pending_claim:
        raise JourneyError("finance_goal_continuation_claims_pending", 409)
    return row[0], row[1]


def _require_owned_payments(
    session: Session,
    cycle: ContributionCycle,
    participant: ContributionParticipation,
    escrow: ContributionEscrowAccount,
) -> None:
    allocation = ContributionPaymentAllocation
    payment = ContributionPaymentCommand
    journal = FinanceJournalBatch
    entry = FinanceJournalEntry
    line_count = (
        select(func.count())
        .select_from(entry)
        .where(entry.journal_batch_id == journal.id)
        .correlate(journal)
        .scalar_subquery()
    )
    exact_payment = (
        select(payment.id)
        .join(FinanceWallet, FinanceWallet.id == payment.source_wallet_id)
        .join(journal, journal.id == payment.journal_batch_id)
        .where(
            payment.id == allocation.payment_command_id,
            allocation.program_id == cycle.program_id,
            allocation.participation_id == participant.id,
            allocation.payer_identity_id == participant.identity_id,
            allocation.escrow_account_id == escrow.id,
            payment.state == "posted",
            payment.cycle_id == cycle.id,
            payment.participation_id == participant.id,
            payment.payer_identity_id == participant.identity_id,
            payment.source_wallet_id == allocation.source_wallet_id,
            payment.amount_minor == allocation.amount_minor,
            payment.currency == "KES",
            allocation.currency == "KES",
            FinanceWallet.identity_id == participant.identity_id,
            FinanceWallet.purpose == "personal",
            FinanceWallet.organization_id.is_(None),
            journal.id == allocation.journal_batch_id,
            journal.source_type == "finance.contribution.payment",
            journal.source_id == payment.id,
            journal.audit_record_id == payment.audit_record_id,
            line_count == 2,
            exists()
            .where(
                entry.journal_batch_id == journal.id,
                entry.account_id == FinanceWallet.ledger_account_id,
                entry.direction == "debit",
                entry.amount_minor == allocation.amount_minor,
            )
            .correlate(journal, FinanceWallet, allocation),
            exists()
            .where(
                entry.journal_batch_id == journal.id,
                entry.account_id == escrow.ledger_account_id,
                entry.direction == "credit",
                entry.amount_minor == allocation.amount_minor,
            )
            .correlate(journal, allocation),
        )
        .correlate(allocation)
        .exists()
    )
    invalid = session.scalar(
        select(exists().where(allocation.cycle_id == cycle.id, ~exact_payment))
    )
    if invalid:
        raise JourneyError("finance_goal_continuation_balance_invalid", 409)


def _update_terms(
    workflow: CompletionWorkflow,
    membership: MembershipSnapshot,
    program: ContributionProgram,
    cycle: ContributionCycle,
    body: GoalContinuationRequest,
) -> GoalContinuationReceipt:
    session = workflow.session
    if cycle.version != body.expected_version:
        raise JourneyError("finance_goal_continuation_revision_conflict", 409)
    if (
        program.state != "active"
        or cycle.state != "active"
        or cycle.collected_minor != cycle.target_minor
    ):
        raise JourneyError("finance_goal_continuation_target_not_met", 409)
    if cycle.program_version != program.version:
        raise JourneyError("finance_goal_continuation_revision_conflict", 409)
    previous_due_at = cycle.due_at
    new_target = int(body.target_minor) if body.target_minor is not None else cycle.target_minor
    if (
        body.due_at <= _now(workflow)
        or body.due_at < previous_due_at
        or (body.action == "extend" and body.due_at == previous_due_at)
        or (body.action == "rollover" and new_target <= cycle.target_minor)
    ):
        raise JourneyError("finance_goal_continuation_terms_invalid", 422)
    active_branch_id = _require_eligible(workflow, membership)
    custody_branch_id = portable_goal_branch(session, program, membership) or active_branch_id
    participant, snapshot = _editable_assignment(session, cycle, membership.user_id)
    escrow = (
        session.get(
            ContributionEscrowAccount,
            cycle.escrow_account_id,
            with_for_update={"read": True},
            populate_existing=True,
        )
        if cycle.escrow_account_id is not None
        else None
    )
    if escrow is None or escrow.branch_organization_id != custody_branch_id:
        raise JourneyError("finance_goal_continuation_unavailable", 404)
    try:
        reconciled = reconcile_contribution_cycle(session, cycle_id=cycle.id)
    except ValueError:
        raise JourneyError("finance_goal_continuation_balance_invalid", 409) from None
    if reconciled != cycle.collected_minor:
        raise JourneyError("finance_goal_continuation_balance_invalid", 409)
    _require_owned_payments(session, cycle, participant, escrow)

    continuation_id = uuid4()
    prior_version = cycle.version
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=membership.user_id,
        action="finance.contribution.goal_continued",
        resource_type="contribution_goal_continuation",
        resource_id=continuation_id,
        scope_id=program.scope_organization_id,
        request_id=workflow.request_id,
        outcome="success",
        details={"purpose": body.action, "amount_minor": new_target, "version": prior_version + 1},
    )
    session.add(
        ContributionGoalContinuation(
            id=continuation_id,
            cycle_id=cycle.id,
            owner_id=membership.user_id,
            membership_id=membership.id,
            action=body.action,
            previous_version=prior_version,
            retained_minor=cycle.collected_minor,
            target_minor=new_target,
            previous_due_at=previous_due_at,
            due_at=body.due_at,
            approved_at=_now(workflow),
            audit_id=audit.id,
        )
    )
    session.flush()
    cycle.due_at = body.due_at
    cycle.target_minor = new_target
    cycle.version += 1
    if new_target != snapshot.assigned_minor:
        participant.assigned_minor = new_target
        participant.version += 1
        snapshot.assigned_minor = new_target
        snapshot.version += 1
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="contribution_goal_continuation",
        resource_id=continuation_id,
    )
    session.flush()
    return GoalContinuationReceipt(
        continuation_id=continuation_id,
        cycle_id=cycle.id,
        action=body.action,
        cycle_version=cycle.version,
        previous_due_at=previous_due_at,
        due_at=body.due_at,
        retained_minor=str(cycle.collected_minor),
        target_minor=str(new_target),
    )


@router.post(
    "/{cycle_id}/goal-continuation", response_model=GoalContinuationReceipt, status_code=201
)
def continue_personal_goal(
    cycle_id: UUID, body: GoalContinuationRequest, request: Request, idempotency_key: IdempotencyKey
) -> GoalContinuationReceipt | JSONResponse:
    def operation(session: Session) -> GoalContinuationReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def run() -> GoalContinuationReceipt | JSONResponse:
            actor = workflow.actor(Audience.CLIENT, business=True)
            if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
                raise JourneyError("finance_goal_continuation_sandbox_unavailable", 503)
            membership = _selected_owner(workflow, actor)
            try:
                program, cycle = lock_goal_cycle(session, cycle_id)
            except LookupError:
                raise JourneyError("finance_goal_continuation_unavailable", 404) from None
            _require_goal_owner(workflow, program, membership)
            if not workflow.pin.verify(
                actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
            ):
                return error_response(request, JourneyError("wallet_pin_invalid", 422))
            fresh = False

            def persist(_session: Session) -> StoredResult:
                nonlocal fresh
                fresh = True
                saved = _update_terms(workflow, membership, program, cycle, body)
                return StoredResult(201, saved.model_dump(mode="json"))

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.goal.continuation:{cycle_id}",
                    key=idempotency_key,
                    payload={
                        "action": body.action,
                        "membership_id": str(membership.id),
                        "expected_version": body.expected_version,
                        "due_at": body.due_at.isoformat(),
                        "target_minor": body.target_minor,
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            if fresh:
                _require_eligible(workflow, membership)
            if _selected_owner(workflow, actor) != membership:
                raise JourneyError("finance_goal_continuation_unavailable", 404)
            _require_goal_owner(workflow, program, membership)
            if fresh and body.due_at <= _now(workflow):
                raise JourneyError("finance_goal_continuation_terms_invalid", 422)
            if fresh:
                session.execute(text("SET CONSTRAINTS uvse_goal_continuation_applied IMMEDIATE"))
            return GoalContinuationReceipt.model_validate(result.body)

        return command(request, session, run)

    return execute(request, operation)
