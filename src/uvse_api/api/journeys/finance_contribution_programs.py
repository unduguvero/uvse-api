"""Client Grow proposals and scoped administration of contribution escrow."""

from collections.abc import Callable
from datetime import datetime
from hashlib import sha256
from typing import Annotated, Literal, Self, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Path, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, JsonValue, SecretStr, field_validator, model_validator
from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_goal_portability import portable_goal_branch
from uvse_api.api.journeys.finance_mgr_installment_admission import (
    require_mgr_installment_admission,
)
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_restrictions import member_eligibility_for_membership
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.core.config import get_settings
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.contribution_programs.collective_residual import (
    has_collective_installments,
    require_unencumbered_residual,
)
from uvse_api.domains.finance.contribution_programs.collective_residual_models import (
    CollectiveGoalResidualSettlement,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCloseoutRequest,
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionEscrowAccount,
    ContributionExtensionRequest,
    ContributionGoalWithdrawal,
    ContributionGoalWithdrawalQuota,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionProgram,
    ContributionRefund,
)
from uvse_api.domains.finance.contribution_programs.service import (
    COLLECTIVE_DISBURSEMENT_REQUIRED,
    PERSONAL_GOAL_ANNUAL_WITHDRAWAL_LIMIT,
    PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED,
    CollectiveRefundGrant,
    WalletCollectionPayment,
    approve_contribution_payout,
    approve_contribution_refund,
    contribution_payment_receipt,
    ensure_branch_escrow,
    ensure_collective_goal_escrow,
    has_personal_goal_capacity,
    personal_goal_withdrawal_year,
    post_contribution_payment,
    reconcile_contribution_cycle,
    request_contribution_payout,
    request_contribution_refunds,
    request_personal_goal_withdrawal,
    require_collective_original_payment,
    require_open_personal_goal_withdrawal,
    require_ordinary_incomplete_goal_closeout,
)
from uvse_api.domains.finance.merry_go_round.collection import CollectionSkipped
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient, MerryGoRoundRound
from uvse_api.domains.finance.merry_go_round.rotation_terms import (
    advance_rotation_cadence,
    terms_for_rotation_cycle,
)
from uvse_api.domains.finance.merry_go_round.service import (
    current_merry_go_round_cycle,
    is_unfunded_missed_turn,
    merry_go_round_cycle_applies_to_member,
    merry_go_round_cycle_roster,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_debit_limit_policy_admission,
    lock_wallet_debit_admission,
)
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
from uvse_api.domains.organizations.models import Membership, Organization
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
    program_type: Literal["personal_goal", "organization_goal", "merry_go_round"]
    funding_mode: Literal["fixed_total", "matched_per_participant", "rotation"] = "fixed_total"
    recurrence: Literal["weekly", "monthly"] | None = None
    title: Annotated[str, Field(min_length=3, max_length=160)]
    description: Annotated[str, Field(max_length=2000)] = ""
    category: Annotated[str, Field(min_length=1, max_length=48)] = "general"
    target_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]
    due_at: datetime
    beneficiary_identity_id: UUID | None = None
    beneficiary_membership_id: UUID | None = None

    @model_validator(mode="after")
    def validate_funding_terms(self) -> Self:
        if (self.program_type == "merry_go_round") != (self.funding_mode == "rotation"):
            raise ValueError("merry-go-round proposals require rotation funding")
        if self.program_type == "merry_go_round" and self.recurrence is None:
            raise ValueError("merry-go-round proposals require a recurrence cadence")
        if self.beneficiary_identity_id is not None or self.beneficiary_membership_id is not None:
            if (
                self.program_type != "organization_goal"
                or self.beneficiary_identity_id is None
                or self.beneficiary_membership_id is None
            ):
                raise ValueError("A collective member beneficiary requires an exact membership")
        return self


class ProgramDeclineRequest(Contract):
    expected_version: Annotated[int, Field(ge=1)]
    reason: Annotated[str, Field(min_length=10, max_length=500)]

    @field_validator("reason")
    @classmethod
    def normalize_reason(cls, value: str) -> str:
        reason = value.strip()
        if not 10 <= len(reason) <= 500:
            raise ValueError("contribution_program_decline_reason_invalid")
        return reason


class ProgramView(Contract):
    program_id: UUID
    scope_organization_id: UUID
    program_type: Literal["personal_goal", "organization_goal", "welfare", "merry_go_round"]
    funding_mode: Literal["fixed_total", "matched_per_participant", "rotation"]
    recurrence: Literal["weekly", "monthly"] | None = None
    title: str
    target_minor: str
    collected_minor: str
    due_at: datetime
    state: str
    version: int
    decline_reason: str | None = None
    cycle_id: UUID | None = None
    cycle_version: int | None = None
    participation_id: UUID | None = None
    participation_state: str | None = None
    assigned_minor: str | None = None
    cycle_state: str | None = None
    cycle_number: int | None = None
    cycle_starts_at: datetime | None = None
    cycle_participation_state: str | None = None
    cycle_assigned_minor: str | None = None
    extension_request_id: UUID | None = None
    extension_requested_due_at: datetime | None = None
    extension_reason: str | None = None
    can_request_extension: bool = False
    closeout_request_id: UUID | None = None
    closeout_request_type: Literal["completion", "end"] | None = None
    closeout_state: Literal["pending", "approved", "declined"] | None = None
    closeout_reason: str | None = None
    residual_closeout_id: UUID | None = None
    can_request_completion: bool = False
    can_request_end: bool = False


class ProgramPage(Contract):
    items: list[ProgramView]


class ContributionPaymentRequest(Contract):
    participation_id: UUID
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)] | None = None

    @field_validator("wallet_pin")
    @classmethod
    def pin_is_ascii_digits(cls, value: SecretStr | None) -> SecretStr | None:
        return GoalWithdrawalRequest.pin_is_ascii_digits(value) if value is not None else None


class GoalWithdrawalRequest(Contract):
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]

    @field_validator("wallet_pin")
    @classmethod
    def pin_is_ascii_digits(cls, value: SecretStr) -> SecretStr:
        pin = value.get_secret_value()
        if not pin.isascii() or not pin.isdigit():
            raise ValueError("wallet_pin_invalid")
        return value


class GoalWithdrawalView(Contract):
    withdrawal_id: UUID
    cycle_id: UUID
    amount_minor: str
    calendar_year: int
    balance_minor: str
    state: Literal["posted"] = "posted"


class GoalWithdrawalAvailability(Contract):
    cycle_id: UUID
    balance_minor: str
    calendar_year: int
    remaining_ordinary_withdrawals: int


class CycleCommandView(Contract):
    cycle_id: UUID
    state: str
    collected_minor: str
    target_minor: str


class ApprovalView(Contract):
    record_id: UUID
    state: str


class ParticipationView(Contract):
    program_id: UUID
    participation_id: UUID
    membership_id: UUID | None = None
    target_organization_id: UUID | None = None
    title: str
    state: str
    assigned_minor: str | None = None
    program_version: int
    participation_version: int


class ParticipationPage(Contract):
    items: list[ParticipationView]


class ContributionCycleSummary(Contract):
    cycle_id: UUID
    cycle_number: int
    cycle_state: str
    target_minor: str
    collected_minor: str
    due_at: datetime
    ended_at: datetime | None = None


class ContributionCycleParticipantStatement(Contract):
    membership_id: UUID | None = None
    cycle_participation_state: str | None = None
    assigned_minor: str | None = None
    paid_minor: str
    refunded_minor: str
    remaining_minor: str | None = None
    is_overdue: bool


class ContributionClientCycleStatement(Contract):
    cycle: ContributionCycleSummary
    participant: ContributionCycleParticipantStatement


class ContributionAdminCycleStatement(Contract):
    cycle: ContributionCycleSummary
    participants: list[ContributionCycleParticipantStatement]
    participants_has_more: bool
    next_before_participation_id: UUID | None = None


class ContributionClientHistoryPage(Contract):
    program_id: UUID
    items: list[ContributionClientCycleStatement]
    has_more: bool
    next_before_cycle_number: int | None = None


class ContributionAdminHistoryPage(Contract):
    program_id: UUID
    items: list[ContributionAdminCycleStatement]
    has_more: bool
    next_before_cycle_number: int | None = None


class ContributionAdminParticipantsPage(Contract):
    program_id: UUID
    cycle_number: int
    items: list[ContributionCycleParticipantStatement]
    has_more: bool
    next_before_participation_id: UUID | None = None


class ContributionPaymentHistoryItem(Contract):
    payment_id: UUID
    cycle_number: int
    amount_minor: str
    refunded_minor: str
    net_paid_minor: str
    created_at: datetime


class ContributionAdminPaymentHistoryItem(ContributionPaymentHistoryItem):
    membership_id: UUID | None = None


class ContributionClientPaymentsPage(Contract):
    program_id: UUID
    items: list[ContributionPaymentHistoryItem]
    has_more: bool
    next_before_payment_id: UUID | None = None


class ContributionAdminPaymentsPage(Contract):
    program_id: UUID
    items: list[ContributionAdminPaymentHistoryItem]
    has_more: bool
    next_before_payment_id: UUID | None = None


class ParticipationDecision(Contract):
    decision: Literal["accept", "decline"]


class ExtensionRequestBody(Contract):
    requested_due_at: datetime
    reason: Annotated[str, Field(min_length=10, max_length=500)]


class ExtensionDecisionBody(Contract):
    decision: Literal["approve", "decline"]


class ScheduleCycleRequest(Contract):
    due_at: datetime | None = None


class ExtensionView(Contract):
    extension_id: UUID
    cycle_id: UUID
    state: str
    previous_due_at: datetime
    requested_due_at: datetime
    reason: str
    reviewed_at: datetime | None = None


class CloseoutRequestBody(Contract):
    request_type: Literal["completion", "end"]
    expected_cycle_version: Annotated[int, Field(ge=1)]
    reason: Annotated[str, Field(min_length=10, max_length=500)]

    @field_validator("reason")
    @classmethod
    def normalize_reason(cls, value: str) -> str:
        reason = value.strip()
        if not 10 <= len(reason) <= 500:
            raise ValueError("contribution_closeout_reason_invalid")
        return reason


class CloseoutDecisionBody(Contract):
    decision: Literal["approve", "decline"]
    expected_cycle_version: Annotated[int, Field(ge=1)]


class CloseoutView(Contract):
    closeout_id: UUID
    cycle_id: UUID
    request_type: Literal["completion", "end"]
    state: Literal["pending", "approved", "declined"]
    cycle_state: str
    cycle_version: int
    reason: str
    resolution_type: Literal["payout", "refund", "cancelled", "residual_review"] | None = None
    resolution_id: UUID | None = None
    reviewed_at: datetime | None = None


class ParticipationAssignment(Contract):
    assigned_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]
    expected_program_version: Annotated[int, Field(ge=1)]


class ParticipationSuggestion(Contract):
    membership_id: UUID


class ReleaseItemView(Contract):
    release_id: UUID
    release_type: Literal["payout", "refund"]
    program_id: UUID
    program_type: Literal["personal_goal", "organization_goal", "welfare", "merry_go_round"]
    cycle_id: UUID
    title: str
    amount_minor: str
    currency: Literal["KES"]
    state: str
    branch_approved: bool
    owner_approved: bool
    created_at: datetime


class ReleaseQueuePage(Contract):
    organization_id: UUID
    approval_side: Literal["branch_custodian", "owner_admin"]
    items: list[ReleaseItemView]


class BranchEscrowCycleView(Contract):
    cycle_id: UUID
    program_id: UUID
    program_type: Literal["personal_goal", "organization_goal", "welfare", "merry_go_round"]
    title: str
    scope_organization_id: UUID
    scope_organization_name: str
    cycle_number: int
    cycle_state: str
    target_minor: str
    collected_minor: str


class BranchEscrowCyclesPage(Contract):
    organization_id: UUID
    items: list[BranchEscrowCycleView]
    has_more: bool
    next_before_cycle_id: UUID | None = None


class ReconciliationView(Contract):
    cycle_id: UUID
    program_id: UUID
    title: str
    currency: Literal["KES"]
    cycle_state: str
    collected_minor: str
    ledger_balance_minor: str
    status: Literal["balanced"]
    checked_at: datetime


def _amount(raw: str) -> int:
    value = int(raw)
    if value > MAX_MINOR_UNITS:
        raise ValueError("contribution_amount_invalid")
    return value


def _reject_generic_merry_go_round_transition(program: ContributionProgram) -> None:
    if program.program_type == "merry_go_round":
        raise JourneyError("merry_go_round_specialized_flow_required", 409)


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
    session_record = workflow.session.scalar(
        select(IdentitySession)
        .where(
            IdentitySession.id == actor.session_id,
            IdentitySession.user_id == actor.user_id,
        )
        .with_for_update(read=True)
    )
    membership = (
        workflow.organizations.membership(
            session_record.membership_id,
            actor.user_id,
            now=_now(workflow),
        )
        if session_record is not None and session_record.membership_id is not None
        else None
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
    extension: ContributionExtensionRequest | None = None,
    can_request_extension: bool = False,
    cycle_participation: ContributionCycleParticipation | None = None,
    closeout: ContributionCloseoutRequest | None = None,
    can_request_completion: bool = False,
    can_request_end: bool = False,
    *,
    session: Session | None = None,
) -> ProgramView:
    governed = (
        terms_for_rotation_cycle(session, cycle)
        if session is not None and cycle is not None and program.program_type == "merry_go_round"
        else None
    )
    assigned = (
        cycle_participation.assigned_minor
        if governed is not None and cycle_participation is not None
        else participation.assigned_minor
        if participation is not None
        else None
    )
    target = cycle.target_minor if cycle is not None else program.proposed_target_minor
    due = cycle.due_at if cycle is not None else program.proposed_due_at
    if target is None or due is None:
        raise JourneyError("contribution_program_state_invalid", 503)
    closeout_request_type: Literal["completion", "end"] | None = None
    closeout_state: Literal["pending", "approved", "declined"] | None = None
    if closeout is not None:
        match closeout.request_type:
            case "completion":
                closeout_request_type = "completion"
            case "end":
                closeout_request_type = "end"
            case _:
                raise JourneyError("contribution_program_state_invalid", 503)
        match closeout.state:
            case "pending":
                closeout_state = "pending"
            case "approved":
                closeout_state = "approved"
            case "declined":
                closeout_state = "declined"
            case _:
                raise JourneyError("contribution_program_state_invalid", 503)
    return ProgramView(
        program_id=program.id,
        scope_organization_id=program.scope_organization_id,
        program_type=cast(
            Literal["personal_goal", "organization_goal", "welfare", "merry_go_round"],
            program.program_type,
        ),
        funding_mode=cast(
            Literal["fixed_total", "matched_per_participant", "rotation"], program.funding_mode
        ),
        recurrence=cast(
            Literal["weekly", "monthly"] | None,
            governed.recurrence if governed is not None else program.recurrence,
        ),
        title=program.title,
        target_minor=str(target),
        collected_minor=str(cycle.collected_minor if cycle else 0),
        due_at=due,
        state=program.state,
        version=program.version,
        decline_reason=program.decline_reason,
        cycle_id=cycle.id if cycle else None,
        cycle_version=cycle.version if cycle else None,
        participation_id=participation.id if participation else None,
        participation_state=participation.state if participation else None,
        assigned_minor=str(assigned) if assigned is not None else None,
        cycle_state=cycle.state if cycle else None,
        cycle_number=cycle.cycle_number if cycle else None,
        cycle_starts_at=cycle.starts_at if cycle else None,
        cycle_participation_state=cycle_participation.state if cycle_participation else None,
        cycle_assigned_minor=(
            str(cycle_participation.assigned_minor) if cycle_participation else None
        ),
        extension_request_id=extension.id if extension else None,
        extension_requested_due_at=extension.requested_due_at if extension else None,
        extension_reason=extension.reason if extension else None,
        can_request_extension=can_request_extension,
        closeout_request_id=closeout.id if closeout else None,
        closeout_request_type=closeout_request_type,
        closeout_state=closeout_state,
        closeout_reason=closeout.reason if closeout else None,
        residual_closeout_id=_residual_closeout_id(session, program, cycle),
        can_request_completion=can_request_completion,
        can_request_end=can_request_end,
    )


def _latest_cycle(session: Session, program_id: UUID) -> ContributionCycle | None:
    return session.scalar(
        select(ContributionCycle)
        .where(ContributionCycle.program_id == program_id)
        .order_by(ContributionCycle.cycle_number.desc())
        .limit(1)
    )


def _pending_extension(
    session: Session, cycle_id: UUID | None
) -> ContributionExtensionRequest | None:
    if cycle_id is None:
        return None
    return session.scalar(
        select(ContributionExtensionRequest)
        .where(
            ContributionExtensionRequest.cycle_id == cycle_id,
            ContributionExtensionRequest.state == "pending",
        )
        .order_by(ContributionExtensionRequest.created_at.desc())
        .limit(1)
    )


def _pending_closeout(
    session: Session, cycle_id: UUID | None
) -> ContributionCloseoutRequest | None:
    if cycle_id is None:
        return None
    return session.scalar(
        select(ContributionCloseoutRequest)
        .where(
            ContributionCloseoutRequest.cycle_id == cycle_id,
            ContributionCloseoutRequest.state == "pending",
        )
        .order_by(ContributionCloseoutRequest.created_at.desc())
        .limit(1)
    )


def _residual_closeout_id(
    session: Session | None, program: ContributionProgram, cycle: ContributionCycle | None
) -> UUID | None:
    if (
        session is None
        or cycle is None
        or program.program_type != "organization_goal"
        or program.state != "cancelled"
        or cycle.state not in {"refund_pending", "cancelled"}
    ):
        return None
    statement = (
        select(ContributionCloseoutRequest.id)
        .outerjoin(
            CollectiveGoalResidualSettlement,
            CollectiveGoalResidualSettlement.closeout_id == ContributionCloseoutRequest.id,
        )
        .where(
            ContributionCloseoutRequest.cycle_id == cycle.id,
            ContributionCloseoutRequest.request_type == "end",
            ContributionCloseoutRequest.state == "approved",
        )
        .order_by(ContributionCloseoutRequest.created_at.desc())
        .limit(1)
    )
    if cycle.state == "cancelled":
        statement = statement.where(CollectiveGoalResidualSettlement.closeout_id.is_not(None))
    return session.scalar(statement)


def _closeout_view(
    closeout: ContributionCloseoutRequest,
    cycle: ContributionCycle,
    *,
    resolution_type: Literal["payout", "refund", "cancelled", "residual_review"] | None = None,
    resolution_id: UUID | None = None,
) -> CloseoutView:
    return CloseoutView(
        closeout_id=closeout.id,
        cycle_id=cycle.id,
        request_type=cast(Literal["completion", "end"], closeout.request_type),
        state=cast(Literal["pending", "approved", "declined"], closeout.state),
        cycle_state=cycle.state,
        cycle_version=cycle.version,
        reason=closeout.reason,
        resolution_type=resolution_type,
        resolution_id=resolution_id,
        reviewed_at=closeout.reviewed_at,
    )


def _participation_view(
    participation: ContributionParticipation,
    program: ContributionProgram,
    *,
    membership_id: UUID | None = None,
) -> ParticipationView:
    return ParticipationView(
        program_id=program.id,
        participation_id=participation.id,
        membership_id=membership_id,
        target_organization_id=participation.organization_id,
        title=program.title,
        state=participation.state,
        assigned_minor=(
            str(participation.assigned_minor) if participation.assigned_minor is not None else None
        ),
        program_version=program.version,
        participation_version=participation.version,
    )


def _member_belongs_to_scope(
    workflow: CompletionWorkflow,
    identity_id: UUID,
    organization_id: UUID,
    *,
    program_id: UUID,
    membership_id: UUID | None = None,
) -> bool:
    identity = workflow.session.get(Identity, identity_id, populate_existing=True)
    if identity is None or identity.status != "active":
        return False
    membership = (
        workflow.organizations.membership(
            membership_id,
            identity_id,
            now=_now(workflow),
        )
        if membership_id is not None
        else workflow.organizations.current_membership(
            # Program commands lock the Program before child Participation rows.
            # This is an eligibility lookup for another member, so avoid taking a
            # Membership row lock here: that member's own payment path locks their
            # Membership before their Program, which would invert the lock order.
            identity_id,
            now=_now(workflow),
            lock=False,
        )
    )
    if membership is None:
        return False
    scope = workflow.organizations.scope(organization_id)
    if scope is None:
        return False
    if scope.kind is OrganizationKind.GROUP:
        return membership.group_id == organization_id
    if membership.cbo_id != organization_id:
        return False
    if membership.group_id is None:
        return True
    return (
        workflow.session.scalar(
            select(ContributionParticipation.id)
            .where(
                ContributionParticipation.program_id == program_id,
                ContributionParticipation.target_type == "organization",
                ContributionParticipation.organization_id == membership.group_id,
                ContributionParticipation.state == "accepted",
            )
            .limit(1)
        )
        is not None
    )


def _identity_for_member_scope(
    workflow: CompletionWorkflow,
    membership_id: UUID,
    organization_id: UUID,
    *,
    program_id: UUID,
) -> UUID | None:
    membership_row = workflow.session.scalar(
        select(Membership)
        .where(Membership.id == membership_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    if membership_row is None or not _member_belongs_to_scope(
        workflow,
        membership_row.user_id,
        organization_id,
        program_id=program_id,
        membership_id=membership_row.id,
    ):
        return None
    return membership_row.user_id


def _notify_scope_reviewers(
    workflow: CompletionWorkflow,
    *,
    scope: OrganizationScope,
    notice_kind: str,
    resource_type: str,
    resource_id: UUID,
    audit_id: UUID,
) -> None:
    review_role = (
        ScopedRole.GROUP_LEADER if scope.kind is OrganizationKind.GROUP else ScopedRole.CBO_ADMIN
    )
    for assignment in workflow.organizations.assignments_for_scope(
        scope.organization_id, review_role, now=_now(workflow)
    ):
        _notify(
            workflow,
            recipient_id=assignment.user_id,
            audience=Audience.ADMIN,
            notice_kind=notice_kind,
            resource_type=resource_type,
            resource_id=resource_id,
            scope_id=scope.organization_id,
            audit_id=audit_id,
        )


def _notify_merry_go_round_release_reviewers(
    workflow: CompletionWorkflow,
    *,
    scope_organization_id: UUID,
    cycle_id: UUID,
    audit_id: UUID,
) -> None:
    group_scope = workflow.organizations.scope(scope_organization_id, lock=True)
    if group_scope is None or group_scope.kind is not OrganizationKind.GROUP:
        raise JourneyError("contribution_release_scope_unavailable", 503)
    branch_id = next(
        (
            candidate_id
            for candidate_id in group_scope.ancestry
            if (candidate := workflow.organizations.scope(candidate_id, lock=True)) is not None
            and candidate.kind is OrganizationKind.BRANCH
        ),
        None,
    )
    if branch_id is None:
        raise JourneyError("contribution_release_scope_unavailable", 503)

    notified: set[UUID] = set()
    now = _now(workflow)
    reviewers = (
        (group_scope.organization_id, ScopedRole.GROUP_LEADER),
        (branch_id, ScopedRole.BRANCH_ADMIN),
    )
    for reviewer_scope_id, role in reviewers:
        for assignment in workflow.organizations.assignments_for_scope(
            reviewer_scope_id, role, now=now
        ):
            if assignment.user_id in notified:
                continue
            _notify(
                workflow,
                recipient_id=assignment.user_id,
                audience=Audience.ADMIN,
                notice_kind="finance.contribution.merry_go_round.payout_held",
                resource_type="contribution_cycle",
                resource_id=cycle_id,
                scope_id=scope_organization_id,
                audit_id=audit_id,
            )
            notified.add(assignment.user_id)


def _participation_once(
    session: Session,
    *,
    actor_id: UUID,
    operation: str,
    key: str,
    payload: dict[str, JsonValue],
    callback: Callable[[], ParticipationView],
) -> ParticipationView:
    try:
        result = execute_once(
            session,
            principal_id=actor_id,
            operation=operation,
            key=key,
            payload=payload,
            command=lambda _session: StoredResult(200, callback().model_dump(mode="json")),
        )
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    return ParticipationView.model_validate(result.body)


def _admin_release_workspace(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    organization_id: UUID,
) -> tuple[OrganizationScope, Literal["branch_custodian", "owner_admin"]]:
    scope = workflow.organizations.scope(organization_id, lock=True)
    if scope is None or scope.kind not in {
        OrganizationKind.BRANCH,
        OrganizationKind.CBO,
        OrganizationKind.GROUP,
    }:
        raise JourneyError("contribution_release_scope_unavailable", 404)
    session_record = workflow.session.scalar(
        select(IdentitySession)
        .where(IdentitySession.id == actor.session_id, IdentitySession.user_id == actor.user_id)
        .with_for_update(read=True)
    )
    if session_record is None or session_record.assignment_id is None:
        raise JourneyError("contribution_release_access_denied", 403)
    assignment = workflow.organizations.assignment(
        session_record.assignment_id, actor.user_id, now=_now(workflow), lock=True
    )
    required_role = {
        OrganizationKind.BRANCH: ScopedRole.BRANCH_ADMIN,
        OrganizationKind.CBO: ScopedRole.CBO_ADMIN,
        OrganizationKind.GROUP: ScopedRole.GROUP_LEADER,
    }[scope.kind]
    if (
        assignment is None
        or assignment.scope.organization_id != scope.organization_id
        or assignment.role is not required_role
    ):
        raise JourneyError("contribution_release_access_denied", 403)
    resource = ResourceScope(
        "organization",
        resource_id=scope.organization_id,
        organization_id=scope.organization_id,
        tenant_id=scope.foundation_id,
    )
    if not workflow.authorizer.authorize(actor, "finance.contribution.manage", resource):
        raise JourneyError("contribution_release_access_denied", 403)
    approval_side: Literal["branch_custodian", "owner_admin"] = (
        "branch_custodian" if scope.kind is OrganizationKind.BRANCH else "owner_admin"
    )
    return scope, approval_side


def _branch_finance_scope_ids(session: Session, branch_id: UUID) -> list[UUID]:
    cbo_ids = list(
        session.scalars(
            select(Organization.id).where(
                Organization.parent_id == branch_id,
                Organization.kind == OrganizationKind.CBO,
            )
        )
    )
    group_ids = (
        list(
            session.scalars(
                select(Organization.id).where(
                    Organization.parent_id.in_(cbo_ids),
                    Organization.kind == OrganizationKind.GROUP,
                )
            )
        )
        if cbo_ids
        else []
    )
    return [*cbo_ids, *group_ids]


def _reconciliation_once(
    session: Session,
    *,
    actor_id: UUID,
    key: str,
    cycle_id: UUID,
    callback: Callable[[], ReconciliationView],
) -> ReconciliationView:
    try:
        result = execute_once(
            session,
            principal_id=actor_id,
            operation="finance.contribution.escrow.reconcile",
            key=key,
            payload={"cycle_id": str(cycle_id)},
            command=lambda _session: StoredResult(200, callback().model_dump(mode="json")),
        )
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    return ReconciliationView.model_validate(result.body)


@router.get("/client/grow/contribution-invitations", response_model=ParticipationPage)
def list_client_contribution_invitations(
    request: Request, limit: Annotated[int, Query(ge=1, le=100)] = 50
) -> ParticipationPage | JSONResponse:
    def operation(session: Session) -> ParticipationPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> ParticipationPage:
            actor, membership = _business_member(workflow)
            visible_scopes = [membership.cbo_id]
            if membership.group_id is not None:
                visible_scopes.append(membership.group_id)
            rows = list(
                session.execute(
                    select(ContributionParticipation, ContributionProgram)
                    .join(
                        ContributionProgram,
                        ContributionProgram.id == ContributionParticipation.program_id,
                    )
                    .where(
                        ContributionParticipation.target_type == "member",
                        ContributionParticipation.identity_id == actor.user_id,
                        ContributionParticipation.state == "invited",
                        ContributionProgram.scope_organization_id.in_(visible_scopes),
                        or_(
                            ContributionProgram.state == "active",
                            and_(
                                ContributionProgram.program_type == "merry_go_round",
                                ContributionProgram.state == "proposed",
                            ),
                        ),
                    )
                    .order_by(ContributionParticipation.created_at.desc())
                    .limit(limit)
                )
            )
            return ParticipationPage(
                items=[
                    _participation_view(participation, program)
                    for participation, program in rows
                    if _member_belongs_to_scope(
                        workflow,
                        actor.user_id,
                        program.scope_organization_id,
                        program_id=program.id,
                        membership_id=membership.id,
                    )
                ]
            )

        return command(request, session, read)

    return execute(request, operation)


@router.get("/admin/grow/contribution-organization-invitations", response_model=ParticipationPage)
def list_admin_contribution_organization_invitations(
    request: Request,
    organization_id: UUID,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> ParticipationPage | JSONResponse:
    def operation(session: Session) -> ParticipationPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> ParticipationPage:
            actor = workflow.actor(Audience.ADMIN, business=True)
            scope = _admin_scope(workflow, actor, organization_id)
            if scope.kind is not OrganizationKind.GROUP or len(scope.ancestry) < 2:
                raise JourneyError("contribution_scope_unavailable", 404)
            rows = list(
                session.execute(
                    select(ContributionParticipation, ContributionProgram)
                    .join(
                        ContributionProgram,
                        ContributionProgram.id == ContributionParticipation.program_id,
                    )
                    .where(
                        ContributionParticipation.target_type == "organization",
                        ContributionParticipation.organization_id == scope.organization_id,
                        ContributionParticipation.state == "invited",
                        ContributionProgram.owner_type == "organization",
                        ContributionProgram.owner_organization_id == scope.ancestry[1],
                        ContributionProgram.scope_organization_id == scope.ancestry[1],
                        ContributionProgram.state == "active",
                    )
                    .order_by(ContributionParticipation.created_at, ContributionParticipation.id)
                    .limit(limit)
                )
            )
            return ParticipationPage(
                items=[
                    _participation_view(participation, program) for participation, program in rows
                ]
            )

        return command(request, session, read)

    return execute(request, operation)


@router.post(
    "/admin/grow/contribution-organization-invitations/{participation_id}/respond",
    response_model=ParticipationView,
)
def respond_to_contribution_organization_invitation(
    participation_id: UUID,
    body: ParticipationDecision,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ParticipationView | JSONResponse:
    def operation(session: Session) -> ParticipationView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ParticipationView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            participation_ref = session.get(
                ContributionParticipation, participation_id, populate_existing=True
            )
            program_ref = (
                session.get(
                    ContributionProgram, participation_ref.program_id, populate_existing=True
                )
                if participation_ref is not None
                else None
            )
            target_id = participation_ref.organization_id if participation_ref is not None else None
            if program_ref is None or target_id is None:
                raise JourneyError("contribution_invitation_unavailable", 404)
            target_scope_ref = workflow.organizations.scope(target_id)
            if (
                target_scope_ref is None
                or target_scope_ref.kind is not OrganizationKind.GROUP
                or len(target_scope_ref.ancestry) < 2
                or target_scope_ref.ancestry[1] != program_ref.scope_organization_id
                or program_ref.owner_type != "organization"
                or program_ref.owner_organization_id != program_ref.scope_organization_id
                or program_ref.state != "active"
            ):
                raise JourneyError("contribution_invitation_unavailable", 404)
            _admin_scope(workflow, actor, target_id)

            def persist() -> ParticipationView:
                program = session.scalar(
                    select(ContributionProgram)
                    .where(ContributionProgram.id == program_ref.id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                participation = session.scalar(
                    select(ContributionParticipation)
                    .where(
                        ContributionParticipation.id == participation_id,
                        ContributionParticipation.program_id == program_ref.id,
                        ContributionParticipation.target_type == "organization",
                        ContributionParticipation.organization_id == target_id,
                    )
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if program is None or participation is None or program.state != "active":
                    raise JourneyError("contribution_invitation_unavailable", 404)
                target_state = "accepted" if body.decision == "accept" else "declined"
                if participation.state == target_state:
                    return _participation_view(participation, program)
                if participation.state != "invited":
                    raise JourneyError("contribution_invitation_unavailable", 404)
                state = target_state
                participation.state = state
                participation.accepted_at = _now(workflow) if state == "accepted" else None
                participation.version += 1
                target_scope = workflow.organizations.scope(target_id)
                owner_scope = workflow.organizations.scope(program.scope_organization_id)
                if target_scope is None or owner_scope is None:
                    raise JourneyError("contribution_scope_unavailable", 404)
                action = (
                    "finance.contribution.organization_invitation_accepted"
                    if state == "accepted"
                    else "finance.contribution.organization_invitation_declined"
                )
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action=action,
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                    scope_id=target_scope.organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"purpose": "contribution_program", "state": state},
                )
                enqueue(
                    session,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                )
                for assignment in workflow.organizations.assignments_for_scope(
                    owner_scope.organization_id,
                    ScopedRole.CBO_ADMIN,
                    now=_now(workflow),
                ):
                    _notify(
                        workflow,
                        recipient_id=assignment.user_id,
                        audience=Audience.ADMIN,
                        notice_kind=action,
                        resource_type="finance_contribution_participation",
                        resource_id=participation.id,
                        scope_id=target_scope.organization_id,
                        audit_id=audit.id,
                    )
                return _participation_view(participation, program)

            return _participation_once(
                session,
                actor_id=actor.user_id,
                operation="finance.contribution.organization_invitation.respond",
                key=idempotency_key,
                payload={"participation_id": str(participation_id), "decision": body.decision},
                callback=persist,
            )

        return command(request, session, run)

    return execute(request, operation)


@router.post(
    "/client/grow/contribution-programs/{program_id}/participation/request",
    response_model=ParticipationView,
    status_code=201,
)
def request_client_participation(
    program_id: UUID, request: Request, idempotency_key: IdempotencyKey
) -> ParticipationView | JSONResponse:
    def operation(session: Session) -> ParticipationView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ParticipationView:
            actor, membership = _business_member(workflow)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == program_id)
                .with_for_update()
            )
            if program is None:
                raise JourneyError("contribution_program_unavailable", 404)
            if program.program_type == "merry_go_round":
                if program.state != "proposed":
                    raise JourneyError("merry_go_round_roster_locked", 409)
            elif program.state != "active":
                raise JourneyError("contribution_program_unavailable", 404)
            if not _member_belongs_to_scope(
                workflow,
                actor.user_id,
                program.scope_organization_id,
                program_id=program.id,
                membership_id=membership.id,
            ):
                raise JourneyError("contribution_program_unavailable", 404)

            def persist() -> ParticipationView:
                participation = session.scalar(
                    select(ContributionParticipation)
                    .where(
                        ContributionParticipation.program_id == program.id,
                        ContributionParticipation.target_type == "member",
                        ContributionParticipation.identity_id == actor.user_id,
                    )
                    .with_for_update()
                )
                if participation is None:
                    participation = ContributionParticipation(
                        program_id=program.id,
                        target_type="member",
                        identity_id=actor.user_id,
                        state="requested",
                    )
                    session.add(participation)
                    session.flush()
                elif participation.state in {"declined", "removed"}:
                    participation.state = "requested"
                    participation.version += 1
                elif participation.state not in {"requested", "invited", "accepted", "approved"}:
                    raise JourneyError("contribution_participation_conflict", 409)
                scope = workflow.organizations.scope(program.scope_organization_id)
                if scope is None:
                    raise JourneyError("contribution_scope_unavailable", 404)
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.contribution.participation_requested",
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                    scope_id=scope.organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"purpose": "contribution_program", "state": participation.state},
                )
                enqueue(
                    session,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                )
                _notify_scope_reviewers(
                    workflow,
                    scope=scope,
                    notice_kind="finance.contribution.join_requested",
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                    audit_id=audit.id,
                )
                return _participation_view(participation, program)

            return _participation_once(
                session,
                actor_id=actor.user_id,
                operation="finance.contribution.participation.request",
                key=idempotency_key,
                payload={"program_id": str(program.id)},
                callback=persist,
            )

        return command(request, session, run)

    return execute(request, operation)


@router.post(
    "/client/grow/contribution-programs/{program_id}/participation/suggestions",
    response_model=ParticipationView,
    status_code=201,
)
def suggest_client_participant(
    program_id: UUID,
    body: ParticipationSuggestion,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ParticipationView | JSONResponse:
    def operation(session: Session) -> ParticipationView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ParticipationView:
            actor, membership = _business_member(workflow)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == program_id)
                .with_for_update()
            )
            if program is None:
                raise JourneyError("contribution_program_unavailable", 404)
            if program.program_type == "merry_go_round":
                if program.state != "proposed":
                    raise JourneyError("merry_go_round_roster_locked", 409)
            elif program.state != "active":
                raise JourneyError("contribution_program_unavailable", 404)
            if not _member_belongs_to_scope(
                workflow,
                actor.user_id,
                program.scope_organization_id,
                program_id=program.id,
                membership_id=membership.id,
            ):
                raise JourneyError("contribution_program_unavailable", 404)
            identity_id = _identity_for_member_scope(
                workflow,
                body.membership_id,
                program.scope_organization_id,
                program_id=program.id,
            )
            if identity_id is None or identity_id == actor.user_id:
                raise JourneyError("contribution_invitee_unavailable", 404)
            scope = workflow.organizations.scope(program.scope_organization_id)
            if scope is None:
                raise JourneyError("contribution_scope_unavailable", 404)

            def persist() -> ParticipationView:
                participation = session.scalar(
                    select(ContributionParticipation)
                    .where(
                        ContributionParticipation.program_id == program.id,
                        ContributionParticipation.target_type == "member",
                        ContributionParticipation.identity_id == identity_id,
                    )
                    .with_for_update()
                )
                if participation is None:
                    participation = ContributionParticipation(
                        program_id=program.id,
                        target_type="member",
                        identity_id=identity_id,
                        state="suggested",
                    )
                    session.add(participation)
                    session.flush()
                elif participation.state in {"declined", "removed"}:
                    participation.state = "suggested"
                    participation.version += 1
                elif participation.state != "suggested":
                    raise JourneyError("contribution_participation_conflict", 409)
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.contribution.participant_suggested",
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                    scope_id=scope.organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"purpose": "contribution_program", "state": "suggested"},
                )
                enqueue(
                    session,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                )
                _notify_scope_reviewers(
                    workflow,
                    scope=scope,
                    notice_kind="finance.contribution.join_requested",
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                    audit_id=audit.id,
                )
                return _participation_view(participation, program)

            return _participation_once(
                session,
                actor_id=actor.user_id,
                operation="finance.contribution.participation.suggest",
                key=idempotency_key,
                payload={"program_id": str(program.id), "membership_id": str(body.membership_id)},
                callback=persist,
            )

        return command(request, session, run)

    return execute(request, operation)


@router.post(
    "/client/grow/contribution-programs/{program_id}/participation/respond",
    response_model=ParticipationView,
)
def respond_to_participation_invitation(
    program_id: UUID,
    body: ParticipationDecision,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ParticipationView | JSONResponse:
    def operation(session: Session) -> ParticipationView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ParticipationView:
            actor, membership = _business_member(workflow)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == program_id)
                .with_for_update()
            )
            if program is None or not _member_belongs_to_scope(
                workflow,
                actor.user_id,
                program.scope_organization_id,
                program_id=program.id,
                membership_id=membership.id,
            ):
                raise JourneyError("contribution_program_unavailable", 404)
            if program.program_type == "merry_go_round":
                if program.state != "proposed":
                    raise JourneyError("merry_go_round_roster_locked", 409)
            elif program.state != "active":
                raise JourneyError("contribution_program_unavailable", 404)

            def persist() -> ParticipationView:
                participation = session.scalar(
                    select(ContributionParticipation)
                    .where(
                        ContributionParticipation.program_id == program.id,
                        ContributionParticipation.target_type == "member",
                        ContributionParticipation.identity_id == actor.user_id,
                    )
                    .with_for_update()
                )
                if participation is None:
                    raise JourneyError("contribution_invitation_unavailable", 404)
                target_state = "accepted" if body.decision == "accept" else "declined"
                if participation.state == target_state:
                    return _participation_view(participation, program)
                if participation.state != "invited":
                    raise JourneyError("contribution_invitation_unavailable", 404)
                if body.decision == "accept":
                    eligibility = member_eligibility_for_membership(
                        workflow, membership, now=_now(workflow)
                    )
                    if eligibility.status.restricted:
                        raise JourneyError(
                            "finance_member_restricted",
                            403,
                            blockers=list(eligibility.status.pending_requirements),
                        )
                participation.state = target_state
                participation.accepted_at = _now(workflow) if body.decision == "accept" else None
                participation.version += 1
                scope = workflow.organizations.scope(program.scope_organization_id)
                if scope is None:
                    raise JourneyError("contribution_scope_unavailable", 404)
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action=(
                        "finance.contribution.participation_invitation_accepted"
                        if body.decision == "accept"
                        else "finance.contribution.participation_invitation_declined"
                    ),
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                    scope_id=scope.organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"purpose": "contribution_program", "state": target_state},
                )
                enqueue(
                    session,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                )
                _notify_scope_reviewers(
                    workflow,
                    scope=scope,
                    notice_kind=(
                        "finance.contribution.invitation_accepted"
                        if body.decision == "accept"
                        else "finance.contribution.invitation_declined"
                    ),
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                    audit_id=audit.id,
                )
                return _participation_view(participation, program)

            return _participation_once(
                session,
                actor_id=actor.user_id,
                operation="finance.contribution.participation.respond",
                key=idempotency_key,
                payload={"program_id": str(program.id), "decision": body.decision},
                callback=persist,
            )

        return command(request, session, run)

    return execute(request, operation)


@router.get(
    "/admin/grow/contribution-programs/{program_id}/participants",
    response_model=ParticipationPage,
)
def list_admin_contribution_participants(
    program_id: UUID,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 100,
) -> ParticipationPage | JSONResponse:
    def operation(session: Session) -> ParticipationPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> ParticipationPage:
            actor = workflow.actor(Audience.ADMIN, business=True)
            program = session.get(ContributionProgram, program_id, populate_existing=True)
            if program is None:
                raise JourneyError("contribution_program_unavailable", 404)
            _admin_scope(workflow, actor, program.scope_organization_id)
            rows = list(
                session.scalars(
                    select(ContributionParticipation)
                    .where(ContributionParticipation.program_id == program.id)
                    .order_by(ContributionParticipation.created_at, ContributionParticipation.id)
                    .limit(limit)
                )
            )
            items: list[ParticipationView] = []
            for row in rows:
                membership_id = None
                membership_candidates = (
                    list(
                        session.scalars(
                            select(Membership.id)
                            .where(
                                Membership.user_id == row.identity_id,
                                Membership.state == "active",
                            )
                            .order_by(Membership.id)
                        )
                    )
                    if row.identity_id is not None
                    else []
                )
                for candidate_membership_id in membership_candidates:
                    if _member_belongs_to_scope(
                        workflow,
                        cast(UUID, row.identity_id),
                        program.scope_organization_id,
                        program_id=program.id,
                        membership_id=candidate_membership_id,
                    ):
                        membership_id = candidate_membership_id
                        break
                items.append(_participation_view(row, program, membership_id=membership_id))
            return ParticipationPage(items=items)

        return command(request, session, read)

    return execute(request, operation)


def _contribution_cycle_page(
    session: Session,
    *,
    program_id: UUID,
    participation_id: UUID | None,
    before_cycle_number: int | None,
    limit: int,
) -> tuple[list[ContributionCycle], bool, int | None]:
    statement = select(ContributionCycle).where(ContributionCycle.program_id == program_id)
    if participation_id is not None:
        statement = statement.join(
            ContributionCycleParticipation,
            ContributionCycleParticipation.cycle_id == ContributionCycle.id,
        ).where(ContributionCycleParticipation.participation_id == participation_id)
    if before_cycle_number is not None:
        statement = statement.where(ContributionCycle.cycle_number < before_cycle_number)
    rows = list(
        session.scalars(statement.order_by(ContributionCycle.cycle_number.desc()).limit(limit + 1))
    )
    has_more = len(rows) > limit
    cycles = rows[:limit]
    next_before_cycle_number = cycles[-1].cycle_number if has_more and cycles else None
    return cycles, has_more, next_before_cycle_number


def _contribution_cycle_history_totals(
    session: Session,
    *,
    cycle_ids: list[UUID],
    participation_ids: list[UUID],
) -> dict[tuple[UUID, UUID], tuple[int, int]]:
    if not cycle_ids or not participation_ids:
        return {}
    return {
        (cycle_id, participation_id): (int(paid_minor or 0), int(refunded_minor or 0))
        for cycle_id, participation_id, paid_minor, refunded_minor in session.execute(
            select(
                ContributionPaymentAllocation.cycle_id,
                ContributionPaymentAllocation.participation_id,
                func.sum(ContributionPaymentAllocation.amount_minor),
                func.sum(ContributionPaymentAllocation.refunded_minor),
            )
            .where(
                ContributionPaymentAllocation.cycle_id.in_(cycle_ids),
                ContributionPaymentAllocation.participation_id.in_(participation_ids),
            )
            .group_by(
                ContributionPaymentAllocation.cycle_id,
                ContributionPaymentAllocation.participation_id,
            )
        )
    }


def _contribution_payment_page(
    session: Session,
    *,
    program_id: UUID,
    participation_id: UUID | None,
    before_payment_id: UUID | None,
    limit: int,
) -> tuple[
    list[tuple[ContributionPaymentAllocation, ContributionCycle, ContributionParticipation]],
    bool,
    UUID | None,
]:
    filters = [
        ContributionPaymentAllocation.program_id == program_id,
        ContributionCycle.program_id == program_id,
        ContributionParticipation.program_id == program_id,
        ContributionParticipation.target_type == "member",
    ]
    if participation_id is not None:
        filters.append(ContributionPaymentAllocation.participation_id == participation_id)

    joins = (
        select(ContributionPaymentAllocation, ContributionCycle, ContributionParticipation)
        .join(ContributionCycle, ContributionCycle.id == ContributionPaymentAllocation.cycle_id)
        .join(
            ContributionParticipation,
            ContributionParticipation.id == ContributionPaymentAllocation.participation_id,
        )
    )
    statement = joins.where(*filters)
    if before_payment_id is not None:
        cursor = session.scalar(
            select(ContributionPaymentAllocation)
            .join(ContributionCycle, ContributionCycle.id == ContributionPaymentAllocation.cycle_id)
            .join(
                ContributionParticipation,
                ContributionParticipation.id == ContributionPaymentAllocation.participation_id,
            )
            .where(
                *filters,
                ContributionPaymentAllocation.id == before_payment_id,
            )
        )
        if cursor is None:
            raise JourneyError("contribution_payment_unavailable", 404)
        statement = statement.where(
            or_(
                ContributionPaymentAllocation.created_at < cursor.created_at,
                and_(
                    ContributionPaymentAllocation.created_at == cursor.created_at,
                    ContributionPaymentAllocation.id < cursor.id,
                ),
            )
        )

    rows = [
        (allocation, cycle, participation)
        for allocation, cycle, participation in session.execute(
            statement.order_by(
                ContributionPaymentAllocation.created_at.desc(),
                ContributionPaymentAllocation.id.desc(),
            ).limit(limit + 1)
        )
    ]
    has_more = len(rows) > limit
    page = rows[:limit]
    next_before_payment_id = page[-1][0].id if has_more and page else None
    return page, has_more, next_before_payment_id


def _admin_payment_memberships(
    workflow: CompletionWorkflow,
    *,
    program_id: UUID,
    organization_id: UUID,
    payments: list[
        tuple[ContributionPaymentAllocation, ContributionCycle, ContributionParticipation]
    ],
) -> dict[UUID, UUID]:
    pairs = {
        (cycle.id, participation.id): (cycle, participation) for _, cycle, participation in payments
    }
    if not pairs:
        return {}

    snapshots = workflow.session.scalars(
        select(ContributionCycleParticipation).where(
            or_(
                *(
                    and_(
                        ContributionCycleParticipation.cycle_id == cycle_id,
                        ContributionCycleParticipation.participation_id == participation_id,
                    )
                    for cycle_id, participation_id in pairs
                )
            )
        )
    )
    participants: dict[
        UUID, list[tuple[ContributionCycleParticipation, ContributionParticipation]]
    ] = {}
    for snapshot in snapshots:
        pair = pairs.get((snapshot.cycle_id, snapshot.participation_id))
        if pair is not None:
            participants.setdefault(snapshot.cycle_id, []).append((snapshot, pair[1]))
    identities = _admin_contribution_memberships(
        workflow,
        program_id=program_id,
        organization_id=organization_id,
        participants=participants,
    )
    return {
        participation.id: identities[participation.identity_id]
        for cycle, participation in pairs.values()
        if participation.identity_id is not None and participation.identity_id in identities
    }


def _contribution_cycle_participant_pages(
    session: Session,
    *,
    cycles: list[ContributionCycle],
    limit: int,
    before_participation_id: UUID | None = None,
) -> dict[
    UUID,
    tuple[
        list[tuple[ContributionCycleParticipation, ContributionParticipation]],
        bool,
        UUID | None,
    ],
]:
    if not cycles:
        return {}
    cycle_ids = [cycle.id for cycle in cycles]
    ranked = (
        select(
            ContributionCycleParticipation.id.label("snapshot_id"),
            ContributionCycleParticipation.cycle_id.label("cycle_id"),
            ContributionParticipation.id.label("participation_id"),
            func.row_number()
            .over(
                partition_by=ContributionCycleParticipation.cycle_id,
                order_by=ContributionParticipation.id,
            )
            .label("page_row"),
            func.count(ContributionParticipation.id)
            .over(partition_by=ContributionCycleParticipation.cycle_id)
            .label("participant_count"),
        )
        .select_from(ContributionCycleParticipation)
        .join(
            ContributionParticipation,
            ContributionParticipation.id == ContributionCycleParticipation.participation_id,
        )
        .where(
            ContributionCycleParticipation.cycle_id.in_(cycle_ids),
            ContributionParticipation.program_id == cycles[0].program_id,
            ContributionParticipation.target_type == "member",
        )
    )
    if before_participation_id is not None:
        ranked = ranked.where(ContributionParticipation.id > before_participation_id)
    ranked_rows = ranked.subquery()
    rows = session.execute(
        select(
            ContributionCycleParticipation,
            ContributionParticipation,
            ranked_rows.c.participant_count,
        )
        .join(
            ranked_rows,
            ranked_rows.c.snapshot_id == ContributionCycleParticipation.id,
        )
        .join(
            ContributionParticipation,
            ContributionParticipation.id == ranked_rows.c.participation_id,
        )
        .where(ranked_rows.c.page_row <= limit)
        .order_by(ranked_rows.c.cycle_id, ContributionParticipation.id)
    )
    participants: dict[
        UUID, list[tuple[ContributionCycleParticipation, ContributionParticipation]]
    ] = {}
    participant_counts: dict[UUID, int] = {}
    for snapshot, participation, participant_count in rows:
        participants.setdefault(snapshot.cycle_id, []).append((snapshot, participation))
        participant_counts[snapshot.cycle_id] = participant_count
    return {
        cycle_id: (
            rows,
            participant_counts[cycle_id] > len(rows),
            rows[-1][1].id if participant_counts[cycle_id] > len(rows) and rows else None,
        )
        for cycle_id, rows in participants.items()
    }


def _contribution_cycle_summary(cycle: ContributionCycle) -> ContributionCycleSummary:
    return ContributionCycleSummary(
        cycle_id=cycle.id,
        cycle_number=cycle.cycle_number,
        cycle_state=cycle.state,
        target_minor=str(cycle.target_minor),
        collected_minor=str(cycle.collected_minor),
        due_at=cycle.due_at,
        ended_at=cycle.ended_at,
    )


def _contribution_participant_statement(
    *,
    cycle: ContributionCycle,
    snapshot: ContributionCycleParticipation | None,
    participation_id: UUID,
    membership_id: UUID | None,
    totals: dict[tuple[UUID, UUID], tuple[int, int]],
    now: datetime,
) -> ContributionCycleParticipantStatement:
    paid_minor, refunded_minor = totals.get((cycle.id, participation_id), (0, 0))
    assigned_minor = snapshot.assigned_minor if snapshot is not None else None
    remaining_minor = (
        max(assigned_minor - max(paid_minor - refunded_minor, 0), 0)
        if assigned_minor is not None
        else None
    )
    return ContributionCycleParticipantStatement(
        membership_id=membership_id,
        cycle_participation_state=snapshot.state if snapshot is not None else None,
        assigned_minor=str(assigned_minor) if assigned_minor is not None else None,
        paid_minor=str(paid_minor),
        refunded_minor=str(refunded_minor),
        remaining_minor=str(remaining_minor) if remaining_minor is not None else None,
        is_overdue=bool(
            cycle.state in {"active", "expired", "extension_requested"}
            and cycle.due_at <= now
            and remaining_minor is not None
            and remaining_minor > 0
        ),
    )


def _admin_contribution_memberships(
    workflow: CompletionWorkflow,
    *,
    program_id: UUID,
    organization_id: UUID,
    participants: dict[
        UUID, list[tuple[ContributionCycleParticipation, ContributionParticipation]]
    ],
) -> dict[UUID, UUID]:
    identity_ids = {
        participation.identity_id
        for rows in participants.values()
        for _, participation in rows
        if participation.identity_id is not None
    }
    if not identity_ids:
        return {}
    memberships = workflow.session.scalars(
        select(Membership)
        .where(Membership.user_id.in_(identity_ids), Membership.state == "active")
        .order_by(Membership.user_id, Membership.starts_at.desc(), Membership.id)
    )
    result: dict[UUID, UUID] = {}
    for membership in memberships:
        if membership.user_id in result:
            continue
        if _member_belongs_to_scope(
            workflow,
            membership.user_id,
            organization_id,
            program_id=program_id,
            membership_id=membership.id,
        ):
            result[membership.user_id] = membership.id
    return result


@router.get(
    "/client/grow/contribution-programs/{program_id}/cycles",
    response_model=ContributionClientHistoryPage,
)
def list_client_contribution_cycles(
    program_id: UUID,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    before_cycle_number: Annotated[int | None, Query(ge=1)] = None,
) -> ContributionClientHistoryPage | JSONResponse:
    def operation(session: Session) -> ContributionClientHistoryPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> ContributionClientHistoryPage:
            actor, membership = _business_member(workflow)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            program = session.get(ContributionProgram, program_id, populate_existing=True)
            if (
                program is None
                or program.program_type == "merry_go_round"
                or not _member_belongs_to_scope(
                    workflow,
                    actor.user_id,
                    program.scope_organization_id,
                    program_id=program.id,
                    membership_id=membership.id,
                )
            ):
                raise JourneyError("contribution_program_unavailable", 404)
            participation = session.scalar(
                select(ContributionParticipation).where(
                    ContributionParticipation.program_id == program.id,
                    ContributionParticipation.target_type == "member",
                    ContributionParticipation.identity_id == actor.user_id,
                )
            )
            if participation is None:
                raise JourneyError("contribution_program_unavailable", 404)
            cycles, has_more, next_before_cycle_number = _contribution_cycle_page(
                session,
                program_id=program.id,
                participation_id=participation.id,
                before_cycle_number=before_cycle_number,
                limit=limit,
            )
            cycle_ids = [cycle.id for cycle in cycles]
            totals = _contribution_cycle_history_totals(
                session, cycle_ids=cycle_ids, participation_ids=[participation.id]
            )
            snapshots = {
                snapshot.cycle_id: snapshot
                for snapshot in session.scalars(
                    select(ContributionCycleParticipation).where(
                        ContributionCycleParticipation.cycle_id.in_(cycle_ids),
                        ContributionCycleParticipation.participation_id == participation.id,
                    )
                )
            }
            items = [
                ContributionClientCycleStatement(
                    cycle=_contribution_cycle_summary(cycle),
                    participant=_contribution_participant_statement(
                        cycle=cycle,
                        snapshot=snapshots.get(cycle.id),
                        participation_id=participation.id,
                        membership_id=membership.id,
                        totals=totals,
                        now=now,
                    ),
                )
                for cycle in cycles
            ]
            return ContributionClientHistoryPage(
                program_id=program.id,
                items=items,
                has_more=has_more,
                next_before_cycle_number=next_before_cycle_number,
            )

        return command(request, session, read)

    return execute(request, operation)


@router.get(
    "/admin/grow/contribution-programs/{program_id}/cycles",
    response_model=ContributionAdminHistoryPage,
)
def list_admin_contribution_cycles(
    program_id: UUID,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    before_cycle_number: Annotated[int | None, Query(ge=1)] = None,
    participant_limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> ContributionAdminHistoryPage | JSONResponse:
    def operation(session: Session) -> ContributionAdminHistoryPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> ContributionAdminHistoryPage:
            actor = workflow.actor(Audience.ADMIN, business=True)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            program = session.get(ContributionProgram, program_id, populate_existing=True)
            if program is None or program.program_type == "merry_go_round":
                raise JourneyError("contribution_program_unavailable", 404)
            _admin_scope(workflow, actor, program.scope_organization_id)
            cycles, has_more, next_before_cycle_number = _contribution_cycle_page(
                session,
                program_id=program.id,
                participation_id=None,
                before_cycle_number=before_cycle_number,
                limit=limit,
            )
            participant_pages = _contribution_cycle_participant_pages(
                session, cycles=cycles, limit=participant_limit
            )
            participants = {cycle_id: page[0] for cycle_id, page in participant_pages.items()}
            participant_ids = [
                participation.id for rows in participants.values() for _, participation in rows
            ]
            totals = _contribution_cycle_history_totals(
                session,
                cycle_ids=[cycle.id for cycle in cycles],
                participation_ids=participant_ids,
            )
            memberships = _admin_contribution_memberships(
                workflow,
                program_id=program.id,
                organization_id=program.scope_organization_id,
                participants=participants,
            )
            items = [
                ContributionAdminCycleStatement(
                    cycle=_contribution_cycle_summary(cycle),
                    participants=[
                        _contribution_participant_statement(
                            cycle=cycle,
                            snapshot=snapshot,
                            participation_id=participation.id,
                            membership_id=(
                                memberships.get(participation.identity_id)
                                if participation.identity_id is not None
                                else None
                            ),
                            totals=totals,
                            now=now,
                        )
                        for snapshot, participation in participants.get(cycle.id, [])
                    ],
                    participants_has_more=participant_pages.get(cycle.id, ([], False, None))[1],
                    next_before_participation_id=participant_pages.get(cycle.id, ([], False, None))[
                        2
                    ],
                )
                for cycle in cycles
            ]
            return ContributionAdminHistoryPage(
                program_id=program.id,
                items=items,
                has_more=has_more,
                next_before_cycle_number=next_before_cycle_number,
            )

        return command(request, session, read)

    return execute(request, operation)


@router.get(
    "/admin/grow/contribution-programs/{program_id}/cycles/{cycle_number}/participants",
    response_model=ContributionAdminParticipantsPage,
)
def list_admin_contribution_cycle_participants(
    program_id: UUID,
    cycle_number: Annotated[int, Path(ge=1)],
    request: Request,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    before_participation_id: UUID | None = None,
) -> ContributionAdminParticipantsPage | JSONResponse:
    def operation(session: Session) -> ContributionAdminParticipantsPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> ContributionAdminParticipantsPage:
            actor = workflow.actor(Audience.ADMIN, business=True)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            program = session.get(ContributionProgram, program_id, populate_existing=True)
            if program is None or program.program_type == "merry_go_round":
                raise JourneyError("contribution_program_unavailable", 404)
            _admin_scope(workflow, actor, program.scope_organization_id)
            cycle = session.scalar(
                select(ContributionCycle).where(
                    ContributionCycle.program_id == program.id,
                    ContributionCycle.cycle_number == cycle_number,
                )
            )
            if cycle is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            participant_page = _contribution_cycle_participant_pages(
                session,
                cycles=[cycle],
                limit=limit,
                before_participation_id=before_participation_id,
            ).get(cycle.id, ([], False, None))
            participant_rows, has_more, next_before_participation_id = participant_page
            participants = {cycle.id: participant_rows}
            memberships = _admin_contribution_memberships(
                workflow,
                program_id=program.id,
                organization_id=program.scope_organization_id,
                participants=participants,
            )
            participation_ids = [participation.id for _, participation in participant_rows]
            totals = _contribution_cycle_history_totals(
                session,
                cycle_ids=[cycle.id],
                participation_ids=participation_ids,
            )
            return ContributionAdminParticipantsPage(
                program_id=program.id,
                cycle_number=cycle_number,
                items=[
                    _contribution_participant_statement(
                        cycle=cycle,
                        snapshot=snapshot,
                        participation_id=participation.id,
                        membership_id=(
                            memberships.get(participation.identity_id)
                            if participation.identity_id is not None
                            else None
                        ),
                        totals=totals,
                        now=now,
                    )
                    for snapshot, participation in participant_rows
                ],
                has_more=has_more,
                next_before_participation_id=next_before_participation_id,
            )

        return command(request, session, read)

    return execute(request, operation)


@router.get(
    "/client/grow/contribution-programs/{program_id}/payments",
    response_model=ContributionClientPaymentsPage,
)
def list_client_contribution_payments(
    program_id: UUID,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    before_payment_id: UUID | None = None,
) -> ContributionClientPaymentsPage | JSONResponse:
    def operation(session: Session) -> ContributionClientPaymentsPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> ContributionClientPaymentsPage:
            actor, membership = _business_member(workflow)
            program = session.get(ContributionProgram, program_id, populate_existing=True)
            if (
                program is None
                or program.program_type == "merry_go_round"
                or not _member_belongs_to_scope(
                    workflow,
                    actor.user_id,
                    program.scope_organization_id,
                    program_id=program.id,
                    membership_id=membership.id,
                )
            ):
                raise JourneyError("contribution_program_unavailable", 404)
            participation = session.scalar(
                select(ContributionParticipation).where(
                    ContributionParticipation.program_id == program.id,
                    ContributionParticipation.target_type == "member",
                    ContributionParticipation.identity_id == actor.user_id,
                )
            )
            if participation is None:
                raise JourneyError("contribution_program_unavailable", 404)
            payments, has_more, next_before_payment_id = _contribution_payment_page(
                session,
                program_id=program.id,
                participation_id=participation.id,
                before_payment_id=before_payment_id,
                limit=limit,
            )
            return ContributionClientPaymentsPage(
                program_id=program.id,
                items=[
                    ContributionPaymentHistoryItem(
                        payment_id=allocation.id,
                        cycle_number=cycle.cycle_number,
                        amount_minor=str(allocation.amount_minor),
                        refunded_minor=str(allocation.refunded_minor),
                        net_paid_minor=str(allocation.amount_minor - allocation.refunded_minor),
                        created_at=allocation.created_at,
                    )
                    for allocation, cycle, _participation in payments
                ],
                has_more=has_more,
                next_before_payment_id=next_before_payment_id,
            )

        return command(request, session, read)

    return execute(request, operation)


@router.get(
    "/admin/grow/contribution-programs/{program_id}/payments",
    response_model=ContributionAdminPaymentsPage,
)
def list_admin_contribution_payments(
    program_id: UUID,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    before_payment_id: UUID | None = None,
) -> ContributionAdminPaymentsPage | JSONResponse:
    def operation(session: Session) -> ContributionAdminPaymentsPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> ContributionAdminPaymentsPage:
            actor = workflow.actor(Audience.ADMIN, business=True)
            program = session.get(ContributionProgram, program_id, populate_existing=True)
            if program is None or program.program_type == "merry_go_round":
                raise JourneyError("contribution_program_unavailable", 404)
            _admin_scope(workflow, actor, program.scope_organization_id)
            payments, has_more, next_before_payment_id = _contribution_payment_page(
                session,
                program_id=program.id,
                participation_id=None,
                before_payment_id=before_payment_id,
                limit=limit,
            )
            memberships = _admin_payment_memberships(
                workflow,
                program_id=program.id,
                organization_id=program.scope_organization_id,
                payments=payments,
            )
            return ContributionAdminPaymentsPage(
                program_id=program.id,
                items=[
                    ContributionAdminPaymentHistoryItem(
                        payment_id=allocation.id,
                        cycle_number=cycle.cycle_number,
                        membership_id=memberships.get(participation.id),
                        amount_minor=str(allocation.amount_minor),
                        refunded_minor=str(allocation.refunded_minor),
                        net_paid_minor=str(allocation.amount_minor - allocation.refunded_minor),
                        created_at=allocation.created_at,
                    )
                    for allocation, cycle, participation in payments
                ],
                has_more=has_more,
                next_before_payment_id=next_before_payment_id,
            )

        return command(request, session, read)

    return execute(request, operation)


@router.post(
    "/admin/grow/contribution-programs/{program_id}/organizations/{organization_id}/invite",
    response_model=ParticipationView,
    status_code=201,
)
def invite_admin_contribution_organization(
    program_id: UUID,
    organization_id: UUID,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ParticipationView | JSONResponse:
    def operation(session: Session) -> ParticipationView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ParticipationView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == program_id)
                .with_for_update()
            )
            if (
                program is None
                or program.state != "active"
                or program.owner_type != "organization"
                or program.owner_organization_id != program.scope_organization_id
            ):
                raise JourneyError("contribution_program_unavailable", 404)
            owner_scope = _admin_scope(workflow, actor, program.scope_organization_id)
            target_scope = workflow.organizations.scope(organization_id, lock=True)
            if (
                owner_scope.kind is not OrganizationKind.CBO
                or target_scope is None
                or target_scope.kind is not OrganizationKind.GROUP
                or len(target_scope.ancestry) < 2
                or target_scope.ancestry[1] != owner_scope.organization_id
            ):
                raise JourneyError("contribution_invitee_unavailable", 404)

            def persist() -> ParticipationView:
                participation = session.scalar(
                    select(ContributionParticipation)
                    .where(
                        ContributionParticipation.program_id == program.id,
                        ContributionParticipation.target_type == "organization",
                        ContributionParticipation.organization_id == target_scope.organization_id,
                    )
                    .with_for_update()
                )
                if participation is None:
                    participation = ContributionParticipation(
                        program_id=program.id,
                        target_type="organization",
                        organization_id=target_scope.organization_id,
                        state="invited",
                    )
                    session.add(participation)
                    session.flush()
                elif participation.state == "invited":
                    return _participation_view(participation, program)
                elif participation.state in {"declined", "removed"}:
                    participation.state = "invited"
                    participation.accepted_at = None
                    participation.version += 1
                else:
                    raise JourneyError("contribution_participation_conflict", 409)
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.contribution.organization_invited",
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                    scope_id=target_scope.organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"purpose": "contribution_program", "state": "invited"},
                )
                enqueue(
                    session,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                )
                _notify_scope_reviewers(
                    workflow,
                    scope=target_scope,
                    notice_kind="finance.contribution.organization_invited",
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                    audit_id=audit.id,
                )
                return _participation_view(participation, program)

            return _participation_once(
                session,
                actor_id=actor.user_id,
                operation="finance.contribution.organization.invite",
                key=idempotency_key,
                payload={
                    "program_id": str(program.id),
                    "organization_id": str(target_scope.organization_id),
                },
                callback=persist,
            )

        return command(request, session, run)

    return execute(request, operation)


@router.post(
    "/admin/grow/contribution-programs/{program_id}/participants/{membership_id}/invite",
    response_model=ParticipationView,
    status_code=201,
)
def invite_admin_contribution_participant(
    program_id: UUID,
    membership_id: UUID,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ParticipationView | JSONResponse:
    def operation(session: Session) -> ParticipationView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ParticipationView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == program_id)
                .with_for_update()
            )
            if program is None:
                raise JourneyError("contribution_program_unavailable", 404)
            if program.program_type == "merry_go_round":
                if program.state != "proposed":
                    raise JourneyError("merry_go_round_roster_locked", 409)
            elif program.state != "active":
                raise JourneyError("contribution_program_unavailable", 404)
            scope = _admin_scope(workflow, actor, program.scope_organization_id)
            identity_id = _identity_for_member_scope(
                workflow, membership_id, scope.organization_id, program_id=program.id
            )
            if identity_id is None:
                raise JourneyError("contribution_invitee_unavailable", 404)

            def persist() -> ParticipationView:
                participation = session.scalar(
                    select(ContributionParticipation)
                    .where(
                        ContributionParticipation.program_id == program.id,
                        ContributionParticipation.target_type == "member",
                        ContributionParticipation.identity_id == identity_id,
                    )
                    .with_for_update()
                )
                if participation is None:
                    participation = ContributionParticipation(
                        program_id=program.id,
                        target_type="member",
                        identity_id=identity_id,
                        state="invited",
                    )
                    session.add(participation)
                    session.flush()
                elif participation.state == "invited":
                    return _participation_view(participation, program, membership_id=membership_id)
                elif participation.state in {"suggested", "declined", "removed"}:
                    participation.state = "invited"
                    participation.assigned_minor = None
                    participation.accepted_at = None
                    participation.version += 1
                else:
                    raise JourneyError("contribution_participation_conflict", 409)
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.contribution.participant_invited",
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                    scope_id=scope.organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"purpose": "contribution_program", "state": "invited"},
                )
                enqueue(
                    session,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                )
                _notify(
                    workflow,
                    recipient_id=identity_id,
                    audience=Audience.CLIENT,
                    notice_kind="finance.contribution.invited",
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                    scope_id=scope.organization_id,
                    audit_id=audit.id,
                )
                return _participation_view(participation, program, membership_id=membership_id)

            return _participation_once(
                session,
                actor_id=actor.user_id,
                operation="finance.contribution.participation.invite",
                key=idempotency_key,
                payload={"program_id": str(program.id), "membership_id": str(membership_id)},
                callback=persist,
            )

        return command(request, session, run)

    return execute(request, operation)


@router.post(
    "/admin/grow/contribution-programs/{program_id}/participants/{membership_id}/approve",
    response_model=ParticipationView,
)
def approve_admin_contribution_participant(
    program_id: UUID,
    membership_id: UUID,
    body: ParticipationAssignment,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ParticipationView | JSONResponse:
    def operation(session: Session) -> ParticipationView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ParticipationView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == program_id)
                .with_for_update()
            )
            if program is None or program.state != "active":
                raise JourneyError("contribution_program_unavailable", 404)
            _reject_generic_merry_go_round_transition(program)
            scope = _admin_scope(workflow, actor, program.scope_organization_id)
            cycle = session.scalar(
                select(ContributionCycle)
                .where(ContributionCycle.program_id == program.id)
                .order_by(ContributionCycle.cycle_number.desc())
                .limit(1)
                .with_for_update()
            )
            if cycle is None or cycle.state != "active":
                raise JourneyError("contribution_cycle_unavailable", 409)
            identity_id = _identity_for_member_scope(
                workflow, membership_id, scope.organization_id, program_id=program.id
            )
            if identity_id is None:
                raise JourneyError("contribution_participant_unavailable", 404)
            membership = workflow.organizations.membership(
                membership_id, identity_id, now=_now(workflow)
            )
            if membership is None:
                raise JourneyError("contribution_participant_unavailable", 404)
            assigned = _amount(body.assigned_minor)

            def persist() -> ParticipationView:
                participation = session.scalar(
                    select(ContributionParticipation)
                    .where(
                        ContributionParticipation.program_id == program.id,
                        ContributionParticipation.target_type == "member",
                        ContributionParticipation.identity_id == identity_id,
                    )
                    .with_for_update()
                )
                if program.version != body.expected_program_version:
                    raise JourneyError("contribution_program_version_conflict", 409)
                if participation is None or participation.state not in {"accepted", "requested"}:
                    raise JourneyError("contribution_participation_not_approvable", 409)
                eligibility = member_eligibility_for_membership(
                    workflow, membership, now=_now(workflow)
                )
                if eligibility.status.restricted:
                    raise JourneyError(
                        "finance_member_restricted",
                        403,
                        blockers=list(eligibility.status.pending_requirements),
                    )
                if program.funding_mode == "fixed_total":
                    prior = list(
                        session.scalars(
                            select(ContributionParticipation)
                            .where(
                                ContributionParticipation.program_id == program.id,
                                ContributionParticipation.state == "approved",
                                ContributionParticipation.id != participation.id,
                            )
                            .order_by(
                                ContributionParticipation.created_at, ContributionParticipation.id
                            )
                            .with_for_update()
                        )
                    )
                    reducible = 0
                    paid_by_id: dict[UUID, int] = {}
                    for row in prior:
                        paid = int(
                            session.scalar(
                                select(
                                    func.coalesce(
                                        func.sum(ContributionPaymentAllocation.amount_minor), 0
                                    )
                                ).where(
                                    ContributionPaymentAllocation.cycle_id == cycle.id,
                                    ContributionPaymentAllocation.participation_id == row.id,
                                )
                            )
                            or 0
                        )
                        paid_by_id[row.id] = paid
                        reducible += max(0, (row.assigned_minor or 0) - paid)
                    if reducible < assigned:
                        raise JourneyError("contribution_fixed_total_capacity_unavailable", 409)
                    remaining_to_reassign = assigned
                    for row in prior:
                        reduction = min(
                            remaining_to_reassign,
                            max(0, (row.assigned_minor or 0) - paid_by_id[row.id]),
                        )
                        if reduction:
                            new_assignment = (row.assigned_minor or 0) - reduction
                            row.assigned_minor = new_assignment
                            row.version += 1
                            cycle_participation = session.scalar(
                                select(ContributionCycleParticipation)
                                .where(
                                    ContributionCycleParticipation.cycle_id == cycle.id,
                                    ContributionCycleParticipation.participation_id == row.id,
                                )
                                .with_for_update()
                            )
                            if cycle_participation is not None:
                                cycle_participation.assigned_minor = new_assignment
                                cycle_participation.version += 1
                            remaining_to_reassign -= reduction
                        if remaining_to_reassign == 0:
                            break
                elif program.funding_mode == "matched_per_participant":
                    if cycle.target_minor + assigned > MAX_MINOR_UNITS:
                        raise JourneyError("contribution_target_limit_exceeded", 409)
                    cycle.target_minor += assigned
                else:
                    raise JourneyError("contribution_program_unavailable", 409)
                participation.state = "approved"
                participation.assigned_minor = assigned
                participation.approved_by = actor.user_id
                participation.approved_at = _now(workflow)
                participation.version += 1
                cycle_participation = session.scalar(
                    select(ContributionCycleParticipation)
                    .where(
                        ContributionCycleParticipation.cycle_id == cycle.id,
                        ContributionCycleParticipation.participation_id == participation.id,
                    )
                    .with_for_update()
                )
                if cycle_participation is None:
                    cycle_participation = ContributionCycleParticipation(
                        cycle_id=cycle.id,
                        participation_id=participation.id,
                        assigned_minor=assigned,
                        state="enrolled",
                    )
                    session.add(cycle_participation)
                else:
                    cycle_participation.assigned_minor = assigned
                    cycle_participation.state = "enrolled"
                    cycle_participation.version += 1
                program.version += 1
                cycle.program_version = program.version
                cycle.version += 1
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.contribution.participant_approved",
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                    scope_id=scope.organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={
                        "purpose": "contribution_program",
                        "state": "approved",
                        "version": program.version,
                    },
                )
                enqueue(
                    session,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                )
                _notify(
                    workflow,
                    recipient_id=identity_id,
                    audience=Audience.CLIENT,
                    notice_kind="finance.contribution.join_approved",
                    resource_type="finance_contribution_participation",
                    resource_id=participation.id,
                    scope_id=scope.organization_id,
                    audit_id=audit.id,
                )
                return _participation_view(participation, program, membership_id=membership_id)

            return _participation_once(
                session,
                actor_id=actor.user_id,
                operation="finance.contribution.participation.approve",
                key=idempotency_key,
                payload={
                    "program_id": str(program.id),
                    "membership_id": str(membership_id),
                    "assigned_minor": body.assigned_minor,
                    "expected_program_version": body.expected_program_version,
                },
                callback=persist,
            )

        return command(request, session, run)

    return execute(request, operation)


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
                        or_(
                            ContributionProgram.scope_organization_id.in_(visible_scopes),
                            and_(
                                ContributionProgram.program_type == "personal_goal",
                                ContributionProgram.owner_identity_id == actor.user_id,
                                func.uvse_member_portable_goal_branch(
                                    ContributionProgram.id, membership.id, actor.user_id
                                ).is_not(None),
                            ),
                        ),
                        (ContributionProgram.state == "active")
                        | (
                            (ContributionProgram.program_type == "merry_go_round")
                            & (ContributionProgram.state == "proposed")
                        )
                        | (ContributionProgram.initiator_identity_id == actor.user_id),
                    )
                    .order_by(ContributionProgram.created_at.desc(), ContributionProgram.id)
                    .limit(limit)
                )
            )
            items: list[ProgramView] = []
            for row in rows:
                if not (
                    _member_belongs_to_scope(
                        workflow,
                        actor.user_id,
                        row.scope_organization_id,
                        program_id=row.id,
                        membership_id=membership.id,
                    )
                    or portable_goal_branch(session, row, membership) is not None
                ):
                    continue
                participation = session.scalar(
                    select(ContributionParticipation).where(
                        ContributionParticipation.program_id == row.id,
                        ContributionParticipation.target_type == "member",
                        ContributionParticipation.identity_id == actor.user_id,
                    )
                )
                current_cycle = current_merry_go_round_cycle(
                    session, program=row, membership_id=membership.id, identity_id=actor.user_id
                )
                cycle = current_cycle or _latest_cycle(session, row.id)
                hide_cycle = (
                    row.program_type == "merry_go_round"
                    and current_cycle is None
                    and cycle is not None
                    and not merry_go_round_cycle_applies_to_member(
                        session,
                        cycle_id=cycle.id,
                        membership_id=membership.id,
                        identity_id=actor.user_id,
                    )
                )
                if hide_cycle:
                    cycle = None
                    participation = None
                cycle_participation = (
                    session.scalar(
                        select(ContributionCycleParticipation).where(
                            ContributionCycleParticipation.cycle_id == cycle.id,
                            ContributionCycleParticipation.participation_id == participation.id,
                        )
                    )
                    if cycle is not None and participation is not None
                    else None
                )
                is_initiator = row.initiator_identity_id == actor.user_id
                closeout = _pending_closeout(session, cycle.id if cycle else None)
                closeout_allowed = (
                    is_initiator
                    and row.program_type != "merry_go_round"
                    and row.state == "active"
                    and cycle is not None
                    and cycle.state in {"active", "expired"}
                    and closeout is None
                )
                items.append(
                    _view(
                        row,
                        cycle,
                        participation,
                        extension=(
                            _pending_extension(session, cycle.id if cycle else None)
                            if is_initiator and closeout is None
                            else None
                        ),
                        can_request_extension=is_initiator and closeout is None and not hide_cycle,
                        cycle_participation=cycle_participation,
                        closeout=closeout if is_initiator else None,
                        can_request_completion=(
                            closeout_allowed
                            and cycle is not None
                            and cycle.collected_minor >= cycle.target_minor
                        ),
                        can_request_end=closeout_allowed,
                        session=session,
                    )
                )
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
            items: list[ProgramView] = []
            for row in rows:
                cycle = _latest_cycle(session, row.id)
                items.append(
                    _view(
                        row,
                        cycle,
                        extension=_pending_extension(session, cycle.id if cycle else None),
                        closeout=_pending_closeout(session, cycle.id if cycle else None),
                        session=session,
                    )
                )
            return ProgramPage(items=items)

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
        if body.program_type == "merry_go_round" and scope.kind is not OrganizationKind.GROUP:
            raise JourneyError("merry_go_round_group_scope_required", 403)
        target = _amount(body.target_minor)
        if body.due_at.tzinfo is None or body.due_at.utcoffset() is None:
            raise JourneyError("contribution_deadline_timezone_required", 422)
        if body.due_at <= _now(workflow):
            raise JourneyError("contribution_deadline_invalid", 422)
        if body.program_type == "personal_goal":
            limit = workflow.settings.finance_max_open_personal_goals
            if limit is not None and not has_personal_goal_capacity(
                workflow.session, owner_id=actor.user_id, limit=limit
            ):
                raise JourneyError("personal_goal_creation_limit_reached", 409)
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
            if (
                body.beneficiary_identity_id is not None
                and body.beneficiary_membership_id is not None
            ):
                if workflow.settings.environment != "test" and not is_local_sandbox(
                    workflow.settings
                ):
                    raise JourneyError("finance_collective_goal_sandbox_unavailable", 503)
                now = _now(workflow)
                beneficiary = workflow.organizations.membership(
                    body.beneficiary_membership_id, body.beneficiary_identity_id, now=now, lock=True
                )
                identity = workflow.session.get(
                    Identity, body.beneficiary_identity_id, populate_existing=True
                )
                if (
                    beneficiary is None
                    or beneficiary.scope != scope
                    or identity is None
                    or identity.status != "active"
                    or identity.activated_at is None
                    or identity.activated_at > now
                ):
                    raise JourneyError("finance_collective_goal_beneficiary_unavailable", 409)
                beneficiary_type = "member"
                beneficiary_identity_id = body.beneficiary_identity_id
                beneficiary_organization_id = None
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
            recurrence=body.recurrence,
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
                    payload=body.model_dump(
                        mode="json",
                        exclude={"beneficiary_identity_id", "beneficiary_membership_id"}
                        if body.beneficiary_identity_id is None
                        else None,
                    ),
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
            if program.program_type == "merry_go_round":
                raise JourneyError("merry_go_round_review_required", 409)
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
            if program.program_type == "personal_goal":
                clock = _now(workflow)
                membership = workflow.organizations.current_membership(
                    program.initiator_identity_id, now=clock
                )
                if membership is None or not _member_belongs_to_scope(
                    workflow,
                    program.initiator_identity_id,
                    program.scope_organization_id,
                    program_id=program.id,
                    membership_id=membership.id,
                ):
                    raise JourneyError("contribution_initiator_membership_unavailable", 409)
                eligibility = member_eligibility_for_membership(workflow, membership, now=clock)
                if eligibility.status.restricted:
                    raise JourneyError(
                        "finance_member_restricted",
                        403,
                        blockers=list(eligibility.status.pending_requirements),
                    )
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
            if program.program_type == "organization_goal":
                if workflow.settings.environment != "test" and not is_local_sandbox(
                    workflow.settings
                ):
                    raise JourneyError("finance_collective_goal_custody_unavailable", 403)
                escrow = ensure_collective_goal_escrow(
                    session, authority=workflow.organizations, program=program
                )
            else:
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
            session.add(
                ContributionCycleParticipation(
                    cycle_id=cycle.id,
                    participation_id=participation.id,
                    assigned_minor=program.proposed_target_minor,
                    state="enrolled",
                )
            )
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
            if program.program_type == "organization_goal":
                if workflow.actor(Audience.ADMIN, business=True) != actor:
                    raise JourneyError("authentication_required", 401)
                _admin_scope(workflow, actor, program.scope_organization_id)
            return _view(program, cycle, participation)

        return command(request, session, run)

    return execute(request, operation)


@router.post(
    "/admin/grow/contribution-programs/{program_id}/decline",
    response_model=ProgramView,
)
def decline_program(
    program_id: UUID,
    body: ProgramDeclineRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ProgramView | JSONResponse:
    def operation(session: Session) -> ProgramView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def decide() -> ProgramView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == program_id)
                .with_for_update()
            )
            if program is None:
                raise JourneyError("contribution_program_unavailable", 404)
            scope = _admin_scope(workflow, actor, program.scope_organization_id)
            if program.version != body.expected_version:
                raise JourneyError("contribution_program_version_conflict", 409)
            if (
                program.state != "proposed"
                or program.proposed_target_minor is None
                or program.proposed_due_at is None
            ):
                raise JourneyError("contribution_program_not_declineable", 409)
            participation = session.scalar(
                select(ContributionParticipation)
                .where(
                    ContributionParticipation.program_id == program.id,
                    ContributionParticipation.target_type == "member",
                    ContributionParticipation.identity_id == program.initiator_identity_id,
                )
                .with_for_update()
            )
            if participation is None or participation.state != "requested":
                raise JourneyError("contribution_initiator_participation_missing", 409)
            clock = _now(workflow)
            program.state = "declined"
            program.declined_by = actor.user_id
            program.declined_at = clock
            program.decline_reason = body.reason
            program.version += 1
            participation.state = "declined"
            participation.version += 1
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.contribution.program_declined",
                resource_type="finance_contribution_program",
                resource_id=program.id,
                scope_id=scope.organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "purpose": "contribution_program",
                    "state": "declined",
                    "reason_code": "admin_declined",
                    "version": program.version,
                },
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
                notice_kind="finance.contribution.program_declined",
                resource_type="finance_contribution_program",
                resource_id=program.id,
                scope_id=scope.organization_id,
                audit_id=audit.id,
            )
            session.flush()
            return _view(program, participation=participation)

        def save_once() -> ProgramView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            organization_id = session.scalar(
                select(ContributionProgram.scope_organization_id).where(
                    ContributionProgram.id == program_id
                )
            )
            if organization_id is None:
                raise JourneyError("contribution_program_unavailable", 404)
            _admin_scope(workflow, actor, organization_id)
            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.program.decline",
                    key=idempotency_key,
                    payload={"program_id": str(program_id), **body.model_dump(mode="json")},
                    command=lambda _current: StoredResult(200, decide().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return ProgramView.model_validate(result.body)

        return command(request, session, save_once)

    return execute(request, operation)


def _personal_goal_cycle(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    membership: MembershipSnapshot,
    cycle_id: UUID,
) -> tuple[ContributionCycle, ContributionProgram]:
    cycle = workflow.session.get(ContributionCycle, cycle_id, populate_existing=True)
    program = (
        workflow.session.get(ContributionProgram, cycle.program_id, populate_existing=True)
        if cycle is not None
        else None
    )
    if (
        cycle is None
        or program is None
        or program.program_type != "personal_goal"
        or program.initiator_identity_id != actor.user_id
        or not (
            (
                program.scope_organization_id in {membership.cbo_id, membership.group_id}
                and _member_belongs_to_scope(
                    workflow,
                    actor.user_id,
                    program.scope_organization_id,
                    program_id=program.id,
                    membership_id=membership.id,
                )
            )
            or portable_goal_branch(workflow.session, program, membership) is not None
        )
    ):
        raise JourneyError("finance_goal_withdrawal_unavailable", 404)
    return cycle, program


def _program_in_selected_scope(
    session: Session, program: ContributionProgram, membership: MembershipSnapshot
) -> bool:
    return (
        program.scope_organization_id in {membership.cbo_id, membership.group_id}
        or portable_goal_branch(session, program, membership) is not None
    )


def _goal_withdrawal_timezone() -> str:
    timezone_name = get_settings().finance_calendar_timezone
    if timezone_name is None or not timezone_name.strip():
        raise JourneyError("finance_goal_withdrawal_timezone_unconfigured", 503)
    return timezone_name


@router.get(
    "/client/grow/contribution-cycles/{cycle_id}/withdrawals",
    response_model=GoalWithdrawalAvailability,
)
def read_personal_goal_withdrawal_availability(
    cycle_id: UUID, request: Request, response: Response
) -> GoalWithdrawalAvailability | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def operation(session: Session) -> GoalWithdrawalAvailability | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor, membership = _business_member(workflow)
        workflow.budget("finance_personal_goal_withdrawal_read", str(actor.user_id), limit=30)
        cycle, program = _personal_goal_cycle(workflow, actor, membership, cycle_id)
        clock = _now(workflow)
        eligibility = member_eligibility_for_membership(workflow, membership, now=clock)
        if eligibility.status.restricted:
            raise JourneyError(
                "finance_member_restricted",
                403,
                blockers=list(eligibility.status.pending_requirements),
            )
        try:
            year = personal_goal_withdrawal_year(
                session, now=clock, timezone_name=_goal_withdrawal_timezone()
            )
            require_open_personal_goal_withdrawal(
                session, program=program, cycle=cycle, member_identity_id=actor.user_id
            )
        except ValueError as error:
            raise JourneyError(str(error), 409) from None
        quota = session.get(ContributionGoalWithdrawalQuota, (actor.user_id, year))
        remaining = PERSONAL_GOAL_ANNUAL_WITHDRAWAL_LIMIT - (quota.withdrawal_count if quota else 0)
        return GoalWithdrawalAvailability(
            cycle_id=cycle.id,
            balance_minor=str(cycle.collected_minor),
            calendar_year=year,
            remaining_ordinary_withdrawals=max(remaining, 0),
        )

    return execute(request, operation)


@router.post(
    "/client/grow/contribution-cycles/{cycle_id}/withdrawals",
    response_model=GoalWithdrawalView,
    status_code=201,
)
def withdraw_personal_goal(
    cycle_id: UUID,
    body: GoalWithdrawalRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> GoalWithdrawalView | JSONResponse:
    def operation(session: Session) -> GoalWithdrawalView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_personal_goal_withdrawal", str(actor.user_id), limit=10)

        def persist(
            cycle: ContributionCycle, program: ContributionProgram, membership: MembershipSnapshot
        ) -> GoalWithdrawalView:
            clock = _now(workflow)
            eligibility = member_eligibility_for_membership(
                workflow, membership, now=clock, lock=True
            )
            if eligibility.status.restricted:
                raise JourneyError(
                    "finance_member_restricted",
                    403,
                    blockers=list(eligibility.status.pending_requirements),
                )
            timezone_name = _goal_withdrawal_timezone()
            admitted: (
                tuple[ContributionProgram, ContributionCycle, ContributionEscrowAccount] | None
            ) = None

            def admit(
                locked_program: ContributionProgram,
                locked_cycle: ContributionCycle,
                escrow: ContributionEscrowAccount,
            ) -> datetime:
                nonlocal admitted
                current_actor, selected = _business_member(workflow)
                scope = workflow.organizations.scope(
                    locked_program.scope_organization_id, lock=True
                )
                current = workflow.organizations.membership(
                    membership.id, actor.user_id, now=_now(workflow), lock=True
                )
                if (
                    current_actor != actor
                    or selected != membership
                    or current != membership
                    or locked_program.id != program.id
                    or locked_cycle.id != cycle_id
                    or locked_cycle.escrow_account_id != escrow.id
                    or scope is None
                    or scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}
                    or scope.foundation_id != selected.scope.foundation_id
                    or scope.ancestry[-2] != escrow.branch_organization_id
                    or (
                        not _member_belongs_to_scope(
                            workflow,
                            actor.user_id,
                            scope.organization_id,
                            program_id=locked_program.id,
                            membership_id=selected.id,
                        )
                        and portable_goal_branch(session, locked_program, selected)
                        != escrow.branch_organization_id
                    )
                ):
                    raise JourneyError("finance_goal_withdrawal_scope_changed", 409)
                current_eligibility = member_eligibility_for_membership(
                    workflow, selected, now=None, lock=True
                )
                if current_eligibility.status.restricted:
                    raise JourneyError(
                        "finance_member_restricted",
                        403,
                        blockers=list(current_eligibility.status.pending_requirements),
                    )
                if not workflow.mfa.require_recent(actor):
                    raise JourneyError("mfa_recent_proof_required", 403)
                admitted = (locked_program, locked_cycle, escrow)
                return _now(workflow)

            try:
                withdrawal = request_personal_goal_withdrawal(
                    session,
                    member_identity_id=actor.user_id,
                    cycle_id=cycle_id,
                    amount_minor=_amount(body.amount_minor),
                    idempotency_key=UUID(bytes=sha256(idempotency_key.encode()).digest()[:16]),
                    request_id=workflow.request_id,
                    now=clock,
                    timezone_name=timezone_name,
                    authority=workflow.organizations,
                    admit=admit,
                )
            except ValueError as error:
                code = str(error)
                if (
                    code == PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED
                    or code.startswith("finance_goal_withdrawal_")
                    or code.startswith("personal_goal_withdrawn_")
                ):
                    raise JourneyError(code, 409) from error
                raise
            current_cycle = session.get(ContributionCycle, cycle_id, populate_existing=True)
            if current_cycle is None:
                raise JourneyError("finance_goal_withdrawal_state_invalid", 503)
            if admitted is not None:
                _notify(
                    workflow,
                    recipient_id=actor.user_id,
                    audience=Audience.CLIENT,
                    notice_kind="finance.contribution.goal_withdrawal_posted",
                    resource_type="contribution_goal_withdrawal",
                    resource_id=withdrawal.id,
                    scope_id=program.scope_organization_id,
                    audit_id=withdrawal.audit_record_id,
                )
                finished_at = admit(*admitted)
                if (
                    personal_goal_withdrawal_year(
                        session, now=finished_at, timezone_name=timezone_name
                    )
                    != withdrawal.calendar_year
                ):
                    raise JourneyError("finance_goal_withdrawal_calendar_changed", 409)
            return GoalWithdrawalView(
                withdrawal_id=withdrawal.id,
                cycle_id=cycle.id,
                amount_minor=str(withdrawal.amount_minor),
                calendar_year=withdrawal.calendar_year,
                balance_minor=str(current_cycle.collected_minor),
            )

        def save_once() -> GoalWithdrawalView | JSONResponse:
            _, membership = _business_member(workflow)
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            if not workflow.pin.verify(
                actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
            ):
                return error_response(request, JourneyError("wallet_pin_invalid", 422))
            cycle, program = _personal_goal_cycle(workflow, actor, membership, cycle_id)
            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.goal_withdrawal",
                    key=idempotency_key,
                    payload={
                        "cycle_id": str(cycle_id),
                        "amount_minor": body.amount_minor,
                    },
                    command=lambda _current: StoredResult(
                        201, persist(cycle, program, membership).model_dump(mode="json")
                    ),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return GoalWithdrawalView.model_validate(result.body)

        return command(request, session, save_once)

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
        workflow = RequestWorkflow(session, request)

        def run() -> CycleCommandView | JSONResponse:
            initial_actor = workflow.actor(Audience.CLIENT, business=True)
            identity = session.get(
                Identity, initial_actor.user_id, with_for_update=True, populate_existing=True
            )
            if identity is None or identity.status != "active":
                raise JourneyError("authentication_required", 401)
            actor, membership = _business_member(workflow, action="finance.contribution.read")
            if actor != initial_actor:
                raise JourneyError("authentication_required", 401)
            digest = sha256(idempotency_key.encode("utf-8")).digest()
            key = UUID(bytes=digest[:16])
            cycle = session.get(ContributionCycle, cycle_id, populate_existing=True)
            if cycle is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            program = session.get(ContributionProgram, cycle.program_id)
            if program is None:
                raise JourneyError("contribution_program_unavailable", 404)
            participation = session.get(
                ContributionParticipation, body.participation_id, populate_existing=True
            )
            if participation is None or participation.identity_id != actor.user_id:
                raise JourneyError("contribution_participation_unavailable", 404)
            from uvse_api.domains.finance.wallets.models import FinanceWallet

            collective = program.program_type == "organization_goal"
            personal = program.program_type == "personal_goal"
            wallet_query = select(FinanceWallet).where(
                FinanceWallet.identity_id == actor.user_id,
                FinanceWallet.organization_id.is_(None),
                FinanceWallet.purpose == "personal",
                FinanceWallet.currency == "KES",
            )
            if not (collective or personal):
                wallet_query = wallet_query.where(FinanceWallet.state == "active")
            wallet = session.scalar(wallet_query)
            if wallet is None:
                raise JourneyError("personal_wallet_unavailable", 409)

            def personal_custody(
                candidate: ContributionProgram, *, lock: bool
            ) -> tuple[MembershipSnapshot, UUID]:
                current_actor, current = _business_member(workflow)
                scope = workflow.organizations.scope(candidate.scope_organization_id, lock=lock)
                actual = workflow.organizations.membership(
                    current.id, actor.user_id, now=_now(workflow), lock=lock
                )
                if (
                    current_actor != actor
                    or current != membership
                    or actual != current
                    or candidate.id != program.id
                    or candidate.program_type != "personal_goal"
                    or candidate.owner_type != "member"
                    or candidate.owner_identity_id != candidate.initiator_identity_id
                    or candidate.beneficiary_type != "member"
                    or candidate.beneficiary_identity_id != candidate.owner_identity_id
                    or participation.program_id != candidate.id
                    or participation.target_type != "member"
                    or scope is None
                    or scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}
                    or scope.foundation_id != current.scope.foundation_id
                ):
                    raise JourneyError("contribution_participation_unavailable", 404)
                branch_id = scope.ancestry[-2]
                if (
                    not _member_belongs_to_scope(
                        workflow,
                        actor.user_id,
                        scope.organization_id,
                        program_id=candidate.id,
                        membership_id=current.id,
                    )
                    and portable_goal_branch(session, candidate, current) != branch_id
                ):
                    raise JourneyError("contribution_participation_unavailable", 404)
                return current, branch_id

            admitted_personal: WalletCollectionPayment | None = None

            def require_personal_eligibility(payment: WalletCollectionPayment) -> None:
                current, branch_id = personal_custody(payment.program, lock=True)
                if (
                    payment.cycle.id != cycle_id
                    or payment.participation.id != participation.id
                    or payment.wallet.id != wallet.id
                    or payment.escrow.branch_organization_id != branch_id
                ):
                    raise JourneyError("personal_goal_payment_custody_unavailable", 409)
                eligibility = member_eligibility_for_membership(
                    workflow, current, now=None, lock=True
                )
                if eligibility.status.restricted:
                    raise JourneyError(
                        "finance_member_restricted",
                        403,
                        blockers=list(eligibility.status.pending_requirements),
                    )
                if not workflow.mfa.require_recent(actor):
                    raise JourneyError("mfa_recent_proof_required", 403)

            def admit_personal(payment: WalletCollectionPayment) -> str:
                nonlocal admitted_personal
                require_personal_eligibility(payment)
                admitted_personal = payment
                return workflow.settings.environment

            def current_collective_member(
                *, lock: bool, require_mfa: bool = True
            ) -> MembershipSnapshot:
                current_actor, current = _business_member(workflow)
                member_scope = workflow.organizations.scope(
                    current.scope.organization_id, lock=lock
                )
                scope = (
                    member_scope
                    if current.scope.organization_id == program.scope_organization_id
                    else workflow.organizations.scope(program.scope_organization_id, lock=lock)
                )
                actual = workflow.organizations.membership(
                    current.id, actor.user_id, now=_now(workflow), lock=lock
                )
                if (
                    current_actor != actor
                    or current.id != membership.id
                    or member_scope != current.scope
                    or actual != current
                    or scope is None
                    or program.owner_organization_id != scope.organization_id
                    or participation.program_id != program.id
                    or not _member_belongs_to_scope(
                        workflow,
                        actor.user_id,
                        scope.organization_id,
                        program_id=program.id,
                        membership_id=current.id,
                    )
                ):
                    raise JourneyError("contribution_participation_unavailable", 404)
                if require_mfa and not workflow.mfa.require_recent(actor):
                    raise JourneyError("mfa_recent_proof_required", 403)
                return current

            admitted_collective: WalletCollectionPayment | None = None

            def require_collective_eligibility(payment: WalletCollectionPayment) -> None:
                current = current_collective_member(lock=True)
                eligibility = member_eligibility_for_membership(
                    workflow, current, now=None, lock=True
                )
                if eligibility.branch_organization_id != payment.escrow.branch_organization_id:
                    raise JourneyError("finance_collective_goal_custody_unavailable", 409)
                if eligibility.status.restricted:
                    raise JourneyError(
                        "finance_member_restricted",
                        403,
                        blockers=list(eligibility.status.pending_requirements),
                    )
                current_collective_member(lock=True)

            def admit_collective(
                payment: WalletCollectionPayment, amount: int
            ) -> tuple[UUID | None, datetime]:
                nonlocal admitted_collective
                if workflow.settings.environment != "test" and not is_local_sandbox(
                    workflow.settings
                ):
                    raise JourneyError("finance_collective_goal_custody_unavailable", 403)
                require_collective_eligibility(payment)
                lock_debit_limit_policy_admission(session)
                admitted_at = _now(workflow)
                policy_id = authorize_wallet_debit(
                    session,
                    source=payment.wallet,
                    environment=workflow.settings.environment,
                    total_debit_minor=amount,
                    admitted_at=admitted_at,
                )
                admitted_collective = payment
                return policy_id, admitted_at

            def current_mgr_member(
                payment: WalletCollectionPayment | None = None,
            ) -> MembershipSnapshot:
                current_actor, current = _business_member(
                    workflow, action="finance.contribution.read"
                )
                hierarchy = workflow.organizations.scope(program.scope_organization_id, lock=True)
                if hierarchy is None or hierarchy.kind is not OrganizationKind.GROUP:
                    raise JourneyError("contribution_participation_unavailable", 404)
                actual = workflow.organizations.membership(
                    current.id, actor.user_id, now=_now(workflow), lock=True
                )
                if (
                    current_actor != actor
                    or actual != current
                    or current.id != membership.id
                    or current.scope != hierarchy
                    or current.group_id != program.scope_organization_id
                ):
                    raise JourneyError("contribution_participation_unavailable", 404)
                if payment is None:
                    rostered = (
                        session.scalar(
                            merry_go_round_cycle_roster(cycle_id).where(
                                MerryGoRoundRecipient.membership_id == current.id,
                                MerryGoRoundRecipient.identity_id == actor.user_id,
                            )
                        )
                        is not None
                    )
                else:
                    collecting_turn = session.scalar(
                        select(MerryGoRoundRound.id)
                        .where(
                            MerryGoRoundRound.program_id == program.id,
                            MerryGoRoundRound.cycle_id == cycle_id,
                            MerryGoRoundRound.state == "collecting",
                        )
                        .with_for_update(read=True)
                    )
                    rostered = (
                        collecting_turn is not None
                        and payment.snapshot.state == "enrolled"
                        and len(hierarchy.ancestry) == 4
                        and payment.escrow.branch_organization_id == hierarchy.ancestry[2]
                        and payment.escrow.id == payment.cycle.escrow_account_id
                        and merry_go_round_cycle_applies_to_member(
                            session,
                            cycle_id=cycle_id,
                            membership_id=current.id,
                            identity_id=actor.user_id,
                        )
                    )
                if (
                    not rostered
                    or workflow.organizations.membership(
                        current.id, actor.user_id, now=_now(workflow)
                    )
                    != current
                ):
                    raise JourneyError("contribution_participation_unavailable", 404)
                return current

            admitted_payment: WalletCollectionPayment | None = None

            def require_current_installment(payment: WalletCollectionPayment) -> None:
                current = current_mgr_member(payment)
                try:
                    require_mgr_installment_admission(
                        session,
                        enrollment_id=payment.snapshot.id,
                        cycle_id=cycle_id,
                        membership=current,
                    )
                except CollectionSkipped as error:
                    raise JourneyError(f"finance_{error}", 403) from error

            def admit_merry_go_round(payment: WalletCollectionPayment, amount: int) -> None:
                nonlocal admitted_payment
                authorize_wallet_debit(
                    session,
                    source=payment.wallet,
                    environment=workflow.settings.environment,
                    total_debit_minor=amount,
                )
                require_current_installment(payment)
                admitted_payment = payment

            merry_go_round = program.program_type == "merry_go_round"
            if personal:
                personal_custody(program, lock=True)
                try:
                    receipt = contribution_payment_receipt(
                        session,
                        payer_identity_id=actor.user_id,
                        source_wallet_id=wallet.id,
                        participation_id=participation.id,
                        cycle_id=cycle_id,
                        amount_minor=_amount(body.amount_minor),
                        idempotency_key=key,
                    )
                except ValueError as error:
                    if str(error) == "contribution_payment_idempotency_conflict":
                        raise JourneyError(str(error), 409) from None
                    raise
                if receipt is not None:
                    if (
                        receipt.program_id != program.id
                        or receipt.cycle_id != cycle.id
                        or receipt.payer_identity_id != actor.user_id
                        or receipt.participation_id != participation.id
                        or receipt.source_wallet_id != wallet.id
                        or receipt.amount_minor != _amount(body.amount_minor)
                    ):
                        raise JourneyError("contribution_payment_idempotency_conflict", 409)
                    return CycleCommandView(
                        cycle_id=cycle.id,
                        state=cycle.state,
                        collected_minor=str(cycle.collected_minor),
                        target_minor=str(cycle.target_minor),
                    )
                if body.wallet_pin is None:
                    raise JourneyError("wallet_pin_required", 422)
                if not workflow.mfa.require_recent(actor):
                    raise JourneyError("mfa_recent_proof_required", 403)
                if not workflow.pin.verify(
                    actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
                ):
                    return error_response(request, JourneyError("wallet_pin_invalid", 422))
            if collective:
                if cycle.escrow_account_id is not None:
                    custody = session.get(ContributionEscrowAccount, cycle.escrow_account_id)
                    if custody is not None and custody.goal_program_id is None:
                        current_collective_member(lock=True, require_mfa=False)
                        receipt = contribution_payment_receipt(
                            session,
                            payer_identity_id=actor.user_id,
                            source_wallet_id=wallet.id,
                            participation_id=participation.id,
                            cycle_id=cycle.id,
                            amount_minor=_amount(body.amount_minor),
                            idempotency_key=key,
                        )
                        if receipt is None:
                            raise JourneyError("finance_collective_goal_custody_unavailable", 409)
                        require_collective_original_payment(
                            session, cycle=cycle, payment=receipt, escrow=custody, wallet=wallet
                        )
                        current_collective_member(lock=True, require_mfa=False)
                        return CycleCommandView(
                            cycle_id=cycle.id,
                            state=cycle.state,
                            collected_minor=str(cycle.collected_minor),
                            target_minor=str(cycle.target_minor),
                        )
                current_collective_member(lock=False)
                if body.wallet_pin is None:
                    raise JourneyError("wallet_pin_required", 422)
                if not workflow.pin.verify(
                    actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
                ):
                    return error_response(request, JourneyError("wallet_pin_invalid", 422))
                lock_wallet_debit_admission(session, wallet.id)
            if merry_go_round:
                lock_wallet_debit_admission(session, wallet.id)
                current_mgr_member()
            try:
                allocation = post_contribution_payment(
                    session,
                    payer_identity_id=actor.user_id,
                    source_wallet_id=wallet.id,
                    participation_id=participation.id,
                    cycle_id=cycle_id,
                    amount_minor=_amount(body.amount_minor),
                    idempotency_key=key,
                    request_id=workflow.request_id,
                    authority=workflow.organizations,
                    admit_manual_merry_go_round=admit_merry_go_round if merry_go_round else None,
                    admit_collective_goal=admit_collective if collective else None,
                    admit_personal_goal=admit_personal if personal else None,
                )
            except ValueError as error:
                code = str(error)
                if code.startswith("finance_debit_"):
                    raise JourneyError(
                        code, 503 if code.endswith("unavailable") else 409
                    ) from error
                if code in {
                    "finance_collective_goal_custody_unavailable",
                    PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED,
                }:
                    raise JourneyError(code, 409) from error
                if code in {
                    "merry_go_round_allocation_rounding_policy_unavailable",
                    "merry_go_round_allocation_member_unavailable",
                    "merry_go_round_allocation_conflict",
                    "merry_go_round_allocation_scope_unavailable",
                    "merry_go_round_allocation_membership_unavailable",
                } or code.startswith("merry_go_round_allocation_"):
                    raise JourneyError(code, 409) from error
                raise
            payment_command = session.get(ContributionPaymentCommand, allocation.payment_command_id)
            if program is None or payment_command is None:
                raise JourneyError("contribution_payment_state_invalid", 503)
            if not personal or admitted_personal is not None:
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
            if admitted_payment is not None:
                require_current_installment(admitted_payment)
                current_mgr_member(admitted_payment)
                if _now(workflow) >= cycle.due_at:
                    raise JourneyError("contribution_cycle_deadline_elapsed", 409)
            elif merry_go_round:
                current_mgr_member()
            if admitted_collective is not None:
                require_collective_eligibility(admitted_collective)
                if _now(workflow) >= cycle.due_at:
                    raise JourneyError("contribution_cycle_deadline_elapsed", 409)
            elif collective:
                current_collective_member(lock=True)
            if admitted_personal is not None:
                require_personal_eligibility(admitted_personal)
                if _now(workflow) >= cycle.due_at:
                    raise JourneyError("contribution_cycle_deadline_elapsed", 409)
            return CycleCommandView(
                cycle_id=cycle.id,
                state=cycle.state,
                collected_minor=str(cycle.collected_minor),
                target_minor=str(cycle.target_minor),
            )

        return command(request, session, run)

    return execute(request, operation)


def _require_generic_payout_product(program: ContributionProgram) -> None:
    if program.program_type == "organization_goal":
        raise JourneyError("finance_collective_goal_dedicated_disbursement_required", 409)


@router.post("/admin/grow/contribution-cycles/{cycle_id}/payout", response_model=ApprovalView)
def request_payout(
    cycle_id: UUID, request: Request, idempotency_key: IdempotencyKey
) -> ApprovalView | JSONResponse:
    def operation(session: Session) -> ApprovalView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ApprovalView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            cycle = session.get(ContributionCycle, cycle_id, populate_existing=True)
            if cycle is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            program = session.get(ContributionProgram, cycle.program_id)
            if program is None:
                raise JourneyError("contribution_program_unavailable", 404)
            _admin_scope(workflow, actor, program.scope_organization_id)
            _require_generic_payout_product(program)

            def recipient_is_active(
                identity_id: UUID,
                membership_id: UUID,
                scope_id: UUID,
                now: datetime,
            ) -> bool:
                identity = session.scalar(
                    select(Identity).where(
                        Identity.id == identity_id,
                        Identity.status == "active",
                    )
                )
                membership = session.scalar(
                    select(Membership)
                    .where(
                        Membership.id == membership_id,
                        Membership.user_id == identity_id,
                        Membership.group_id == scope_id,
                        Membership.state == "active",
                        Membership.starts_at <= now,
                        or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                        Membership.revoked_at.is_(None),
                    )
                    .with_for_update(read=True)
                )
                return identity is not None and membership is not None

            try:
                payout = request_contribution_payout(
                    session,
                    cycle_id=cycle.id,
                    actor_id=actor.user_id,
                    request_id=workflow.request_id,
                    recipient_is_active=recipient_is_active,
                    authority=workflow.organizations,
                )
            except ValueError as error:
                code = str(error)
                if code in {
                    "contribution_cycle_not_releasable",
                    "contribution_cycle_not_reconciled",
                    "contribution_beneficiary_wallet_unavailable",
                    PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED,
                    COLLECTIVE_DISBURSEMENT_REQUIRED,
                    "merry_go_round_recipient_unavailable",
                } or code.startswith("merry_go_round_"):
                    raise JourneyError(code, 409) from error
                raise
            if payout.state == "held_for_review" and program.program_type == "merry_go_round":
                hold_audit = session.scalar(
                    select(AuditRecord)
                    .where(
                        AuditRecord.action == "finance.contribution.payout_held_for_review",
                        AuditRecord.resource_type == "contribution_cycle",
                        AuditRecord.resource_id == cycle.id,
                    )
                    .order_by(AuditRecord.occurred_at.desc(), AuditRecord.id.desc())
                    .limit(1)
                )
                if hold_audit is not None:
                    _notify_merry_go_round_release_reviewers(
                        workflow,
                        scope_organization_id=program.scope_organization_id,
                        cycle_id=cycle.id,
                        audit_id=hold_audit.id,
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


def _same_verified_person(
    workflow: CompletionWorkflow, first_identity_id: UUID, second_identity_id: UUID
) -> bool:
    person_links = workflow.person_links
    person_links.lock_identities((first_identity_id, second_identity_id))
    return person_links.shared_person(
        first_identity_id, second_identity_id
    ) is not None or person_links.ever_shared_person(first_identity_id, second_identity_id)


def _collective_refund_grant(
    workflow: CompletionWorkflow, actor: AuthenticatedActor
) -> CollectiveRefundGrant:
    def check(user_id: UUID, side: str, scope_id: UUID, assignment_id: UUID | None) -> UUID | None:
        if assignment_id is None:
            if workflow.actor(Audience.ADMIN, business=True) != actor or user_id != actor.user_id:
                raise JourneyError("authentication_required", 401)
            record = workflow.session.get(IdentitySession, actor.session_id, populate_existing=True)
            if record is None or record.assignment_id is None:
                return None
            assignment_id = record.assignment_id
        identity = workflow.session.get(Identity, user_id, populate_existing=True)
        if identity is None or identity.status != "active":
            return None
        grant = workflow.organizations.assignment(
            assignment_id, user_id, now=_now(workflow), lock=True
        )
        if grant is None or grant.scope.organization_id != scope_id:
            return None
        if side == "branch_custodian":
            expected = (
                grant.scope.kind is OrganizationKind.BRANCH
                and grant.role is ScopedRole.BRANCH_ADMIN
            )
        else:
            expected = (grant.scope.kind, grant.role) in {
                (OrganizationKind.CBO, ScopedRole.CBO_ADMIN),
                (OrganizationKind.GROUP, ScopedRole.GROUP_LEADER),
            }
        if (
            not expected
            or workflow.organizations.assignment(assignment_id, user_id, now=_now(workflow))
            != grant
        ):
            return None
        return assignment_id

    return check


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
            authorize_release = _release_authorizer(workflow, actor)
            program_hint = session.scalar(
                select(ContributionProgram)
                .join(ContributionCycle, ContributionCycle.program_id == ContributionProgram.id)
                .join(ContributionPayout, ContributionPayout.cycle_id == ContributionCycle.id)
                .where(ContributionPayout.id == payout_id)
                .execution_options(populate_existing=True)
            )
            if program_hint is not None and program_hint.program_type == "organization_goal":
                requested_scope = (
                    program_hint.owner_organization_id or program_hint.scope_organization_id
                )
                if approval_side == "branch_custodian":
                    owner_scope = workflow.organizations.scope(program_hint.scope_organization_id)
                    if owner_scope is None or len(owner_scope.ancestry) < 2:
                        raise JourneyError("contribution_payout_scope_unavailable", 409)
                    requested_scope = owner_scope.ancestry[-2]
                if not authorize_release(actor.user_id, approval_side, requested_scope):
                    raise JourneyError("contribution_payout_access_denied", 403)
                _require_generic_payout_product(program_hint)

            try:
                payout = approve_contribution_payout(
                    session,
                    payout_id=payout_id,
                    approver_id=actor.user_id,
                    approval_side=approval_side,
                    authority=workflow.organizations,
                    authorize=authorize_release,
                    same_human=lambda other_id: _same_verified_person(
                        workflow, actor.user_id, other_id
                    ),
                    request_id=workflow.request_id,
                )
            except ValueError as error:
                code = str(error)
                if code in {
                    COLLECTIVE_DISBURSEMENT_REQUIRED,
                    PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED,
                }:
                    raise JourneyError(code, 409) from error
                raise
            if payout.state == "held_for_review":
                cycle = session.get(ContributionCycle, payout.cycle_id, populate_existing=True)
                program = (
                    session.get(ContributionProgram, cycle.program_id, populate_existing=True)
                    if cycle is not None
                    else None
                )
                hold_audit = (
                    session.scalar(
                        select(AuditRecord)
                        .where(
                            AuditRecord.action == "finance.contribution.payout_held_for_review",
                            AuditRecord.resource_type == "contribution_cycle",
                            AuditRecord.resource_id == payout.cycle_id,
                        )
                        .order_by(AuditRecord.occurred_at.desc(), AuditRecord.id.desc())
                        .limit(1)
                    )
                    if program is not None and program.program_type == "merry_go_round"
                    else None
                )
                if program is not None and hold_audit is not None:
                    _notify_merry_go_round_release_reviewers(
                        workflow,
                        scope_organization_id=program.scope_organization_id,
                        cycle_id=payout.cycle_id,
                        audit_id=hold_audit.id,
                    )
            if payout.state == "posted":
                cycle = session.get(ContributionCycle, payout.cycle_id, populate_existing=True)
                program = (
                    session.get(ContributionProgram, cycle.program_id, populate_existing=True)
                    if cycle is not None
                    else None
                )
                completion_audit = (
                    session.scalar(
                        select(AuditRecord).where(
                            AuditRecord.request_id == workflow.request_id,
                            AuditRecord.action == "finance.contribution.payout_posted",
                            AuditRecord.resource_type == "contribution_cycle",
                            AuditRecord.resource_id == payout.cycle_id,
                        )
                    )
                    if program is not None and program.program_type == "merry_go_round"
                    else None
                )
                if cycle is not None and program is not None and completion_audit is not None:
                    for recipient in session.scalars(merry_go_round_cycle_roster(cycle.id)):
                        recipient_id = recipient.identity_id
                        identity = session.get(Identity, recipient_id, populate_existing=True)
                        if identity is None or identity.status != "active":
                            continue
                        _notify(
                            workflow,
                            recipient_id=recipient_id,
                            audience=Audience.CLIENT,
                            notice_kind="finance.contribution.merry_go_round.cycle_completed",
                            resource_type="contribution_cycle",
                            resource_id=cycle.id,
                            scope_id=program.scope_organization_id,
                            audit_id=completion_audit.id,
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
            cycle = session.get(ContributionCycle, cycle_id, populate_existing=True)
            if cycle is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            program = session.get(ContributionProgram, cycle.program_id)
            if program is None:
                raise JourneyError("contribution_program_unavailable", 404)
            _admin_scope(workflow, actor, program.scope_organization_id)
            try:
                refunds = request_contribution_refunds(
                    session,
                    cycle_id=cycle.id,
                    actor_id=actor.user_id,
                    request_id=workflow.request_id,
                    authority=workflow.organizations,
                    timezone_name=get_settings().finance_calendar_timezone,
                )
            except ValueError as error:
                code = str(error)
                if code in {
                    "contribution_cycle_not_refundable",
                    "contribution_cycle_target_met",
                    "merry_go_round_allocated_obligation_settlement_required",
                    "merry_go_round_cbo_guarantee_settlement_required",
                    "finance_collective_refund_original_payment_unverified",
                }:
                    raise JourneyError(code, 409) from error
                raise
            if program.program_type == "organization_goal":
                if workflow.actor(Audience.ADMIN, business=True) != actor:
                    raise JourneyError("authentication_required", 401)
                _admin_scope(workflow, actor, program.scope_organization_id)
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
            authorize = _release_authorizer(workflow, actor)
            current_grant = _collective_refund_grant(workflow, actor)

            def approve() -> ApprovalView:
                refund = approve_contribution_refund(
                    session,
                    refund_id=refund_id,
                    approver_id=actor.user_id,
                    approval_side=approval_side,
                    authority=workflow.organizations,
                    authorize=authorize,
                    same_human=lambda other_id: _same_verified_person(
                        workflow, actor.user_id, other_id
                    ),
                    request_id=workflow.request_id,
                    timezone_name=get_settings().finance_calendar_timezone,
                    collective_grant=current_grant,
                    lock_collective_actors=workflow.person_links.lock_identities,
                )
                return ApprovalView(record_id=refund.id, state=refund.state)

            collective_scope_id = session.scalar(
                select(
                    ContributionEscrowAccount.branch_organization_id
                    if approval_side == "branch_custodian"
                    else ContributionProgram.scope_organization_id
                )
                .select_from(ContributionRefund)
                .join(
                    ContributionPaymentAllocation,
                    ContributionPaymentAllocation.id == ContributionRefund.payment_allocation_id,
                )
                .join(
                    ContributionCycle,
                    ContributionCycle.id == ContributionPaymentAllocation.cycle_id,
                )
                .join(ContributionProgram, ContributionProgram.id == ContributionCycle.program_id)
                .join(
                    ContributionEscrowAccount,
                    ContributionEscrowAccount.id == ContributionCycle.escrow_account_id,
                )
                .where(
                    ContributionRefund.id == refund_id,
                    ContributionProgram.program_type == "organization_goal",
                )
            )
            try:
                if collective_scope_id is None:
                    return approve()
                assignment_id = session.scalar(
                    select(IdentitySession.assignment_id).where(
                        IdentitySession.id == actor.session_id,
                        IdentitySession.user_id == actor.user_id,
                    )
                )
                if assignment_id is None:
                    raise JourneyError("contribution_refund_access_denied", 403)
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.collective_refund.approve",
                    key=idempotency_key,
                    payload={
                        "action": "approve",
                        "refund_id": str(refund_id),
                        "scope_id": str(collective_scope_id),
                        "assignment_id": str(assignment_id),
                        "side": approval_side,
                    },
                    command=lambda _session: StoredResult(200, approve().model_dump(mode="json")),
                )
                if not authorize(actor.user_id, approval_side, collective_scope_id) or (
                    current_grant(actor.user_id, approval_side, collective_scope_id, None)
                    != assignment_id
                ):
                    raise JourneyError("contribution_refund_access_denied", 403)
                return ApprovalView.model_validate(result.body)
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                if str(error) in {
                    "finance_collective_refund_prior_approval_stale",
                    "finance_collective_refund_original_payment_unverified",
                }:
                    raise JourneyError(str(error), 409) from error
                raise

        return command(request, session, run)

    return execute(request, operation)


@router.get("/admin/grow/contribution-releases", response_model=ReleaseQueuePage)
def list_admin_contribution_releases(
    organization_id: UUID,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> ReleaseQueuePage | JSONResponse:
    def operation(session: Session) -> ReleaseQueuePage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> ReleaseQueuePage:
            actor = workflow.actor(Audience.ADMIN, business=True)
            scope, approval_side = _admin_release_workspace(workflow, actor, organization_id)
            scope_ids = [scope.organization_id]
            if scope.kind is OrganizationKind.BRANCH:
                scope_ids = _branch_finance_scope_ids(session, scope.organization_id)

            items: list[ReleaseItemView] = []
            if scope_ids:
                payout_rows = list(
                    session.execute(
                        select(ContributionPayout, ContributionCycle, ContributionProgram)
                        .join(
                            ContributionCycle, ContributionCycle.id == ContributionPayout.cycle_id
                        )
                        .join(
                            ContributionProgram,
                            ContributionProgram.id == ContributionCycle.program_id,
                        )
                        .where(
                            ContributionProgram.scope_organization_id.in_(scope_ids),
                            ContributionProgram.program_type != "organization_goal",
                            or_(
                                and_(
                                    ContributionPayout.state.in_(("pending_approval", "approved")),
                                    (
                                        ContributionPayout.branch_approved_by.is_(None)
                                        if approval_side == "branch_custodian"
                                        else ContributionPayout.owner_approved_by.is_(None)
                                    ),
                                ),
                                and_(
                                    ContributionPayout.state == "held_for_review",
                                    ContributionProgram.program_type == "merry_go_round",
                                ),
                            ),
                        )
                        .order_by(ContributionPayout.created_at.desc(), ContributionPayout.id)
                        .limit(limit)
                    )
                )
                checked_at = _now(workflow)
                collective = ContributionProgram.program_type == "organization_goal"
                branch_approved = case(
                    (
                        collective,
                        func.uvse_collective_refund_approval_current(
                            ContributionRefund.id, "branch_custodian", checked_at
                        ),
                    ),
                    else_=ContributionRefund.branch_approved_by.is_not(None),
                )
                owner_approved = case(
                    (
                        collective,
                        func.uvse_collective_refund_approval_current(
                            ContributionRefund.id, "owner_admin", checked_at
                        ),
                    ),
                    else_=ContributionRefund.owner_approved_by.is_not(None),
                )
                refund_rows = list(
                    session.execute(
                        select(
                            ContributionRefund,
                            ContributionCycle,
                            ContributionProgram,
                            branch_approved,
                            owner_approved,
                        )
                        .join(
                            ContributionPaymentAllocation,
                            ContributionPaymentAllocation.id
                            == ContributionRefund.payment_allocation_id,
                        )
                        .join(
                            ContributionCycle,
                            ContributionCycle.id == ContributionPaymentAllocation.cycle_id,
                        )
                        .join(
                            ContributionProgram,
                            ContributionProgram.id == ContributionCycle.program_id,
                        )
                        .where(
                            ContributionProgram.scope_organization_id.in_(scope_ids),
                            ContributionRefund.state.in_(("pending_approval", "approved")),
                            ~(
                                branch_approved
                                if approval_side == "branch_custodian"
                                else owner_approved
                            ),
                        )
                        .order_by(ContributionRefund.created_at.desc(), ContributionRefund.id)
                        .limit(limit)
                    )
                )
                items.extend(
                    ReleaseItemView(
                        release_id=payout.id,
                        release_type="payout",
                        program_id=program.id,
                        program_type=cast(
                            Literal[
                                "personal_goal",
                                "organization_goal",
                                "welfare",
                                "merry_go_round",
                            ],
                            program.program_type,
                        ),
                        cycle_id=cycle.id,
                        title=program.title,
                        amount_minor=str(payout.amount_minor),
                        currency="KES",
                        state=payout.state,
                        branch_approved=payout.branch_approved_by is not None,
                        owner_approved=payout.owner_approved_by is not None,
                        created_at=payout.created_at,
                    )
                    for payout, cycle, program in payout_rows
                )
                items.extend(
                    ReleaseItemView(
                        release_id=refund.id,
                        release_type="refund",
                        program_id=program.id,
                        program_type=cast(
                            Literal[
                                "personal_goal",
                                "organization_goal",
                                "welfare",
                                "merry_go_round",
                            ],
                            program.program_type,
                        ),
                        cycle_id=cycle.id,
                        title=program.title,
                        amount_minor=str(refund.amount_minor),
                        currency="KES",
                        state=refund.state,
                        branch_approved=has_branch_approval,
                        owner_approved=has_owner_approval,
                        created_at=refund.created_at,
                    )
                    for refund, cycle, program, has_branch_approval, has_owner_approval in refund_rows
                )
            items.sort(key=lambda item: (item.created_at, item.release_id), reverse=True)
            return ReleaseQueuePage(
                organization_id=scope.organization_id,
                approval_side=approval_side,
                items=items[:limit],
            )

        return command(request, session, read)

    return execute(request, operation)


@router.get("/admin/grow/branch-escrow-cycles", response_model=BranchEscrowCyclesPage)
def list_admin_branch_escrow_cycles(
    organization_id: UUID,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    before_cycle_id: UUID | None = None,
) -> BranchEscrowCyclesPage | JSONResponse:
    def operation(session: Session) -> BranchEscrowCyclesPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> BranchEscrowCyclesPage:
            actor = workflow.actor(Audience.ADMIN, business=True)
            scope, _ = _admin_release_workspace(workflow, actor, organization_id)
            if scope.kind is not OrganizationKind.BRANCH:
                raise JourneyError("contribution_escrow_workspace_unavailable", 404)
            scope_ids = _branch_finance_scope_ids(session, scope.organization_id)
            if not scope_ids:
                if before_cycle_id is not None:
                    raise JourneyError("contribution_cycle_unavailable", 404)
                return BranchEscrowCyclesPage(
                    organization_id=scope.organization_id,
                    items=[],
                    has_more=False,
                )

            query = (
                select(ContributionCycle, ContributionProgram, Organization)
                .join(
                    ContributionProgram,
                    ContributionProgram.id == ContributionCycle.program_id,
                )
                .join(
                    Organization,
                    Organization.id == ContributionProgram.scope_organization_id,
                )
                .where(ContributionProgram.scope_organization_id.in_(scope_ids))
            )
            if before_cycle_id is not None:
                anchor_created_at = session.scalar(
                    select(ContributionCycle.created_at)
                    .join(
                        ContributionProgram,
                        ContributionProgram.id == ContributionCycle.program_id,
                    )
                    .where(
                        ContributionCycle.id == before_cycle_id,
                        ContributionProgram.scope_organization_id.in_(scope_ids),
                    )
                )
                if anchor_created_at is None:
                    raise JourneyError("contribution_cycle_unavailable", 404)
                query = query.where(
                    or_(
                        ContributionCycle.created_at < anchor_created_at,
                        and_(
                            ContributionCycle.created_at == anchor_created_at,
                            ContributionCycle.id < before_cycle_id,
                        ),
                    )
                )

            rows = list(
                session.execute(
                    query.order_by(
                        ContributionCycle.created_at.desc(), ContributionCycle.id.desc()
                    ).limit(limit + 1)
                )
            )
            has_more = len(rows) > limit
            items = [
                BranchEscrowCycleView(
                    cycle_id=cycle.id,
                    program_id=program.id,
                    program_type=cast(
                        Literal[
                            "personal_goal",
                            "organization_goal",
                            "welfare",
                            "merry_go_round",
                        ],
                        program.program_type,
                    ),
                    title=program.title,
                    scope_organization_id=scope_organization.id,
                    scope_organization_name=scope_organization.name,
                    cycle_number=cycle.cycle_number,
                    cycle_state=cycle.state,
                    target_minor=str(cycle.target_minor),
                    collected_minor=str(cycle.collected_minor),
                )
                for cycle, program, scope_organization in rows[:limit]
            ]
            return BranchEscrowCyclesPage(
                organization_id=scope.organization_id,
                items=items,
                has_more=has_more,
                next_before_cycle_id=items[-1].cycle_id if has_more else None,
            )

        return command(request, session, read)

    return execute(request, operation)


@router.post(
    "/admin/grow/contribution-cycles/{cycle_id}/reconcile",
    response_model=ReconciliationView,
)
def reconcile_admin_contribution_cycle(
    cycle_id: UUID,
    organization_id: UUID,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ReconciliationView | JSONResponse:
    def operation(session: Session) -> ReconciliationView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ReconciliationView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            cycle_ref = session.get(ContributionCycle, cycle_id, populate_existing=True)
            if cycle_ref is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == cycle_ref.program_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            cycle = session.scalar(
                select(ContributionCycle)
                .where(
                    ContributionCycle.id == cycle_id,
                    ContributionCycle.program_id == cycle_ref.program_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if program is None or cycle is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            workspace, approval_side = _admin_release_workspace(workflow, actor, organization_id)
            program_scope = workflow.organizations.scope(program.scope_organization_id)
            if program_scope is None or (
                (
                    approval_side == "owner_admin"
                    and workspace.organization_id != program.scope_organization_id
                )
                or (
                    approval_side == "branch_custodian"
                    and workspace.organization_id not in program_scope.ancestry
                )
            ):
                raise JourneyError("contribution_cycle_unavailable", 404)

            def reconcile() -> ReconciliationView:
                try:
                    balance = reconcile_contribution_cycle(
                        session, cycle_id=cycle.id, authority=workflow.organizations
                    )
                except ValueError as error:
                    raise JourneyError("contribution_cycle_reconciliation_failed", 409) from error
                checked_at = _now(workflow)
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.contribution.escrow_reconciled",
                    resource_type="contribution_cycle",
                    resource_id=cycle.id,
                    scope_id=program.scope_organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={
                        "purpose": "contribution_escrow_reconciliation",
                        "state": "balanced",
                        "version": cycle.version,
                    },
                )
                enqueue(
                    session,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="contribution_cycle",
                    resource_id=cycle.id,
                )
                return ReconciliationView(
                    cycle_id=cycle.id,
                    program_id=program.id,
                    title=program.title,
                    currency="KES",
                    cycle_state=cycle.state,
                    collected_minor=str(cycle.collected_minor),
                    ledger_balance_minor=str(balance),
                    status="balanced",
                    checked_at=checked_at,
                )

            return _reconciliation_once(
                session,
                actor_id=actor.user_id,
                key=idempotency_key,
                cycle_id=cycle.id,
                callback=reconcile,
            )

        return command(request, session, run)

    return execute(request, operation)


@router.post(
    "/client/grow/contribution-cycles/{cycle_id}/extensions",
    response_model=ExtensionView,
    status_code=201,
)
def request_client_contribution_extension(
    cycle_id: UUID,
    body: ExtensionRequestBody,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ExtensionView | JSONResponse:
    def operation(session: Session) -> ExtensionView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ExtensionView:
            actor, membership = _business_member(workflow)
            cycle_ref = session.get(ContributionCycle, cycle_id, populate_existing=True)
            if cycle_ref is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == cycle_ref.program_id)
                .with_for_update()
            )
            cycle = session.scalar(
                select(ContributionCycle)
                .where(
                    ContributionCycle.id == cycle_id,
                    ContributionCycle.program_id == cycle_ref.program_id,
                )
                .with_for_update()
            )
            if (
                program is None
                or cycle is None
                or program.state != "active"
                or program.initiator_identity_id != actor.user_id
            ):
                raise JourneyError("contribution_cycle_unavailable", 404)
            scope = workflow.organizations.scope(program.scope_organization_id)
            if scope is None or not _program_in_selected_scope(session, program, membership):
                raise JourneyError("contribution_cycle_unavailable", 404)
            if program.owner_type == "organization":
                appointment = workflow.organizations.executive_appointment(
                    membership.id,
                    actor.user_id,
                    scope.organization_id,
                    now=_now(workflow),
                    lock=True,
                )
                if appointment is None:
                    raise JourneyError("contribution_executive_appointment_required", 403)
            if body.requested_due_at.tzinfo is None or body.requested_due_at.utcoffset() is None:
                raise JourneyError("contribution_deadline_timezone_required", 422)
            reason = body.reason.strip()
            if not 10 <= len(reason) <= 500:
                raise JourneyError("contribution_extension_reason_invalid", 422)
            now = _now(workflow)
            if body.requested_due_at <= cycle.due_at or body.requested_due_at <= now:
                raise JourneyError("contribution_extension_deadline_invalid", 422)
            existing = session.scalar(
                select(ContributionExtensionRequest)
                .where(
                    ContributionExtensionRequest.cycle_id == cycle.id,
                    ContributionExtensionRequest.state == "pending",
                )
                .with_for_update()
            )
            if existing is not None:
                raise JourneyError("contribution_extension_already_pending", 409)
            if (
                cycle.state not in {"active", "expired"}
                or cycle.collected_minor >= cycle.target_minor
            ):
                raise JourneyError("contribution_extension_not_requestable", 409)
            extension_id = uuid4()
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.contribution.extension_requested",
                resource_type="contribution_extension_request",
                resource_id=extension_id,
                scope_id=scope.organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "purpose": "contribution_extension",
                    "state": "pending",
                    "version": cycle.version + 1,
                },
            )
            extension = ContributionExtensionRequest(
                id=extension_id,
                cycle_id=cycle.id,
                requester_identity_id=actor.user_id,
                previous_due_at=cycle.due_at,
                requested_due_at=body.requested_due_at,
                reason=reason,
                state="pending",
                reviewed_by=None,
                reviewed_at=None,
                created_audit_id=audit.id,
                decision_audit_id=None,
            )
            session.add(extension)
            cycle.state = "extension_requested"
            cycle.version += 1
            enqueue(
                session,
                audit=audit,
                event_type=audit.action,
                resource_type="contribution_extension_request",
                resource_id=extension.id,
            )
            _notify_scope_reviewers(
                workflow,
                scope=scope,
                notice_kind="finance.contribution.extension_requested",
                resource_type="contribution_extension_request",
                resource_id=extension.id,
                audit_id=audit.id,
            )
            session.flush()
            return ExtensionView(
                extension_id=extension.id,
                cycle_id=cycle.id,
                state=extension.state,
                previous_due_at=extension.previous_due_at,
                requested_due_at=extension.requested_due_at,
                reason=extension.reason,
            )

        def save_once() -> ExtensionView:
            actor, membership = _business_member(workflow)
            cycle_ref = session.get(ContributionCycle, cycle_id, populate_existing=True)
            if cycle_ref is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            program_ref = session.get(
                ContributionProgram, cycle_ref.program_id, populate_existing=True
            )
            if (
                program_ref is None
                or program_ref.state != "active"
                or program_ref.initiator_identity_id != actor.user_id
            ):
                raise JourneyError("contribution_cycle_unavailable", 404)
            scope_ref = workflow.organizations.scope(program_ref.scope_organization_id)
            if scope_ref is None or not _program_in_selected_scope(
                session, program_ref, membership
            ):
                raise JourneyError("contribution_cycle_unavailable", 404)
            if (
                program_ref.owner_type == "organization"
                and workflow.organizations.executive_appointment(
                    membership.id,
                    actor.user_id,
                    scope_ref.organization_id,
                    now=_now(workflow),
                    lock=False,
                )
                is None
            ):
                raise JourneyError("contribution_executive_appointment_required", 403)
            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.extension.request",
                    key=idempotency_key,
                    payload={"cycle_id": str(cycle_id), **body.model_dump(mode="json")},
                    command=lambda _current: StoredResult(201, run().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return ExtensionView.model_validate(result.body)

        return command(request, session, save_once)

    return execute(request, operation)


@router.post(
    "/admin/grow/contribution-extensions/{extension_id}/decision",
    response_model=ExtensionView,
)
def decide_admin_contribution_extension(
    extension_id: UUID,
    body: ExtensionDecisionBody,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ExtensionView | JSONResponse:
    def operation(session: Session) -> ExtensionView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> ExtensionView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            extension_ref = session.get(
                ContributionExtensionRequest, extension_id, populate_existing=True
            )
            if extension_ref is None:
                raise JourneyError("contribution_extension_unavailable", 404)
            cycle_ref = session.get(
                ContributionCycle, extension_ref.cycle_id, populate_existing=True
            )
            if cycle_ref is None:
                raise JourneyError("contribution_extension_unavailable", 404)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == cycle_ref.program_id)
                .with_for_update()
            )
            cycle = session.scalar(
                select(ContributionCycle)
                .where(
                    ContributionCycle.id == cycle_ref.id,
                    ContributionCycle.program_id == cycle_ref.program_id,
                )
                .with_for_update()
            )
            extension = session.scalar(
                select(ContributionExtensionRequest)
                .where(ContributionExtensionRequest.id == extension_id)
                .with_for_update()
            )
            if program is None or cycle is None or extension is None:
                raise JourneyError("contribution_extension_unavailable", 404)
            scope = _admin_scope(workflow, actor, program.scope_organization_id)
            if extension.state != "pending" or cycle.state != "extension_requested":
                raise JourneyError("contribution_extension_not_pending", 409)
            now = _now(workflow)
            if body.decision == "approve" and extension.requested_due_at <= now:
                raise JourneyError("contribution_extension_deadline_invalid", 409)
            extension.state = "approved" if body.decision == "approve" else "declined"
            extension.reviewed_by = actor.user_id
            extension.reviewed_at = now
            extension.version += 1
            if body.decision == "approve":
                cycle.due_at = extension.requested_due_at
                cycle.state = "active"
            else:
                cycle.state = "active" if extension.previous_due_at > now else "expired"
            cycle.version += 1
            action = (
                "finance.contribution.extension_approved"
                if body.decision == "approve"
                else "finance.contribution.extension_declined"
            )
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action=action,
                resource_type="contribution_extension_request",
                resource_id=extension.id,
                scope_id=scope.organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "purpose": "contribution_extension",
                    "state": extension.state,
                    "version": extension.version,
                },
            )
            extension.decision_audit_id = audit.id
            enqueue(
                session,
                audit=audit,
                event_type=audit.action,
                resource_type="contribution_extension_request",
                resource_id=extension.id,
            )
            _notify(
                workflow,
                recipient_id=extension.requester_identity_id,
                audience=Audience.CLIENT,
                notice_kind=action,
                resource_type="contribution_extension_request",
                resource_id=extension.id,
                scope_id=scope.organization_id,
                audit_id=audit.id,
            )
            session.flush()
            return ExtensionView(
                extension_id=extension.id,
                cycle_id=cycle.id,
                state=extension.state,
                previous_due_at=extension.previous_due_at,
                requested_due_at=extension.requested_due_at,
                reason=extension.reason,
                reviewed_at=extension.reviewed_at,
            )

        def save_once() -> ExtensionView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            extension_ref = session.get(
                ContributionExtensionRequest, extension_id, populate_existing=True
            )
            if extension_ref is None:
                raise JourneyError("contribution_extension_unavailable", 404)
            cycle_ref = session.get(
                ContributionCycle, extension_ref.cycle_id, populate_existing=True
            )
            if cycle_ref is None:
                raise JourneyError("contribution_extension_unavailable", 404)
            program_ref = session.get(
                ContributionProgram, cycle_ref.program_id, populate_existing=True
            )
            if program_ref is None:
                raise JourneyError("contribution_extension_unavailable", 404)
            _admin_scope(workflow, actor, program_ref.scope_organization_id)
            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.extension.decide",
                    key=idempotency_key,
                    payload={"extension_id": str(extension_id), **body.model_dump(mode="json")},
                    command=lambda _current: StoredResult(200, run().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return ExtensionView.model_validate(result.body)

        return command(request, session, save_once)

    return execute(request, operation)


@router.post(
    "/client/grow/contribution-cycles/{cycle_id}/closeout",
    response_model=CloseoutView,
    status_code=201,
)
def request_client_contribution_closeout(
    cycle_id: UUID,
    body: CloseoutRequestBody,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> CloseoutView | JSONResponse:
    def operation(session: Session) -> CloseoutView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def authorize_initiator() -> tuple[AuthenticatedActor, MembershipSnapshot]:
            actor, membership = _business_member(workflow)
            cycle_ref = session.get(ContributionCycle, cycle_id, populate_existing=True)
            program_ref = (
                session.get(ContributionProgram, cycle_ref.program_id, populate_existing=True)
                if cycle_ref is not None
                else None
            )
            scope = (
                workflow.organizations.scope(program_ref.scope_organization_id)
                if program_ref is not None
                else None
            )
            if (
                program_ref is None
                or scope is None
                or program_ref.initiator_identity_id != actor.user_id
                or not _program_in_selected_scope(session, program_ref, membership)
            ):
                raise JourneyError("contribution_cycle_unavailable", 404)
            if program_ref.program_type == "merry_go_round":
                raise JourneyError("merry_go_round_specialized_flow_required", 409)
            if (
                program_ref.owner_type == "organization"
                and workflow.organizations.executive_appointment(
                    membership.id,
                    actor.user_id,
                    scope.organization_id,
                    now=_now(workflow),
                    lock=True,
                )
                is None
            ):
                raise JourneyError("contribution_executive_appointment_required", 403)
            return actor, membership

        def run() -> CloseoutView:
            actor, membership = authorize_initiator()
            cycle_ref = session.get(ContributionCycle, cycle_id, populate_existing=True)
            if cycle_ref is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == cycle_ref.program_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            cycle = session.scalar(
                select(ContributionCycle)
                .where(
                    ContributionCycle.id == cycle_id,
                    ContributionCycle.program_id == cycle_ref.program_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if program is None or cycle is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            if authorize_initiator() != (actor, membership):
                raise JourneyError("contribution_cycle_unavailable", 404)
            if cycle.version != body.expected_cycle_version:
                raise JourneyError("contribution_cycle_version_conflict", 409)
            pending = session.scalar(
                select(ContributionCloseoutRequest)
                .where(
                    ContributionCloseoutRequest.cycle_id == cycle.id,
                    ContributionCloseoutRequest.state == "pending",
                )
                .with_for_update()
            )
            if pending is not None:
                raise JourneyError("contribution_closeout_already_pending", 409)
            if (
                program.state != "active"
                or cycle.state not in {"active", "expired"}
                or (
                    body.request_type == "completion" and cycle.collected_minor < cycle.target_minor
                )
            ):
                raise JourneyError("contribution_closeout_not_requestable", 409)
            residual = (
                body.request_type == "end"
                and program.program_type == "organization_goal"
                and has_collective_installments(session, cycle.id)
            )
            if (
                residual
                and workflow.settings.environment != "test"
                and not is_local_sandbox(workflow.settings)
            ):
                raise JourneyError("finance_collective_goal_sandbox_unavailable", 503)
            if cycle.collected_minor >= cycle.target_minor and not residual:
                _require_generic_payout_product(program)
            if program.program_type == "personal_goal" and body.request_type == "end":
                withdrawal_id = session.scalar(
                    select(ContributionGoalWithdrawal.id)
                    .where(ContributionGoalWithdrawal.cycle_id == cycle.id)
                    .limit(1)
                )
                if withdrawal_id is not None:
                    raise JourneyError("personal_goal_withdrawn_closeout_settlement_required", 409)
                require_ordinary_incomplete_goal_closeout(
                    session,
                    program=program,
                    cycle=cycle,
                    timezone_name=get_settings().finance_calendar_timezone,
                )
            scope = workflow.organizations.scope(program.scope_organization_id, lock=True)
            if scope is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            closeout_id = uuid4()
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.contribution.closeout_requested",
                resource_type="contribution_closeout_request",
                resource_id=closeout_id,
                scope_id=scope.organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "purpose": "contribution_closeout",
                    "request_type": body.request_type,
                    "state": "pending",
                    "cycle_version": cycle.version + 1,
                },
            )
            closeout = ContributionCloseoutRequest(
                id=closeout_id,
                cycle_id=cycle.id,
                requester_identity_id=actor.user_id,
                requester_person_key=workflow.person_links.person_key(actor.user_id),
                request_type=body.request_type,
                reason=body.reason,
                state="pending",
                reviewed_by=None,
                reviewed_at=None,
                created_audit_id=audit.id,
                decision_audit_id=None,
            )
            session.add(closeout)
            cycle.state = (
                "completion_requested" if body.request_type == "completion" else "end_requested"
            )
            cycle.version += 1
            enqueue(
                session,
                audit=audit,
                event_type=audit.action,
                resource_type="contribution_closeout_request",
                resource_id=closeout.id,
            )
            _notify_scope_reviewers(
                workflow,
                scope=scope,
                notice_kind="finance.contribution.closeout_requested",
                resource_type="contribution_closeout_request",
                resource_id=closeout.id,
                audit_id=audit.id,
            )
            session.flush()
            return _closeout_view(closeout, cycle)

        def save_once() -> CloseoutView:
            actor, membership = authorize_initiator()
            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.closeout.request",
                    key=idempotency_key,
                    payload={"cycle_id": str(cycle_id), **body.model_dump(mode="json")},
                    command=lambda _current: StoredResult(201, run().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            if authorize_initiator() != (actor, membership):
                raise JourneyError("contribution_cycle_unavailable", 404)
            return CloseoutView.model_validate(result.body)

        return command(request, session, save_once)

    return execute(request, operation)


@router.post(
    "/admin/grow/contribution-closeouts/{closeout_id}/decision",
    response_model=CloseoutView,
)
def decide_admin_contribution_closeout(
    closeout_id: UUID,
    body: CloseoutDecisionBody,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> CloseoutView | JSONResponse:
    def operation(session: Session) -> CloseoutView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> CloseoutView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            closeout_ref = session.get(
                ContributionCloseoutRequest, closeout_id, populate_existing=True
            )
            cycle_ref = (
                session.get(ContributionCycle, closeout_ref.cycle_id, populate_existing=True)
                if closeout_ref is not None
                else None
            )
            if closeout_ref is None or cycle_ref is None:
                raise JourneyError("contribution_closeout_unavailable", 404)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == cycle_ref.program_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            cycle = session.scalar(
                select(ContributionCycle)
                .where(
                    ContributionCycle.id == cycle_ref.id,
                    ContributionCycle.program_id == cycle_ref.program_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            closeout = session.scalar(
                select(ContributionCloseoutRequest)
                .where(ContributionCloseoutRequest.id == closeout_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if program is None or cycle is None or closeout is None:
                raise JourneyError("contribution_closeout_unavailable", 404)
            scope = _admin_scope(workflow, actor, program.scope_organization_id)
            person_key = workflow.person_links.person_key(actor.user_id)
            if (
                actor.user_id == closeout.requester_identity_id
                or person_key == closeout.requester_person_key
                or workflow.person_links.shared_person(
                    actor.user_id, closeout.requester_identity_id
                )
                is not None
                or workflow.person_links.ever_shared_person(
                    actor.user_id, closeout.requester_identity_id
                )
            ):
                raise JourneyError("contribution_closeout_self_review_denied", 403)
            expected_cycle_state = (
                "completion_requested" if closeout.request_type == "completion" else "end_requested"
            )
            if closeout.state != "pending" or cycle.state != expected_cycle_state:
                raise JourneyError("contribution_closeout_not_pending", 409)
            if cycle.version != body.expected_cycle_version:
                raise JourneyError("contribution_cycle_version_conflict", 409)
            if closeout.request_type == "completion" and cycle.collected_minor < cycle.target_minor:
                raise JourneyError("contribution_cycle_target_not_met", 409)
            residual = (
                closeout.request_type == "end"
                and program.program_type == "organization_goal"
                and has_collective_installments(session, cycle.id)
            )
            remaining = 0
            if body.decision == "approve" and residual:
                settings = workflow.settings
                if settings.environment != "test" and not is_local_sandbox(settings):
                    raise JourneyError("finance_collective_goal_sandbox_unavailable", 503)
                latest = _latest_cycle(session, program.id)
                if latest is None or latest.id != cycle.id:
                    raise JourneyError("finance_collective_residual_unavailable", 409)
                try:
                    require_unencumbered_residual(session, cycle)
                    remaining = reconcile_contribution_cycle(session, cycle_id=cycle.id)
                except ValueError as error:
                    raise JourneyError(
                        "finance_collective_residual_custody_encumbered", 409
                    ) from error
            if (
                body.decision == "approve"
                and cycle.collected_minor >= cycle.target_minor
                and not residual
            ):
                _require_generic_payout_product(program)

            now = _now(workflow)
            next_state = "approved" if body.decision == "approve" else "declined"
            action = (
                "finance.contribution.closeout_approved"
                if body.decision == "approve"
                else "finance.contribution.closeout_declined"
            )
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action=action,
                resource_type="contribution_closeout_request",
                resource_id=closeout.id,
                scope_id=scope.organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "purpose": "contribution_closeout",
                    "request_type": closeout.request_type,
                    "state": next_state,
                    "version": closeout.version + 1,
                },
            )
            closeout.state = next_state
            closeout.reviewed_by = actor.user_id
            closeout.reviewed_at = now
            closeout.version += 1
            closeout.decision_audit_id = audit.id
            enqueue(
                session,
                audit=audit,
                event_type=audit.action,
                resource_type="contribution_closeout_request",
                resource_id=closeout.id,
            )
            resolution_type: Literal["payout", "refund", "cancelled", "residual_review"] | None = (
                None
            )
            resolution_id: UUID | None = None
            if body.decision == "approve":
                cycle.state = "active" if cycle.due_at > now else "expired"
                if residual:
                    program.state = "cancelled"
                    program.version += 1
                    cycle.state = "refund_pending" if remaining > 0 else "cancelled"
                    cycle.ended_at = now
                    resolution_type = "residual_review" if remaining > 0 else "cancelled"
                    resolution_id = closeout.id if remaining > 0 else None
                elif cycle.collected_minor >= cycle.target_minor:
                    try:
                        payout = request_contribution_payout(
                            session,
                            cycle_id=cycle.id,
                            actor_id=actor.user_id,
                            request_id=workflow.request_id,
                            authority=workflow.organizations,
                        )
                    except ValueError as error:
                        code = str(error)
                        if code in {
                            "contribution_cycle_not_releasable",
                            "contribution_cycle_not_reconciled",
                            "contribution_beneficiary_wallet_unavailable",
                            PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED,
                        }:
                            raise JourneyError(code, 409) from error
                        raise
                    resolution_type = "payout"
                    resolution_id = payout.id
                else:
                    try:
                        refunds = request_contribution_refunds(
                            session,
                            cycle_id=cycle.id,
                            actor_id=actor.user_id,
                            request_id=workflow.request_id,
                            authority=workflow.organizations,
                            timezone_name=get_settings().finance_calendar_timezone,
                        )
                    except ValueError as error:
                        code = str(error)
                        if code in {
                            "contribution_cycle_not_refundable",
                            "contribution_cycle_target_met",
                            "contribution_cycle_unreconciled",
                            "merry_go_round_allocated_obligation_settlement_required",
                            "personal_goal_withdrawn_closeout_settlement_required",
                        }:
                            raise JourneyError(code, 409) from error
                        raise
                    resolution_type = "refund" if refunds else "cancelled"
                    if not refunds:
                        program.state = "cancelled"
                        program.version += 1
                cycle.version += 1
            else:
                cycle.state = "active" if cycle.due_at > now else "expired"
                cycle.version += 1
            _notify(
                workflow,
                recipient_id=closeout.requester_identity_id,
                audience=Audience.CLIENT,
                notice_kind=action,
                resource_type="contribution_closeout_request",
                resource_id=closeout.id,
                scope_id=scope.organization_id,
                audit_id=audit.id,
            )
            session.flush()
            return _closeout_view(
                closeout,
                cycle,
                resolution_type=resolution_type,
                resolution_id=resolution_id,
            )

        def save_once() -> CloseoutView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            closeout_ref = session.get(
                ContributionCloseoutRequest, closeout_id, populate_existing=True
            )
            cycle_ref = (
                session.get(ContributionCycle, closeout_ref.cycle_id, populate_existing=True)
                if closeout_ref is not None
                else None
            )
            program_ref = (
                session.get(ContributionProgram, cycle_ref.program_id, populate_existing=True)
                if cycle_ref is not None
                else None
            )
            if program_ref is None:
                raise JourneyError("contribution_closeout_unavailable", 404)
            _admin_scope(workflow, actor, program_ref.scope_organization_id)
            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.closeout.decide",
                    key=idempotency_key,
                    payload={"closeout_id": str(closeout_id), **body.model_dump(mode="json")},
                    command=lambda _current: StoredResult(200, run().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return CloseoutView.model_validate(result.body)

        return command(request, session, save_once)

    return execute(request, operation)


@router.post(
    "/client/grow/contribution-cycles/{cycle_id}/opt-out",
    response_model=CycleCommandView,
)
def opt_out_client_contribution_cycle(
    cycle_id: UUID, request: Request, idempotency_key: IdempotencyKey
) -> CycleCommandView | JSONResponse:
    def operation(session: Session) -> CycleCommandView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> CycleCommandView:
            actor, membership = _business_member(workflow)
            cycle_ref = session.get(ContributionCycle, cycle_id, populate_existing=True)
            if cycle_ref is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            program_ref = session.get(
                ContributionProgram, cycle_ref.program_id, populate_existing=True
            )
            if (
                program_ref is None
                or program_ref.recurrence is None
                or program_ref.scope_organization_id not in {membership.cbo_id, membership.group_id}
            ):
                raise JourneyError("contribution_cycle_unavailable", 404)
            _reject_generic_merry_go_round_transition(program_ref)
            now = _now(workflow)
            if cycle_ref.starts_at is None or cycle_ref.starts_at <= now:
                raise JourneyError("contribution_cycle_opt_out_window_closed", 409)
            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.cycle.opt_out",
                    key=idempotency_key,
                    payload={"cycle_id": str(cycle_id)},
                    command=lambda _current: StoredResult(200, persist().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return CycleCommandView.model_validate(result.body)

        def persist() -> CycleCommandView:
            actor, membership = _business_member(workflow)
            cycle_ref = session.get(ContributionCycle, cycle_id, populate_existing=True)
            if cycle_ref is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == cycle_ref.program_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if (
                program is None
                or program.recurrence is None
                or program.scope_organization_id not in {membership.cbo_id, membership.group_id}
            ):
                raise JourneyError("contribution_cycle_unavailable", 404)
            cycle = session.scalar(
                select(ContributionCycle)
                .where(
                    ContributionCycle.id == cycle_id,
                    ContributionCycle.program_id == program.id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if cycle is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            now = _now(workflow)
            if (
                cycle.state not in {"enrolling", "scheduled"}
                or cycle.starts_at is None
                or cycle.starts_at <= now
            ):
                raise JourneyError("contribution_cycle_opt_out_window_closed", 409)
            participation = session.scalar(
                select(ContributionParticipation)
                .where(
                    ContributionParticipation.program_id == program.id,
                    ContributionParticipation.target_type == "member",
                    ContributionParticipation.identity_id == actor.user_id,
                    ContributionParticipation.state == "approved",
                )
                .with_for_update()
            )
            if participation is None:
                raise JourneyError("contribution_cycle_participation_unavailable", 404)
            snapshot = session.scalar(
                select(ContributionCycleParticipation)
                .where(
                    ContributionCycleParticipation.cycle_id == cycle.id,
                    ContributionCycleParticipation.participation_id == participation.id,
                )
                .with_for_update()
            )
            if snapshot is None or snapshot.state != "enrolled":
                raise JourneyError("contribution_cycle_participation_unavailable", 409)
            snapshot.state = "opted_out"
            snapshot.version += 1
            cycle.target_minor = max(1, cycle.target_minor - snapshot.assigned_minor)
            if not session.scalar(
                select(ContributionCycleParticipation.id)
                .where(
                    ContributionCycleParticipation.cycle_id == cycle.id,
                    ContributionCycleParticipation.state == "enrolled",
                )
                .limit(1)
            ):
                cycle.state = "cancelled"
                cycle.ended_at = now
            cycle.version += 1
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.contribution.cycle_participant_opted_out",
                resource_type="finance_contribution_cycle",
                resource_id=cycle.id,
                scope_id=program.scope_organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "purpose": "contribution_cycle",
                    "state": cycle.state,
                    "version": cycle.version,
                },
            )
            enqueue(
                session,
                audit=audit,
                event_type=audit.action,
                resource_type="finance_contribution_cycle",
                resource_id=cycle.id,
            )
            _notify(
                workflow,
                recipient_id=actor.user_id,
                audience=Audience.CLIENT,
                notice_kind="finance.contribution.cycle_opt_out_confirmed",
                resource_type="finance_contribution_cycle",
                resource_id=cycle.id,
                scope_id=program.scope_organization_id,
                audit_id=audit.id,
            )
            scope = workflow.organizations.scope(program.scope_organization_id, lock=True)
            if scope is None:
                raise JourneyError("contribution_scope_unavailable", 404)
            _notify_scope_reviewers(
                workflow,
                scope=scope,
                notice_kind="finance.contribution.cycle_participant_opted_out",
                resource_type="finance_contribution_cycle",
                resource_id=cycle.id,
                audit_id=audit.id,
            )
            return CycleCommandView(
                cycle_id=cycle.id,
                state=cycle.state,
                collected_minor=str(cycle.collected_minor),
                target_minor=str(cycle.target_minor),
            )

        return command(request, session, run)

    return execute(request, operation)


@router.post(
    "/admin/grow/contribution-cycles/{cycle_id}/schedule",
    response_model=CycleCommandView,
)
def schedule_admin_contribution_cycle(
    cycle_id: UUID,
    body: ScheduleCycleRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> CycleCommandView | JSONResponse:
    def operation(session: Session) -> CycleCommandView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> CycleCommandView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            cycle_ref = session.get(ContributionCycle, cycle_id, populate_existing=True)
            if cycle_ref is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            program_ref = session.get(
                ContributionProgram, cycle_ref.program_id, populate_existing=True
            )
            if program_ref is None:
                raise JourneyError("contribution_program_unavailable", 404)
            _admin_scope(workflow, actor, program_ref.scope_organization_id)
            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.cycle.schedule",
                    key=idempotency_key,
                    payload={"cycle_id": str(cycle_id), **body.model_dump(mode="json")},
                    command=lambda _current: StoredResult(200, persist().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return CycleCommandView.model_validate(result.body)

        def persist() -> CycleCommandView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            cycle_ref = session.get(ContributionCycle, cycle_id, populate_existing=True)
            if cycle_ref is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == cycle_ref.program_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if program is None or program.recurrence is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            scope = _admin_scope(workflow, actor, program.scope_organization_id)
            cycle = session.scalar(
                select(ContributionCycle)
                .where(
                    ContributionCycle.id == cycle_id,
                    ContributionCycle.program_id == program.id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if cycle is None:
                raise JourneyError("contribution_cycle_unavailable", 404)
            if cycle.state != "enrolling" or cycle.starts_at is None:
                raise JourneyError("contribution_cycle_not_approvable", 409)
            previous_cycle = session.scalar(
                select(ContributionCycle)
                .where(
                    ContributionCycle.program_id == program.id,
                    ContributionCycle.cycle_number == cycle.cycle_number - 1,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if cycle.cycle_number <= 1 or previous_cycle is None:
                raise JourneyError("contribution_cycle_not_approvable", 409)
            if program.program_type == "merry_go_round":
                previous_round = session.scalar(
                    select(MerryGoRoundRound)
                    .where(
                        MerryGoRoundRound.program_id == program.id,
                        MerryGoRoundRound.cycle_id == previous_cycle.id,
                    )
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                allowed_round_states = {
                    "active": {"collecting", "release_pending"},
                    "release_pending": {"release_pending"},
                    "completed": {"completed"},
                    "cancelled": {"cancelled"},
                    "expired": {"cancelled"},
                }
                if previous_round is None or previous_round.state not in allowed_round_states.get(
                    previous_cycle.state, set()
                ):
                    raise JourneyError("contribution_cycle_not_approvable", 409)
                if previous_cycle.state == "expired" and not is_unfunded_missed_turn(
                    session, cycle=previous_cycle, round_row=previous_round
                ):
                    raise JourneyError("contribution_cycle_not_approvable", 409)
            elif previous_cycle.state not in {"completed", "cancelled"}:
                raise JourneyError("contribution_cycle_not_approvable", 409)
            enrolled = list(
                session.scalars(
                    select(ContributionCycleParticipation)
                    .where(
                        ContributionCycleParticipation.cycle_id == cycle.id,
                        ContributionCycleParticipation.state == "enrolled",
                    )
                    .with_for_update()
                )
            )
            if (
                not enrolled
                or sum(participation.assigned_minor for participation in enrolled)
                != cycle.target_minor
            ):
                raise JourneyError("contribution_cycle_participants_changed", 409)
            now = _now(workflow)
            approved_start = max(cycle.starts_at, now)
            governed = (
                terms_for_rotation_cycle(session, cycle)
                if program.program_type == "merry_go_round"
                else None
            )
            if body.due_at is not None:
                due_at = body.due_at
            elif governed is not None:
                due_at = advance_rotation_cadence(approved_start, governed.recurrence)
            else:
                due_at = cycle.due_at
            if (
                due_at.tzinfo is None
                or due_at.utcoffset() is None
                or due_at <= now
                or due_at <= approved_start
            ):
                raise JourneyError("contribution_deadline_invalid", 422)
            if body.due_at is not None or governed is not None:
                cycle.due_at = due_at
            cycle.starts_at = approved_start
            cycle.state = "scheduled"
            cycle.version += 1
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.contribution.cycle_scheduled",
                resource_type="finance_contribution_cycle",
                resource_id=cycle.id,
                scope_id=scope.organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "purpose": "contribution_cycle",
                    "state": cycle.state,
                    "version": cycle.version,
                },
            )
            enqueue(
                session,
                audit=audit,
                event_type=audit.action,
                resource_type="finance_contribution_cycle",
                resource_id=cycle.id,
            )
            participants = list(
                session.scalars(
                    select(ContributionCycleParticipation)
                    .where(
                        ContributionCycleParticipation.cycle_id == cycle.id,
                        ContributionCycleParticipation.state == "enrolled",
                    )
                    .with_for_update()
                )
            )
            for snapshot in participants:
                participation = session.get(
                    ContributionParticipation, snapshot.participation_id, populate_existing=True
                )
                if participation is not None and participation.identity_id is not None:
                    _notify(
                        workflow,
                        recipient_id=participation.identity_id,
                        audience=Audience.CLIENT,
                        notice_kind="finance.contribution.cycle_scheduled",
                        resource_type="finance_contribution_cycle",
                        resource_id=cycle.id,
                        scope_id=scope.organization_id,
                        audit_id=audit.id,
                    )
            if program.program_type == "merry_go_round":
                round_row = session.scalar(
                    select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == cycle.id)
                )
                recipient = (
                    session.get(MerryGoRoundRecipient, round_row.recipient_id)
                    if round_row is not None
                    else None
                )
                if recipient is not None:
                    _notify(
                        workflow,
                        recipient_id=recipient.identity_id,
                        audience=Audience.CLIENT,
                        notice_kind="finance.contribution.merry_go_round.turn_scheduled",
                        resource_type="finance_contribution_cycle",
                        resource_id=cycle.id,
                        scope_id=scope.organization_id,
                        audit_id=audit.id,
                    )
            return CycleCommandView(
                cycle_id=cycle.id,
                state=cycle.state,
                collected_minor=str(cycle.collected_minor),
                target_minor=str(cycle.target_minor),
            )

        return command(request, session, run)

    return execute(request, operation)
