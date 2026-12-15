"""Group-scoped MGR setup and immutable recipient approval."""

from dataclasses import dataclass
from datetime import datetime
from secrets import SystemRandom
from typing import Annotated, Literal, Self, cast
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field, model_validator
from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session, aliased

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_contribution_programs import (
    _admin_scope,
    _amount,
    _business_member,
    _latest_cycle,
    _notify,
    _now,
)
from uvse_api.api.journeys.finance_merry_go_round_enrollment_service import (
    MGR_MAX_TARGET_MINOR,
    MGR_ROSTER_CAPACITY,
    current_rotation_cursor,
    departed_member_ids,
    has_other_active_rotation,
)
from uvse_api.api.journeys.finance_restrictions import member_eligibility_for_membership
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPayout,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import ensure_branch_escrow
from uvse_api.domains.finance.contributions.service import MERRY_GO_ROUND_MIN_SPLIT_MINOR
from uvse_api.domains.finance.merry_go_round.discipline import (
    rotation_discipline_exclusions,
    try_lock_discipline_roster,
)
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient, MerryGoRoundRound
from uvse_api.domains.finance.merry_go_round.order import (
    MERRY_GO_ROUND_ORDERING_ALGORITHM,
    membership_order_digest,
)
from uvse_api.domains.finance.merry_go_round.order import (
    generate_merry_go_round_order as _generate_merry_go_round_order,
)
from uvse_api.domains.finance.merry_go_round.rotation_terms import effective_rotation_terms
from uvse_api.domains.finance.merry_go_round.service import (
    current_merry_go_round_cycle,
    has_unsettled_turns,
    is_unfunded_missed_turn,
    latest_rotation_is_complete,
    merry_go_round_cycle_applies_to_member,
    rotation_is_settled_for_exit,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.contracts import (
    ExecutiveOffice,
    MembershipSnapshot,
    OrganizationKind,
)
from uvse_api.domains.organizations.models import Membership
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    tags=["Grow merry-go-round"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


def generate_merry_go_round_order(membership_ids: list[UUID]) -> list[UUID]:
    """Return a uniform CSPRNG permutation independent of request ordering."""
    return _generate_merry_go_round_order(membership_ids, shuffle=SystemRandom().shuffle)


def _ensure_no_other_active_rotation(
    session: Session, *, member_identity_ids: list[UUID], program_id: UUID
) -> None:
    if has_other_active_rotation(
        session, member_identity_ids=member_identity_ids, program_id=program_id
    ):
        raise JourneyError("merry_go_round_active_rotation_conflict", 409)


class MerryGoRoundApproval(Contract):
    expected_program_version: int = Field(ge=1)
    per_member_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]
    participant_membership_ids: Annotated[
        list[UUID], Field(min_length=2, max_length=MGR_ROSTER_CAPACITY)
    ]

    @model_validator(mode="after")
    def unique_members(self) -> Self:
        if len(set(self.participant_membership_ids)) != len(self.participant_membership_ids):
            raise ValueError("merry-go-round participants must be unique")
        return self


class MerryGoRoundView(Contract):
    program_id: UUID
    cycle_id: UUID
    round_id: UUID
    round_number: int
    scope_organization_id: UUID
    participant_membership_ids: list[UUID]
    recipient_membership_id: UUID
    per_member_minor: str
    cycle_target_minor: str
    state: str
    due_at: datetime


class MerryGoRoundLifecycleRequest(Contract):
    expected_program_version: int = Field(ge=1)


class MerryGoRoundLifecycleView(Contract):
    program_id: UUID
    state: str
    version: int


class MerryGoRoundClientStatus(Contract):
    program_id: UUID
    title: str
    recurrence: Literal["weekly", "monthly"]
    program_state: str
    program_version: int
    participation_state: str | None = None
    cycle_number: int | None = None
    cycle_state: str | None = None
    round_number: int | None = None
    round_state: str | None = None
    recipient_membership_id: UUID | None = None
    target_minor: str | None = None
    collected_minor: str | None = None
    assigned_minor: str | None = None
    paid_minor: str | None = None
    remaining_minor: str | None = None
    due_at: datetime | None = None
    is_overdue: bool


class MerryGoRoundAdminParticipant(Contract):
    membership_id: UUID
    position: int
    participation_state: str
    assigned_minor: str | None = None
    paid_minor: str
    remaining_minor: str | None = None
    is_overdue: bool


class MerryGoRoundAdminStatus(Contract):
    program_id: UUID
    title: str
    recurrence: Literal["weekly", "monthly"]
    program_state: str
    program_version: int
    cycle_number: int | None = None
    cycle_state: str | None = None
    round_number: int | None = None
    round_state: str | None = None
    recipient_membership_id: UUID | None = None
    target_minor: str | None = None
    collected_minor: str | None = None
    due_at: datetime | None = None
    participants: list[MerryGoRoundAdminParticipant]


class MerryGoRoundCycleSummary(Contract):
    cycle_id: UUID
    cycle_number: int
    cycle_state: str
    round_number: int | None = None
    round_state: str | None = None
    recipient_membership_id: UUID | None = None
    target_minor: str
    collected_minor: str
    due_at: datetime
    ended_at: datetime | None = None
    payout_state: str | None = None
    payout_amount_minor: str | None = None
    payout_posted_at: datetime | None = None


class MerryGoRoundCycleParticipantStatement(Contract):
    membership_id: UUID
    position: int
    cycle_participation_state: str | None = None
    assigned_minor: str | None = None
    paid_minor: str
    refunded_minor: str
    remaining_minor: str | None = None
    is_recipient: bool
    is_overdue: bool


class MerryGoRoundClientCycleStatement(Contract):
    cycle: MerryGoRoundCycleSummary
    participant: MerryGoRoundCycleParticipantStatement


class MerryGoRoundAdminCycleStatement(Contract):
    cycle: MerryGoRoundCycleSummary
    participants: list[MerryGoRoundCycleParticipantStatement]


class MerryGoRoundClientHistoryPage(Contract):
    program_id: UUID
    items: list[MerryGoRoundClientCycleStatement]
    has_more: bool
    next_before_cycle_number: int | None = None


class MerryGoRoundAdminHistoryPage(Contract):
    program_id: UUID
    items: list[MerryGoRoundAdminCycleStatement]
    has_more: bool
    next_before_cycle_number: int | None = None


@router.post(
    "/admin/grow/merry-go-rounds/{program_id}/approve",
    response_model=MerryGoRoundView,
)
def approve_merry_go_round(
    program_id: UUID,
    body: MerryGoRoundApproval,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> MerryGoRoundView | JSONResponse:
    def operation(session: Session) -> MerryGoRoundView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> MerryGoRoundView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == program_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if program is None or program.program_type != "merry_go_round":
                raise JourneyError("merry_go_round_unavailable", 404)
            scope = _admin_scope(workflow, actor, program.scope_organization_id)
            if scope.kind is not OrganizationKind.GROUP:
                raise JourneyError("merry_go_round_group_scope_required", 409)

            def persist() -> MerryGoRoundView:
                if program.state != "proposed" or program.version != body.expected_program_version:
                    raise JourneyError("merry_go_round_version_conflict", 409)
                if program.proposed_due_at is None or program.recurrence not in {
                    "weekly",
                    "monthly",
                }:
                    raise JourneyError("merry_go_round_terms_invalid", 409)
                now = _now(workflow)
                if program.proposed_due_at <= now:
                    raise JourneyError("merry_go_round_deadline_invalid", 409)
                per_member_minor = _amount(body.per_member_minor)
                if per_member_minor < MERRY_GO_ROUND_MIN_SPLIT_MINOR:
                    raise JourneyError("merry_go_round_amount_below_minimum", 422)
                target_minor = per_member_minor * len(body.participant_membership_ids)
                if target_minor > MGR_MAX_TARGET_MINOR:
                    raise JourneyError("merry_go_round_target_invalid", 422)

                memberships = list(
                    session.scalars(
                        select(Membership)
                        .where(
                            Membership.id.in_(body.participant_membership_ids),
                            Membership.group_id == scope.organization_id,
                            Membership.cbo_id == scope.ancestry[1],
                            Membership.state == "active",
                            Membership.starts_at <= now,
                            (Membership.expires_at.is_(None) | (Membership.expires_at > now)),
                            Membership.revoked_at.is_(None),
                        )
                        .order_by(Membership.id)
                        .with_for_update()
                    )
                )
                membership_by_id = {row.id: row for row in memberships}
                if set(membership_by_id) != set(body.participant_membership_ids):
                    raise JourneyError("merry_go_round_participant_unavailable", 404)
                identities = {
                    row.id: row
                    for row in session.scalars(
                        select(Identity)
                        .where(
                            Identity.id.in_(membership.user_id for membership in memberships),
                            Identity.status == "active",
                        )
                        .order_by(Identity.id)
                        .with_for_update()
                    )
                }
                if len(identities) != len(memberships):
                    raise JourneyError("merry_go_round_participant_unavailable", 409)
                initiator_membership = next(
                    (row for row in memberships if row.user_id == program.initiator_identity_id),
                    None,
                )
                if initiator_membership is None:
                    raise JourneyError("merry_go_round_initiator_required", 409)
                appointment = workflow.organizations.executive_appointment(
                    initiator_membership.id,
                    program.initiator_identity_id,
                    scope.organization_id,
                    now=now,
                    lock=True,
                )
                if appointment is None or appointment.office not in set(ExecutiveOffice):
                    raise JourneyError("merry_go_round_executive_unavailable", 409)
                participant_identity_ids = [
                    membership_by_id[membership_id].user_id
                    for membership_id in body.participant_membership_ids
                ]
                participations = {
                    row.identity_id: row
                    for row in session.scalars(
                        select(ContributionParticipation)
                        .where(
                            ContributionParticipation.program_id == program.id,
                            ContributionParticipation.target_type == "member",
                            ContributionParticipation.identity_id.in_(participant_identity_ids),
                        )
                        .with_for_update()
                    )
                }
                if any(
                    identity_id not in participations
                    or participations[identity_id].state not in {"requested", "accepted"}
                    for identity_id in participant_identity_ids
                ):
                    raise JourneyError("merry_go_round_participants_not_confirmed", 409)
                for membership_id in body.participant_membership_ids:
                    membership_row = membership_by_id[membership_id]
                    membership_snapshot = workflow.organizations.membership(
                        membership_row.id, membership_row.user_id, now=now
                    )
                    if membership_snapshot is None:
                        raise JourneyError("merry_go_round_participant_unavailable", 404)
                    eligibility = member_eligibility_for_membership(
                        workflow, membership_snapshot, now=now
                    )
                    if eligibility.status.restricted:
                        raise JourneyError(
                            "finance_member_restricted",
                            403,
                            blockers=list(eligibility.status.pending_requirements),
                        )
                _ensure_no_other_active_rotation(
                    session,
                    member_identity_ids=participant_identity_ids,
                    program_id=program.id,
                )
                initialized_roster_count = session.scalar(
                    select(func.count())
                    .select_from(MerryGoRoundRecipient)
                    .where(MerryGoRoundRecipient.program_id == program.id)
                )
                if initialized_roster_count:
                    raise JourneyError("merry_go_round_roster_already_initialized", 409)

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
                participant_order = generate_merry_go_round_order(body.participant_membership_ids)
                if len(participant_order) != len(body.participant_membership_ids) or set(
                    participant_order
                ) != set(body.participant_membership_ids):
                    raise JourneyError("merry_go_round_order_generation_failed", 503)
                escrow = ensure_branch_escrow(
                    session,
                    authority=workflow.organizations,
                    branch_organization_id=branch_id,
                )
                if not try_lock_discipline_roster(session, scope.organization_id):
                    raise JourneyError("mgr_discipline_roster_busy", 409)
                if rotation_discipline_exclusions(
                    session,
                    group_id=scope.organization_id,
                    program_id=program.id,
                    rotation_number=1,
                ).intersection(participant_identity_ids):
                    raise JourneyError("merry_go_round_participant_unavailable", 409)
                program.proposed_target_minor = per_member_minor
                program.approved_by = actor.user_id
                program.approved_at = now
                program.version += 1
                cycle = ContributionCycle(
                    program_id=program.id,
                    cycle_number=1,
                    program_version=program.version,
                    target_minor=target_minor,
                    collected_minor=0,
                    state="active",
                    escrow_account_id=escrow.id,
                    starts_at=now,
                    due_at=program.proposed_due_at,
                )
                session.add(cycle)
                session.flush()
                recipients: list[MerryGoRoundRecipient] = []
                for position, membership_id in enumerate(participant_order, 1):
                    membership = membership_by_id[membership_id]
                    participation = participations[membership.user_id]
                    participation.state = "approved"
                    participation.assigned_minor = per_member_minor
                    participation.approved_by = actor.user_id
                    participation.approved_at = now
                    participation.version += 1
                    session.add(
                        ContributionCycleParticipation(
                            cycle_id=cycle.id,
                            participation_id=participation.id,
                            assigned_minor=per_member_minor,
                            state="enrolled",
                        )
                    )
                    recipient = MerryGoRoundRecipient(
                        program_id=program.id,
                        rotation_number=1,
                        position=position,
                        membership_id=membership.id,
                        identity_id=membership.user_id,
                        approved_by=actor.user_id,
                        approved_at=now,
                    )
                    recipients.append(recipient)
                    session.add(recipient)
                session.flush()
                program.state = "active"
                round_row = MerryGoRoundRound(
                    program_id=program.id,
                    cycle_id=cycle.id,
                    round_number=1,
                    recipient_id=recipients[0].id,
                    state="collecting",
                )
                session.add(round_row)
                session.flush()
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.contribution.merry_go_round_approved",
                    resource_type="finance_merry_go_round_round",
                    resource_id=round_row.id,
                    scope_id=scope.organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={
                        "purpose": "merry_go_round",
                        "state": "collecting",
                        "version": program.version,
                        "count": len(recipients),
                        "ordering_algorithm": MERRY_GO_ROUND_ORDERING_ALGORITHM,
                        "rotation_number": 1,
                        "input_membership_set_sha256": membership_order_digest(
                            sorted(body.participant_membership_ids, key=str)
                        ),
                        "ordered_membership_sequence_sha256": membership_order_digest(
                            [row.membership_id for row in recipients]
                        ),
                    },
                )
                enqueue(
                    session,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="finance_merry_go_round_round",
                    resource_id=round_row.id,
                )
                for recipient in recipients:
                    _notify(
                        workflow,
                        recipient_id=recipient.identity_id,
                        audience=Audience.CLIENT,
                        notice_kind="finance.contribution.cycle_started",
                        resource_type="finance_merry_go_round_round",
                        resource_id=round_row.id,
                        scope_id=scope.organization_id,
                        audit_id=audit.id,
                    )
                _notify(
                    workflow,
                    recipient_id=recipients[0].identity_id,
                    audience=Audience.CLIENT,
                    notice_kind="finance.contribution.merry_go_round.turn_scheduled",
                    resource_type="finance_merry_go_round_round",
                    resource_id=round_row.id,
                    scope_id=scope.organization_id,
                    audit_id=audit.id,
                )
                return MerryGoRoundView(
                    program_id=program.id,
                    cycle_id=cycle.id,
                    round_id=round_row.id,
                    round_number=round_row.round_number,
                    scope_organization_id=scope.organization_id,
                    participant_membership_ids=[row.membership_id for row in recipients],
                    recipient_membership_id=recipients[0].membership_id,
                    per_member_minor=str(per_member_minor),
                    cycle_target_minor=str(target_minor),
                    state=round_row.state,
                    due_at=cycle.due_at,
                )

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.merry_go_round.approve",
                    key=idempotency_key,
                    payload=body.model_dump(mode="json"),
                    command=lambda _current: StoredResult(200, persist().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return MerryGoRoundView.model_validate(stored.body)

        return command(request, session, run)

    return execute(request, operation)


@router.get(
    "/client/grow/merry-go-rounds/{program_id}",
    response_model=MerryGoRoundClientStatus,
)
def get_client_merry_go_round(
    program_id: UUID, request: Request
) -> MerryGoRoundClientStatus | JSONResponse:
    def operation(session: Session) -> MerryGoRoundClientStatus | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> MerryGoRoundClientStatus:
            actor, membership = _business_member(workflow)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            program = session.get(ContributionProgram, program_id, populate_existing=True)
            if (
                program is None
                or program.program_type != "merry_go_round"
                or membership.group_id != program.scope_organization_id
                or program.recurrence not in {"weekly", "monthly"}
            ):
                raise JourneyError("merry_go_round_unavailable", 404)
            participation = session.scalar(
                select(ContributionParticipation).where(
                    ContributionParticipation.program_id == program.id,
                    ContributionParticipation.target_type == "member",
                    ContributionParticipation.identity_id == actor.user_id,
                )
            )
            current_cycle = current_merry_go_round_cycle(
                session, program=program, membership_id=membership.id, identity_id=actor.user_id
            )
            cycle = current_cycle or _latest_cycle(session, program.id)
            if (
                current_cycle is None
                and cycle is not None
                and not merry_go_round_cycle_applies_to_member(
                    session,
                    cycle_id=cycle.id,
                    membership_id=membership.id,
                    identity_id=actor.user_id,
                )
            ):
                cycle = None
                participation = None
            round_row = (
                session.scalar(
                    select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == cycle.id)
                )
                if cycle is not None
                else None
            )
            recipient = (
                session.get(MerryGoRoundRecipient, round_row.recipient_id)
                if round_row is not None
                else None
            )
            snapshot = (
                session.scalar(
                    select(ContributionCycleParticipation).where(
                        ContributionCycleParticipation.cycle_id == cycle.id,
                        ContributionCycleParticipation.participation_id == participation.id,
                    )
                )
                if cycle is not None and participation is not None
                else None
            )
            paid_minor = (
                int(
                    session.scalar(
                        select(
                            func.coalesce(
                                func.sum(
                                    ContributionPaymentAllocation.amount_minor
                                    - ContributionPaymentAllocation.refunded_minor
                                ),
                                0,
                            )
                        ).where(
                            ContributionPaymentAllocation.cycle_id == cycle.id,
                            ContributionPaymentAllocation.participation_id == participation.id,
                        )
                    )
                    or 0
                )
                if cycle is not None and participation is not None
                else 0
            )
            assigned_minor = (
                snapshot.assigned_minor
                if snapshot is not None
                else participation.assigned_minor
                if participation is not None
                else None
            )
            remaining_minor = (
                max(assigned_minor - paid_minor, 0) if assigned_minor is not None else None
            )
            is_overdue = bool(
                cycle is not None
                and cycle.state in {"active", "expired", "extension_requested"}
                and cycle.due_at <= now
                and remaining_minor is not None
                and remaining_minor > 0
            )
            effective = (
                effective_rotation_terms(
                    session, program_id=program.id, rotation=recipient.rotation_number
                )
                if recipient is not None
                else None
            )
            return MerryGoRoundClientStatus(
                program_id=program.id,
                title=program.title,
                recurrence=cast(
                    Literal["weekly", "monthly"],
                    effective[0].recurrence if effective is not None else program.recurrence,
                ),
                program_state=program.state,
                program_version=program.version,
                participation_state=participation.state if participation is not None else None,
                cycle_number=cycle.cycle_number if cycle is not None else None,
                cycle_state=cycle.state if cycle is not None else None,
                round_number=round_row.round_number if round_row is not None else None,
                round_state=round_row.state if round_row is not None else None,
                recipient_membership_id=recipient.membership_id if recipient is not None else None,
                target_minor=str(cycle.target_minor) if cycle is not None else None,
                collected_minor=str(cycle.collected_minor) if cycle is not None else None,
                assigned_minor=str(assigned_minor) if assigned_minor is not None else None,
                paid_minor=str(paid_minor) if assigned_minor is not None else None,
                remaining_minor=str(remaining_minor) if remaining_minor is not None else None,
                due_at=cycle.due_at if cycle is not None else None,
                is_overdue=is_overdue,
            )

        return command(request, session, read)

    return execute(request, operation)


@router.get(
    "/admin/grow/merry-go-rounds/{program_id}",
    response_model=MerryGoRoundAdminStatus,
)
def get_admin_merry_go_round(
    program_id: UUID, request: Request
) -> MerryGoRoundAdminStatus | JSONResponse:
    def operation(session: Session) -> MerryGoRoundAdminStatus | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> MerryGoRoundAdminStatus:
            actor = workflow.actor(Audience.ADMIN, business=True)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            program = session.get(ContributionProgram, program_id, populate_existing=True)
            if (
                program is None
                or program.program_type != "merry_go_round"
                or program.recurrence not in {"weekly", "monthly"}
            ):
                raise JourneyError("merry_go_round_unavailable", 404)
            scope = _admin_scope(workflow, actor, program.scope_organization_id)
            if scope.kind is not OrganizationKind.GROUP:
                raise JourneyError("merry_go_round_group_scope_required", 409)
            cycle = session.scalar(
                select(ContributionCycle)
                .where(ContributionCycle.program_id == program.id)
                .order_by(ContributionCycle.cycle_number.desc())
                .limit(1)
            )
            round_row = (
                session.scalar(
                    select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == cycle.id)
                )
                if cycle is not None
                else None
            )
            recipient = (
                session.get(MerryGoRoundRecipient, round_row.recipient_id)
                if round_row is not None
                else None
            )
            rotation_number = recipient.rotation_number if recipient is not None else 1
            roster = list(
                session.scalars(
                    select(MerryGoRoundRecipient)
                    .where(
                        MerryGoRoundRecipient.program_id == program.id,
                        MerryGoRoundRecipient.rotation_number == rotation_number,
                    )
                    .order_by(MerryGoRoundRecipient.position)
                )
            )
            participation_rows = (
                list(
                    session.scalars(
                        select(ContributionParticipation).where(
                            ContributionParticipation.program_id == program.id,
                            ContributionParticipation.target_type == "member",
                            ContributionParticipation.identity_id.in_(
                                [row.identity_id for row in roster]
                            ),
                        )
                    )
                )
                if roster
                else []
            )
            participation_by_identity = {row.identity_id: row for row in participation_rows}
            snapshots = (
                list(
                    session.scalars(
                        select(ContributionCycleParticipation).where(
                            ContributionCycleParticipation.cycle_id == cycle.id
                        )
                    )
                )
                if cycle is not None
                else []
            )
            snapshot_by_participation = {row.participation_id: row for row in snapshots}
            paid_rows = (
                list(
                    session.execute(
                        select(
                            ContributionPaymentAllocation.participation_id,
                            func.sum(
                                ContributionPaymentAllocation.amount_minor
                                - ContributionPaymentAllocation.refunded_minor
                            ),
                        )
                        .where(ContributionPaymentAllocation.cycle_id == cycle.id)
                        .group_by(ContributionPaymentAllocation.participation_id)
                    )
                )
                if cycle is not None
                else []
            )
            paid_by_participation = {key: int(value or 0) for key, value in paid_rows}
            participants: list[MerryGoRoundAdminParticipant] = []
            for member in roster:
                participation = participation_by_identity.get(member.identity_id)
                snapshot = (
                    snapshot_by_participation.get(participation.id)
                    if participation is not None
                    else None
                )
                assigned_minor = (
                    snapshot.assigned_minor
                    if snapshot is not None
                    else participation.assigned_minor
                    if participation is not None
                    else None
                )
                paid_minor = (
                    paid_by_participation.get(participation.id, 0)
                    if participation is not None
                    else 0
                )
                remaining_minor = (
                    max(assigned_minor - paid_minor, 0) if assigned_minor is not None else None
                )
                participants.append(
                    MerryGoRoundAdminParticipant(
                        membership_id=member.membership_id,
                        position=member.position,
                        participation_state=(
                            participation.state if participation is not None else "unavailable"
                        ),
                        assigned_minor=(
                            str(assigned_minor) if assigned_minor is not None else None
                        ),
                        paid_minor=str(paid_minor),
                        remaining_minor=(
                            str(remaining_minor) if remaining_minor is not None else None
                        ),
                        is_overdue=bool(
                            cycle is not None
                            and cycle.state in {"active", "expired", "extension_requested"}
                            and cycle.due_at <= now
                            and remaining_minor is not None
                            and remaining_minor > 0
                        ),
                    )
                )
            effective = effective_rotation_terms(
                session, program_id=program.id, rotation=rotation_number
            )
            return MerryGoRoundAdminStatus(
                program_id=program.id,
                title=program.title,
                recurrence=cast(
                    Literal["weekly", "monthly"],
                    effective[0].recurrence if effective is not None else program.recurrence,
                ),
                program_state=program.state,
                program_version=program.version,
                cycle_number=cycle.cycle_number if cycle is not None else None,
                cycle_state=cycle.state if cycle is not None else None,
                round_number=round_row.round_number if round_row is not None else None,
                round_state=round_row.state if round_row is not None else None,
                recipient_membership_id=recipient.membership_id if recipient is not None else None,
                target_minor=str(cycle.target_minor) if cycle is not None else None,
                collected_minor=str(cycle.collected_minor) if cycle is not None else None,
                due_at=cycle.due_at if cycle is not None else None,
                participants=participants,
            )

        return command(request, session, read)

    return execute(request, operation)


@dataclass(frozen=True, slots=True)
class _MerryGoRoundHistoryRows:
    snapshots: dict[tuple[UUID, UUID], ContributionCycleParticipation]
    payments: dict[tuple[UUID, UUID], tuple[int, int]]
    rounds: dict[UUID, MerryGoRoundRound]
    recipients: dict[UUID, MerryGoRoundRecipient]
    rotation_rosters: dict[tuple[UUID, int], list[MerryGoRoundRecipient]]
    payouts: dict[UUID, ContributionPayout]


def _merry_go_round_history_rows(
    session: Session, cycles: list[ContributionCycle]
) -> _MerryGoRoundHistoryRows:
    cycle_ids = [cycle.id for cycle in cycles]
    if not cycle_ids:
        return _MerryGoRoundHistoryRows({}, {}, {}, {}, {}, {})

    snapshots = {
        (row.cycle_id, row.participation_id): row
        for row in session.scalars(
            select(ContributionCycleParticipation).where(
                ContributionCycleParticipation.cycle_id.in_(cycle_ids)
            )
        )
    }
    payments = {
        (cycle_id, participation_id): (int(paid or 0), int(refunded or 0))
        for cycle_id, participation_id, paid, refunded in session.execute(
            select(
                ContributionPaymentAllocation.cycle_id,
                ContributionPaymentAllocation.participation_id,
                func.coalesce(
                    func.sum(
                        ContributionPaymentAllocation.amount_minor
                        - ContributionPaymentAllocation.refunded_minor
                    ),
                    0,
                ),
                func.coalesce(func.sum(ContributionPaymentAllocation.refunded_minor), 0),
            )
            .where(ContributionPaymentAllocation.cycle_id.in_(cycle_ids))
            .group_by(
                ContributionPaymentAllocation.cycle_id,
                ContributionPaymentAllocation.participation_id,
            )
        )
    }
    rounds = {
        row.cycle_id: row
        for row in session.scalars(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id.in_(cycle_ids))
        )
    }
    recipient_ids = {row.recipient_id for row in rounds.values()}
    recipients = {
        row.id: row
        for row in (
            session.scalars(
                select(MerryGoRoundRecipient).where(MerryGoRoundRecipient.id.in_(recipient_ids))
            )
            if recipient_ids
            else []
        )
    }
    rotation_keys = {(row.program_id, row.rotation_number) for row in recipients.values()}
    rotation_rosters: dict[tuple[UUID, int], list[MerryGoRoundRecipient]] = {}
    if rotation_keys:
        program_ids = {program_id for program_id, _rotation_number in rotation_keys}
        rotation_numbers = {rotation_number for _program_id, rotation_number in rotation_keys}
        for row in session.scalars(
            select(MerryGoRoundRecipient)
            .where(
                MerryGoRoundRecipient.program_id.in_(program_ids),
                MerryGoRoundRecipient.rotation_number.in_(rotation_numbers),
            )
            .order_by(
                MerryGoRoundRecipient.program_id,
                MerryGoRoundRecipient.rotation_number,
                MerryGoRoundRecipient.position,
            )
        ):
            rotation_rosters.setdefault((row.program_id, row.rotation_number), []).append(row)
    payouts = {
        row.cycle_id: row
        for row in session.scalars(
            select(ContributionPayout).where(ContributionPayout.cycle_id.in_(cycle_ids))
        )
    }
    return _MerryGoRoundHistoryRows(
        snapshots, payments, rounds, recipients, rotation_rosters, payouts
    )


def _rotation_roster_for_cycle(
    cycle: ContributionCycle, rows: _MerryGoRoundHistoryRows
) -> list[MerryGoRoundRecipient]:
    round_row = rows.rounds.get(cycle.id)
    recipient = rows.recipients.get(round_row.recipient_id) if round_row is not None else None
    if recipient is None:
        return []
    return rows.rotation_rosters.get((recipient.program_id, recipient.rotation_number), [])


def _merry_go_round_cycle_page(
    session: Session,
    *,
    program_id: UUID,
    before_cycle_number: int | None,
    limit: int,
    member_scope: MembershipSnapshot | None = None,
) -> tuple[list[ContributionCycle], bool, int | None]:
    statement = select(ContributionCycle).where(ContributionCycle.program_id == program_id)
    if member_scope is not None:
        turn_recipient = aliased(MerryGoRoundRecipient)
        roster_member = aliased(MerryGoRoundRecipient)
        member_was_in_rotation = (
            select(MerryGoRoundRound.id)
            .join(
                turn_recipient,
                and_(
                    turn_recipient.id == MerryGoRoundRound.recipient_id,
                    turn_recipient.program_id == MerryGoRoundRound.program_id,
                ),
            )
            .join(
                roster_member,
                and_(
                    roster_member.program_id == turn_recipient.program_id,
                    roster_member.rotation_number == turn_recipient.rotation_number,
                ),
            )
            .where(
                MerryGoRoundRound.cycle_id == ContributionCycle.id,
                MerryGoRoundRound.program_id == program_id,
                roster_member.membership_id == member_scope.id,
                roster_member.identity_id == member_scope.user_id,
            )
            .correlate(ContributionCycle)
            .exists()
        )
        statement = statement.where(member_was_in_rotation)
    if before_cycle_number is not None:
        statement = statement.where(ContributionCycle.cycle_number < before_cycle_number)
    rows = list(
        session.scalars(statement.order_by(ContributionCycle.cycle_number.desc()).limit(limit + 1))
    )
    has_more = len(rows) > limit
    cycles = rows[:limit]
    next_before_cycle_number = cycles[-1].cycle_number if has_more and cycles else None
    return cycles, has_more, next_before_cycle_number


def _merry_go_round_cycle_summary(
    cycle: ContributionCycle, rows: _MerryGoRoundHistoryRows
) -> MerryGoRoundCycleSummary:
    round_row = rows.rounds.get(cycle.id)
    recipient = rows.recipients.get(round_row.recipient_id) if round_row is not None else None
    payout = rows.payouts.get(cycle.id)
    return MerryGoRoundCycleSummary(
        cycle_id=cycle.id,
        cycle_number=cycle.cycle_number,
        cycle_state=cycle.state,
        round_number=round_row.round_number if round_row is not None else None,
        round_state=round_row.state if round_row is not None else None,
        recipient_membership_id=recipient.membership_id if recipient is not None else None,
        target_minor=str(cycle.target_minor),
        collected_minor=str(cycle.collected_minor),
        due_at=cycle.due_at,
        ended_at=cycle.ended_at,
        payout_state=payout.state if payout is not None else None,
        payout_amount_minor=str(payout.amount_minor) if payout is not None else None,
        payout_posted_at=payout.posted_at if payout is not None else None,
    )


def _merry_go_round_participant_statement(
    *,
    cycle: ContributionCycle,
    member: MerryGoRoundRecipient,
    participation_id: UUID | None,
    rows: _MerryGoRoundHistoryRows,
    now: datetime,
) -> MerryGoRoundCycleParticipantStatement:
    key = (cycle.id, participation_id) if participation_id is not None else None
    snapshot = rows.snapshots.get(key) if key is not None else None
    paid_minor, refunded_minor = rows.payments.get(key, (0, 0)) if key is not None else (0, 0)
    assigned_minor = snapshot.assigned_minor if snapshot is not None else None
    remaining_minor = max(assigned_minor - paid_minor, 0) if assigned_minor is not None else None
    round_row = rows.rounds.get(cycle.id)
    return MerryGoRoundCycleParticipantStatement(
        membership_id=member.membership_id,
        position=member.position,
        cycle_participation_state=snapshot.state if snapshot is not None else None,
        assigned_minor=str(assigned_minor) if assigned_minor is not None else None,
        paid_minor=str(paid_minor),
        refunded_minor=str(refunded_minor),
        remaining_minor=str(remaining_minor) if remaining_minor is not None else None,
        is_recipient=round_row is not None and round_row.recipient_id == member.id,
        is_overdue=bool(
            cycle.state in {"active", "expired", "extension_requested"}
            and cycle.due_at <= now
            and remaining_minor is not None
            and remaining_minor > 0
        ),
    )


@router.get(
    "/client/grow/merry-go-rounds/{program_id}/cycles",
    response_model=MerryGoRoundClientHistoryPage,
)
def list_client_merry_go_round_cycles(
    program_id: UUID,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    before_cycle_number: Annotated[int | None, Query(ge=1)] = None,
) -> MerryGoRoundClientHistoryPage | JSONResponse:
    def operation(session: Session) -> MerryGoRoundClientHistoryPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> MerryGoRoundClientHistoryPage:
            actor, membership = _business_member(workflow)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            program = session.get(ContributionProgram, program_id, populate_existing=True)
            if (
                program is None
                or program.program_type != "merry_go_round"
                or membership.group_id != program.scope_organization_id
                or program.recurrence not in {"weekly", "monthly"}
            ):
                raise JourneyError("merry_go_round_unavailable", 404)
            member = session.scalar(
                select(MerryGoRoundRecipient).where(
                    MerryGoRoundRecipient.program_id == program.id,
                    MerryGoRoundRecipient.identity_id == actor.user_id,
                    MerryGoRoundRecipient.membership_id == membership.id,
                )
            )
            participation = session.scalar(
                select(ContributionParticipation).where(
                    ContributionParticipation.program_id == program.id,
                    ContributionParticipation.target_type == "member",
                    ContributionParticipation.identity_id == actor.user_id,
                )
            )
            if member is None or participation is None:
                raise JourneyError("merry_go_round_unavailable", 404)

            cycles, has_more, next_before_cycle_number = _merry_go_round_cycle_page(
                session,
                program_id=program.id,
                before_cycle_number=before_cycle_number,
                limit=limit,
                member_scope=membership,
            )
            rows = _merry_go_round_history_rows(session, cycles)
            items = []
            for cycle in cycles:
                cycle_member = next(
                    (
                        row
                        for row in _rotation_roster_for_cycle(cycle, rows)
                        if row.identity_id == actor.user_id and row.membership_id == membership.id
                    ),
                    None,
                )
                if cycle_member is None:
                    raise JourneyError("merry_go_round_cycle_roster_unavailable", 503)
                items.append(
                    MerryGoRoundClientCycleStatement(
                        cycle=_merry_go_round_cycle_summary(cycle, rows),
                        participant=_merry_go_round_participant_statement(
                            cycle=cycle,
                            member=cycle_member,
                            participation_id=participation.id,
                            rows=rows,
                            now=now,
                        ),
                    )
                )
            return MerryGoRoundClientHistoryPage(
                program_id=program.id,
                items=items,
                has_more=has_more,
                next_before_cycle_number=next_before_cycle_number,
            )

        return command(request, session, read)

    return execute(request, operation)


@router.get(
    "/admin/grow/merry-go-rounds/{program_id}/cycles",
    response_model=MerryGoRoundAdminHistoryPage,
)
def list_admin_merry_go_round_cycles(
    program_id: UUID,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    before_cycle_number: Annotated[int | None, Query(ge=1)] = None,
) -> MerryGoRoundAdminHistoryPage | JSONResponse:
    def operation(session: Session) -> MerryGoRoundAdminHistoryPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> MerryGoRoundAdminHistoryPage:
            actor = workflow.actor(Audience.ADMIN, business=True)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            program = session.get(ContributionProgram, program_id, populate_existing=True)
            if (
                program is None
                or program.program_type != "merry_go_round"
                or program.recurrence not in {"weekly", "monthly"}
            ):
                raise JourneyError("merry_go_round_unavailable", 404)
            scope = _admin_scope(workflow, actor, program.scope_organization_id)
            if scope.kind is not OrganizationKind.GROUP:
                raise JourneyError("merry_go_round_group_scope_required", 409)

            cycles, has_more, next_before_cycle_number = _merry_go_round_cycle_page(
                session,
                program_id=program.id,
                before_cycle_number=before_cycle_number,
                limit=limit,
            )
            rows = _merry_go_round_history_rows(session, cycles)
            cycle_rosters = {cycle.id: _rotation_roster_for_cycle(cycle, rows) for cycle in cycles}
            roster_identities = {
                member.identity_id for roster in cycle_rosters.values() for member in roster
            }
            participations = {
                row.identity_id: row
                for row in (
                    session.scalars(
                        select(ContributionParticipation).where(
                            ContributionParticipation.program_id == program.id,
                            ContributionParticipation.target_type == "member",
                            ContributionParticipation.identity_id.in_(roster_identities),
                        )
                    )
                    if roster_identities
                    else []
                )
            }
            items = [
                MerryGoRoundAdminCycleStatement(
                    cycle=_merry_go_round_cycle_summary(cycle, rows),
                    participants=[
                        _merry_go_round_participant_statement(
                            cycle=cycle,
                            member=member,
                            participation_id=(
                                participation.id
                                if (participation := participations.get(member.identity_id))
                                is not None
                                else None
                            ),
                            rows=rows,
                            now=now,
                        )
                        for member in cycle_rosters[cycle.id]
                    ],
                )
                for cycle in cycles
            ]
            return MerryGoRoundAdminHistoryPage(
                program_id=program.id,
                items=items,
                has_more=has_more,
                next_before_cycle_number=next_before_cycle_number,
            )

        return command(request, session, read)

    return execute(request, operation)


def _notify_roster(
    workflow: CompletionWorkflow,
    *,
    program: ContributionProgram,
    recipient_ids: list[UUID],
    audit_id: UUID,
    notice_kind: str,
) -> None:
    for recipient_id in recipient_ids:
        identity = workflow.session.get(Identity, recipient_id, populate_existing=True)
        if identity is None or identity.status != "active":
            continue
        event = NotificationEvent(
            event_id=audit_id,
            recipient_id=recipient_id,
            audience=Audience.CLIENT,
            notice_kind=notice_kind,
            resource_type="finance_contribution_program",
            resource_id=program.id,
            organization_id=program.scope_organization_id,
        )
        NotificationInboxService(workflow.session).enqueue(event, audit_record_id=audit_id)
        workflow.email_queue.enqueue_event_email(
            recipient=identity.email, event=event, audit_record_id=audit_id
        )


def _merry_go_round_lifecycle(
    program_id: UUID,
    body: MerryGoRoundLifecycleRequest,
    request: Request,
    idempotency_key: str,
    *,
    action: Literal["restart", "stop"],
) -> MerryGoRoundLifecycleView | JSONResponse:
    def operation(session: Session) -> MerryGoRoundLifecycleView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def run() -> MerryGoRoundLifecycleView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == program_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if program is None or program.program_type != "merry_go_round":
                raise JourneyError("merry_go_round_unavailable", 404)
            scope = _admin_scope(workflow, actor, program.scope_organization_id)
            if scope.kind is not OrganizationKind.GROUP:
                raise JourneyError("merry_go_round_group_scope_required", 409)

            def persist() -> MerryGoRoundLifecycleView:
                if (
                    program.version != body.expected_program_version
                    or program.state != "paused"
                    or program.recurrence not in {"weekly", "monthly"}
                ):
                    raise JourneyError("merry_go_round_version_conflict", 409)
                latest_cycle = session.scalar(
                    select(ContributionCycle)
                    .where(ContributionCycle.program_id == program.id)
                    .order_by(ContributionCycle.cycle_number.desc())
                    .limit(1)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if latest_cycle is None or latest_cycle.state not in {
                    "completed",
                    "cancelled",
                    "expired",
                }:
                    raise JourneyError("merry_go_round_cycle_not_terminal", 409)
                latest_round = session.scalar(
                    select(MerryGoRoundRound)
                    .where(MerryGoRoundRound.cycle_id == latest_cycle.id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if latest_round is None or latest_round.state not in {"completed", "cancelled"}:
                    raise JourneyError("merry_go_round_round_not_terminal", 409)
                if latest_cycle.state == "expired" and not is_unfunded_missed_turn(
                    session, cycle=latest_cycle, round_row=latest_round
                ):
                    raise JourneyError("merry_go_round_settlement_pending", 409)
                if action == "stop" and has_unsettled_turns(session, program_id=program.id):
                    raise JourneyError("merry_go_round_settlement_pending", 409)
                if latest_round.state == "completed" and not latest_rotation_is_complete(
                    session, program_id=program.id
                ):
                    raise JourneyError("merry_go_round_rotation_incomplete", 409)

                rotation = current_rotation_cursor(session, program.id)
                next_rotation = rotation.number + int(rotation.next_recipient is None)
                ineligible = departed_member_ids(
                    session, program_id=program.id, before_rotation=next_rotation
                )
                member_identity_ids = [
                    member.identity_id
                    for member in rotation.roster
                    if member.identity_id not in ineligible
                ]
                if action == "restart":
                    locked_identity_ids = set(
                        session.scalars(
                            select(Identity.id)
                            .where(
                                Identity.id.in_(member_identity_ids),
                                Identity.status == "active",
                            )
                            .order_by(Identity.id)
                            .with_for_update()
                        )
                    )
                    if rotation.next_recipient is None and not try_lock_discipline_roster(
                        session, scope.organization_id
                    ):
                        raise JourneyError("mgr_discipline_roster_busy", 409)
                    ineligible.update(
                        rotation_discipline_exclusions(
                            session,
                            group_id=scope.organization_id,
                            program_id=program.id,
                            rotation_number=next_rotation,
                        )
                    )
                    member_identity_ids = [
                        identity_id
                        for identity_id in member_identity_ids
                        if identity_id not in ineligible
                    ]
                    if len(member_identity_ids) < 2 and (
                        not ineligible
                        or not rotation_is_settled_for_exit(session, program_id=program.id)
                    ):
                        raise JourneyError("merry_go_round_roster_unavailable", 409)
                    if not set(member_identity_ids).issubset(locked_identity_ids):
                        raise JourneyError("merry_go_round_participant_unavailable", 409)
                    _ensure_no_other_active_rotation(
                        session,
                        member_identity_ids=member_identity_ids,
                        program_id=program.id,
                    )

                program.state = "active" if action == "restart" else "completed"
                program.version += 1
                verb = "restarted" if action == "restart" else "stopped"
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action=f"finance.contribution.merry_go_round_{verb}",
                    resource_type="finance_contribution_program",
                    resource_id=program.id,
                    scope_id=scope.organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={
                        "purpose": "merry_go_round",
                        "state": program.state,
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
                _notify_roster(
                    workflow,
                    program=program,
                    recipient_ids=member_identity_ids,
                    audit_id=audit.id,
                    notice_kind=f"finance.contribution.merry_go_round_{verb}",
                )
                return MerryGoRoundLifecycleView(
                    program_id=program.id,
                    state=program.state,
                    version=program.version,
                )

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.contribution.merry_go_round.{action}",
                    key=idempotency_key,
                    payload={
                        "program_id": str(program_id),
                        **body.model_dump(mode="json"),
                    },
                    command=lambda _current: StoredResult(200, persist().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return MerryGoRoundLifecycleView.model_validate(stored.body)

        return command(request, session, run)

    return execute(request, operation)


@router.post(
    "/admin/grow/merry-go-rounds/{program_id}/restart",
    response_model=MerryGoRoundLifecycleView,
)
def restart_merry_go_round(
    program_id: UUID,
    body: MerryGoRoundLifecycleRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> MerryGoRoundLifecycleView | JSONResponse:
    return _merry_go_round_lifecycle(program_id, body, request, idempotency_key, action="restart")


@router.post(
    "/admin/grow/merry-go-rounds/{program_id}/stop",
    response_model=MerryGoRoundLifecycleView,
)
def stop_merry_go_round(
    program_id: UUID,
    body: MerryGoRoundLifecycleRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> MerryGoRoundLifecycleView | JSONResponse:
    return _merry_go_round_lifecycle(program_id, body, request, idempotency_key, action="stop")
