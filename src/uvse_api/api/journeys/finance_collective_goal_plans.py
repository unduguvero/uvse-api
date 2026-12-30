"""Sandbox-only collective-goal business plans and exact executive votes."""

import hashlib
from dataclasses import dataclass
from datetime import date, datetime
from typing import Annotated, Literal, Self
from uuid import UUID, uuid4

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, StrictInt, StringConstraints, model_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_collective_goal_evidence_storage import (
    EvidenceOwner,
    EvidenceReference,
    require_plan_evidence,
    require_uploaded_evidence,
)
from uvse_api.api.journeys.finance_collective_goal_plan_service import (
    active_identity,
    audit_plan,
    ballots_current,
    beneficiary_membership,
    conflicts_for,
    current_plan,
    current_seats,
    executive_rows,
    plan_votes,
    still_matches_goal,
    terms_digest,
    voter_may_sign,
)
from uvse_api.api.journeys.finance_contribution_programs import IdempotencyKey, _admin_scope
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.contribution_programs.collective_goal_models import (
    CollectiveGoalPlan,
    CollectiveGoalPlanVote,
)
from uvse_api.domains.finance.contribution_programs.collective_installment_budget import (
    approved_collective_goal_budget,
)
from uvse_api.domains.finance.contribution_programs.models import ContributionProgram
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import (
    ExecutiveAppointmentSnapshot,
    ExecutiveOffice,
    MembershipSnapshot,
    OrganizationKind,
    OrganizationScope,
)
from uvse_api.domains.organizations.models import Membership
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Collective goal governance"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 503)},
)
_CLIENT = "/client/grow/collective-goals/{goal_id}/business-plans"
_ADMIN = "/admin/grow/collective-goals/{goal_id}/business-plans"
_MAX_REVISION = 2_147_483_647
Digest = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]
Decision = Literal["approve", "decline"]
PlanState = Literal["pending_governance", "business_approved", "declined", "stale"]


class CollectiveGoalProposal(Contract):
    expected_goal_version: Annotated[StrictInt, Field(ge=1, le=_MAX_REVISION)]
    expected_plan_revision: Annotated[StrictInt, Field(ge=0, lt=_MAX_REVISION)]
    purpose: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]
    objective: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)
    ]
    budget_minor: Annotated[str, StringConstraints(pattern=r"^[1-9][0-9]{0,18}$")]
    starts_on: date
    ends_on: date
    evidence_refs: Annotated[list[EvidenceReference], Field(min_length=1, max_length=8)]

    @model_validator(mode="after")
    def exact_disclosure(self) -> Self:
        if (
            int(self.budget_minor) > MAX_MINOR_UNITS
            or self.ends_on < self.starts_on
            or len({reference.reference_id for reference in self.evidence_refs})
            != len(self.evidence_refs)
            or any(ord(character) < 32 for character in self.purpose + self.objective)
        ):
            raise ValueError("Invalid collective goal disclosure")
        return self


class CollectiveGoalBallot(Contract):
    office: ExecutiveOffice
    decision: Decision
    terms_digest: Digest


class CollectiveGoalPlanReceipt(Contract):
    goal_id: UUID
    plan_id: UUID
    revision: int
    terms_digest: Digest


class CollectiveGoalVoteReceipt(CollectiveGoalPlanReceipt):
    office: ExecutiveOffice
    decision: Decision


class CollectiveGoalPlanDetails(CollectiveGoalPlanReceipt):
    organization_id: UUID
    organization_kind: OrganizationKind
    goal_version: int
    goal_target_minor: str
    budget_minor: str
    currency: Literal["KES"] = "KES"
    beneficiary_identity_id: UUID | None
    beneficiary_membership_id: UUID | None
    beneficiary_organization_id: UUID | None
    purpose: str
    objective: str
    starts_on: date
    ends_on: date
    evidence_refs: list[EvidenceReference]
    approved_offices: list[ExecutiveOffice]
    governance_state: PlanState


@dataclass(frozen=True, slots=True)
class Governance:
    goal: ContributionProgram
    scope: OrganizationScope
    member: MembershipSnapshot
    seats: dict[ExecutiveOffice, ExecutiveAppointmentSnapshot]
    prior: CollectiveGoalPlan | None
    votes: list[CollectiveGoalPlanVote]
    beneficiary: MembershipSnapshot | None
    now: datetime


def _clock(session: Session) -> datetime:
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return now


def _sandbox(workflow: RequestWorkflow) -> None:
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_collective_goal_sandbox_unavailable", 503)


def _goal(
    workflow: RequestWorkflow, goal_id: UUID, *, lock: bool = False, read: bool = False
) -> tuple[ContributionProgram, OrganizationScope]:
    statement = select(ContributionProgram).where(
        ContributionProgram.id == goal_id,
        ContributionProgram.program_type == "organization_goal",
        ContributionProgram.owner_type == "organization",
        ContributionProgram.owner_organization_id == ContributionProgram.scope_organization_id,
    )
    if lock:
        statement = statement.with_for_update(read=read)
    goal = workflow.session.scalar(statement.execution_options(populate_existing=True))
    if goal is None:
        raise JourneyError("finance_collective_goal_unavailable", 404)
    scope = workflow.organizations.scope(goal.scope_organization_id, lock=lock)
    if scope is None or scope.kind not in {OrganizationKind.GROUP, OrganizationKind.CBO}:
        raise JourneyError("finance_collective_goal_unavailable", 404)
    return goal, scope


def _potential_member(member: MembershipSnapshot, scope: OrganizationScope) -> bool:
    if scope.kind is OrganizationKind.GROUP:
        return member.group_id == scope.organization_id
    return member.cbo_id == scope.organization_id


def _self_seat(
    member: MembershipSnapshot, seats: dict[ExecutiveOffice, ExecutiveAppointmentSnapshot]
) -> ExecutiveAppointmentSnapshot | None:
    return next(
        (
            seat
            for seat in seats.values()
            if seat.user_id == member.user_id and seat.membership_id == member.id
        ),
        None,
    )


def _unlocked_member_hint(
    workflow: RequestWorkflow, actor: AuthenticatedActor
) -> MembershipSnapshot:
    # The hint must not acquire the identity SHARE lock used by session_view.
    # All reachable identities are taken together before current authorization.
    membership_id = workflow.session.scalar(
        select(IdentitySession.membership_id).where(
            IdentitySession.id == actor.session_id,
            IdentitySession.user_id == actor.user_id,
            IdentitySession.audience == Audience.CLIENT,
        )
    )
    member = (
        workflow.organizations.membership(
            membership_id, actor.user_id, now=_clock(workflow.session)
        )
        if membership_id is not None
        else None
    )
    if member is None:
        raise JourneyError("finance_collective_goal_unavailable", 404)
    return member


def _context(
    workflow: RequestWorkflow, actor: AuthenticatedActor, goal_id: UUID, *, write: bool
) -> Governance:
    session = workflow.session
    goal, scope = _goal(workflow, goal_id)
    selected = (
        _unlocked_member_hint(workflow, actor)
        if write
        else _selected_member_scope(workflow, actor, _clock(session))
    )
    if not _potential_member(selected, scope):
        raise JourneyError("finance_collective_goal_unavailable", 404)
    rows = executive_rows(session, scope, lock=False)
    prior = current_plan(session, goal.id)
    votes = plan_votes(session, prior.id) if prior is not None else []
    beneficiary = beneficiary_membership(session, goal, scope, now=_clock(session))
    membership_ids = {selected.id, *(row.membership_id for row in rows)}
    if write:
        identity_ids = {actor.user_id, *(row.member_user_id for row in rows)}
        if goal.beneficiary_identity_id is not None:
            identity_ids.add(goal.beneficiary_identity_id)
        if beneficiary is not None:
            membership_ids.add(beneficiary.id)
        if prior is not None:
            identity_ids.add(prior.proposer_id)
        identity_ids.update(vote.voter_id for vote in votes)
        membership_ids.update(vote.voter_membership_id for vote in votes)

        # Other finance commands lock identity before goal. Sort the complete identity
        # set before step-up so linked accounts and concurrent votes do not invert locks.
        workflow.person_links.lock_identities(identity_ids)
        memberships = session.scalars(
            select(Membership)
            .where(Membership.id.in_(membership_ids))
            .order_by(Membership.id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        ).all()
        expected_scope_id = scope.organization_id
        goal, scope = _goal(workflow, goal_id, lock=True)
        if scope.organization_id != expected_scope_id:
            raise JourneyError("finance_collective_goal_scope_changed", 409)
        if scope.kind is OrganizationKind.CBO:
            child_groups = {
                row.group_id
                for row in memberships
                if row.cbo_id == scope.organization_id and row.group_id is not None
            }
            for child_id in sorted(child_groups):
                workflow.organizations.scope(child_id, lock=True)
        locked_rows = executive_rows(session, scope, lock=True)
        if {row.id for row in rows} != {row.id for row in locked_rows}:
            raise JourneyError("finance_collective_goal_seats_changed", 409)
        rows = locked_rows
        prior = current_plan(session, goal.id)
        votes = plan_votes(session, prior.id) if prior is not None else []
        if (
            (
                goal.beneficiary_identity_id is not None
                and goal.beneficiary_identity_id not in identity_ids
            )
            or (prior is not None and prior.proposer_id not in identity_ids)
            or any(
                vote.voter_id not in identity_ids or vote.voter_membership_id not in membership_ids
                for vote in votes
            )
        ):
            raise JourneyError("finance_collective_goal_governance_changed", 409)
        if not workflow.mfa.require_recent(actor):
            raise JourneyError("mfa_recent_proof_required", 403)
        refreshed = _selected_member_scope(workflow, actor, _clock(session), lock=True)
        if refreshed != selected:
            raise JourneyError("finance_collective_goal_scope_changed", 409)
        selected = refreshed

    now = _clock(session)
    seats = current_seats(session, rows, scope, now=now)
    beneficiary = beneficiary_membership(session, goal, scope, now=now)
    if write and beneficiary is not None and beneficiary.id not in membership_ids:
        raise JourneyError("finance_collective_goal_beneficiary_changed", 409)
    return Governance(goal, scope, selected, seats, prior, votes, beneficiary, now)


def _receipt(plan: CollectiveGoalPlan) -> CollectiveGoalPlanReceipt:
    return CollectiveGoalPlanReceipt(
        goal_id=plan.goal_id,
        plan_id=plan.id,
        revision=plan.revision,
        terms_digest=plan.terms_digest,
    )


def _has_proposer(
    plan: CollectiveGoalPlan, seats: dict[ExecutiveOffice, ExecutiveAppointmentSnapshot]
) -> bool:
    return any(
        seat.id == plan.proposer_appointment_id
        and seat.user_id == plan.proposer_id
        and seat.membership_id == plan.proposer_membership_id
        for seat in seats.values()
    )


def _plan_current(session: Session, plan: CollectiveGoalPlan, context: Governance) -> bool:
    return (
        set(context.seats) == set(ExecutiveOffice)
        and _has_proposer(plan, context.seats)
        and still_matches_goal(session, plan, context.goal, context.scope, now=context.now)
        and ballots_current(
            session, plan, context.votes, context.seats, context.scope, now=context.now
        )
    )


def _revalidate_result(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    context: Governance,
    receipt: CollectiveGoalPlanReceipt,
) -> Governance:
    # Audit, outbox and idempotency writes may wait through a time-based revocation.
    # Validate the durable result under the existing locks before the savepoint commits.
    current = _context(workflow, actor, context.goal.id, write=True)
    plan = current.prior
    if (
        current.member != context.member
        or current.scope != context.scope
        or plan is None
        or plan.id != receipt.plan_id
        or plan.revision != receipt.revision
        or plan.terms_digest != receipt.terms_digest
        or not _plan_current(workflow.session, plan, current)
    ):
        raise JourneyError("finance_collective_goal_plan_stale", 409)
    return current


def _details(
    plan: CollectiveGoalPlan,
    votes: list[CollectiveGoalPlanVote],
    *,
    current: bool,
) -> CollectiveGoalPlanDetails:
    approvals = [ExecutiveOffice(vote.office) for vote in votes if vote.decision == "approve"]
    state: PlanState = "pending_governance"
    if not current:
        state = "stale"
    elif any(vote.decision == "decline" for vote in votes):
        state = "declined"
    elif set(approvals) == set(ExecutiveOffice):
        state = "business_approved"
    return CollectiveGoalPlanDetails(
        **_receipt(plan).model_dump(),
        organization_id=plan.organization_id,
        organization_kind=OrganizationKind(plan.organization_kind),
        goal_version=plan.goal_version,
        goal_target_minor=str(plan.goal_target_minor),
        budget_minor=str(plan.budget_minor),
        beneficiary_identity_id=plan.beneficiary_identity_id,
        beneficiary_membership_id=plan.beneficiary_membership_id,
        beneficiary_organization_id=plan.beneficiary_organization_id,
        purpose=plan.purpose,
        objective=plan.objective,
        starts_on=plan.starts_on,
        ends_on=plan.ends_on,
        evidence_refs=[EvidenceReference.model_validate(item) for item in plan.evidence_refs],
        approved_offices=approvals,
        governance_state=state,
    )


@router.post(_CLIENT, response_model=CollectiveGoalPlanReceipt, status_code=201)
def propose_collective_goal_plan(
    goal_id: UUID, body: CollectiveGoalProposal, key: IdempotencyKey, request: Request
) -> CollectiveGoalPlanReceipt | JSONResponse:
    def run(session: Session) -> CollectiveGoalPlanReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _sandbox(workflow)
        workflow.budget("collective_goal_plan_propose", str(actor.user_id), limit=15)

        def change() -> CollectiveGoalPlanReceipt:
            context = _context(workflow, actor, goal_id, write=True)
            seat = _self_seat(context.member, context.seats)
            if seat is None:
                raise JourneyError("finance_collective_goal_executive_required", 403)

            def persist(_session: Session) -> StoredResult:
                goal = context.goal
                revision = context.prior.revision if context.prior is not None else 0
                if (
                    set(context.seats) != set(ExecutiveOffice)
                    or goal.state not in {"approved", "active", "paused"}
                    or goal.version != body.expected_goal_version
                    or revision != body.expected_plan_revision
                    or not 1 <= (goal.proposed_target_minor or 0) <= MAX_MINOR_UNITS
                ):
                    raise JourneyError("finance_collective_goal_revision_conflict", 409)
                budget = int(body.budget_minor)
                if budget < approved_collective_goal_budget(session, goal.id):
                    raise JourneyError(
                        "finance_collective_goal_budget_below_approved_installments", 409
                    )
                target = goal.proposed_target_minor
                assert target is not None
                if (
                    goal.beneficiary_type == "organization"
                    and goal.beneficiary_organization_id != context.scope.organization_id
                ) or (goal.beneficiary_type == "member" and context.beneficiary is None):
                    raise JourneyError("finance_collective_goal_beneficiary_unavailable", 409)
                require_uploaded_evidence(
                    session,
                    goal_id=goal.id,
                    plan_id=None,
                    owner=EvidenceOwner(actor.user_id, context.member.id, seat.id),
                    references=body.evidence_refs,
                )
                plan = CollectiveGoalPlan(
                    id=uuid4(),
                    goal_id=goal.id,
                    revision=revision + 1,
                    goal_version=goal.version,
                    organization_id=context.scope.organization_id,
                    organization_kind=context.scope.kind,
                    proposer_id=actor.user_id,
                    proposer_membership_id=context.member.id,
                    proposer_appointment_id=seat.id,
                    beneficiary_identity_id=goal.beneficiary_identity_id,
                    beneficiary_membership_id=(
                        context.beneficiary.id if context.beneficiary is not None else None
                    ),
                    beneficiary_organization_id=goal.beneficiary_organization_id,
                    goal_target_minor=target,
                    budget_minor=budget,
                    purpose=body.purpose,
                    objective=body.objective,
                    starts_on=body.starts_on,
                    ends_on=body.ends_on,
                    evidence_refs=[
                        {"reference_id": str(item.reference_id), "sha256": item.sha256}
                        for item in sorted(body.evidence_refs, key=lambda item: item.reference_id)
                    ],
                    proposed_at=context.now,
                )
                plan.terms_digest = terms_digest(plan)
                plan.audit_record_id = audit_plan(
                    session,
                    plan,
                    actor_id=actor.user_id,
                    request_id=workflow.request_id,
                    outcome="proposed",
                )
                session.add(plan)
                session.flush()
                return StoredResult(201, _receipt(plan).model_dump(mode="json"))

            submission = hashlib.sha256(body.model_dump_json().encode()).hexdigest()
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.collective_goal.plan.propose",
                    key=key,
                    payload={
                        "goal_id": str(goal_id),
                        "organization_id": str(context.scope.organization_id),
                        "membership_id": str(context.member.id),
                        "appointment_id": str(seat.id),
                        "submission": submission,
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            receipt = CollectiveGoalPlanReceipt.model_validate(stored.body)
            refreshed = _revalidate_result(workflow, actor, context, receipt)
            held_seat = _self_seat(refreshed.member, refreshed.seats)
            if held_seat is None or held_seat.id != seat.id:
                raise JourneyError("finance_collective_goal_executive_required", 403)
            return receipt

        return command(request, session, change)

    return execute(request, run)


@router.post(f"{_CLIENT}/{{plan_id}}/votes", response_model=CollectiveGoalVoteReceipt)
def vote_collective_goal_plan(
    goal_id: UUID, plan_id: UUID, body: CollectiveGoalBallot, key: IdempotencyKey, request: Request
) -> CollectiveGoalVoteReceipt | JSONResponse:
    def run(session: Session) -> CollectiveGoalVoteReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _sandbox(workflow)
        workflow.budget("collective_goal_plan_vote", str(actor.user_id), limit=15)

        def change() -> CollectiveGoalVoteReceipt:
            context = _context(workflow, actor, goal_id, write=True)
            plan = context.prior
            if plan is None or plan.id != plan_id:
                raise JourneyError("finance_collective_goal_plan_unavailable", 404)
            if not _plan_current(session, plan, context):
                raise JourneyError("finance_collective_goal_plan_stale", 409)
            conflicts = conflicts_for(session, plan)
            if not voter_may_sign(
                context.member, body.office, context.seats, context.scope, conflicts
            ):
                raise JourneyError("finance_collective_goal_seat_denied", 403)
            seat = context.seats[body.office]
            if plan.terms_digest != body.terms_digest:
                raise JourneyError("finance_collective_goal_terms_changed", 409)

            def persist(_session: Session) -> StoredResult:
                if any(vote.office == body.office for vote in context.votes):
                    raise JourneyError("finance_collective_goal_seat_already_voted", 409)
                if any(
                    conflicts.same_person(actor.user_id, vote.voter_id) for vote in context.votes
                ):
                    raise JourneyError("finance_collective_goal_duplicate_person", 409)
                if body.decision == "approve":
                    require_plan_evidence(session, plan)
                audit_id = audit_plan(
                    session,
                    plan,
                    actor_id=actor.user_id,
                    request_id=workflow.request_id,
                    outcome=body.decision,
                )
                session.add(
                    CollectiveGoalPlanVote(
                        plan_id=plan.id,
                        office=body.office,
                        office_appointment_id=seat.id,
                        voter_id=actor.user_id,
                        voter_membership_id=context.member.id,
                        voter_person_key=conflicts.person_links.person_key(actor.user_id),
                        decision=body.decision,
                        voted_at=context.now,
                        audit_record_id=audit_id,
                    )
                )
                session.flush()
                receipt = CollectiveGoalVoteReceipt(
                    **_receipt(plan).model_dump(), office=body.office, decision=body.decision
                )
                return StoredResult(200, receipt.model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.collective_goal.plan.vote",
                    key=key,
                    payload={
                        "goal_id": str(goal_id),
                        "plan_id": str(plan.id),
                        "membership_id": str(context.member.id),
                        "appointment_id": str(seat.id),
                        **body.model_dump(mode="json"),
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            receipt = CollectiveGoalVoteReceipt.model_validate(stored.body)
            refreshed = _revalidate_result(workflow, actor, context, receipt)
            if not any(
                vote.voter_id == actor.user_id
                and vote.voter_membership_id == refreshed.member.id
                and vote.office == receipt.office
                and vote.office_appointment_id == seat.id
                and vote.decision == receipt.decision
                for vote in refreshed.votes
            ):
                raise JourneyError("finance_collective_goal_receipt_unavailable", 403)
            return receipt

        return command(request, session, change)

    return execute(request, run)


@router.get(f"{_CLIENT}/current", response_model=CollectiveGoalPlanDetails)
def read_client_collective_goal_plan(
    goal_id: UUID, request: Request, response: Response
) -> CollectiveGoalPlanDetails | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> CollectiveGoalPlanDetails | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _sandbox(workflow)
        workflow.budget("collective_goal_plan_client_read", str(actor.user_id), limit=30)

        def read() -> CollectiveGoalPlanDetails:
            context = _context(workflow, actor, goal_id, write=False)
            plan = context.prior
            if plan is None or not active_identity(session, actor.user_id, context.now):
                raise JourneyError("finance_collective_goal_plan_unavailable", 404)
            conflicts = conflicts_for(session, plan)
            if _self_seat(context.member, context.seats) is None and not any(
                voter_may_sign(context.member, office, context.seats, context.scope, conflicts)
                for office in ExecutiveOffice
            ):
                raise JourneyError("finance_collective_goal_plan_unavailable", 404)
            return _details(plan, context.votes, current=_plan_current(session, plan, context))

        return command(request, session, read)

    return execute(request, run)


@router.get(f"{_ADMIN}/current", response_model=CollectiveGoalPlanDetails)
def read_admin_collective_goal_plan(
    goal_id: UUID, request: Request, response: Response
) -> CollectiveGoalPlanDetails | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> CollectiveGoalPlanDetails | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        _sandbox(workflow)
        workflow.budget("collective_goal_plan_admin_read", str(actor.user_id), limit=30)

        def read() -> CollectiveGoalPlanDetails:
            goal, scope = _goal(workflow, goal_id)
            _admin_scope(workflow, actor, scope.organization_id)
            plan = current_plan(session, goal.id)
            if plan is None:
                raise JourneyError("finance_collective_goal_plan_unavailable", 404)
            now = _clock(session)
            votes = plan_votes(session, plan.id)
            seats = current_seats(
                session, executive_rows(session, scope, lock=False), scope, now=now
            )
            current = (
                set(seats) == set(ExecutiveOffice)
                and _has_proposer(plan, seats)
                and still_matches_goal(session, plan, goal, scope, now=now)
                and ballots_current(session, plan, votes, seats, scope, now=now)
            )
            return _details(plan, votes, current=current)

        return command(request, session, read)

    return execute(request, run)
