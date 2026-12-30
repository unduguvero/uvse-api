"""Return a cancelled collective goal's confirmed residual to its original payers."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from functools import partial
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, StrictInt
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from sqlalchemy.sql import Select

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_collective_goal_installment_service import _assignment_hint
from uvse_api.api.journeys.finance_collective_goal_plan_service import (
    active_identity,
    current_seats,
    executive_rows,
    voter_may_sign,
)
from uvse_api.api.journeys.finance_collective_goal_plans import (
    Digest,
    _clock,
    _goal,
    _potential_member,
    _sandbox,
    _self_seat,
    _unlocked_member_hint,
)
from uvse_api.api.journeys.finance_contribution_programs import IdempotencyKey, _admin_scope
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.collective_residual import (
    UNAVAILABLE,
    ResidualTerms,
    has_collective_installments,
    residual_terms,
)
from uvse_api.domains.finance.contribution_programs.collective_residual_models import (
    COLLECTIVE_RESIDUAL_JOURNAL,
    CollectiveGoalResidualCase,
    CollectiveGoalResidualSettlement,
    CollectiveGoalResidualVote,
    residual_journal_source,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCloseoutRequest,
    ContributionCycle,
    ContributionPaymentAllocation,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import reconcile_contribution_cycle
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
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
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    tags=["Collective goal residual refunds"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
_ROUTE = "/grow/collective-goals/{goal_id}/residual-refunds/{closeout_id}"
_CLIENT = "/client" + _ROUTE
_ADMIN = "/admin" + _ROUTE
_RESOURCE = "finance_collective_residual"
_DISCOVERY_BATCH_SIZE = 100


class ResidualProposal(Contract):
    expected_cycle_version: Annotated[StrictInt, Field(ge=1)]


class ResidualApproval(Contract):
    terms_digest: Digest


class ResidualVote(ResidualApproval):
    office: ExecutiveOffice


class ResidualView(Contract):
    closeout_id: UUID
    goal_id: UUID
    cycle_id: UUID
    cycle_version: int
    terms_digest: Digest | None
    amount_minor: str
    payer_count: int
    refund_count: int
    approved_offices: list[ExecutiveOffice]
    available_offices: list[ExecutiveOffice]
    can_propose: bool
    can_settle: bool
    state: Literal["awaiting_proposal", "pending_office_approval", "ready_for_settlement", "posted"]
    posted_at: datetime | None


class ResidualDiscoveryItem(Contract):
    goal_id: UUID
    closeout_id: UUID
    amount_minor: str
    state: Literal["awaiting_proposal", "pending_office_approval", "ready_for_settlement", "posted"]
    terms_digest: Digest | None
    can_propose: bool
    available_offices: list[ExecutiveOffice]


class ResidualDiscoveryPage(Contract):
    items: list[ResidualDiscoveryItem]
    next_after: UUID | None


class AdminResidualDiscoveryItem(Contract):
    goal_id: UUID
    closeout_id: UUID
    amount_minor: str
    state: Literal["awaiting_proposal", "pending_office_approval", "ready_for_settlement"]
    can_settle: bool


class AdminResidualDiscoveryPage(Contract):
    items: list[AdminResidualDiscoveryItem]
    next_after: UUID | None


@dataclass(frozen=True, slots=True)
class ResidualScope:
    scope: OrganizationScope
    cycle: ContributionCycle
    closeout: ContributionCloseoutRequest
    proposal: CollectiveGoalResidualCase | None
    settlement: CollectiveGoalResidualSettlement | None
    member: MembershipSnapshot | None
    assignment_id: UUID | None
    seats: dict[ExecutiveOffice, ExecutiveAppointmentSnapshot]
    latest_votes: dict[ExecutiveOffice, CollectiveGoalResidualVote]
    valid_votes: dict[ExecutiveOffice, CollectiveGoalResidualVote]
    conflicts: GroupDecisionConflicts
    payer_count: int


def _latest_votes(
    session: Session, closeout_id: UUID
) -> dict[ExecutiveOffice, CollectiveGoalResidualVote]:
    votes = session.scalars(
        select(CollectiveGoalResidualVote)
        .where(CollectiveGoalResidualVote.closeout_id == closeout_id)
        .order_by(CollectiveGoalResidualVote.sequence)
    )
    return {ExecutiveOffice(vote.office): vote for vote in votes}


def _valid_votes(
    workflow: RequestWorkflow,
    votes: dict[ExecutiveOffice, CollectiveGoalResidualVote],
    seats: dict[ExecutiveOffice, ExecutiveAppointmentSnapshot],
    scope: OrganizationScope,
    conflicts: GroupDecisionConflicts,
) -> dict[ExecutiveOffice, CollectiveGoalResidualVote]:
    now = _clock(workflow.session)
    valid: dict[ExecutiveOffice, CollectiveGoalResidualVote] = {}
    for office, vote in votes.items():
        member = workflow.organizations.membership(vote.voter_membership_id, vote.voter_id, now=now)
        if (
            office in seats
            and seats[office].id == vote.appointment_id
            and member is not None
            and active_identity(workflow.session, vote.voter_id, now)
            and conflicts.person_links.person_key(vote.voter_id) == vote.voter_person_key
            and voter_may_sign(member, office, seats, scope, conflicts)
            and not any(
                conflicts.same_person(vote.voter_id, other.voter_id) for other in valid.values()
            )
        ):
            valid[office] = vote
    return valid


def _case_scope(
    workflow: RequestWorkflow, actor: AuthenticatedActor, goal_id: UUID, closeout_id: UUID
) -> ResidualScope:
    session = workflow.session
    goal, scope = _goal(workflow, goal_id)
    closeout = session.get(ContributionCloseoutRequest, closeout_id)
    cycle_id = closeout.cycle_id if closeout else None
    cycle = session.get(ContributionCycle, cycle_id) if cycle_id else None
    if cycle is None or cycle.program_id != goal.id or closeout is None:
        raise JourneyError(UNAVAILABLE, 404)

    member = _unlocked_member_hint(workflow, actor) if actor.audience is Audience.CLIENT else None
    if member is not None and not _potential_member(member, scope):
        raise JourneyError(UNAVAILABLE, 404)
    if member is None:
        assignment_id_hint = _assignment_hint(workflow, actor)
        if (
            assignment_id_hint is None
            or not (
                assignment := workflow.organizations.assignment(
                    assignment_id_hint, actor.user_id, now=_clock(session)
                )
            )
            or assignment.scope != scope
        ):
            raise JourneyError(UNAVAILABLE, 404)

    earlier_rows = executive_rows(session, scope, lock=False)
    earlier_votes = _latest_votes(session, closeout_id)
    proposal_hint = session.get(CollectiveGoalResidualCase, closeout_id)
    payer_ids = set(
        session.scalars(
            select(ContributionPaymentAllocation.payer_identity_id)
            .where(ContributionPaymentAllocation.cycle_id == cycle.id)
            .distinct()
        )
    )
    interested = {closeout.requester_identity_id, goal.initiator_identity_id, *payer_ids}
    if goal.beneficiary_identity_id is not None:
        interested.add(goal.beneficiary_identity_id)
    if proposal_hint is not None:
        interested.add(proposal_hint.proposer_id)
    identity_ids = {
        actor.user_id,
        *interested,
        *(row.member_user_id for row in earlier_rows),
        *(vote.voter_id for vote in earlier_votes.values()),
    }
    workflow.person_links.lock_identities(identity_ids)
    membership_ids = {
        *(row.membership_id for row in earlier_rows),
        *(vote.voter_membership_id for vote in earlier_votes.values()),
    }
    if member is not None:
        membership_ids.add(member.id)
    memberships = session.scalars(
        select(Membership)
        .where(Membership.id.in_(membership_ids))
        .order_by(Membership.id)
        .with_for_update(read=True)
    ).all()

    # Follow goal then cycle lock order used for settlement and closeout.
    goal, scope = _goal(workflow, goal.id, lock=True)
    if scope.kind is OrganizationKind.CBO:
        child_ids = {
            row.group_id
            for row in memberships
            if row.cbo_id == scope.organization_id and row.group_id is not None
        }
        for child_id in sorted(child_ids):
            workflow.organizations.scope(child_id, lock=True)
    cycle = session.scalar(
        select(ContributionCycle)
        .where(ContributionCycle.id == cycle.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    closeout = session.get(ContributionCloseoutRequest, closeout_id, populate_existing=True)
    stored = session.get(CollectiveGoalResidualSettlement, closeout_id, populate_existing=True)
    if (
        cycle is None
        or cycle.program_id != goal.id
        or closeout is None
        or closeout.cycle_id != cycle.id
        or closeout.state != "approved"
        or closeout.request_type != "end"
        or closeout.decision_audit_id is None
        or goal.state != "cancelled"
        or cycle.state != ("cancelled" if stored is not None else "refund_pending")
        or not has_collective_installments(session, cycle.id)
    ):
        raise JourneyError(UNAVAILABLE, 404)

    rows = executive_rows(session, scope, lock=True)
    latest = _latest_votes(session, closeout_id)
    proposal = session.get(CollectiveGoalResidualCase, closeout_id, populate_existing=True)
    if (
        {row.id for row in earlier_rows} != {row.id for row in rows}
        or {office: vote.id for office, vote in earlier_votes.items()}
        != {office: vote.id for office, vote in latest.items()}
        or (proposal_hint is None) != (proposal is None)
        or payer_ids
        != set(
            session.scalars(
                select(ContributionPaymentAllocation.payer_identity_id)
                .where(ContributionPaymentAllocation.cycle_id == cycle.id)
                .distinct()
            )
        )
    ):
        raise JourneyError("finance_collective_residual_scope_changed", 409)
    now = _clock(session)
    seats = current_seats(session, rows, scope, now=now)
    assignment_id = None
    if member is not None:
        if _selected_member_scope(workflow, actor, now, lock=True) != member:
            raise JourneyError(UNAVAILABLE, 404)
    else:
        _admin_scope(workflow, actor, scope.organization_id)
        assignment_id = workflow.session_view(actor).assignment_id
        if assignment_id is None:
            raise JourneyError(UNAVAILABLE, 404)
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    conflicts = GroupDecisionConflicts(workflow.person_links, interested)
    valid = _valid_votes(workflow, latest, seats, scope, conflicts)
    return ResidualScope(
        scope,
        cycle,
        closeout,
        proposal,
        stored,
        member,
        assignment_id,
        seats,
        latest,
        valid,
        conflicts,
        len(payer_ids),
    )


def _eligible_offices(context: ResidualScope) -> list[ExecutiveOffice]:
    if context.member is None or context.settlement is not None:
        return []
    if any(
        context.conflicts.same_person(context.member.user_id, vote.voter_id)
        for vote in context.valid_votes.values()
    ):
        return []
    return [
        office
        for office in ExecutiveOffice
        if office not in context.valid_votes
        and voter_may_sign(context.member, office, context.seats, context.scope, context.conflicts)
    ]


def _independent_admin(context: ResidualScope, reviewer_id: UUID) -> bool:
    return (
        context.assignment_id is not None
        and not context.conflicts.interested(reviewer_id)
        and not any(
            context.conflicts.same_person(reviewer_id, vote.voter_id)
            for vote in context.valid_votes.values()
        )
    )


def _view(
    workflow: RequestWorkflow, actor: AuthenticatedActor, context: ResidualScope
) -> ResidualView:
    case_row, settlement = context.proposal, context.settlement
    available = _eligible_offices(context)
    seat = _self_seat(context.member, context.seats) if context.member else None
    if (
        context.member is not None
        and seat is None
        and not available
        and not any(vote.voter_id == actor.user_id for vote in context.latest_votes.values())
        and (case_row is None or case_row.proposer_id != actor.user_id)
    ):
        raise JourneyError(UNAVAILABLE, 404)
    state: Literal["awaiting_proposal", "pending_office_approval", "ready_for_settlement", "posted"]
    if settlement is not None:
        state = "posted"
    elif case_row is None:
        state = "awaiting_proposal"
    else:
        state = (
            "ready_for_settlement"
            if len(context.valid_votes) == len(ExecutiveOffice)
            else "pending_office_approval"
        )
    if case_row is None:
        try:
            amount = reconcile_contribution_cycle(workflow.session, cycle_id=context.cycle.id)
        except ValueError as error:
            raise JourneyError(UNAVAILABLE, 409) from error
    else:
        amount = case_row.amount_minor
    return ResidualView(
        closeout_id=context.closeout.id,
        goal_id=context.cycle.program_id,
        cycle_id=context.cycle.id,
        cycle_version=case_row.cycle_version if case_row else context.cycle.version,
        terms_digest=case_row.terms_digest if case_row else None,
        amount_minor=str(amount),
        payer_count=context.payer_count,
        refund_count=len(settlement.journal_batch_ids) if settlement else 0,
        approved_offices=[
            office
            for office in ExecutiveOffice
            if office in (context.latest_votes if settlement else context.valid_votes)
        ],
        available_offices=available if case_row else [],
        can_propose=case_row is None and seat is not None,
        can_settle=state == "ready_for_settlement" and _independent_admin(context, actor.user_id),
        state=state,
        posted_at=settlement.posted_at if settlement else None,
    )


def _discoverable_view(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    goal_id: UUID,
    closeout_id: UUID,
) -> ResidualView | None:
    try:
        context = _case_scope(workflow, actor, goal_id, closeout_id)
        view = _view(workflow, actor, context)
    except JourneyError as error:
        if error.status == 404:
            return None
        raise
    return view if view.can_propose or view.available_offices else None


def _admin_discovery_item(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    goal_id: UUID,
    closeout_id: UUID,
) -> AdminResidualDiscoveryItem | None:
    try:
        with workflow.session.begin_nested() as case_transaction:
            context = _case_scope(workflow, actor, goal_id, closeout_id)
            view = _view(workflow, actor, context)
            item = (
                None
                if view.state == "posted"
                else AdminResidualDiscoveryItem(
                    goal_id=view.goal_id,
                    closeout_id=view.closeout_id,
                    amount_minor=view.amount_minor,
                    state=view.state,
                    can_settle=view.can_settle,
                )
            )
            case_transaction.rollback()
    except JourneyError as error:
        if error.status == 404:
            return None
        raise
    return item


def _residual_candidates(
    scope_organization_ids: tuple[UUID, ...],
    *,
    after: UUID | None = None,
    cursor: UUID | None = None,
) -> Select[UUID, UUID]:
    goal = ContributionProgram
    cycle = ContributionCycle
    closeout = ContributionCloseoutRequest
    settlement = CollectiveGoalResidualSettlement
    statement = (
        select(goal.id, closeout.id)
        .join(cycle, cycle.program_id == goal.id)
        .join(closeout, closeout.cycle_id == cycle.id)
        .outerjoin(settlement, settlement.closeout_id == closeout.id)
        .where(
            goal.program_type == "organization_goal",
            goal.owner_type == "organization",
            goal.owner_organization_id.in_(scope_organization_ids),
            goal.scope_organization_id.in_(scope_organization_ids),
            goal.state == "cancelled",
            cycle.state == "refund_pending",
            closeout.request_type == "end",
            closeout.state == "approved",
            closeout.decision_audit_id.is_not(None),
            settlement.closeout_id.is_(None),
        )
    )
    if after is not None:
        statement = statement.where(closeout.id > after)
    if cursor is not None:
        statement = statement.where(closeout.id == cursor)
    return statement.order_by(closeout.id)


def _audit(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    context: ResidualScope,
    *,
    action: str,
    terms_digest: str,
    amount: int,
    details: dict[str, str | int] | None = None,
) -> UUID:
    audit = append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor.user_id,
        action=action,
        resource_type=_RESOURCE,
        resource_id=context.closeout.id,
        scope_id=context.scope.organization_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "amount_minor": amount,
            "terms_sha256": f"sha256:{terms_digest}",
            **(details or {}),
        },
    )
    enqueue(
        workflow.session,
        audit=audit,
        event_type=audit.action,
        resource_type=_RESOURCE,
        resource_id=context.closeout.id,
    )
    return audit.id


def _compute(workflow: RequestWorkflow, context: ResidualScope) -> ResidualTerms:
    try:
        terms = residual_terms(workflow.session, context.cycle)
    except (KeyError, ValueError) as error:
        raise JourneyError("finance_collective_residual_custody_unavailable", 409) from error
    if not terms.shares:
        raise JourneyError("finance_collective_residual_custody_unavailable", 409)
    return terms


def _propose(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    context: ResidualScope,
    body: ResidualProposal,
) -> None:
    if (
        context.member is None
        or _self_seat(context.member, context.seats) is None
        or context.cycle.version != body.expected_cycle_version
    ):
        raise JourneyError("finance_collective_residual_proposal_unavailable", 409)
    if context.proposal is not None:
        if context.proposal.proposer_id == actor.user_id:
            return
        raise JourneyError("finance_collective_residual_proposal_exists", 409)
    terms = _compute(workflow, context)
    digest = terms.digest(context.closeout.id, context.cycle)
    audit_id = _audit(
        workflow,
        actor,
        context,
        action="finance.collective_residual.proposed",
        terms_digest=digest,
        amount=terms.amount_minor,
        details={"version": context.cycle.version},
    )
    workflow.session.add(
        CollectiveGoalResidualCase(
            closeout_id=context.closeout.id,
            cycle_id=context.cycle.id,
            cycle_version=context.cycle.version,
            proposer_id=actor.user_id,
            proposer_membership_id=context.member.id,
            session_id=actor.session_id,
            amount_minor=terms.amount_minor,
            terms_digest=digest,
            shares=terms.shares,
            audit_id=audit_id,
        )
    )


def _vote(
    workflow: RequestWorkflow, actor: AuthenticatedActor, context: ResidualScope, body: ResidualVote
) -> None:
    case_row = context.proposal
    if case_row is None or case_row.terms_digest != body.terms_digest:
        raise JourneyError("finance_collective_residual_terms_changed", 409)
    if not context.member or body.office not in _eligible_offices(context):
        raise JourneyError("finance_collective_residual_vote_denied", 403)
    previous = context.latest_votes.get(body.office)
    appointment_id = context.seats[body.office].id
    audit_id = _audit(
        workflow,
        actor,
        context,
        action="finance.collective_residual.office_approved",
        terms_digest=case_row.terms_digest,
        amount=case_row.amount_minor,
        details={"purpose": body.office.value, "appointment_id": str(appointment_id)},
    )
    workflow.session.add(
        CollectiveGoalResidualVote(
            id=uuid4(),
            closeout_id=case_row.closeout_id,
            office=body.office.value,
            sequence=previous.sequence + 1 if previous else 1,
            voter_id=actor.user_id,
            voter_membership_id=context.member.id,
            voter_person_key=context.conflicts.person_links.person_key(actor.user_id),
            session_id=actor.session_id,
            appointment_id=appointment_id,
            audit_id=audit_id,
        )
    )


def _settle(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    context: ResidualScope,
    body: ResidualApproval,
) -> None:
    case_row = context.proposal
    if case_row is None or case_row.terms_digest != body.terms_digest:
        raise JourneyError("finance_collective_residual_terms_changed", 409)
    assignment_id = context.assignment_id
    if assignment_id is None or not _independent_admin(context, actor.user_id):
        raise JourneyError("finance_collective_residual_independence_required", 403)
    if context.settlement is not None:
        if (
            context.settlement.reviewer_id != actor.user_id
            or context.settlement.assignment_id != assignment_id
        ):
            raise JourneyError(UNAVAILABLE, 404)
        return
    if set(context.valid_votes) != set(ExecutiveOffice):
        raise JourneyError("finance_collective_residual_quorum_required", 409)
    terms = _compute(workflow, context)
    if (
        terms.amount_minor != case_row.amount_minor
        or terms.shares != case_row.shares
        or terms.digest(case_row.closeout_id, context.cycle) != case_row.terms_digest
    ):
        raise JourneyError("finance_collective_residual_terms_changed", 409)
    audit_id = _audit(
        workflow,
        actor,
        context,
        action=COLLECTIVE_RESIDUAL_JOURNAL,
        terms_digest=body.terms_digest,
        amount=terms.amount_minor,
        details={"assignment_id": str(assignment_id)},
    )
    now = _clock(workflow.session)
    journals: list[str] = []
    for share in terms.shares:
        amount = int(share["refund_minor"])
        if amount == 0:
            continue
        batch_id = post_journal(
            workflow.session,
            source_type=COLLECTIVE_RESIDUAL_JOURNAL,
            source_id=residual_journal_source(case_row.closeout_id, UUID(share["wallet_id"])),
            audit_record_id=audit_id,
            posted_at=now,
            lines=(
                JournalLine(terms.ledger_id, "debit", amount),
                JournalLine(UUID(share["ledger_id"]), "credit", amount),
            ),
        )
        journals.append(str(batch_id))
        NotificationInboxService(workflow.session).enqueue(
            NotificationEvent(
                event_id=audit_id,
                recipient_id=UUID(share["payer_id"]),
                audience=Audience.CLIENT,
                notice_kind=COLLECTIVE_RESIDUAL_JOURNAL,
                resource_type=_RESOURCE,
                resource_id=case_row.closeout_id,
                organization_id=context.scope.organization_id,
            ),
            audit_record_id=audit_id,
        )
    workflow.session.add(
        CollectiveGoalResidualSettlement(
            closeout_id=case_row.closeout_id,
            reviewer_id=actor.user_id,
            assignment_id=assignment_id,
            session_id=actor.session_id,
            journal_batch_ids=journals,
            audit_id=audit_id,
            posted_at=now,
        )
    )
    context.cycle.state = "cancelled"
    context.cycle.version += 1
    workflow.session.flush()
    workflow.session.execute(
        text(
            "SET CONSTRAINTS collective_residual_receipt_proof, collective_residual_batch_proof, "
            "collective_residual_entry_proof IMMEDIATE"
        )
    )
    if reconcile_contribution_cycle(workflow.session, cycle_id=context.cycle.id) != 0:
        raise JourneyError("finance_collective_residual_custody_unavailable", 409)


def _run[T: Contract](
    request: Request,
    audience: Audience,
    goal_id: UUID,
    closeout_id: UUID,
    *,
    action: Callable[[RequestWorkflow, AuthenticatedActor, ResidualScope, T], None] | None = None,
    body: T | None = None,
    key: str | None = None,
    operation: str = "read",
) -> ResidualView | JSONResponse:
    def run(session: Session) -> ResidualView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(audience, business=True)
        workflow.budget("collective_residual_" + operation, str(actor.user_id), limit=25)
        _sandbox(workflow)

        def invoke() -> ResidualView:
            context = _case_scope(workflow, actor, goal_id, closeout_id)
            if action is not None and body is not None and key is not None:
                change = partial(action, workflow, actor, context, body)

                def persist(current: Session) -> StoredResult:
                    change()
                    current.flush()
                    return StoredResult(200, {"closeout_id": str(closeout_id)})

                try:
                    execute_once(
                        session,
                        principal_id=actor.user_id,
                        operation="finance.collective_residual." + operation,
                        key=key,
                        payload={
                            "goal_id": str(goal_id),
                            "closeout_id": str(closeout_id),
                            "authority": str(
                                context.member.id if context.member else context.assignment_id
                            ),
                            **body.model_dump(mode="json"),
                        },
                        command=persist,
                    )
                except IdempotencyConflict as error:
                    raise JourneyError("idempotency_payload_conflict", 409) from error
                context = _case_scope(workflow, actor, goal_id, closeout_id)
            if workflow.actor(audience, business=True) != actor or not workflow.mfa.require_recent(
                actor
            ):
                raise JourneyError("finance_collective_residual_authority_changed", 403)
            return _view(workflow, actor, context)

        def guarded() -> ResidualView:
            try:
                return invoke()
            except DBAPIError as error:
                if getattr(error.orig, "sqlstate", None) in {"55P03", "40P01", "23514"}:
                    raise JourneyError(
                        "finance_collective_residual_custody_unavailable", 409
                    ) from error
                raise

        return command(request, session, guarded)

    return execute(request, run)


@router.get(
    "/client/grow/collective-goal-residual-refunds",
    response_model=ResidualDiscoveryPage,
)
def list_client_collective_residuals(
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> ResidualDiscoveryPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> ResidualDiscoveryPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("collective_residual_discovery", str(actor.user_id), limit=25)
        _sandbox(workflow)

        def read() -> ResidualDiscoveryPage:
            now = _clock(session)
            membership = _selected_member_scope(workflow, actor, now)
            if membership.scope.kind not in {OrganizationKind.GROUP, OrganizationKind.CBO}:
                raise JourneyError(UNAVAILABLE, 404)
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            organization_ids = [membership.cbo_id]
            if membership.group_id is not None:
                organization_ids.append(membership.group_id)
            scope_organization_ids = tuple(organization_ids)

            if after is not None:
                cursor = session.execute(
                    _residual_candidates(scope_organization_ids, cursor=after)
                ).one_or_none()
                if (
                    cursor is None
                    or _discoverable_view(workflow, actor, cursor[0], cursor[1]) is None
                ):
                    raise JourneyError("finance_collective_residual_cursor_invalid", 422)

            visible: list[ResidualDiscoveryItem] = []
            scan_after = after
            has_more = False
            while True:
                batch = session.execute(
                    _residual_candidates(scope_organization_ids, after=scan_after).limit(
                        _DISCOVERY_BATCH_SIZE
                    )
                ).all()
                if not batch:
                    break
                for goal_id, closeout_id in batch:
                    scan_after = closeout_id
                    view = _discoverable_view(workflow, actor, goal_id, closeout_id)
                    if view is None:
                        continue
                    if len(visible) == limit:
                        has_more = True
                        break
                    visible.append(
                        ResidualDiscoveryItem(
                            goal_id=view.goal_id,
                            closeout_id=view.closeout_id,
                            amount_minor=view.amount_minor,
                            state=view.state,
                            terms_digest=view.terms_digest,
                            can_propose=view.can_propose,
                            available_offices=view.available_offices,
                        )
                    )
                if has_more:
                    break

            current = _selected_member_scope(workflow, actor, _clock(session))
            if (
                workflow.actor(Audience.CLIENT, business=True) != actor
                or current != membership
                or not workflow.mfa.require_recent(actor)
            ):
                raise JourneyError("finance_collective_residual_authority_changed", 403)
            return ResidualDiscoveryPage(
                items=visible,
                next_after=visible[-1].closeout_id if has_more and visible else None,
            )

        return command(request, session, read)

    result = execute(request, run)
    if isinstance(result, JSONResponse):
        result.headers["Cache-Control"] = "no-store"
        result.headers["Pragma"] = "no-cache"
    return result


@router.get(
    "/admin/grow/collective-goal-residual-refunds",
    response_model=AdminResidualDiscoveryPage,
)
def list_admin_collective_residuals(
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> AdminResidualDiscoveryPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> AdminResidualDiscoveryPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("collective_residual_admin_discovery", str(actor.user_id), limit=25)
        _sandbox(workflow)

        def read() -> AdminResidualDiscoveryPage:
            assignment_id = workflow.session_view(actor).assignment_id
            if assignment_id is None:
                raise JourneyError("contribution_access_denied", 403)
            assignment = workflow.organizations.assignment(
                assignment_id, actor.user_id, now=_clock(session)
            )
            if assignment is None:
                raise JourneyError("contribution_access_denied", 403)
            scope = _admin_scope(workflow, actor, assignment.scope.organization_id)
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            scope_organization_ids = (scope.organization_id,)

            if after is not None:
                cursor = session.execute(
                    _residual_candidates(scope_organization_ids, cursor=after)
                ).one_or_none()
                if (
                    cursor is None
                    or _admin_discovery_item(workflow, actor, cursor[0], cursor[1]) is None
                ):
                    raise JourneyError("finance_collective_residual_cursor_invalid", 422)

            visible: list[AdminResidualDiscoveryItem] = []
            scan_after = after
            has_more = False
            while True:
                batch = session.execute(
                    _residual_candidates(scope_organization_ids, after=scan_after).limit(
                        _DISCOVERY_BATCH_SIZE
                    )
                ).all()
                if not batch:
                    break
                for goal_id, closeout_id in batch:
                    scan_after = closeout_id
                    item = _admin_discovery_item(workflow, actor, goal_id, closeout_id)
                    if item is None:
                        continue
                    if len(visible) == limit:
                        has_more = True
                        break
                    visible.append(item)
                if has_more:
                    break

            current_assignment_id = workflow.session_view(actor).assignment_id
            current_scope = _admin_scope(workflow, actor, scope.organization_id)
            if (
                workflow.actor(Audience.ADMIN, business=True) != actor
                or current_assignment_id != assignment_id
                or current_scope != scope
                or not workflow.mfa.require_recent(actor)
            ):
                raise JourneyError("finance_collective_residual_authority_changed", 403)
            return AdminResidualDiscoveryPage(
                items=visible,
                next_after=visible[-1].closeout_id if has_more and visible else None,
            )

        return command(request, session, read)

    result = execute(request, run)
    if isinstance(result, JSONResponse):
        result.headers["Cache-Control"] = "no-store"
        result.headers["Pragma"] = "no-cache"
    return result


@router.get(_CLIENT, response_model=ResidualView)
def read_client_collective_residual(
    goal_id: UUID, closeout_id: UUID, request: Request
) -> ResidualView | JSONResponse:
    return _run(request, Audience.CLIENT, goal_id, closeout_id)


@router.get(_ADMIN, response_model=ResidualView)
def read_admin_collective_residual(
    goal_id: UUID, closeout_id: UUID, request: Request
) -> ResidualView | JSONResponse:
    return _run(request, Audience.ADMIN, goal_id, closeout_id)


@router.post(_CLIENT, response_model=ResidualView)
def propose_collective_residual(
    goal_id: UUID, closeout_id: UUID, body: ResidualProposal, key: IdempotencyKey, request: Request
) -> ResidualView | JSONResponse:
    return _run(
        request,
        Audience.CLIENT,
        goal_id,
        closeout_id,
        action=_propose,
        body=body,
        key=key,
        operation="propose",
    )


@router.post(_CLIENT + "/votes", response_model=ResidualView)
def approve_collective_residual_vote(
    goal_id: UUID,
    closeout_id: UUID,
    body: ResidualVote,
    key: IdempotencyKey,
    request: Request,
) -> ResidualView | JSONResponse:
    return _run(
        request,
        Audience.CLIENT,
        goal_id,
        closeout_id,
        action=_vote,
        body=body,
        key=key,
        operation="vote",
    )


@router.post(_ADMIN + "/settlement", response_model=ResidualView)
def settle_collective_residual(
    goal_id: UUID, closeout_id: UUID, body: ResidualApproval, key: IdempotencyKey, request: Request
) -> ResidualView | JSONResponse:
    return _run(
        request,
        Audience.ADMIN,
        goal_id,
        closeout_id,
        action=_settle,
        body=body,
        key=key,
        operation="settle",
    )
