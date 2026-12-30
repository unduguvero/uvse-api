"""Fence exact collective-plan quorum, role capacity and budget reservation."""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_collective_goal_plan_service import (
    ballots_current,
    current_plan,
    current_seats,
    executive_rows,
    plan_votes,
    still_matches_goal,
)
from uvse_api.api.journeys.finance_collective_goal_plans import (
    _clock,
    _goal,
    _has_proposer,
    _potential_member,
    _self_seat,
    _unlocked_member_hint,
)
from uvse_api.api.journeys.finance_contribution_programs import _admin_scope
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.transport import JourneyError
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.collective_goal_models import (
    CollectiveGoalPlan,
    CollectiveGoalPlanVote,
)
from uvse_api.domains.finance.contribution_programs.collective_installment_models import (
    CollectiveGoalInstallment,
    CollectiveGoalInstallmentDecision,
)
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import (
    ExecutiveAppointmentSnapshot,
    ExecutiveOffice,
    OrganizationKind,
    ScopedRole,
)
from uvse_api.domains.organizations.models import Membership
from uvse_api.infrastructure.outbox.service import enqueue

RESOURCE = "finance_collective_installment"


@dataclass(frozen=True, slots=True)
class InstallmentAuthority:
    plan: CollectiveGoalPlan
    votes: list[CollectiveGoalPlanVote]
    seats: dict[ExecutiveOffice, ExecutiveAppointmentSnapshot]
    seat: ExecutiveAppointmentSnapshot | None
    assignment_id: UUID | None
    now: datetime


def _assignment_hint(workflow: RequestWorkflow, actor: AuthenticatedActor) -> UUID:
    assignment_id = workflow.session.scalar(
        select(IdentitySession.assignment_id).where(
            IdentitySession.id == actor.session_id,
            IdentitySession.user_id == actor.user_id,
            IdentitySession.audience == Audience.ADMIN,
        )
    )
    if assignment_id is None:
        raise JourneyError("finance_collective_installment_scope_denied", 403)
    return assignment_id


def _require_independent(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    context: InstallmentAuthority,
    request: CollectiveGoalInstallment,
) -> None:
    interested = {
        request.requester_id,
        context.plan.proposer_id,
        *(vote.voter_id for vote in context.votes),
    }
    if context.plan.beneficiary_identity_id is not None:
        interested.add(context.plan.beneficiary_identity_id)
    if GroupDecisionConflicts(workflow.person_links, interested).interested(actor.user_id):
        raise JourneyError("finance_collective_installment_independence_required", 403)


def lock_installment_authority(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    goal_id: UUID,
    plan_id: UUID,
    *,
    installment: CollectiveGoalInstallment | None = None,
) -> InstallmentAuthority:
    session = workflow.session
    goal, scope = _goal(workflow, goal_id)
    goal_scope_id = scope.organization_id
    hint = _unlocked_member_hint(workflow, actor) if actor.audience == Audience.CLIENT else None
    assignment_id = _assignment_hint(workflow, actor) if actor.audience == Audience.ADMIN else None
    if hint is not None and not _potential_member(hint, scope):
        raise JourneyError("finance_collective_installment_unavailable", 404)
    if assignment_id is not None:
        assignment = workflow.organizations.assignment(
            assignment_id, actor.user_id, now=_clock(session)
        )
        required_role = (
            ScopedRole.CBO_ADMIN if scope.kind is OrganizationKind.CBO else ScopedRole.GROUP_LEADER
        )
        if assignment is None or assignment.scope != scope or assignment.role is not required_role:
            raise JourneyError("finance_collective_installment_unavailable", 404)
    plan = current_plan(session, goal.id)
    if plan is None or plan.id != plan_id:
        raise JourneyError("finance_collective_installment_plan_stale", 409)
    votes = plan_votes(session, plan.id)
    if len(votes) != len(ExecutiveOffice) or any(vote.decision != "approve" for vote in votes):
        raise JourneyError("finance_collective_installment_business_approval_required", 409)
    rows = executive_rows(session, scope, lock=False)
    earlier_appointments = {row.id for row in rows}
    identity_ids = {
        actor.user_id,
        plan.proposer_id,
        *(row.member_user_id for row in rows),
        *(vote.voter_id for vote in votes),
    }
    membership_ids = {
        plan.proposer_membership_id,
        *(row.membership_id for row in rows),
        *(vote.voter_membership_id for vote in votes),
    }
    if hint is not None:
        membership_ids.add(hint.id)
    if plan.beneficiary_identity_id is not None and plan.beneficiary_membership_id is not None:
        identity_ids.add(plan.beneficiary_identity_id)
        membership_ids.add(plan.beneficiary_membership_id)
    if installment is not None:
        identity_ids.add(installment.requester_id)
        membership_ids.add(installment.requester_membership_id)
    # Match the business-plan writer. Keep identity hints nonlocking until all
    # affected parties, including current voters and the reviewer, can be locked in order.
    workflow.person_links.lock_identities(identity_ids)
    members = session.scalars(
        select(Membership)
        .where(Membership.id.in_(membership_ids))
        .order_by(Membership.id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).all()
    goal, scope = _goal(workflow, goal_id, lock=True)
    if goal_scope_id != scope.organization_id:
        raise JourneyError("finance_collective_installment_scope_denied", 403)
    if scope.kind is OrganizationKind.CBO:
        child_groups = {
            member.group_id
            for member in members
            if member.cbo_id == scope.organization_id and member.group_id is not None
        }
        for child_id in sorted(child_groups):
            workflow.organizations.scope(child_id, lock=True)
    rows = executive_rows(session, scope, lock=True)
    if earlier_appointments != {row.id for row in rows}:
        raise JourneyError("finance_collective_installment_plan_stale", 409)
    current = current_plan(session, goal.id)
    if current is None or current.id != plan.id:
        raise JourneyError("finance_collective_installment_plan_stale", 409)
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    selected = None
    if hint is not None:
        selected = _selected_member_scope(workflow, actor, _clock(session), lock=True)
        if selected != hint:
            raise JourneyError("finance_collective_installment_scope_denied", 403)
    else:
        _admin_scope(workflow, actor, scope.organization_id)
        if workflow.session_view(actor).assignment_id != assignment_id:
            raise JourneyError("finance_collective_installment_scope_denied", 403)

    now = _clock(session)
    seats = current_seats(session, rows, scope, now=now)
    if (
        set(seats) != set(ExecutiveOffice)
        or not _has_proposer(current, seats)
        or not still_matches_goal(session, current, goal, scope, now=now)
        or not ballots_current(session, current, votes, seats, scope, now=now)
    ):
        raise JourneyError("finance_collective_installment_plan_stale", 409)
    seat = _self_seat(selected, seats) if selected is not None else None
    if selected is not None and seat is None:
        raise JourneyError("finance_collective_installment_executive_required", 403)
    authority = InstallmentAuthority(current, votes, seats, seat, assignment_id, now)
    if installment is not None and not any(
        row.id == installment.requester_appointment_id
        and row.user_id == installment.requester_id
        and row.membership_id == installment.requester_membership_id
        for row in seats.values()
    ):
        raise JourneyError("finance_collective_installment_requester_stale", 409)
    if installment is not None and actor.audience == Audience.ADMIN:
        _require_independent(workflow, actor, authority, installment)
    return authority


def budget_reserved(session: Session, plan: CollectiveGoalPlan) -> int:
    request = CollectiveGoalInstallment
    decision = CollectiveGoalInstallmentDecision
    return int(
        session.scalar(
            select(func.coalesce(func.sum(request.amount_minor), 0))
            .outerjoin(decision, decision.installment_id == request.id)
            .where(
                request.goal_id == plan.goal_id,
                or_(
                    decision.decision == "approve",
                    and_(request.plan_id == plan.id, decision.installment_id.is_(None)),
                ),
            )
        )
        or 0
    )


def duplicate_evidence(session: Session, row: CollectiveGoalInstallment) -> bool:
    request = CollectiveGoalInstallment
    decision = CollectiveGoalInstallmentDecision
    return (
        session.scalar(
            select(request.id)
            .outerjoin(decision, decision.installment_id == request.id)
            .where(
                request.goal_id == row.goal_id,
                or_(request.plan_id == row.plan_id, decision.decision == "approve"),
                or_(
                    request.installment_reference_id == row.installment_reference_id,
                    request.evidence_reference_id == row.evidence_reference_id,
                    request.evidence_sha256 == row.evidence_sha256,
                ),
            )
            .limit(1)
        )
        is not None
    )


def installment_digest(row: CollectiveGoalInstallment, plan: CollectiveGoalPlan) -> str:
    material = (
        "uvse-collective-goal-installment-v1",
        str(row.id),
        str(row.goal_id),
        str(row.plan_id),
        plan.terms_digest,
        str(row.requester_id),
        str(row.requester_membership_id),
        str(row.requester_appointment_id),
        row.amount_minor,
        row.purpose,
        str(row.installment_reference_id),
        str(row.evidence_reference_id),
        row.evidence_sha256,
    )
    return hashlib.sha256(
        json.dumps(material, ensure_ascii=False, separators=(",", ":")).encode()
    ).hexdigest()


def audit_installment(
    workflow: RequestWorkflow,
    row: CollectiveGoalInstallment,
    plan: CollectiveGoalPlan,
    *,
    actor_id: UUID,
    decision: Literal["requested", "approve", "decline"],
) -> UUID:
    session = workflow.session
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action=(
            "finance.collective_installment.requested"
            if decision == "requested"
            else "finance.collective_installment.reviewed"
        ),
        resource_type=RESOURCE,
        resource_id=row.id,
        scope_id=plan.organization_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "version": plan.revision,
            "amount_minor": row.amount_minor,
            "terms_sha256": f"sha256:{row.terms_digest}",
            "state": decision,
        },
    )
    enqueue(
        session, audit=audit, event_type=audit.action, resource_type=RESOURCE, resource_id=row.id
    )
    return audit.id
