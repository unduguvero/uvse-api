"""Exact-scope business-plan evidence for Group and CBO goals."""

import hashlib
import json
from collections.abc import Collection, Mapping
from datetime import datetime
from itertools import combinations
from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.collective_goal_models import (
    CollectiveGoalPlan,
    CollectiveGoalPlanVote,
)
from uvse_api.domains.finance.contribution_programs.models import ContributionProgram
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.service import SqlPersonLinkAuthority
from uvse_api.domains.organizations.contracts import (
    ExecutiveAppointmentSnapshot,
    ExecutiveOffice,
    MembershipSnapshot,
    OrganizationKind,
    OrganizationScope,
)
from uvse_api.domains.organizations.models import ExecutiveAppointment, Membership
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.outbox.service import enqueue

PLAN_RESOURCE = "finance_collective_goal_plan"
Seats = Mapping[ExecutiveOffice, ExecutiveAppointmentSnapshot]


def current_plan(session: Session, goal_id: UUID) -> CollectiveGoalPlan | None:
    return session.scalar(
        select(CollectiveGoalPlan)
        .where(CollectiveGoalPlan.goal_id == goal_id)
        .order_by(CollectiveGoalPlan.revision.desc())
        .limit(1)
    )


def plan_votes(session: Session, plan_id: UUID) -> list[CollectiveGoalPlanVote]:
    return list(
        session.scalars(
            select(CollectiveGoalPlanVote)
            .where(CollectiveGoalPlanVote.plan_id == plan_id)
            .order_by(CollectiveGoalPlanVote.office)
        )
    )


def executive_rows(
    session: Session, scope: OrganizationScope, *, lock: bool
) -> list[ExecutiveAppointment]:
    statement = (
        select(ExecutiveAppointment)
        .where(
            ExecutiveAppointment.organization_id == scope.organization_id,
            ExecutiveAppointment.organization_kind == scope.kind,
            ExecutiveAppointment.state == "active",
        )
        .order_by(ExecutiveAppointment.id)
        .execution_options(populate_existing=True)
    )
    if lock:
        statement = statement.with_for_update(read=True)
    return list(session.scalars(statement))


def eligible_for_office(member: MembershipSnapshot, scope: OrganizationScope) -> bool:
    if scope.kind is OrganizationKind.CBO:
        return member.cbo_id == scope.organization_id
    return member.group_id == scope.organization_id


def direct_member(member: MembershipSnapshot, scope: OrganizationScope) -> bool:
    return member.scope.organization_id == scope.organization_id and member.scope.kind == scope.kind


def active_identity(session: Session, identity_id: UUID, now: datetime) -> bool:
    return (
        session.scalar(
            select(Identity.id).where(
                Identity.id == identity_id,
                Identity.status == "active",
                Identity.activated_at <= now,
            )
        )
        is not None
    )


def current_seats(
    session: Session,
    rows: Collection[ExecutiveAppointment],
    scope: OrganizationScope,
    *,
    now: datetime,
) -> dict[ExecutiveOffice, ExecutiveAppointmentSnapshot]:
    authority = SqlOrganizationAuthority(session)
    seats = {}
    for row in rows:
        member = authority.membership(row.membership_id, row.member_user_id, now=now)
        if (
            member is not None
            and eligible_for_office(member, scope)
            and active_identity(session, row.member_user_id, now)
            and row.appointed_at <= now
            and row.revoked_at is None
        ):
            office = ExecutiveOffice(row.office)
            seats[office] = ExecutiveAppointmentSnapshot(
                row.id, row.membership_id, row.member_user_id, scope.organization_id, office
            )
    return seats


def beneficiary_membership(
    session: Session,
    goal: ContributionProgram,
    scope: OrganizationScope,
    *,
    now: datetime,
) -> MembershipSnapshot | None:
    if goal.beneficiary_type != "member" or goal.beneficiary_identity_id is None:
        return None
    identity_id = goal.beneficiary_identity_id
    if not active_identity(session, identity_id, now):
        return None
    membership_ids = tuple(
        session.scalars(
            select(Membership.id)
            .where(
                Membership.user_id == identity_id,
                Membership.state == "active",
                Membership.starts_at <= now,
                (
                    Membership.group_id == scope.organization_id
                    if scope.kind is OrganizationKind.GROUP
                    else (Membership.cbo_id == scope.organization_id)
                    & Membership.group_id.is_(None)
                ),
            )
            .order_by(Membership.id)
        )
    )
    authority = SqlOrganizationAuthority(session)
    active = [
        member
        for membership_id in membership_ids
        if (member := authority.membership(membership_id, identity_id, now=now)) is not None
        and direct_member(member, scope)
    ]
    return active[0] if len(active) == 1 else None


def still_matches_goal(
    session: Session,
    plan: CollectiveGoalPlan,
    goal: ContributionProgram,
    scope: OrganizationScope,
    *,
    now: datetime,
) -> bool:
    if (
        plan.goal_version != goal.version
        or plan.goal_target_minor != goal.proposed_target_minor
        or scope.organization_id != plan.organization_id
        or scope.kind != plan.organization_kind
        or goal.state not in {"approved", "active", "paused"}
        or goal.beneficiary_organization_id != plan.beneficiary_organization_id
        or goal.beneficiary_identity_id != plan.beneficiary_identity_id
    ):
        return False
    if plan.beneficiary_identity_id is None:
        return goal.beneficiary_type == "organization" and (
            plan.beneficiary_organization_id == scope.organization_id
        )
    beneficiary = beneficiary_membership(session, goal, scope, now=now)
    return beneficiary is not None and beneficiary.id == plan.beneficiary_membership_id


def conflicts_for(session: Session, plan: CollectiveGoalPlan) -> GroupDecisionConflicts:
    parties = {plan.proposer_id}
    if plan.beneficiary_identity_id is not None:
        parties.add(plan.beneficiary_identity_id)
    return GroupDecisionConflicts(SqlPersonLinkAuthority(session), parties)


def voter_may_sign(
    member: MembershipSnapshot,
    office: ExecutiveOffice,
    seats: Seats,
    scope: OrganizationScope,
    conflicts: GroupDecisionConflicts,
) -> bool:
    seat = seats.get(office)
    if seat is None:
        return False
    incumbent = seat.user_id == member.user_id and seat.membership_id == member.id
    return (incumbent or direct_member(member, scope)) and conflicts.may_vote(
        voter_id=member.user_id,
        membership_id=member.id,
        seat=seat,
        seats=seats.values(),
    )


def ballots_current(
    session: Session,
    plan: CollectiveGoalPlan,
    votes: Collection[CollectiveGoalPlanVote],
    seats: Seats,
    scope: OrganizationScope,
    *,
    now: datetime,
) -> bool:
    authority = SqlOrganizationAuthority(session)
    conflicts = conflicts_for(session, plan)
    for vote in votes:
        office = ExecutiveOffice(vote.office)
        seat = seats.get(office)
        voter = authority.membership(vote.voter_membership_id, vote.voter_id, now=now)
        if (
            seat is None
            or seat.id != vote.office_appointment_id
            or voter is None
            or not active_identity(session, vote.voter_id, now)
            or conflicts.person_links.person_key(vote.voter_id) != vote.voter_person_key
            or not voter_may_sign(voter, office, seats, scope, conflicts)
        ):
            return False
    return not any(
        conflicts.same_person(first.voter_id, second.voter_id)
        for first, second in combinations(votes, 2)
    )


def terms_digest(plan: CollectiveGoalPlan) -> str:
    terms = (
        "uvse-collective-goal-plan-v1",
        str(plan.id),
        str(plan.goal_id),
        plan.goal_version,
        str(plan.organization_id),
        plan.organization_kind,
        plan.revision,
        str(plan.proposer_id),
        str(plan.proposer_membership_id),
        str(plan.proposer_appointment_id),
        str(plan.beneficiary_identity_id) if plan.beneficiary_identity_id else None,
        str(plan.beneficiary_membership_id) if plan.beneficiary_membership_id else None,
        str(plan.beneficiary_organization_id) if plan.beneficiary_organization_id else None,
        "KES",
        plan.goal_target_minor,
        plan.budget_minor,
        plan.purpose,
        plan.objective,
        plan.starts_on.isoformat(),
        plan.ends_on.isoformat(),
        plan.evidence_refs,
    )
    material = json.dumps(terms, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(material.encode()).hexdigest()


def audit_plan(
    session: Session,
    plan: CollectiveGoalPlan,
    *,
    actor_id: UUID,
    request_id: UUID,
    outcome: Literal["proposed", "approve", "decline"],
) -> UUID:
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action=(
            "finance.collective_goal.plan_proposed"
            if outcome == "proposed"
            else "finance.collective_goal.plan_voted"
        ),
        resource_type=PLAN_RESOURCE,
        resource_id=plan.id,
        scope_id=plan.organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "version": plan.revision,
            "amount_minor": plan.budget_minor,
            "terms_sha256": f"sha256:{plan.terms_digest}",
            "state": outcome,
        },
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type=PLAN_RESOURCE,
        resource_id=plan.id,
    )
    return audit.id
