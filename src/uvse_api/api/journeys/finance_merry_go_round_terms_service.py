"""Authorize and resolve exact next-rotation contribution terms under the program lock."""

import hashlib
import json
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from datetime import datetime
from itertools import combinations
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import func, or_, select, true
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_merry_go_round_enrollment_service import (
    member_enrollment_eligibility,
)
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.merry_go_round.discipline import rotation_discipline_exclusions
from uvse_api.domains.finance.merry_go_round.models import (
    MerryGoRoundRecipient,
    MerryGoRoundVoluntaryExit,
)
from uvse_api.domains.finance.merry_go_round.rotation_terms_models import (
    MerryGoRoundTermsNotice,
    MerryGoRoundTermsOutcome,
    MerryGoRoundTermsProposal,
    MerryGoRoundTermsVote,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.service import SqlPersonLinkAuthority
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.contracts import (
    ExecutiveAppointmentSnapshot,
    ExecutiveOffice,
    OrganizationKind,
)
from uvse_api.domains.organizations.models import ExecutiveAppointment, Membership
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.outbox.service import enqueue

TERMS_RESOURCE = "finance_mgr_rotation_terms"
TERMS_NOTICE = "finance.contribution.mgr.rotation_terms_acceptance"
TERMS_ACTION = "finance.contribution.mgr.rotation_terms"

type TermsStaleReason = Literal[
    "approvals_incomplete", "authority_changed", "not_all_members_accepted", "roster_unavailable"
]


class TermsAuthorityBusy(Exception):
    """A concurrent authority change must finish before this decision is retried."""


def database_clock(session: Session) -> datetime:
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return now


def terms_digest(
    proposal_id: UUID,
    program_id: UUID,
    group_id: UUID,
    rotation: int,
    amount_minor: int,
    recurrence: str,
) -> str:
    return hashlib.sha256(
        json.dumps(
            (
                "uvse-mgr-rotation-terms-v1",
                str(proposal_id),
                str(program_id),
                str(group_id),
                rotation,
                "KES",
                amount_minor,
                recurrence,
            ),
            separators=(",", ":"),
        ).encode()
    ).hexdigest()


def write_terms_audit(
    session: Session,
    proposal: MerryGoRoundTermsProposal,
    action: Literal["proposed", "approved", "offered", "accepted", "applied", "stale"],
    *,
    request_id: UUID,
    actor_id: UUID | None = None,
    stale_reason: TermsStaleReason | None = None,
) -> UUID:
    audit = append_audit(
        session,
        actor_type="user" if actor_id is not None else "system",
        actor_id=actor_id,
        action=f"{TERMS_ACTION}.{action}",
        resource_type=TERMS_RESOURCE,
        resource_id=proposal.id,
        scope_id=proposal.group_id,
        request_id=request_id,
        outcome="success",
        details={
            "rotation_number": proposal.rotation_number,
            "amount_minor": proposal.amount_minor,
            "terms_sha256": f"sha256:{proposal.terms_digest}",
            **({"reason_code": stale_reason} if stale_reason is not None else {}),
        },
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type=TERMS_RESOURCE,
        resource_id=proposal.id,
    )
    return audit.id


def proposal_for_rotation(
    session: Session, program_id: UUID, rotation: int
) -> MerryGoRoundTermsProposal | None:
    return session.scalar(
        select(MerryGoRoundTermsProposal).where(
            MerryGoRoundTermsProposal.program_id == program_id,
            MerryGoRoundTermsProposal.rotation_number == rotation,
        )
    )


def votes_for(session: Session, proposal_id: UUID) -> list[MerryGoRoundTermsVote]:
    return list(
        session.scalars(
            select(MerryGoRoundTermsVote)
            .where(MerryGoRoundTermsVote.proposal_id == proposal_id)
            .order_by(MerryGoRoundTermsVote.office)
        )
    )


def continuing_roster(
    session: Session, program_id: UUID, *, group_id: UUID, previous_rotation: int
) -> list[MerryGoRoundRecipient]:
    excluded = rotation_discipline_exclusions(
        session, group_id=group_id, program_id=program_id, rotation_number=previous_rotation + 1
    )
    return list(
        session.scalars(
            select(MerryGoRoundRecipient)
            .where(
                MerryGoRoundRecipient.program_id == program_id,
                MerryGoRoundRecipient.rotation_number == previous_rotation,
                MerryGoRoundRecipient.identity_id.not_in(excluded) if excluded else true(),
                ~select(MerryGoRoundVoluntaryExit.id)
                .where(MerryGoRoundVoluntaryExit.recipient_id == MerryGoRoundRecipient.id)
                .exists(),
            )
            .order_by(MerryGoRoundRecipient.membership_id)
        )
    )


def exact_active_members(
    session: Session, group_id: UUID, members: Collection[tuple[UUID, UUID]], now: datetime
) -> set[tuple[UUID, UUID]]:
    if not members:
        return set()
    return {
        (row.id, row.user_id)
        for row in session.execute(
            select(Membership.id, Membership.user_id)
            .join(Identity, Identity.id == Membership.user_id)
            .where(
                Membership.id.in_(membership_id for membership_id, _ in members),
                Membership.group_id == group_id,
                Membership.state == "active",
                Membership.starts_at <= now,
                or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                Identity.status == "active",
            )
        )
        if (row.id, row.user_id) in members
    }


def _executives(session: Session, group_id: UUID, *, lock: bool) -> list[ExecutiveAppointment]:
    statement = (
        select(ExecutiveAppointment)
        .where(
            ExecutiveAppointment.organization_id == group_id,
            ExecutiveAppointment.organization_kind == "group",
            ExecutiveAppointment.state == "active",
        )
        .order_by(ExecutiveAppointment.id)
        .execution_options(populate_existing=True)
    )
    if lock:
        statement = statement.with_for_update(read=True, nowait=True)
    return list(session.scalars(statement))


@dataclass(frozen=True, slots=True)
class TermsAuthority:
    seats: dict[ExecutiveOffice, ExecutiveAppointmentSnapshot]
    people: SqlPersonLinkAuthority
    now: datetime


def lock_terms_authority(
    session: Session,
    *,
    group_id: UUID,
    members: Collection[tuple[UUID, UUID]],
    votes: Sequence[MerryGoRoundTermsVote] = (),
) -> TermsAuthority:
    """Lock evidence in stable order without waiting while owning the program."""
    try:
        with session.begin_nested():
            earlier = _executives(session, group_id, lock=False)
            subjects = {
                *members,
                *((row.membership_id, row.member_user_id) for row in earlier),
                *((vote.membership_id, vote.voter_id) for vote in votes),
            }
            session.scalars(
                select(Membership.id)
                .where(Membership.id.in_(member_id for member_id, _ in subjects))
                .order_by(Membership.id)
                .with_for_update(read=True, nowait=True)
            ).all()
            session.scalars(
                select(Identity.id)
                .where(Identity.id.in_(identity_id for _, identity_id in subjects))
                .order_by(Identity.id)
                .with_for_update(nowait=True)
            ).all()
            offices = _executives(session, group_id, lock=True)
            if {row.id for row in earlier} != {row.id for row in offices}:
                raise TermsAuthorityBusy
            scope = SqlOrganizationAuthority(session).scope(group_id)
            now = database_clock(session)
            live = exact_active_members(session, group_id, subjects, now)
            seats = {
                ExecutiveOffice(row.office): ExecutiveAppointmentSnapshot(
                    row.id,
                    row.membership_id,
                    row.member_user_id,
                    group_id,
                    ExecutiveOffice(row.office),
                )
                for row in offices
                if scope is not None
                and scope.kind is OrganizationKind.GROUP
                and row.appointed_at <= now
                and (row.membership_id, row.member_user_id) in live
            }
            return TermsAuthority(seats, SqlPersonLinkAuthority(session), now)
    except DBAPIError as exc:
        if getattr(exc.orig, "sqlstate", None) != "55P03":
            raise
        raise TermsAuthorityBusy from None


def may_cast_terms_vote(
    authority: TermsAuthority,
    conflicts: GroupDecisionConflicts,
    *,
    voter_id: UUID,
    membership_id: UUID,
    seat: ExecutiveAppointmentSnapshot,
) -> bool:
    if not conflicts.may_vote(voter_id=voter_id, membership_id=membership_id, seat=seat):
        return False
    if seat.user_id == voter_id and seat.membership_id == membership_id:
        return True
    return not any(
        not conflicts.interested(incumbent.user_id)
        and conflicts.same_person(voter_id, incumbent.user_id)
        for incumbent in authority.seats.values()
    )


def approvals_are_current(
    session: Session,
    proposal: MerryGoRoundTermsProposal,
    votes: Sequence[MerryGoRoundTermsVote],
    authority: TermsAuthority,
) -> bool:
    if set(authority.seats) != set(ExecutiveOffice):
        return False
    now = database_clock(session)
    incumbents = {(seat.membership_id, seat.user_id) for seat in authority.seats.values()}
    approval_members = {(vote.membership_id, vote.voter_id) for vote in votes}
    all_members = incumbents | approval_members
    if exact_active_members(session, proposal.group_id, all_members, now) != all_members:
        return False
    proposer_seat = next(
        (seat for seat in authority.seats.values() if seat.id == proposal.proposer_appointment_id),
        None,
    )
    if proposer_seat is None or proposer_seat.user_id != proposal.proposer_id:
        return False
    conflicts = GroupDecisionConflicts(authority.people, {proposal.proposer_id})
    return all(
        vote.appointment_id == (seat := authority.seats[ExecutiveOffice(vote.office)]).id
        and authority.people.person_key(vote.voter_id) == vote.voter_person_key
        and may_cast_terms_vote(
            authority,
            conflicts,
            voter_id=vote.voter_id,
            membership_id=vote.membership_id,
            seat=seat,
        )
        for vote in votes
    ) and all(
        not conflicts.same_person(first.voter_id, second.voter_id)
        for first, second in combinations(votes, 2)
    )


def notify_terms_members(
    session: Session,
    proposal: MerryGoRoundTermsProposal,
    *,
    roster: Sequence[MerryGoRoundRecipient],
    request_id: UUID,
    actor_id: UUID,
) -> None:
    audit_id = write_terms_audit(
        session, proposal, "offered", request_id=request_id, actor_id=actor_id
    )
    for member in roster:
        inbox_id = NotificationInboxService(session).enqueue(
            NotificationEvent(
                event_id=audit_id,
                recipient_id=member.identity_id,
                audience=Audience.CLIENT,
                notice_kind=TERMS_NOTICE,
                resource_type=TERMS_RESOURCE,
                resource_id=proposal.id,
                organization_id=proposal.group_id,
            ),
            audit_record_id=audit_id,
        )
        session.add(
            MerryGoRoundTermsNotice(
                proposal_id=proposal.id,
                membership_id=member.membership_id,
                identity_id=member.identity_id,
                inbox_id=inbox_id,
            )
        )


def terms_stale_reason(
    session: Session,
    proposal: MerryGoRoundTermsProposal,
    roster: Sequence[MerryGoRoundRecipient],
) -> TermsStaleReason | None:
    if len(roster) < 2:
        return "roster_unavailable"
    votes = votes_for(session, proposal.id)
    if len(votes) != len(ExecutiveOffice):
        return "approvals_incomplete"
    required = {(member.membership_id, member.identity_id) for member in roster}
    accepted = {
        (membership_id, identity_id)
        for membership_id, identity_id in session.execute(
            select(
                MerryGoRoundTermsNotice.membership_id, MerryGoRoundTermsNotice.identity_id
            ).where(
                MerryGoRoundTermsNotice.proposal_id == proposal.id,
                MerryGoRoundTermsNotice.accepted_at.is_not(None),
            )
        )
    }
    if not required <= accepted:
        return "not_all_members_accepted"
    authority = lock_terms_authority(
        session, group_id=proposal.group_id, members=required, votes=votes
    )
    for membership_id, identity_id in sorted(required):
        eligibility = member_enrollment_eligibility(
            session,
            membership_id=membership_id,
            identity_id=identity_id,
            group_id=proposal.group_id,
            now=authority.now,
        )
        if eligibility is None or eligibility.restricted:
            return "roster_unavailable"
    if not approvals_are_current(session, proposal, votes, authority):
        return "authority_changed"
    if (
        exact_active_members(session, proposal.group_id, required, database_clock(session))
        != required
    ):
        return "roster_unavailable"
    return None


def resolve_rotation_terms(
    session: Session,
    proposal: MerryGoRoundTermsProposal,
    *,
    cycle_id: UUID | None,
    stale_reason: TermsStaleReason | None,
) -> None:
    state: Literal["applied", "stale"] = "applied" if cycle_id is not None else "stale"
    audit_id = write_terms_audit(
        session,
        proposal,
        state,
        request_id=uuid4(),
        stale_reason=stale_reason,
    )
    session.add(
        MerryGoRoundTermsOutcome(
            proposal_id=proposal.id,
            cycle_id=cycle_id,
            state=state,
            stale_reason=stale_reason,
            resolved_at=database_clock(session),
            audit_record_id=audit_id,
        )
    )
