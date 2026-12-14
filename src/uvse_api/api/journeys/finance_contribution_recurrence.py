"""Bounded, idempotent preparation of approved recurring contribution cycles."""

from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import ColumnElement, Engine, and_, func, or_, select, true
from sqlalchemy.orm import InstrumentedAttribute, Session, aliased

from uvse_api.api.journeys.finance_merry_go_round_enrollment_service import (
    apply_approved_enrollments,
    approved_enrollments,
    close_changed_term_enrollments,
    close_underfilled_enrollments,
    current_rotation_cursor,
    departed_member_ids,
    first_rotation_turn_is_eligible,
    lock_enrollment_members,
)
from uvse_api.api.journeys.finance_merry_go_round_terms_service import (
    TermsAuthorityBusy,
    TermsStaleReason,
    proposal_for_rotation,
    resolve_rotation_terms,
    terms_stale_reason,
)
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.contributions.group_penalty_policy import (
    try_lock_group_penalty_policy,
)
from uvse_api.domains.finance.merry_go_round.discipline import rotation_discipline_exclusions
from uvse_api.domains.finance.merry_go_round.models import (
    MerryGoRoundEnrollment,
    MerryGoRoundRecipient,
    MerryGoRoundRound,
    MerryGoRoundVoluntaryExit,
)
from uvse_api.domains.finance.merry_go_round.order import (
    MERRY_GO_ROUND_ORDERING_ALGORITHM,
    generate_merry_go_round_order,
    membership_order_digest,
)
from uvse_api.domains.finance.merry_go_round.rotation_terms import (
    advance_rotation_cadence as _advance,
)
from uvse_api.domains.finance.merry_go_round.rotation_terms import effective_rotation_terms
from uvse_api.domains.finance.merry_go_round.rotation_terms_models import (
    MerryGoRoundTermsOutcome,
    MerryGoRoundTermsProposal,
)
from uvse_api.domains.finance.merry_go_round.service import (
    is_unfunded_missed_turn,
    rotation_is_settled_for_exit,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.models import AdminAssignment, Membership
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.security.proofs import ProofProtector

_MGR_PRIOR_ROUND_STATES = {
    "active": ("collecting", "release_pending"),
    "release_pending": ("release_pending",),
    "completed": ("completed",),
    "cancelled": ("cancelled",),
    "expired": ("cancelled",),
}


def next_cycle_window(
    previous_start: datetime,
    previous_due: datetime,
    *,
    recurrence: str,
    now: datetime,
    governed_cadence: bool = False,
) -> tuple[datetime, datetime]:
    """Advance the anchored calendar cadence, skipping starts already elapsed."""
    if any(
        value.tzinfo is None or value.utcoffset() is None
        for value in (previous_start, previous_due, now)
    ):
        raise ValueError("contribution_recurrence_timezone_required")
    duration = previous_due - previous_start
    if duration <= timedelta(0):
        raise ValueError("contribution_cycle_duration_invalid")
    next_start = _advance(previous_start, recurrence)
    while next_start <= now:
        next_start = _advance(next_start, recurrence)
    due = _advance(next_start, recurrence) if governed_cadence else next_start + duration
    return next_start, due


def _notify(
    session: Session,
    protector: ProofProtector,
    *,
    identity_id: UUID,
    audience: Audience,
    notice_kind: str,
    cycle: ContributionCycle,
    program: ContributionProgram,
    audit_id: UUID,
) -> None:
    identity = session.get(Identity, identity_id, populate_existing=True)
    if identity is None or identity.status != "active":
        return
    event = NotificationEvent(
        event_id=audit_id,
        recipient_id=identity.id,
        audience=audience,
        notice_kind=notice_kind,
        resource_type="finance_contribution_cycle",
        resource_id=cycle.id,
        organization_id=program.scope_organization_id,
    )
    NotificationInboxService(session).enqueue(event, audit_record_id=audit_id)
    SqlEmailQueue(session, protector).enqueue_event_email(
        recipient=identity.email,
        event=event,
        audit_record_id=audit_id,
    )


def _active_membership(
    session: Session, *, identity_id: UUID, scope_id: UUID, now: datetime
) -> bool:
    return (
        session.scalar(
            select(Membership.id)
            .where(
                Membership.user_id == identity_id,
                Membership.state == "active",
                Membership.starts_at <= now,
                or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                or_(Membership.cbo_id == scope_id, Membership.group_id == scope_id),
            )
            .limit(1)
        )
        is not None
    )


def _eligible_participant(
    scope_id: UUID | InstrumentedAttribute[UUID], now: datetime
) -> ColumnElement[bool]:
    return and_(
        ContributionParticipation.target_type == "member",
        ContributionParticipation.state == "approved",
        ContributionParticipation.assigned_minor.is_not(None),
        Identity.status == "active",
        Membership.state == "active",
        Membership.starts_at <= now,
        or_(Membership.expires_at.is_(None), Membership.expires_at > now),
        or_(Membership.cbo_id == scope_id, Membership.group_id == scope_id),
    )


def _mgr_enrollment_admitted(enabled: bool) -> ColumnElement[bool]:
    if enabled:
        return true()
    # Suspend affected programmes before applying the batch limit. A disabled
    # feature must not change the schedule, close a queue or exhaust worker capacity.
    sealed = (
        select(MerryGoRoundRecipient.id)
        .where(
            MerryGoRoundRecipient.program_id == MerryGoRoundEnrollment.program_id,
            MerryGoRoundRecipient.rotation_number >= MerryGoRoundEnrollment.rotation_number,
        )
        .correlate(MerryGoRoundEnrollment)
        .exists()
    )
    has_open_enrollment = (
        select(MerryGoRoundEnrollment.id)
        .where(
            MerryGoRoundEnrollment.program_id == ContributionProgram.id,
            or_(
                MerryGoRoundEnrollment.state.in_(("approved", "applied")),
                and_(MerryGoRoundEnrollment.state == "requested", ~sealed),
            ),
        )
        .correlate(ContributionProgram)
        .exists()
    )
    signed_exit = (
        select(MerryGoRoundVoluntaryExit.id)
        .where(MerryGoRoundVoluntaryExit.program_id == ContributionProgram.id)
        .correlate(ContributionProgram)
        .exists()
    )
    changed_terms = (
        select(MerryGoRoundTermsProposal.id)
        .outerjoin(
            MerryGoRoundTermsOutcome,
            MerryGoRoundTermsOutcome.proposal_id == MerryGoRoundTermsProposal.id,
        )
        .where(
            MerryGoRoundTermsProposal.program_id == ContributionProgram.id,
            or_(
                MerryGoRoundTermsOutcome.proposal_id.is_(None),
                MerryGoRoundTermsOutcome.state == "applied",
            ),
        )
        .correlate(ContributionProgram)
        .exists()
    )
    return ~(has_open_enrollment | signed_exit | changed_terms)


def _close_underfilled_rotation(
    session: Session,
    *,
    program: ContributionProgram,
    candidates: list[MerryGoRoundEnrollment],
) -> None:
    if rotation_is_settled_for_exit(session, program_id=program.id):
        close_underfilled_enrollments(
            session, group_id=program.scope_organization_id, candidates=candidates
        )
        program.state = "completed"
    else:
        program.state = "paused"
    program.version += 1
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.contribution.merry_go_round_roster_below_minimum",
        resource_type="finance_contribution_program",
        resource_id=program.id,
        scope_id=program.scope_organization_id,
        request_id=uuid4(),
        outcome="success",
        details={"state": program.state, "version": program.version},
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="finance_contribution_program",
        resource_id=program.id,
    )


def _mgr_enrollment_suspended(
    session: Session, program: ContributionProgram, *, enabled: bool
) -> bool:
    if enabled or program.program_type != "merry_go_round":
        return False
    # Enrollment may have committed between the batch snapshot and the program lock.
    return not session.scalar(
        select(_mgr_enrollment_admitted(False)).where(ContributionProgram.id == program.id)
    )


def _preparation_candidates(
    session: Session, *, now: datetime, limit: int, mgr_enrollment_enabled: bool
) -> list[ContributionProgram]:
    latest = aliased(ContributionCycle)
    latest_cycle_id = (
        select(ContributionCycle.id)
        .where(ContributionCycle.program_id == ContributionProgram.id)
        .order_by(ContributionCycle.cycle_number.desc())
        .limit(1)
        .correlate(ContributionProgram)
        .scalar_subquery()
    )
    eligible_participant = (
        select(ContributionParticipation.id)
        .join(Identity, Identity.id == ContributionParticipation.identity_id)
        .join(Membership, Membership.user_id == Identity.id)
        .where(
            ContributionParticipation.program_id == ContributionProgram.id,
            _eligible_participant(ContributionProgram.scope_organization_id, now),
        )
        .correlate(ContributionProgram)
        .exists()
    )
    mgr_can_advance = (
        select(MerryGoRoundRound.id)
        .where(
            MerryGoRoundRound.program_id == ContributionProgram.id,
            MerryGoRoundRound.cycle_id == latest.id,
            or_(
                *(
                    and_(latest.state == cycle_state, MerryGoRoundRound.state.in_(round_states))
                    for cycle_state, round_states in _MGR_PRIOR_ROUND_STATES.items()
                )
            ),
        )
        .correlate(ContributionProgram, latest)
        .exists()
    )
    return list(
        session.scalars(
            select(ContributionProgram)
            .join(latest, latest.id == latest_cycle_id)
            .where(
                ContributionProgram.state == "active",
                ContributionProgram.recurrence.in_(("weekly", "monthly")),
                latest.starts_at.is_not(None),
                eligible_participant,
                _mgr_enrollment_admitted(mgr_enrollment_enabled),
                or_(
                    and_(
                        ContributionProgram.program_type == "merry_go_round",
                        mgr_can_advance,
                        or_(latest.state != "expired", latest.collected_minor == 0),
                    ),
                    and_(
                        ContributionProgram.program_type != "merry_go_round",
                        latest.state.in_(("completed", "cancelled")),
                    ),
                ),
            )
            .order_by(ContributionProgram.id)
            .limit(limit)
            .with_for_update(of=ContributionProgram, skip_locked=True)
            .execution_options(populate_existing=True)
        )
    )


def prepare_recurring_cycles(
    session: Session,
    *,
    protector: ProofProtector,
    now: datetime,
    limit: int = 50,
    mgr_enrollment_enabled: bool = False,
) -> int:
    """Create one next cycle per eligible program; caller owns the transaction."""
    require_transaction(session)
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("contribution_recurrence_limit_invalid")
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("contribution_recurrence_timezone_required")

    prepared = 0
    for program in _preparation_candidates(
        session, now=now, limit=limit, mgr_enrollment_enabled=mgr_enrollment_enabled
    ):
        if program.state != "active" or program.recurrence not in {"weekly", "monthly"}:
            continue
        if _mgr_enrollment_suspended(session, program, enabled=mgr_enrollment_enabled):
            continue
        previous = session.scalar(
            select(ContributionCycle)
            .where(ContributionCycle.program_id == program.id)
            .order_by(ContributionCycle.cycle_number.desc())
            .limit(1)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if previous is None or previous.starts_at is None:
            continue
        if program.program_type == "merry_go_round":
            previous_round = session.scalar(
                select(MerryGoRoundRound)
                .where(
                    MerryGoRoundRound.program_id == program.id,
                    MerryGoRoundRound.cycle_id == previous.id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if previous_round is None or previous_round.state not in _MGR_PRIOR_ROUND_STATES.get(
                previous.state, ()
            ):
                continue
            if previous.state == "expired" and not is_unfunded_missed_turn(
                session, cycle=previous, round_row=previous_round
            ):
                continue
        elif previous.state not in {"completed", "cancelled"}:
            continue
        next_number = previous.cycle_number + 1
        existing = session.scalar(
            select(ContributionCycle.id).where(
                ContributionCycle.program_id == program.id,
                ContributionCycle.cycle_number == next_number,
            )
        )
        if existing is not None:
            continue

        cursor = (
            current_rotation_cursor(session, program.id)
            if program.program_type == "merry_go_round"
            else None
        )
        candidates = (
            approved_enrollments(session, program_id=program.id, rotation_number=cursor.number + 1)
            if mgr_enrollment_enabled
            and cursor is not None
            and cursor.number > 0
            and cursor.next_recipient is None
            else []
        )
        effective = (
            effective_rotation_terms(session, program_id=program.id, rotation=cursor.number)
            if mgr_enrollment_enabled and cursor is not None
            else None
        )
        current_amount = effective[0].amount_minor if effective is not None else None
        amendment = None
        stale_terms: TermsStaleReason | None = None
        cycle_amount = current_amount
        cycle_cadence = effective[0].recurrence if effective is not None else program.recurrence
        eligibility_now = now
        if cursor is not None and candidates:
            lock_enrollment_members(
                session,
                membership_ids=[row.membership_id for row in cursor.roster]
                + [row.membership_id for row in candidates],
                identity_ids=[row.identity_id for row in cursor.roster]
                + [row.identity_id for row in candidates]
                + [row.reviewer_id for row in candidates if row.reviewer_id is not None],
            )
            clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
            eligibility_now = max(now, clock)
        rotation_number = (
            cursor.number + int(cursor.next_recipient is None) if cursor is not None else 0
        )
        ineligible = (
            departed_member_ids(
                session,
                program_id=program.id,
                before_rotation=rotation_number,
            )
            if cursor is not None and mgr_enrollment_enabled
            else set()
        )
        if cursor is not None and rotation_number > 0:
            if cursor.next_recipient is None and not try_lock_group_penalty_policy(
                session, program.scope_organization_id
            ):
                continue
            ineligible.update(
                rotation_discipline_exclusions(
                    session,
                    group_id=program.scope_organization_id,
                    program_id=program.id,
                    rotation_number=rotation_number,
                )
            )
        participation_rows = list(
            session.scalars(
                select(ContributionParticipation)
                .join(Identity, Identity.id == ContributionParticipation.identity_id)
                .join(Membership, Membership.user_id == Identity.id)
                .where(
                    ContributionParticipation.program_id == program.id,
                    _eligible_participant(program.scope_organization_id, eligibility_now),
                    ContributionParticipation.identity_id.not_in(ineligible)
                    if ineligible
                    else true(),
                )
                .order_by(ContributionParticipation.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            ).unique()
        )
        if not participation_rows and not ineligible:
            continue
        target_minor = (
            current_amount * len(participation_rows)
            if current_amount is not None
            else sum(row.assigned_minor or 0 for row in participation_rows)
        )
        if target_minor <= 0 and not ineligible:
            continue
        next_cycle_id = uuid4()
        next_recipient = cursor.next_recipient if cursor is not None else None
        if cursor is not None:
            roster = [row for row in cursor.roster if row.identity_id not in ineligible]
            participant_ids = {row.identity_id for row in participation_rows}
            roster_identities = {row.identity_id for row in roster}
            if (
                len(cursor.roster) < 2
                or len(roster_identities) != len(roster)
                or participant_ids != roster_identities
            ):
                program.state = "paused"
                program.version += 1
                audit = append_audit(
                    session,
                    actor_type="system",
                    action="finance.contribution.merry_go_round_paused",
                    resource_type="finance_contribution_program",
                    resource_id=program.id,
                    scope_id=program.scope_organization_id,
                    request_id=uuid4(),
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
                continue
            if next_recipient is None:
                original_reviewer = program.approved_by
                if cursor.number == 0 or original_reviewer is None:
                    raise RuntimeError("merry_go_round_rotation_sequence_unavailable")
                rotation_number = cursor.number + 1
                identity_by_membership = {row.membership_id: row.identity_id for row in roster}
                reviewer_by_membership = {row.membership_id: row.approved_by for row in roster}
                if mgr_enrollment_enabled:
                    amendment = proposal_for_rotation(session, program.id, rotation_number)
                if amendment is not None:
                    try:
                        stale_terms = terms_stale_reason(session, amendment, roster)
                    except TermsAuthorityBusy:
                        continue
                    if stale_terms is None:
                        cycle_amount = amendment.amount_minor
                        cycle_cadence = amendment.recurrence
                        target_minor = amendment.amount_minor * len(roster)
                        close_changed_term_enrollments(
                            session,
                            group_id=program.scope_organization_id,
                            candidates=candidates,
                        )
                        candidates = []
                additions: list[tuple[MerryGoRoundEnrollment, ContributionParticipation]] = []
                if candidates:
                    with session.begin_nested() as admission:
                        additions = apply_approved_enrollments(
                            session,
                            program=program,
                            roster=roster,
                            candidates=candidates,
                            rotation_number=rotation_number,
                            new_cycle_id=next_cycle_id,
                            prior_target_minor=target_minor,
                            now=eligibility_now,
                        )
                        if len(roster) + len(additions) < 2:
                            admission.rollback()
                            additions = []
                if len(roster) + len(additions) < 2:
                    if amendment is not None:
                        resolve_rotation_terms(
                            session, amendment, cycle_id=None, stale_reason="roster_unavailable"
                        )
                    _close_underfilled_rotation(session, program=program, candidates=candidates)
                    continue
                for enrollment, participation in additions:
                    if enrollment.reviewer_id is None:
                        raise RuntimeError("merry_go_round_enrollment_reviewer_unavailable")
                    identity_by_membership[enrollment.membership_id] = enrollment.identity_id
                    reviewer_by_membership[enrollment.membership_id] = enrollment.reviewer_id
                    participation_rows.append(participation)
                    target_minor += enrollment.assigned_minor
                input_membership_ids = sorted(identity_by_membership, key=str)
                ordered_membership_ids = generate_merry_go_round_order(input_membership_ids)
                if len(ordered_membership_ids) != len(input_membership_ids) or set(
                    ordered_membership_ids
                ) != set(input_membership_ids):
                    raise RuntimeError("merry_go_round_order_generation_failed")
                rotation_roster = [
                    MerryGoRoundRecipient(
                        program_id=program.id,
                        rotation_number=rotation_number,
                        position=position,
                        membership_id=membership_id,
                        identity_id=identity_by_membership[membership_id],
                        approved_by=reviewer_by_membership[membership_id],
                        approved_at=now,
                    )
                    for position, membership_id in enumerate(ordered_membership_ids, start=1)
                ]
                session.add_all(rotation_roster)
                session.flush()
                audit = append_audit(
                    session,
                    actor_type="system",
                    action="finance.contribution.merry_go_round_sequence_generated",
                    resource_type="finance_contribution_program",
                    resource_id=program.id,
                    scope_id=program.scope_organization_id,
                    request_id=uuid4(),
                    outcome="success",
                    details={
                        "purpose": "merry_go_round",
                        "count": len(ordered_membership_ids),
                        "ordering_algorithm": MERRY_GO_ROUND_ORDERING_ALGORITHM,
                        "rotation_number": rotation_number,
                        "input_membership_set_sha256": membership_order_digest(
                            input_membership_ids
                        ),
                        "ordered_membership_sequence_sha256": membership_order_digest(
                            ordered_membership_ids
                        ),
                    },
                )
                enqueue(
                    session,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="finance_contribution_program",
                    resource_id=program.id,
                )
                next_recipient = rotation_roster[0]
        starts_at, due_at = next_cycle_window(
            previous.starts_at,
            previous.due_at,
            recurrence=cycle_cadence,
            now=now,
            governed_cadence=cycle_amount is not None,
        )
        cycle = ContributionCycle(
            id=next_cycle_id,
            program_id=program.id,
            cycle_number=next_number,
            program_version=program.version,
            target_minor=target_minor,
            collected_minor=0,
            state="enrolling",
            escrow_account_id=previous.escrow_account_id,
            starts_at=starts_at,
            due_at=due_at,
        )
        session.add(cycle)
        session.flush()
        if next_recipient is not None:
            session.add(
                MerryGoRoundRound(
                    program_id=program.id,
                    cycle_id=cycle.id,
                    round_number=next_number,
                    recipient_id=next_recipient.id,
                    state="scheduled",
                )
            )
        session.add_all(
            ContributionCycleParticipation(
                cycle_id=cycle.id,
                participation_id=participation.id,
                assigned_minor=cycle_amount
                if cycle_amount is not None
                else participation.assigned_minor,
                state="enrolled",
            )
            for participation in participation_rows
            if participation.assigned_minor is not None
        )
        if amendment is not None:
            session.flush()
            resolve_rotation_terms(
                session,
                amendment,
                cycle_id=cycle.id if stale_terms is None else None,
                stale_reason=stale_terms,
            )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.contribution.cycle_prepared",
            resource_type="finance_contribution_cycle",
            resource_id=cycle.id,
            scope_id=program.scope_organization_id,
            request_id=uuid4(),
            outcome="success",
            details={
                "purpose": "contribution_cycle",
                "state": cycle.state,
                "version": cycle.version,
                "count": len(participation_rows),
            },
        )
        enqueue(
            session,
            audit=audit,
            event_type=audit.action,
            resource_type="finance_contribution_cycle",
            resource_id=cycle.id,
        )
        reviewers = list(
            session.scalars(
                select(AdminAssignment.user_id)
                .where(
                    AdminAssignment.organization_id == program.scope_organization_id,
                    AdminAssignment.role.in_(("cbo_admin", "group_leader")),
                    AdminAssignment.state == "active",
                    AdminAssignment.starts_at <= now,
                    or_(AdminAssignment.expires_at.is_(None), AdminAssignment.expires_at > now),
                )
                .order_by(AdminAssignment.user_id)
            )
        )
        for reviewer_id in reviewers:
            _notify(
                session,
                protector,
                identity_id=reviewer_id,
                audience=Audience.ADMIN,
                notice_kind="finance.contribution.cycle_prepared",
                cycle=cycle,
                program=program,
                audit_id=audit.id,
            )
        prepared += 1
    return prepared


def activate_scheduled_cycles(
    session: Session,
    *,
    protector: ProofProtector,
    now: datetime,
    limit: int = 50,
    mgr_enrollment_enabled: bool = False,
) -> int:
    """Open Admin-confirmed cycles at their start time, rechecking membership."""
    require_transaction(session)
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("contribution_recurrence_limit_invalid")
    cycle_refs = list(
        session.execute(
            select(ContributionCycle.id, ContributionCycle.program_id)
            .join(ContributionProgram, ContributionProgram.id == ContributionCycle.program_id)
            .where(
                ContributionCycle.state == "scheduled",
                ContributionCycle.starts_at <= now,
                ContributionProgram.state == "active",
                _mgr_enrollment_admitted(mgr_enrollment_enabled),
            )
            .order_by(ContributionCycle.starts_at, ContributionCycle.id)
            .limit(limit)
            .with_for_update(of=ContributionProgram, skip_locked=True)
        )
    )
    activated = 0
    for cycle_id, program_id in cycle_refs:
        program = session.scalar(
            select(ContributionProgram)
            .where(ContributionProgram.id == program_id)
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )
        cycle = session.scalar(
            select(ContributionCycle)
            .where(
                ContributionCycle.id == cycle_id,
                ContributionCycle.program_id == program_id,
                ContributionCycle.state == "scheduled",
                ContributionCycle.starts_at <= now,
            )
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )
        if program is None or cycle is None or program.state != "active":
            continue
        if _mgr_enrollment_suspended(session, program, enabled=mgr_enrollment_enabled):
            continue
        merry_go_round = program.program_type == "merry_go_round"
        round_row = (
            session.scalar(
                select(MerryGoRoundRound)
                .where(MerryGoRoundRound.cycle_id == cycle.id)
                .with_for_update()
            )
            if merry_go_round
            else None
        )
        if merry_go_round and (round_row is None or round_row.state != "scheduled"):
            program.state = "paused"
            program.version += 1
            continue
        snapshots = list(
            session.scalars(
                select(ContributionCycleParticipation)
                .where(
                    ContributionCycleParticipation.cycle_id == cycle.id,
                    ContributionCycleParticipation.state == "enrolled",
                )
                .order_by(ContributionCycleParticipation.id)
                .with_for_update()
            )
        )
        activation_time = now
        mgr_eligible = True
        if round_row is not None and cycle.due_at > now:
            mgr_eligible = first_rotation_turn_is_eligible(
                session, program=program, round_row=round_row, now=now
            )
            clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
            activation_time = max(now, clock)
        if cycle.due_at <= activation_time:
            cycle.state = "expired"
            cycle.ended_at = activation_time
            cycle.version += 1
            if merry_go_round and round_row is not None:
                round_row.state = "cancelled"
                round_row.completed_at = activation_time
                program.state = "paused"
                program.version += 1
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.contribution.cycle_expired",
                resource_type="finance_contribution_cycle",
                resource_id=cycle.id,
                scope_id=program.scope_organization_id,
                request_id=uuid4(),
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
            for snapshot in snapshots:
                participation = session.get(
                    ContributionParticipation, snapshot.participation_id, populate_existing=True
                )
                if participation is not None and participation.identity_id is not None:
                    _notify(
                        session,
                        protector,
                        identity_id=participation.identity_id,
                        audience=Audience.CLIENT,
                        notice_kind="finance.contribution.cycle_expired",
                        cycle=cycle,
                        program=program,
                        audit_id=audit.id,
                    )
            activated += 1
            continue
        enrolled = []
        for snapshot in snapshots:
            participation = session.get(
                ContributionParticipation, snapshot.participation_id, populate_existing=True
            )
            if (
                participation is None
                or participation.state != "approved"
                or participation.identity_id is None
                or not _active_membership(
                    session,
                    identity_id=participation.identity_id,
                    scope_id=program.scope_organization_id,
                    now=activation_time,
                )
            ):
                snapshot.state = "opted_out"
                snapshot.version += 1
                continue
            enrolled.append((snapshot, participation.identity_id))

        if round_row is not None and (len(enrolled) != len(snapshots) or not mgr_eligible):
            cycle.state = "cancelled"
            cycle.ended_at = activation_time
            round_row.state = "cancelled"
            round_row.completed_at = activation_time
            program.state = "paused"
            program.version += 1
            action = "finance.contribution.cycle_cancelled"
        elif not enrolled:
            cycle.state = "cancelled"
            cycle.ended_at = now
            action = "finance.contribution.cycle_cancelled"
        else:
            cycle.target_minor = sum(snapshot.assigned_minor for snapshot, _ in enrolled)
            cycle.state = "active"
            if round_row is not None:
                round_row.state = "collecting"
            action = "finance.contribution.cycle_started"
        cycle.version += 1
        audit = append_audit(
            session,
            actor_type="system",
            action=action,
            resource_type="finance_contribution_cycle",
            resource_id=cycle.id,
            scope_id=program.scope_organization_id,
            request_id=uuid4(),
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
        for _, identity_id in enrolled:
            _notify(
                session,
                protector,
                identity_id=identity_id,
                audience=Audience.CLIENT,
                notice_kind=action,
                cycle=cycle,
                program=program,
                audit_id=audit.id,
            )
        activated += 1
    return activated


def run_recurring_cycle_scheduler(
    engine: Engine,
    protector: ProofProtector,
    *,
    limit: int = 50,
    mgr_enrollment_enabled: bool = False,
) -> int:
    """Prepare eligible cycles and activate due, Admin-confirmed cycles."""
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("contribution_recurrence_limit_invalid")
    processed = 0
    with Session(engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("contribution_recurrence_clock_unavailable")
        processed += prepare_recurring_cycles(
            session,
            protector=protector,
            now=now,
            limit=limit,
            mgr_enrollment_enabled=mgr_enrollment_enabled,
        )
    with Session(engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("contribution_recurrence_clock_unavailable")
        processed += activate_scheduled_cycles(
            session,
            protector=protector,
            now=now,
            limit=limit,
            mgr_enrollment_enabled=mgr_enrollment_enabled,
        )
    return processed
