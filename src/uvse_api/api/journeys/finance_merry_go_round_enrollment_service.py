"""Compose scope, approval and eligibility for an unopened MGR rotation."""

import hashlib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session, aliased

from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import Settings
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.compliance.contracts import get_kyc_snapshot, kyc_verification_applies
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.merry_go_round.discipline import rotation_discipline_exclusions
from uvse_api.domains.finance.merry_go_round.models import (
    MerryGoRoundEnrollment,
    MerryGoRoundRecipient,
    MerryGoRoundRound,
    MerryGoRoundVoluntaryExit,
)
from uvse_api.domains.finance.merry_go_round.rotation_terms import effective_rotation_terms
from uvse_api.domains.finance.policies.eligibility import (
    MemberEligibilityStatus,
    evaluate_member_eligibility,
)
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.service import SqlPersonLinkAuthority
from uvse_api.domains.organizations.contracts import OrganizationKind, ScopedRole
from uvse_api.domains.organizations.models import Membership
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.outbox.service import enqueue

MGR_ROSTER_CAPACITY = 100
MGR_MAX_TARGET_MINOR = 9_000_000_000_000_000
ENROLLMENT_RESOURCE = "finance_mgr_enrollment"
ENROLLMENT_ACTION = "finance.contribution.merry_go_round.enrollment"


def mgr_enrollment_sandbox_enabled(settings: Settings) -> bool:
    return settings.environment == "test" or is_local_sandbox(settings)


@dataclass(frozen=True, slots=True)
class EnrollmentTerms:
    program_id: UUID
    group_id: UUID
    rotation_number: int
    cycle_id: UUID
    program_version: int
    assigned_minor: int
    recurrence: str

    @property
    def digest(self) -> str:
        material = (
            "uvse-mgr-enrollment-v1",
            str(self.program_id),
            str(self.group_id),
            self.rotation_number,
            str(self.cycle_id),
            self.program_version,
            "KES",
            self.assigned_minor,
            self.recurrence,
        )
        return hashlib.sha256(json.dumps(material, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class RotationCursor:
    number: int
    roster: list[MerryGoRoundRecipient]
    next_recipient: MerryGoRoundRecipient | None


def current_rotation_number(session: Session, program_id: UUID) -> int:
    return (
        session.scalar(
            select(func.max(MerryGoRoundRecipient.rotation_number)).where(
                MerryGoRoundRecipient.program_id == program_id
            )
        )
        or 0
    )


def current_rotation_cursor(session: Session, program_id: UUID) -> RotationCursor:
    number = current_rotation_number(session, program_id)
    recipient = MerryGoRoundRecipient
    roster = list(
        session.scalars(
            select(recipient)
            .where(recipient.program_id == program_id, recipient.rotation_number == number)
            .order_by(recipient.position)
            .with_for_update()
        )
    )
    if number > 1:
        expected = {
            (membership_id, identity_id)
            for membership_id, identity_id in session.execute(
                select(recipient.membership_id, recipient.identity_id).where(
                    recipient.program_id == program_id,
                    recipient.rotation_number == number - 1,
                    ~select(MerryGoRoundVoluntaryExit.id)
                    .where(MerryGoRoundVoluntaryExit.recipient_id == recipient.id)
                    .exists(),
                )
            )
        }
        expected.update(
            (membership_id, identity_id)
            for membership_id, identity_id in session.execute(
                select(
                    MerryGoRoundEnrollment.membership_id, MerryGoRoundEnrollment.identity_id
                ).where(
                    MerryGoRoundEnrollment.program_id == program_id,
                    MerryGoRoundEnrollment.rotation_number == number,
                    MerryGoRoundEnrollment.state == "applied",
                )
            )
        )
        group_id = session.execute(
            select(ContributionProgram.scope_organization_id).where(
                ContributionProgram.id == program_id
            )
        ).scalar_one()
        excluded = rotation_discipline_exclusions(
            session, group_id=group_id, program_id=program_id, rotation_number=number
        )
        expected = {
            (membership_id, identity_id)
            for membership_id, identity_id in expected
            if identity_id not in excluded
        }
        if not expected or {(row.membership_id, row.identity_id) for row in roster} != expected:
            raise RuntimeError("merry_go_round_rotation_sequence_incomplete")
    scheduled = set(
        session.scalars(
            select(MerryGoRoundRound.recipient_id).where(
                MerryGoRoundRound.program_id == program_id,
                MerryGoRoundRound.recipient_id.in_([member.id for member in roster]),
                MerryGoRoundRound.state.in_(
                    ("scheduled", "collecting", "release_pending", "completed")
                ),
            )
        )
    )
    return RotationCursor(
        number, roster, next((row for row in roster if row.id not in scheduled), None)
    )


def enrollment_terms(
    session: Session, program: ContributionProgram, rotation_number: int
) -> EnrollmentTerms:
    effective = effective_rotation_terms(session, program_id=program.id, rotation=rotation_number)
    if effective is not None:
        proposal, anchor_cycle = effective
        return EnrollmentTerms(
            program.id,
            program.scope_organization_id,
            rotation_number,
            anchor_cycle.id,
            anchor_cycle.program_version,
            proposal.amount_minor,
            proposal.recurrence,
        )
    cycle = session.scalar(
        select(ContributionCycle).where(
            ContributionCycle.program_id == program.id, ContributionCycle.cycle_number == 1
        )
    )
    if (
        cycle is None
        or program.approved_by is None
        or program.approved_at is None
        or program.currency != "KES"
        or program.recurrence not in {"weekly", "monthly"}
        or program.proposed_target_minor is None
        or program.proposed_target_minor <= 0
        or rotation_number < 2
    ):
        raise ValueError("merry_go_round_enrollment_terms_unavailable")
    approved_amounts = set(
        session.scalars(
            select(ContributionCycleParticipation.assigned_minor).where(
                ContributionCycleParticipation.cycle_id == cycle.id
            )
        )
    )
    if approved_amounts != {program.proposed_target_minor}:
        raise ValueError("merry_go_round_enrollment_terms_unavailable")
    return EnrollmentTerms(
        program.id,
        program.scope_organization_id,
        rotation_number,
        cycle.id,
        cycle.program_version,
        program.proposed_target_minor,
        program.recurrence,
    )


def has_other_active_rotation(
    session: Session, *, member_identity_ids: Sequence[UUID], program_id: UUID
) -> bool:
    recipient = MerryGoRoundRecipient
    departed = aliased(MerryGoRoundRecipient)
    effective_exit = (
        select(MerryGoRoundVoluntaryExit.id)
        .join(departed, departed.id == MerryGoRoundVoluntaryExit.recipient_id)
        .where(
            departed.program_id == recipient.program_id,
            departed.identity_id == recipient.identity_id,
            departed.rotation_number >= recipient.rotation_number,
        )
        .correlate(recipient)
        .exists()
    )
    return (
        session.scalar(
            select(recipient.program_id)
            .join(ContributionProgram, ContributionProgram.id == recipient.program_id)
            .where(
                recipient.identity_id.in_(member_identity_ids),
                ContributionProgram.id != program_id,
                ContributionProgram.program_type == "merry_go_round",
                ContributionProgram.state.in_(("approved", "active", "paused")),
                ~effective_exit,
            )
            .limit(1)
        )
        is not None
    )


def departed_member_ids(session: Session, *, program_id: UUID, before_rotation: int) -> set[UUID]:
    recipient = MerryGoRoundRecipient
    return set(
        session.scalars(
            select(recipient.identity_id)
            .join(MerryGoRoundVoluntaryExit, MerryGoRoundVoluntaryExit.recipient_id == recipient.id)
            .where(
                recipient.program_id == program_id,
                recipient.rotation_number < before_rotation,
            )
        )
    )


def lock_enrollment_members(
    session: Session, *, membership_ids: Sequence[UUID], identity_ids: Sequence[UUID]
) -> None:
    session.scalars(
        select(Membership.id)
        .where(Membership.id.in_(membership_ids))
        .order_by(Membership.id)
        .with_for_update()
    ).all()
    session.scalars(
        select(Identity.id)
        .where(Identity.id.in_(identity_ids))
        .order_by(Identity.id)
        .with_for_update()
    ).all()


def member_enrollment_eligibility(
    session: Session,
    *,
    membership_id: UUID,
    identity_id: UUID,
    group_id: UUID,
    now: datetime,
) -> MemberEligibilityStatus | None:
    identity = session.get(Identity, identity_id, populate_existing=True)
    authority = SqlOrganizationAuthority(session)
    member = authority.membership(membership_id, identity_id, now=now, lock=True)
    if (
        identity is None
        or identity.status != "active"
        or member is None
        or member.group_id != group_id
        or member.scope.kind is not OrganizationKind.GROUP
        or len(member.scope.ancestry) != 4
    ):
        return None
    branch = authority.scope(member.scope.ancestry[2], lock=True)
    if branch is None or branch.kind is not OrganizationKind.BRANCH:
        return None
    kyc = get_kyc_snapshot(session, identity_id, lock=True)
    clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    now = max(clock, now)
    member = authority.membership(membership_id, identity_id, now=now, lock=True)
    if member is None or member.group_id != group_id:
        return None
    return evaluate_member_eligibility(
        session,
        membership=member,
        branch_organization_id=branch.organization_id,
        kyc_verified_for_scope=kyc_verification_applies(
            session,
            kyc,
            user_id=member.user_id,
            membership_id=member.id,
            organization_id=group_id,
        ),
        now=now,
    )


def audit_enrollment(
    session: Session,
    *,
    enrollment: MerryGoRoundEnrollment,
    group_id: UUID,
    action: Literal["requested", "approved", "declined", "applied", "stale"],
    request_id: UUID,
    actor_id: UUID | None = None,
    reason: str | None = None,
) -> UUID:
    audit = append_audit(
        session,
        actor_type="user" if actor_id is not None else "system",
        actor_id=actor_id,
        action=f"{ENROLLMENT_ACTION}.{action}",
        resource_type=ENROLLMENT_RESOURCE,
        resource_id=enrollment.id,
        scope_id=group_id,
        request_id=request_id,
        outcome="success",
        details={
            "state": action,
            "version": enrollment.terms_program_version,
            "rotation_number": enrollment.rotation_number,
            "amount_minor": enrollment.assigned_minor,
            "terms_sha256": f"sha256:{enrollment.terms_digest}",
            **({"reason_code": reason} if reason else {}),
        },
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type=ENROLLMENT_RESOURCE,
        resource_id=enrollment.id,
    )
    return audit.id


def _stale_enrollment(
    session: Session, *, enrollment: MerryGoRoundEnrollment, group_id: UUID, reason: str
) -> None:
    enrollment.resolution_audit_id = audit_enrollment(
        session,
        enrollment=enrollment,
        group_id=group_id,
        action="stale",
        request_id=uuid4(),
        reason=reason,
    )
    enrollment.stale_reason = reason
    enrollment.state = "stale"
    enrollment.revision += 1


def close_underfilled_enrollments(
    session: Session, *, group_id: UUID, candidates: Sequence[MerryGoRoundEnrollment]
) -> None:
    for enrollment in candidates:
        _stale_enrollment(
            session, enrollment=enrollment, group_id=group_id, reason="roster_unavailable"
        )


def close_changed_term_enrollments(
    session: Session, *, group_id: UUID, candidates: Sequence[MerryGoRoundEnrollment]
) -> None:
    for enrollment in candidates:
        _stale_enrollment(session, enrollment=enrollment, group_id=group_id, reason="terms_changed")


def approved_enrollments(
    session: Session, *, program_id: UUID, rotation_number: int
) -> list[MerryGoRoundEnrollment]:
    return list(
        session.scalars(
            select(MerryGoRoundEnrollment)
            .where(
                MerryGoRoundEnrollment.program_id == program_id,
                MerryGoRoundEnrollment.rotation_number == rotation_number,
                MerryGoRoundEnrollment.state == "approved",
            )
            .order_by(MerryGoRoundEnrollment.identity_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )


def _enrollment_approval_current(
    session: Session, enrollment: MerryGoRoundEnrollment, group_id: UUID, now: datetime
) -> bool:
    if enrollment.reviewer_assignment_id is None or enrollment.reviewer_id is None:
        return False
    reviewer = session.get(Identity, enrollment.reviewer_id, populate_existing=True)
    if reviewer is None or reviewer.status != "active":
        return False
    authority = SqlOrganizationAuthority(session)
    clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    if (
        authority.assignment(
            enrollment.reviewer_assignment_id,
            enrollment.reviewer_id,
            now=max(clock, now),
            lock=True,
        )
        is None
    ):
        return False
    clock = session.execute(select(func.clock_timestamp())).scalar_one()
    assignment = authority.assignment(
        enrollment.reviewer_assignment_id, enrollment.reviewer_id, now=max(clock, now)
    )
    people = SqlPersonLinkAuthority(session)
    return (
        assignment is not None
        and assignment.role is ScopedRole.GROUP_LEADER
        and assignment.scope.organization_id == group_id
        and people.person_key(enrollment.reviewer_id) != people.person_key(enrollment.identity_id)
    )


def _lock_admission_evidence(
    session: Session,
    *,
    candidates: Sequence[MerryGoRoundEnrollment],
    group_id: UUID,
    now: datetime,
) -> None:
    # A later candidate can wait on KYC or assignment locks. Acquire the evidence
    # locks for everyone before evaluating any admission at the final clock.
    for candidate in candidates:
        member_enrollment_eligibility(
            session,
            membership_id=candidate.membership_id,
            identity_id=candidate.identity_id,
            group_id=group_id,
            now=now,
        )
        _enrollment_approval_current(session, candidate, group_id, now)


def apply_approved_enrollments(
    session: Session,
    *,
    program: ContributionProgram,
    roster: Sequence[MerryGoRoundRecipient],
    candidates: Sequence[MerryGoRoundEnrollment],
    rotation_number: int,
    new_cycle_id: UUID,
    prior_target_minor: int,
    now: datetime,
) -> list[tuple[MerryGoRoundEnrollment, ContributionParticipation]]:
    """Apply approved entrants while holding the program and its combined member locks."""
    if not candidates:
        return []
    _lock_admission_evidence(
        session, candidates=candidates, group_id=program.scope_organization_id, now=now
    )
    try:
        terms = enrollment_terms(session, program, rotation_number)
    except ValueError:
        terms = None
    roster_ids = {member.identity_id for member in roster}
    excluded = rotation_discipline_exclusions(
        session,
        group_id=program.scope_organization_id,
        program_id=program.id,
        rotation_number=rotation_number,
    )
    additions: list[tuple[MerryGoRoundEnrollment, ContributionParticipation]] = []
    target_minor = prior_target_minor
    for candidate in candidates:
        reason: str | None
        if terms is None or candidate.terms_digest != terms.digest:
            reason = "terms_changed"
        elif candidate.identity_id in excluded:
            reason = "member_ineligible"
        elif (
            candidate.identity_id in roster_ids
            or len(roster) + len(additions) >= MGR_ROSTER_CAPACITY
            or target_minor + candidate.assigned_minor > MGR_MAX_TARGET_MINOR
        ):
            reason = "roster_unavailable"
        elif has_other_active_rotation(
            session, member_identity_ids=[candidate.identity_id], program_id=program.id
        ):
            reason = "active_rotation_conflict"
        else:
            eligibility = member_enrollment_eligibility(
                session,
                membership_id=candidate.membership_id,
                identity_id=candidate.identity_id,
                group_id=program.scope_organization_id,
                now=now,
            )
            if eligibility is None or eligibility.restricted:
                reason = "member_ineligible"
            elif not _enrollment_approval_current(
                session, candidate, program.scope_organization_id, now
            ):
                reason = "reviewer_unavailable"
            else:
                reason = None
        if reason is not None:
            _stale_enrollment(
                session, enrollment=candidate, group_id=program.scope_organization_id, reason=reason
            )
            continue
        participation = session.scalar(
            select(ContributionParticipation)
            .where(
                ContributionParticipation.program_id == program.id,
                ContributionParticipation.target_type == "member",
                ContributionParticipation.identity_id == candidate.identity_id,
            )
            .with_for_update()
        )
        if (
            participation is not None
            and session.scalar(
                select(ContributionCycleParticipation.id)
                .where(ContributionCycleParticipation.participation_id == participation.id)
                .limit(1)
            )
            is not None
        ):
            _stale_enrollment(
                session,
                enrollment=candidate,
                group_id=program.scope_organization_id,
                reason="participation_history",
            )
            continue
        if participation is None:
            participation = ContributionParticipation(
                program_id=program.id,
                target_type="member",
                identity_id=candidate.identity_id,
                version=1,
            )
            session.add(participation)
        else:
            participation.version += 1
        participation.state = "approved"
        participation.assigned_minor = candidate.assigned_minor
        participation.accepted_at = candidate.requested_at
        participation.approved_by = candidate.reviewer_id
        participation.approved_at = candidate.reviewed_at
        candidate.resolution_audit_id = audit_enrollment(
            session,
            enrollment=candidate,
            group_id=program.scope_organization_id,
            action="applied",
            request_id=uuid4(),
        )
        candidate.applied_cycle_id = new_cycle_id
        candidate.state = "applied"
        candidate.revision += 1
        target_minor += candidate.assigned_minor
        additions.append((candidate, participation))
    session.flush()
    return additions


def first_rotation_turn_is_eligible(
    session: Session,
    *,
    program: ContributionProgram,
    round_row: MerryGoRoundRound,
    now: datetime,
) -> bool:
    recipient = session.get(MerryGoRoundRecipient, round_row.recipient_id)
    if recipient is None:
        return False
    applied = list(
        session.scalars(
            select(MerryGoRoundEnrollment).where(
                MerryGoRoundEnrollment.program_id == program.id,
                MerryGoRoundEnrollment.rotation_number == recipient.rotation_number,
                MerryGoRoundEnrollment.state == "applied",
            )
        )
    )
    if not applied:
        return True
    started = session.scalar(
        select(AuditRecord.id)
        .join(MerryGoRoundRound, MerryGoRoundRound.cycle_id == AuditRecord.resource_id)
        .join(MerryGoRoundRecipient, MerryGoRoundRecipient.id == MerryGoRoundRound.recipient_id)
        .where(
            AuditRecord.action == "finance.contribution.cycle_started",
            AuditRecord.resource_type == "finance_contribution_cycle",
            AuditRecord.outcome == "success",
            MerryGoRoundRound.program_id == program.id,
            MerryGoRoundRecipient.rotation_number == recipient.rotation_number,
        )
        .limit(1)
    )
    if started is not None:
        return True
    try:
        terms = enrollment_terms(session, program, recipient.rotation_number)
    except ValueError:
        return False
    lock_enrollment_members(
        session,
        membership_ids=[row.membership_id for row in applied],
        identity_ids=[row.identity_id for row in applied]
        + [row.reviewer_id for row in applied if row.reviewer_id is not None],
    )
    _lock_admission_evidence(
        session, candidates=applied, group_id=program.scope_organization_id, now=now
    )
    clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    now = max(clock, now)
    for row in applied:
        eligibility = member_enrollment_eligibility(
            session,
            membership_id=row.membership_id,
            identity_id=row.identity_id,
            group_id=program.scope_organization_id,
            now=now,
        )
        if (
            row.terms_digest != terms.digest
            or eligibility is None
            or eligibility.restricted
            or not _enrollment_approval_current(session, row, program.scope_organization_id, now)
            or has_other_active_rotation(
                session, member_identity_ids=[row.identity_id], program_id=program.id
            )
        ):
            return False
    return True
