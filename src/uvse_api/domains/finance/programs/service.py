"""Caller-transaction operations for the versioned Grow program catalogue."""

from datetime import datetime
from hmac import compare_digest
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.programs.contracts import (
    GrowProgramContent,
    evaluate_grow_program_membership_eligibility,
    grow_program_eligibility_rules_from_storage,
    grow_program_eligibility_rules_to_storage,
    grow_program_recurring_from_storage,
    grow_program_terms_digest,
)
from uvse_api.domains.finance.programs.models import (
    FinanceGrowProgram,
    FinanceGrowProgramEnrollment,
    FinanceGrowProgramProposal,
    FinanceGrowProgramTermsAcceptance,
    FinanceGrowProgramVersion,
)
from uvse_api.domains.organizations.contracts import MembershipSnapshot
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue


def _create_version(
    session: Session,
    *,
    program: FinanceGrowProgram,
    version: int,
    content: GrowProgramContent,
    actor_id: UUID,
    request_id: UUID,
) -> FinanceGrowProgramVersion:
    if content.recurring_contribution is not None:
        content.recurring_contribution.require_supported_schedule()
    version_id = uuid4()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action="finance.grow.program_catalogue.draft_created",
        resource_type="finance_grow_program_version",
        resource_id=version_id,
        scope_id=program.publisher_organization_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "grow_catalogue", "version": version},
    )
    row = FinanceGrowProgramVersion(
        id=version_id,
        program_id=program.id,
        version=version,
        title=content.title,
        objective=content.objective,
        sponsor=content.sponsor,
        eligibility=content.eligibility,
        eligibility_rules=grow_program_eligibility_rules_to_storage(content.eligibility_rules),
        capacity=content.capacity,
        enrollment_mode=content.enrollment_mode,
        enrollment_opens_at=content.enrollment_opens_at,
        enrollment_closes_at=content.enrollment_closes_at,
        schedule=content.schedule,
        budget_minor=content.budget_minor,
        benefits=content.benefits,
        terms=content.terms,
        recurring_contribution=(
            content.recurring_contribution.storage() if content.recurring_contribution else None
        ),
        state="draft",
        created_by=actor_id,
        created_audit_id=audit.id,
    )
    session.add(row)
    session.flush()
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="finance_grow_program_version",
        resource_id=row.id,
    )
    return row


def create_grow_program_draft(
    session: Session,
    *,
    publisher_organization_id: UUID,
    publisher_organization_kind: str,
    actor_id: UUID,
    content: GrowProgramContent,
    request_id: UUID,
) -> tuple[FinanceGrowProgram, FinanceGrowProgramVersion]:
    """Create an unpublished version 1 catalogue entry without reserving funds."""
    require_transaction(session)
    if publisher_organization_kind not in {"foundation", "branch"}:
        raise ValueError("grow_program_catalogue_scope_invalid")
    program = FinanceGrowProgram(
        publisher_organization_id=publisher_organization_id,
        publisher_organization_kind=publisher_organization_kind,
        created_by=actor_id,
    )
    session.add(program)
    session.flush()
    version = _create_version(
        session,
        program=program,
        version=1,
        content=content,
        actor_id=actor_id,
        request_id=request_id,
    )
    return program, version


def create_grow_program_revision(
    session: Session,
    *,
    program_id: UUID,
    expected_version: int,
    actor_id: UUID,
    content: GrowProgramContent,
    request_id: UUID,
) -> FinanceGrowProgramVersion:
    """Create the next draft only from the current published version."""
    require_transaction(session)
    program = session.scalar(
        select(FinanceGrowProgram)
        .where(FinanceGrowProgram.id == program_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if program is None:
        raise ValueError("grow_program_catalogue_not_found")
    latest = session.scalar(
        select(FinanceGrowProgramVersion)
        .where(FinanceGrowProgramVersion.program_id == program.id)
        .order_by(FinanceGrowProgramVersion.version.desc())
        .limit(1)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if latest is None or latest.state != "published" or latest.version != expected_version:
        raise ValueError("grow_program_catalogue_revision_conflict")
    return _create_version(
        session,
        program=program,
        version=latest.version + 1,
        content=content,
        actor_id=actor_id,
        request_id=request_id,
    )


def publish_grow_program_version(
    session: Session,
    *,
    program_id: UUID,
    expected_version: int,
    actor_id: UUID,
    request_id: UUID,
) -> tuple[FinanceGrowProgram, FinanceGrowProgramVersion]:
    """Publish the newest draft version, retaining every previously published copy."""
    require_transaction(session)
    program = session.scalar(
        select(FinanceGrowProgram)
        .where(FinanceGrowProgram.id == program_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if program is None:
        raise ValueError("grow_program_catalogue_not_found")
    row = session.scalar(
        select(FinanceGrowProgramVersion)
        .where(
            FinanceGrowProgramVersion.program_id == program_id,
            FinanceGrowProgramVersion.version == expected_version,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    latest_version = session.scalar(
        select(func.max(FinanceGrowProgramVersion.version)).where(
            FinanceGrowProgramVersion.program_id == program_id
        )
    )
    if row is None:
        raise ValueError("grow_program_catalogue_version_not_found")
    if row.state != "draft" or row.version != latest_version:
        raise ValueError("grow_program_catalogue_publish_conflict")
    occupied_seats = session.scalar(
        select(func.count())
        .select_from(FinanceGrowProgramEnrollment)
        .where(
            FinanceGrowProgramEnrollment.program_id == program.id,
            FinanceGrowProgramEnrollment.state.in_(("invited", "enrolled")),
        )
    )
    if row.capacity is not None and (occupied_seats or 0) > row.capacity:
        raise ValueError("grow_program_capacity_below_existing_enrollments")
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action="finance.grow.program_catalogue.published",
        resource_type="finance_grow_program_version",
        resource_id=row.id,
        scope_id=program.publisher_organization_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "grow_catalogue", "version": row.version},
    )
    published_at = session.scalar(select(func.clock_timestamp()))
    if published_at is None:
        raise ValueError("finance_clock_unavailable")
    row.state = "published"
    row.published_by = actor_id
    row.published_at = published_at
    row.published_audit_id = audit.id
    session.flush()
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="finance_grow_program_version",
        resource_id=row.id,
    )
    return program, row


def _current_published_program(
    session: Session, program_id: UUID
) -> tuple[FinanceGrowProgram, FinanceGrowProgramVersion, datetime]:
    program = session.scalar(
        select(FinanceGrowProgram)
        .where(FinanceGrowProgram.id == program_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if program is None:
        raise ValueError("grow_program_catalogue_not_found")
    version = session.scalar(
        select(FinanceGrowProgramVersion)
        .where(
            FinanceGrowProgramVersion.program_id == program.id,
            FinanceGrowProgramVersion.state == "published",
        )
        .order_by(FinanceGrowProgramVersion.version.desc())
        .limit(1)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if version is None:
        raise ValueError("grow_program_catalogue_not_found")
    now = session.scalar(select(func.clock_timestamp()))
    if now is None:
        raise ValueError("finance_clock_unavailable")
    return program, version, now


def _require_enrollment_window(version: FinanceGrowProgramVersion, now: datetime) -> None:
    if not version.enrollment_opens_at <= now < version.enrollment_closes_at:
        raise ValueError("grow_program_enrollment_closed")


def _require_grow_program_member_eligibility(
    *,
    program: FinanceGrowProgram,
    version: FinanceGrowProgramVersion,
    membership: MembershipSnapshot,
    expected_membership_id: UUID,
    expected_identity_id: UUID | None = None,
) -> None:
    if membership.id != expected_membership_id or (
        expected_identity_id is not None and membership.user_id != expected_identity_id
    ):
        raise ValueError("grow_program_enrollment_scope_unavailable")
    try:
        eligible, _reason = evaluate_grow_program_membership_eligibility(
            publisher_organization_id=program.publisher_organization_id,
            membership=membership,
            stored_rules=version.eligibility_rules,
        )
    except ValueError:
        raise ValueError("grow_program_eligibility_rules_invalid") from None
    if not eligible:
        raise ValueError("grow_program_member_not_eligible")


def _require_grow_capacity(session: Session, program_id: UUID, capacity: int | None) -> None:
    if capacity is None:
        return
    occupied_seats = session.scalar(
        select(func.count())
        .select_from(FinanceGrowProgramEnrollment)
        .where(
            FinanceGrowProgramEnrollment.program_id == program_id,
            FinanceGrowProgramEnrollment.state.in_(("invited", "enrolled")),
        )
    )
    if (occupied_seats or 0) >= capacity:
        raise ValueError("grow_program_capacity_full")


def _audit_grow_enrollment(
    session: Session,
    *,
    enrollment: FinanceGrowProgramEnrollment,
    program: FinanceGrowProgram,
    actor_id: UUID,
    action: str,
    request_id: UUID,
) -> None:
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action=action,
        resource_type="finance_grow_program_enrollment",
        resource_id=enrollment.id,
        scope_id=program.publisher_organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "purpose": "grow_enrollment",
            "state": enrollment.state,
            "version": enrollment.state_revision,
        },
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="finance_grow_program_enrollment",
        resource_id=enrollment.id,
    )


def enroll_grow_program_member(
    session: Session,
    *,
    program_id: UUID,
    identity_id: UUID,
    membership_id: UUID,
    membership: MembershipSnapshot,
    actor_id: UUID,
    request_id: UUID,
) -> tuple[FinanceGrowProgram, FinanceGrowProgramVersion, FinanceGrowProgramEnrollment, bool]:
    """Request, directly enroll, or accept a version-bound invitation atomically."""
    require_transaction(session)
    program, version, now = _current_published_program(session, program_id)
    existing = session.scalar(
        select(FinanceGrowProgramEnrollment)
        .where(
            FinanceGrowProgramEnrollment.program_id == program.id,
            FinanceGrowProgramEnrollment.identity_id == identity_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if existing is not None:
        if existing.membership_id != membership_id:
            raise ValueError("grow_program_enrollment_membership_changed")
        if existing.state in {"enrolled", "requested"}:
            existing_version = session.get(FinanceGrowProgramVersion, existing.version_id)
            if existing_version is None:
                raise ValueError("grow_program_catalogue_not_found")
            return program, existing_version, existing, False
        if existing.state == "invited":
            invitation_version = session.scalar(
                select(FinanceGrowProgramVersion).where(
                    FinanceGrowProgramVersion.id == existing.version_id,
                    FinanceGrowProgramVersion.program_id == program.id,
                    FinanceGrowProgramVersion.state == "published",
                )
            )
            if invitation_version is None:
                raise ValueError("grow_program_invitation_unavailable")
            _require_grow_program_member_eligibility(
                program=program,
                version=invitation_version,
                membership=membership,
                expected_membership_id=membership_id,
                expected_identity_id=identity_id,
            )
            _require_enrollment_window(invitation_version, now)
            existing.state = "enrolled"
            existing.enrolled_at = now
            existing.state_revision += 1
            _audit_grow_enrollment(
                session,
                enrollment=existing,
                program=program,
                actor_id=actor_id,
                action="finance.grow.program_enrollment.accepted",
                request_id=request_id,
            )
            return program, invitation_version, existing, True
        raise ValueError("grow_program_enrollment_conflict")
    _require_enrollment_window(version, now)
    _require_grow_program_member_eligibility(
        program=program,
        version=version,
        membership=membership,
        expected_membership_id=membership_id,
        expected_identity_id=identity_id,
    )
    if version.enrollment_mode == "invitation":
        raise ValueError("grow_program_invitation_required")
    state = "enrolled" if version.enrollment_mode == "open" else "requested"
    if state == "enrolled":
        _require_grow_capacity(session, program.id, version.capacity)
    enrollment = FinanceGrowProgramEnrollment(
        program_id=program.id,
        version_id=version.id,
        state_revision=1,
        identity_id=identity_id,
        membership_id=membership_id,
        state=state,
        created_by=actor_id,
        invited_by=None,
        invited_at=None,
        enrolled_at=now if state == "enrolled" else None,
        decided_by=None,
        decided_at=None,
    )
    session.add(enrollment)
    session.flush()
    action = (
        "finance.grow.program_enrollment.created"
        if state == "enrolled"
        else "finance.grow.program_enrollment.requested"
    )
    _audit_grow_enrollment(
        session,
        enrollment=enrollment,
        program=program,
        actor_id=actor_id,
        action=action,
        request_id=request_id,
    )
    return program, version, enrollment, True


def invite_grow_program_member(
    session: Session,
    *,
    program_id: UUID,
    identity_id: UUID,
    membership_id: UUID,
    membership: MembershipSnapshot,
    actor_id: UUID,
    request_id: UUID,
) -> tuple[FinanceGrowProgram, FinanceGrowProgramVersion, FinanceGrowProgramEnrollment, bool]:
    """Reserve one seat and invite an active in-scope member."""
    require_transaction(session)
    program, version, now = _current_published_program(session, program_id)
    _require_enrollment_window(version, now)
    if version.enrollment_mode != "invitation":
        raise ValueError("grow_program_invitation_mode_required")
    existing = session.scalar(
        select(FinanceGrowProgramEnrollment)
        .where(
            FinanceGrowProgramEnrollment.program_id == program.id,
            FinanceGrowProgramEnrollment.identity_id == identity_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if existing is not None:
        if existing.state == "invited":
            if existing.membership_id != membership_id:
                raise ValueError("grow_program_enrollment_membership_changed")
            invitation_version = session.scalar(
                select(FinanceGrowProgramVersion).where(
                    FinanceGrowProgramVersion.id == existing.version_id,
                    FinanceGrowProgramVersion.program_id == program.id,
                    FinanceGrowProgramVersion.state == "published",
                )
            )
            if invitation_version is None:
                raise ValueError("grow_program_invitation_unavailable")
            _require_grow_program_member_eligibility(
                program=program,
                version=invitation_version,
                membership=membership,
                expected_membership_id=membership_id,
                expected_identity_id=identity_id,
            )
            return program, invitation_version, existing, False
        raise ValueError("grow_program_enrollment_conflict")
    _require_grow_program_member_eligibility(
        program=program,
        version=version,
        membership=membership,
        expected_membership_id=membership_id,
        expected_identity_id=identity_id,
    )
    _require_grow_capacity(session, program.id, version.capacity)
    enrollment = FinanceGrowProgramEnrollment(
        program_id=program.id,
        version_id=version.id,
        state_revision=1,
        identity_id=identity_id,
        membership_id=membership_id,
        state="invited",
        created_by=actor_id,
        invited_by=actor_id,
        invited_at=now,
        enrolled_at=None,
        decided_by=None,
        decided_at=None,
    )
    session.add(enrollment)
    session.flush()
    _audit_grow_enrollment(
        session,
        enrollment=enrollment,
        program=program,
        actor_id=actor_id,
        action="finance.grow.program_enrollment.invited",
        request_id=request_id,
    )
    return program, version, enrollment, True


def decline_grow_program_invitation(
    session: Session,
    *,
    program_id: UUID,
    identity_id: UUID,
    membership_id: UUID,
    actor_id: UUID,
    request_id: UUID,
) -> tuple[FinanceGrowProgram, FinanceGrowProgramVersion, FinanceGrowProgramEnrollment]:
    """Decline an outstanding invitation and release its reserved seat."""
    require_transaction(session)
    program = session.scalar(
        select(FinanceGrowProgram)
        .where(FinanceGrowProgram.id == program_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if program is None:
        raise ValueError("grow_program_catalogue_not_found")
    enrollment = session.scalar(
        select(FinanceGrowProgramEnrollment)
        .where(
            FinanceGrowProgramEnrollment.program_id == program.id,
            FinanceGrowProgramEnrollment.identity_id == identity_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if (
        enrollment is None
        or enrollment.state != "invited"
        or enrollment.membership_id != membership_id
    ):
        raise ValueError("grow_program_invitation_unavailable")
    version = session.get(FinanceGrowProgramVersion, enrollment.version_id)
    now = session.scalar(select(func.clock_timestamp()))
    if version is None:
        raise ValueError("grow_program_invitation_unavailable")
    if now is None:
        raise ValueError("finance_clock_unavailable")
    enrollment.state = "declined"
    enrollment.decided_by = actor_id
    enrollment.decided_at = now
    enrollment.state_revision += 1
    _audit_grow_enrollment(
        session,
        enrollment=enrollment,
        program=program,
        actor_id=actor_id,
        action="finance.grow.program_enrollment.decided",
        request_id=request_id,
    )
    return program, version, enrollment


def decide_grow_program_enrollment(
    session: Session,
    *,
    program_id: UUID,
    membership_id: UUID,
    membership: MembershipSnapshot,
    actor_id: UUID,
    decision: str,
    request_id: UUID,
) -> tuple[FinanceGrowProgram, FinanceGrowProgramVersion, FinanceGrowProgramEnrollment]:
    """Approve or decline an application, rechecking capacity while locked."""
    require_transaction(session)
    if decision not in {"approve", "decline"}:
        raise ValueError("grow_program_enrollment_decision_invalid")
    program, current_version, now = _current_published_program(session, program_id)
    enrollment = session.scalar(
        select(FinanceGrowProgramEnrollment)
        .where(
            FinanceGrowProgramEnrollment.program_id == program.id,
            FinanceGrowProgramEnrollment.membership_id == membership_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if enrollment is None or enrollment.state != "requested":
        raise ValueError("grow_program_enrollment_not_decidable")
    request_version = session.get(FinanceGrowProgramVersion, enrollment.version_id)
    if request_version is None or request_version.enrollment_mode != "approval":
        raise ValueError("grow_program_enrollment_not_decidable")
    if decision == "approve":
        _require_grow_program_member_eligibility(
            program=program,
            version=request_version,
            membership=membership,
            expected_membership_id=membership_id,
            expected_identity_id=enrollment.identity_id,
        )
        _require_grow_capacity(session, program.id, current_version.capacity)
        enrollment.state = "enrolled"
        enrollment.enrolled_at = now
        enrollment.decided_by = actor_id
        enrollment.decided_at = now
    else:
        enrollment.state = "declined"
        enrollment.decided_by = actor_id
        enrollment.decided_at = now
    enrollment.state_revision += 1
    _audit_grow_enrollment(
        session,
        enrollment=enrollment,
        program=program,
        actor_id=actor_id,
        action="finance.grow.program_enrollment.decided",
        request_id=request_id,
    )
    return program, request_version, enrollment


def submit_grow_program_proposal(
    session: Session,
    *,
    proposer_organization_id: UUID,
    proposer_organization_kind: str,
    publisher_organization_id: UUID,
    publisher_organization_kind: str,
    proposer_identity_id: UUID,
    membership_id: UUID,
    content: GrowProgramContent,
    request_id: UUID,
) -> FinanceGrowProgramProposal:
    """Persist an immutable non-financial Group/CBO catalogue proposal."""
    require_transaction(session)
    if proposer_organization_kind not in {"cbo", "group"}:
        raise ValueError("grow_program_proposal_proposer_scope_invalid")
    if publisher_organization_kind not in {"foundation", "branch"}:
        raise ValueError("grow_program_proposal_publisher_scope_invalid")
    if content.recurring_contribution is not None:
        content.recurring_contribution.require_supported_schedule()
    proposal_id = uuid4()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=proposer_identity_id,
        action="finance.grow.program_proposal.submitted",
        resource_type="finance_grow_program_proposal",
        resource_id=proposal_id,
        scope_id=publisher_organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "purpose": "grow_program_proposal",
            "from_organization_id": str(proposer_organization_id),
            "to_organization_id": str(publisher_organization_id),
        },
    )
    proposal = FinanceGrowProgramProposal(
        id=proposal_id,
        proposer_organization_id=proposer_organization_id,
        proposer_organization_kind=proposer_organization_kind,
        publisher_organization_id=publisher_organization_id,
        publisher_organization_kind=publisher_organization_kind,
        proposer_identity_id=proposer_identity_id,
        membership_id=membership_id,
        title=content.title,
        objective=content.objective,
        sponsor=content.sponsor,
        eligibility=content.eligibility,
        eligibility_rules=grow_program_eligibility_rules_to_storage(content.eligibility_rules),
        capacity=content.capacity,
        enrollment_mode=content.enrollment_mode,
        enrollment_opens_at=content.enrollment_opens_at,
        enrollment_closes_at=content.enrollment_closes_at,
        schedule=content.schedule,
        budget_minor=content.budget_minor,
        currency="KES",
        benefits=content.benefits,
        terms=content.terms,
        recurring_contribution=(
            content.recurring_contribution.storage() if content.recurring_contribution else None
        ),
        state="submitted",
        state_revision=1,
        created_audit_id=audit.id,
    )
    session.add(proposal)
    session.flush()
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="finance_grow_program_proposal",
        resource_id=proposal.id,
    )
    return proposal


def decide_grow_program_proposal(
    session: Session,
    *,
    proposal_id: UUID,
    expected_revision: int,
    decision: str,
    decline_reason: str | None,
    actor_id: UUID,
    now: datetime,
    request_id: UUID,
) -> FinanceGrowProgramProposal:
    """Publish the submitted content or decline it under publisher scope."""
    require_transaction(session)
    proposal = session.scalar(
        select(FinanceGrowProgramProposal)
        .where(FinanceGrowProgramProposal.id == proposal_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if proposal is None:
        raise ValueError("grow_program_proposal_not_found")
    if proposal.state_revision != expected_revision:
        raise ValueError("grow_program_proposal_revision_conflict")
    if proposal.state != "submitted":
        raise ValueError("grow_program_proposal_not_reviewable")
    if decision not in {"publish", "decline"}:
        raise ValueError("grow_program_proposal_decision_invalid")
    if decision == "decline" and (
        decline_reason is None or not 10 <= len(decline_reason.strip()) <= 500
    ):
        raise ValueError("grow_program_proposal_decline_reason_invalid")
    if decision == "publish" and decline_reason is not None:
        raise ValueError("grow_program_proposal_decline_reason_invalid")

    program_id: UUID | None = None
    next_state: str
    next_decline_reason: str | None
    if decision == "publish":
        content = GrowProgramContent(
            title=proposal.title,
            objective=proposal.objective,
            sponsor=proposal.sponsor,
            eligibility=proposal.eligibility,
            eligibility_rules=(
                grow_program_eligibility_rules_from_storage(proposal.eligibility_rules)
                if proposal.eligibility_rules is not None
                else None
            ),
            capacity=proposal.capacity,
            enrollment_mode=proposal.enrollment_mode,
            enrollment_opens_at=proposal.enrollment_opens_at,
            enrollment_closes_at=proposal.enrollment_closes_at,
            schedule=proposal.schedule,
            budget_minor=proposal.budget_minor,
            benefits=proposal.benefits,
            terms=proposal.terms,
            recurring_contribution=grow_program_recurring_from_storage(
                proposal.recurring_contribution
            ),
        )
        program, _draft = create_grow_program_draft(
            session,
            publisher_organization_id=proposal.publisher_organization_id,
            publisher_organization_kind=proposal.publisher_organization_kind,
            actor_id=actor_id,
            content=content,
            request_id=request_id,
        )
        publish_grow_program_version(
            session,
            program_id=program.id,
            expected_version=1,
            actor_id=actor_id,
            request_id=request_id,
        )
        program_id = program.id
        next_state = "published"
        next_decline_reason = None
    else:
        next_state = "declined"
        next_decline_reason = decline_reason.strip() if decline_reason else None

    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action=f"finance.grow.program_proposal.{next_state}",
        resource_type="finance_grow_program_proposal",
        resource_id=proposal.id,
        scope_id=proposal.publisher_organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "purpose": "grow_program_proposal_review",
            "state": next_state,
            "version": proposal.state_revision + 1,
        },
    )
    proposal.state = next_state
    proposal.published_program_id = program_id
    proposal.decline_reason = next_decline_reason
    proposal.reviewed_by = actor_id
    proposal.reviewed_at = now
    proposal.decision_audit_id = audit.id
    proposal.state_revision += 1
    session.flush()
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="finance_grow_program_proposal",
        resource_id=proposal.id,
    )
    return proposal


def accept_grow_program_terms(
    session: Session,
    *,
    program_id: UUID,
    version_id: UUID,
    identity_id: UUID,
    membership_id: UUID,
    submitted_terms_sha256: str,
    actor_id: UUID,
    request_id: UUID,
) -> tuple[FinanceGrowProgramTermsAcceptance, bool]:
    """Record consent to the exact immutable terms for an enrolled member."""
    require_transaction(session)
    enrollment = session.scalar(
        select(FinanceGrowProgramEnrollment)
        .where(
            FinanceGrowProgramEnrollment.program_id == program_id,
            FinanceGrowProgramEnrollment.identity_id == identity_id,
            FinanceGrowProgramEnrollment.membership_id == membership_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if enrollment is None or enrollment.state != "enrolled":
        raise ValueError("grow_program_terms_enrollment_required")
    if enrollment.version_id != version_id:
        raise ValueError("grow_program_terms_version_conflict")
    version = session.scalar(
        select(FinanceGrowProgramVersion).where(
            FinanceGrowProgramVersion.id == version_id,
            FinanceGrowProgramVersion.program_id == program_id,
            FinanceGrowProgramVersion.state == "published",
        )
    )
    if version is None:
        raise ValueError("grow_program_terms_version_unavailable")
    expected_digest = grow_program_terms_digest(
        version.terms, grow_program_recurring_from_storage(version.recurring_contribution)
    )
    if not compare_digest(expected_digest, submitted_terms_sha256):
        raise ValueError("grow_program_terms_hash_conflict")
    existing = session.scalar(
        select(FinanceGrowProgramTermsAcceptance)
        .where(FinanceGrowProgramTermsAcceptance.enrollment_id == enrollment.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if existing is not None:
        return existing, False

    acceptance_id = uuid4()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action="finance.grow.program_terms.accepted",
        resource_type="finance_grow_program_terms_acceptance",
        resource_id=acceptance_id,
        scope_id=program_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "grow_program_terms_acceptance", "version": version.version},
    )
    acceptance = FinanceGrowProgramTermsAcceptance(
        id=acceptance_id,
        enrollment_id=enrollment.id,
        program_id=program_id,
        version_id=version_id,
        identity_id=identity_id,
        membership_id=membership_id,
        terms_sha256=expected_digest,
        created_audit_id=audit.id,
    )
    session.add(acceptance)
    session.flush()
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="finance_grow_program_terms_acceptance",
        resource_id=acceptance.id,
    )
    return acceptance, True
