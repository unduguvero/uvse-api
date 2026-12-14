"""Fenced durable worker for immediately payable Merry-Go-Round pots."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import Engine, String, cast, func, literal, or_, select
from sqlalchemy.orm import Session, aliased

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionPayout,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import (
    auto_post_merry_go_round_payout,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient, MerryGoRoundRound
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.contracts import (
    OrganizationAuthority,
    OrganizationKind,
    ScopedRole,
)
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.jobs.models import DurableJob
from uvse_api.infrastructure.jobs.service import (
    JobLease,
    claim_jobs,
    enqueue_job,
    execute_job,
    retry_job,
)
from uvse_api.infrastructure.security.proofs import ProofProtector

_JOB_TYPE = "finance.merry_go_round.payout"
_JOB_KEY_PREFIX = "mgr-payout:"
_SUBJECT_TYPE = "contribution_cycle"
_PAYOUT_DEPENDENCY_ERRORS = {
    "contribution_cycle_not_releasable",
    "merry_go_round_recipient_obligation_unsettled",
    "merry_go_round_recipient_unavailable",
}


def _enqueue_ready_cycles(session: Session, *, limit: int) -> int:
    """Repair missing enqueue events for fully funded cycles without a held or posted payout."""
    # Every existing stable key owns its cycle's payout attempt, including dead letters.
    existing_job = (
        select(1)
        .where(
            DurableJob.job_type == _JOB_TYPE,
            DurableJob.dedupe_key == literal(_JOB_KEY_PREFIX) + cast(ContributionCycle.id, String),
        )
        .correlate(ContributionCycle)
        .exists()
    )
    rows = session.execute(
        select(ContributionCycle, ContributionProgram.scope_organization_id)
        .join(ContributionProgram, ContributionProgram.id == ContributionCycle.program_id)
        .outerjoin(ContributionPayout, ContributionPayout.cycle_id == ContributionCycle.id)
        .where(
            ContributionProgram.program_type == "merry_go_round",
            ContributionProgram.state == "active",
            ContributionCycle.state.in_(("active", "release_pending")),
            ContributionCycle.collected_minor >= ContributionCycle.target_minor,
            ~existing_job,
            or_(
                ContributionPayout.id.is_(None),
                ContributionPayout.state.in_(("pending_approval", "approved")),
            ),
        )
        .order_by(ContributionCycle.id)
        .limit(limit)
        .with_for_update(of=ContributionCycle, skip_locked=True)
        .execution_options(populate_existing=True)
    ).all()
    for cycle, scope_id in rows:
        enqueue_job(
            session,
            job_type=_JOB_TYPE,
            dedupe_key=f"{_JOB_KEY_PREFIX}{cycle.id}",
            subject_type=_SUBJECT_TYPE,
            subject_id=cycle.id,
            scope_id=scope_id,
            correlation_id=cycle.id,
        )
    return len(rows)


def _recipient_is_active(
    session: Session,
    authority: OrganizationAuthority,
    identity_id: UUID,
    membership_id: UUID,
    scope_id: UUID,
    now: datetime,
) -> bool:
    identity = session.scalar(
        select(Identity)
        .where(Identity.id == identity_id, Identity.status == "active")
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    membership = authority.membership(membership_id, identity_id, now=now, lock=True)
    return (
        identity is not None
        and membership is not None
        and membership.scope.organization_id == scope_id
        and membership.scope.kind is OrganizationKind.GROUP
    )


def _notify(
    session: Session,
    protector: ProofProtector,
    *,
    recipient_id: UUID,
    audience: Audience,
    notice_kind: str,
    resource_id: UUID,
    scope_id: UUID,
    audit_id: UUID,
) -> None:
    event = NotificationEvent(
        event_id=audit_id,
        recipient_id=recipient_id,
        audience=audience,
        notice_kind=notice_kind,
        resource_type="contribution_cycle",
        resource_id=resource_id,
        organization_id=scope_id,
    )
    NotificationInboxService(session).enqueue(event, audit_record_id=audit_id)
    identity = session.get(Identity, recipient_id, populate_existing=True)
    if identity is None:
        raise RuntimeError("merry_go_round_notification_recipient_unavailable")
    SqlEmailQueue(session, protector).enqueue_event_email(
        recipient=identity.email,
        event=event,
        audit_record_id=audit_id,
    )


def _notify_completion(
    session: Session,
    protector: ProofProtector,
    *,
    payout: ContributionPayout,
    cycle: ContributionCycle,
    program: ContributionProgram,
) -> None:
    batch = session.get(FinanceJournalBatch, payout.journal_batch_id)
    audit = session.get(AuditRecord, batch.audit_record_id) if batch is not None else None
    if audit is None:
        raise RuntimeError("merry_go_round_payout_audit_unavailable")
    assigned = aliased(MerryGoRoundRecipient)
    recipient = MerryGoRoundRecipient
    recipient_ids = session.scalars(
        select(recipient.identity_id)
        .join(
            assigned,
            (assigned.program_id == recipient.program_id)
            & (assigned.rotation_number == recipient.rotation_number),
        )
        .join(MerryGoRoundRound, MerryGoRoundRound.recipient_id == assigned.id)
        .join(Identity, Identity.id == recipient.identity_id)
        .where(
            MerryGoRoundRound.program_id == program.id,
            MerryGoRoundRound.cycle_id == cycle.id,
            Identity.status == "active",
        )
        .order_by(recipient.identity_id)
    )
    for recipient_id in recipient_ids:
        _notify(
            session,
            protector,
            recipient_id=recipient_id,
            audience=Audience.CLIENT,
            notice_kind="finance.contribution.merry_go_round.cycle_completed",
            resource_id=cycle.id,
            scope_id=program.scope_organization_id,
            audit_id=audit.id,
        )


def _notify_reviewers(
    session: Session,
    protector: ProofProtector,
    *,
    cycle: ContributionCycle,
    program: ContributionProgram,
    authority: OrganizationAuthority,
) -> None:
    audit = session.scalar(
        select(AuditRecord)
        .where(
            AuditRecord.action == "finance.contribution.payout_held_for_review",
            AuditRecord.resource_type == _SUBJECT_TYPE,
            AuditRecord.resource_id == cycle.id,
        )
        .order_by(AuditRecord.occurred_at.desc(), AuditRecord.id.desc())
        .limit(1)
    )
    group_scope = authority.scope(program.scope_organization_id)
    if audit is None or group_scope is None or group_scope.kind is not OrganizationKind.GROUP:
        raise RuntimeError("merry_go_round_payout_review_scope_unavailable")
    branch_id = next(
        (
            candidate_id
            for candidate_id in group_scope.ancestry
            if (scope := authority.scope(candidate_id)) is not None
            and scope.kind is OrganizationKind.BRANCH
        ),
        None,
    )
    if branch_id is None:
        raise RuntimeError("merry_go_round_payout_review_scope_unavailable")
    now = session.scalar(select(func.clock_timestamp()))
    if now is None:
        raise RuntimeError("finance_clock_unavailable")
    reviewer_scopes = (
        (group_scope.organization_id, ScopedRole.GROUP_LEADER),
        (branch_id, ScopedRole.BRANCH_ADMIN),
    )
    notified: set[UUID] = set()
    for reviewer_scope_id, role in reviewer_scopes:
        for assignment in authority.assignments_for_scope(reviewer_scope_id, role, now=now):
            if assignment.user_id in notified:
                continue
            _notify(
                session,
                protector,
                recipient_id=assignment.user_id,
                audience=Audience.ADMIN,
                notice_kind="finance.contribution.merry_go_round.payout_held",
                resource_id=cycle.id,
                scope_id=program.scope_organization_id,
                audit_id=audit.id,
            )
            notified.add(assignment.user_id)


def _execute_payout(session: Session, lease: JobLease) -> tuple[str, UUID]:
    if lease.subject_type != _SUBJECT_TYPE:
        raise ValueError("merry_go_round_payout_job_reference_invalid")
    authority = SqlOrganizationAuthority(session)
    payout = auto_post_merry_go_round_payout(
        session,
        cycle_id=lease.subject_id,
        request_id=lease.job_id,
        authority=authority,
        recipient_is_active=lambda identity_id, membership_id, scope_id, now: _recipient_is_active(
            session, authority, identity_id, membership_id, scope_id, now
        ),
    )
    return "contribution_payout", payout.id


def _execute_with_notifications(
    session: Session, lease: JobLease, protector: ProofProtector
) -> tuple[str, UUID]:
    result_type, result_id = _execute_payout(session, lease)
    payout = session.get(ContributionPayout, result_id)
    cycle = session.get(ContributionCycle, payout.cycle_id) if payout is not None else None
    program = session.get(ContributionProgram, cycle.program_id) if cycle is not None else None
    if payout is None or cycle is None or program is None:
        raise RuntimeError("merry_go_round_payout_result_unavailable")
    authority = SqlOrganizationAuthority(session)
    if payout.state == "posted":
        _notify_completion(
            session,
            protector,
            payout=payout,
            cycle=cycle,
            program=program,
        )
    elif payout.state == "held_for_review":
        _notify_reviewers(
            session,
            protector,
            cycle=cycle,
            program=program,
            authority=authority,
        )
    return result_type, result_id


def dispatch_merry_go_round_payout_jobs(
    engine: Engine,
    protector: ProofProtector,
    *,
    worker_id: str = "finance.merry-go-round",
    limit: int = 25,
) -> int:
    """Repair, claim and atomically post due MGR payouts in one bounded database batch."""
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("merry_go_round_payout_limit_invalid")
    processed = 0
    with Session(engine) as session, session.begin():
        _enqueue_ready_cycles(session, limit=limit)
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("finance_clock_unavailable")
        leases = claim_jobs(
            session,
            worker_id=worker_id,
            now=now,
            limit=limit,
            job_type=_JOB_TYPE,
        )
        for lease in leases:
            try:
                if not execute_job(
                    session,
                    lease,
                    lambda current_session, current_lease: _execute_with_notifications(
                        current_session, current_lease, protector
                    ),
                ):
                    continue
                processed += 1
            except ValueError as error:
                error_code: Literal[
                    "dependency_unavailable", "permanent_rejection", "handler_failed"
                ]
                if str(error) in _PAYOUT_DEPENDENCY_ERRORS:
                    error_code = "dependency_unavailable"
                elif str(error) == "merry_go_round_payout_job_reference_invalid":
                    error_code = "permanent_rejection"
                else:
                    error_code = "handler_failed"
                retry_job(session, lease, error_code=error_code)
                processed += 1
            except RuntimeError:
                retry_job(session, lease, error_code="handler_failed")
                processed += 1
    return processed
