"""Bounded deadline reminders for approved contribution-cycle participants."""

from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import Engine, and_, exists, func, or_, select, true
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import InstrumentedAttribute
from sqlalchemy.sql.elements import ColumnElement
from sqlalchemy.sql.selectable import ScalarSelect, Select

from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionCycleReminder,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionProgram,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.security.proofs import ProofProtector

_NOTICE_KINDS = {
    259_200: "finance.contribution.deadline_72h",
    86_400: "finance.contribution.deadline_24h",
    21_600: "finance.contribution.deadline_6h",
    3_600: "finance.contribution.deadline_1h",
}
_MAX_LIMIT = 500
type UUIDValue = UUID | InstrumentedAttribute[UUID | None]
type DateTimeValue = datetime | InstrumentedAttribute[datetime]


def _limit_is_valid(limit: int) -> bool:
    return type(limit) is int and 1 <= limit <= _MAX_LIMIT


def _net_paid_minor(cycle_id: UUIDValue, participation_id: UUIDValue) -> ScalarSelect[int]:
    return (
        select(
            func.coalesce(
                func.sum(
                    ContributionPaymentAllocation.amount_minor
                    - ContributionPaymentAllocation.refunded_minor
                ),
                0,
            )
        )
        .where(
            ContributionPaymentAllocation.cycle_id == cycle_id,
            ContributionPaymentAllocation.participation_id == participation_id,
        )
        .scalar_subquery()
    )


def _active_scope_membership(
    *, scope_id: UUIDValue, identity_id: UUIDValue, now: datetime
) -> ColumnElement[bool]:
    return exists(
        select(Membership.id)
        .select_from(Membership)
        .join(Organization, Organization.id == scope_id)
        .where(
            Membership.user_id == identity_id,
            Membership.state == "active",
            Membership.starts_at <= now,
            or_(Membership.expires_at.is_(None), Membership.expires_at > now),
            Organization.state == "active",
            or_(
                and_(Organization.kind == "cbo", Membership.cbo_id == Organization.id),
                and_(Organization.kind == "group", Membership.group_id == Organization.id),
            ),
        )
    )


def _has_missing_future_stage(
    *,
    due_at: DateTimeValue,
    snapshot_id: UUIDValue,
    now: datetime,
) -> ColumnElement[bool] | None:
    missing_stages = []
    for lead_time_seconds in _NOTICE_KINDS:
        future_stage: ColumnElement[bool] = true()
        if isinstance(due_at, datetime):
            if due_at < now + timedelta(seconds=lead_time_seconds):
                continue
        else:
            future_stage = due_at >= now + timedelta(seconds=lead_time_seconds)
        existing = exists(
            select(ContributionCycleReminder.id).where(
                ContributionCycleReminder.cycle_participation_id == snapshot_id,
                ContributionCycleReminder.due_at_snapshot == due_at,
                ContributionCycleReminder.lead_time_seconds == lead_time_seconds,
            )
        )
        missing_stages.append(and_(future_stage, ~existing))
    return or_(*missing_stages) if missing_stages else None


def _eligible_snapshots(
    *,
    program_id: UUIDValue,
    cycle_id: UUIDValue,
    scope_id: UUIDValue,
    due_at: DateTimeValue,
    now: datetime,
) -> Select[UUID] | None:
    not_fully_paid = ContributionCycleParticipation.assigned_minor > _net_paid_minor(
        cycle_id, ContributionCycleParticipation.participation_id
    )
    missing_stage = _has_missing_future_stage(
        due_at=due_at,
        snapshot_id=ContributionCycleParticipation.id,
        now=now,
    )
    conditions = [
        ContributionCycleParticipation.cycle_id == cycle_id,
        ContributionCycleParticipation.state == "enrolled",
        ContributionParticipation.program_id == program_id,
        ContributionParticipation.target_type == "member",
        ContributionParticipation.state == "approved",
        ContributionParticipation.identity_id.is_not(None),
        not_fully_paid,
        exists(
            select(Identity.id).where(
                Identity.id == ContributionParticipation.identity_id,
                Identity.status == "active",
            )
        ),
        _active_scope_membership(
            scope_id=scope_id,
            identity_id=ContributionParticipation.identity_id,
            now=now,
        ),
    ]
    if missing_stage is None:
        return None
    conditions.append(missing_stage)
    return (
        select(ContributionCycleParticipation.id)
        .join(
            ContributionParticipation,
            ContributionParticipation.id == ContributionCycleParticipation.participation_id,
        )
        .where(*conditions)
    )


def _cycle_candidates(session: Session, *, now: datetime, limit: int) -> list[tuple[UUID, UUID]]:
    eligible = _eligible_snapshots(
        program_id=ContributionProgram.id,
        cycle_id=ContributionCycle.id,
        scope_id=ContributionProgram.scope_organization_id,
        due_at=ContributionCycle.due_at,
        now=now,
    )
    if eligible is None:
        return []
    rows = session.execute(
        select(ContributionProgram.id, ContributionCycle.id)
        .join(ContributionCycle, ContributionCycle.program_id == ContributionProgram.id)
        .where(
            ContributionProgram.state == "active",
            ContributionProgram.program_type != "merry_go_round",
            ContributionCycle.state == "active",
            ContributionCycle.due_at > now,
            or_(ContributionCycle.starts_at.is_(None), ContributionCycle.starts_at <= now),
            eligible.exists(),
        )
        .order_by(ContributionProgram.id, ContributionCycle.due_at, ContributionCycle.id)
        .limit(limit)
    )
    return [(program_id, cycle_id) for program_id, cycle_id in rows]


def schedule_missing_contribution_cycle_reminders(
    session: Session, *, now: datetime, limit: int = 50
) -> int:
    """Schedule missing future stages for at most ``limit`` member snapshots."""
    require_transaction(session)
    if not _limit_is_valid(limit):
        raise ValueError("finance_contribution_cycle_reminder_limit_invalid")
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("finance_contribution_cycle_reminder_timezone_required")

    candidates = _cycle_candidates(session, now=now, limit=limit)
    remaining = limit
    scheduled = 0
    for candidate_index, (program_id, cycle_id) in enumerate(candidates):
        if remaining <= 0:
            break
        program = session.scalar(
            select(ContributionProgram)
            .where(
                ContributionProgram.id == program_id,
                ContributionProgram.state == "active",
                ContributionProgram.program_type != "merry_go_round",
            )
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )
        if program is None:
            continue
        cycle = session.scalar(
            select(ContributionCycle)
            .where(
                ContributionCycle.id == cycle_id,
                ContributionCycle.program_id == program.id,
                ContributionCycle.state == "active",
                ContributionCycle.due_at > now,
                or_(ContributionCycle.starts_at.is_(None), ContributionCycle.starts_at <= now),
            )
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )
        if cycle is None:
            continue

        cycles_remaining = len(candidates) - candidate_index
        snapshot_limit = max(1, remaining // cycles_remaining)
        eligible = _eligible_snapshots(
            program_id=program.id,
            cycle_id=cycle.id,
            scope_id=program.scope_organization_id,
            due_at=cycle.due_at,
            now=now,
        )
        if eligible is None:
            continue
        candidate_snapshot_ids = list(
            session.scalars(
                eligible.order_by(ContributionCycleParticipation.id).limit(snapshot_limit)
            )
        )
        if not candidate_snapshot_ids:
            continue
        snapshots = list(
            session.scalars(
                select(ContributionCycleParticipation)
                .where(ContributionCycleParticipation.id.in_(candidate_snapshot_ids))
                .order_by(ContributionCycleParticipation.id)
                .with_for_update(skip_locked=True)
                .execution_options(populate_existing=True)
            )
        )
        remaining -= len(snapshots)
        for snapshot in snapshots:
            for lead_time_seconds in _NOTICE_KINDS:
                scheduled_at = cycle.due_at - timedelta(seconds=lead_time_seconds)
                if scheduled_at < now:
                    continue
                inserted_id = session.scalar(
                    pg_insert(ContributionCycleReminder)
                    .values(
                        cycle_participation_id=snapshot.id,
                        due_at_snapshot=cycle.due_at,
                        lead_time_seconds=lead_time_seconds,
                        scheduled_at=scheduled_at,
                        state="pending",
                    )
                    .on_conflict_do_nothing(constraint="uq_cycle_reminder_stage")
                    .returning(ContributionCycleReminder.id)
                )
                scheduled += inserted_id is not None
    return scheduled


def _pending_cycle_candidates(
    session: Session, *, now: datetime, limit: int
) -> list[tuple[UUID, UUID]]:
    rows = session.execute(
        select(ContributionProgram.id, ContributionCycle.id)
        .join(ContributionCycle, ContributionCycle.program_id == ContributionProgram.id)
        .join(
            ContributionCycleParticipation,
            ContributionCycleParticipation.cycle_id == ContributionCycle.id,
        )
        .join(
            ContributionCycleReminder,
            ContributionCycleReminder.cycle_participation_id == ContributionCycleParticipation.id,
        )
        .where(
            ContributionCycleReminder.state == "pending",
            ContributionCycleReminder.scheduled_at <= now,
        )
        .group_by(ContributionProgram.id, ContributionCycle.id)
        .order_by(
            func.min(ContributionCycleReminder.scheduled_at),
            ContributionProgram.id,
            ContributionCycle.id,
        )
        .limit(limit)
    )
    return [(program_id, cycle_id) for program_id, cycle_id in rows]


def _due_participant_refs(
    session: Session, *, cycle_id: UUID, now: datetime, limit: int
) -> list[tuple[UUID, UUID]]:
    rows = session.execute(
        select(ContributionCycleParticipation.id, ContributionParticipation.id)
        .join(
            ContributionParticipation,
            ContributionParticipation.id == ContributionCycleParticipation.participation_id,
        )
        .join(
            ContributionCycleReminder,
            ContributionCycleReminder.cycle_participation_id == ContributionCycleParticipation.id,
        )
        .where(
            ContributionCycleParticipation.cycle_id == cycle_id,
            ContributionCycleReminder.state == "pending",
            ContributionCycleReminder.scheduled_at <= now,
        )
        .group_by(ContributionCycleParticipation.id, ContributionParticipation.id)
        .order_by(
            func.min(ContributionCycleReminder.scheduled_at),
            ContributionParticipation.id,
            ContributionCycleParticipation.id,
        )
        .limit(limit)
    )
    return [(snapshot_id, participation_id) for snapshot_id, participation_id in rows]


def _active_member_identity(
    session: Session,
    *,
    program: ContributionProgram,
    identity_id: UUID,
    now: datetime,
) -> Identity | None:
    identity = session.scalar(
        select(Identity)
        .where(Identity.id == identity_id, Identity.status == "active")
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    if identity is None:
        return None
    membership_id = session.scalar(
        select(Membership.id)
        .select_from(Membership)
        .join(Organization, Organization.id == program.scope_organization_id)
        .where(
            Membership.user_id == identity_id,
            Membership.state == "active",
            Membership.starts_at <= now,
            or_(Membership.expires_at.is_(None), Membership.expires_at > now),
            Organization.state == "active",
            or_(
                and_(Organization.kind == "cbo", Membership.cbo_id == Organization.id),
                and_(Organization.kind == "group", Membership.group_id == Organization.id),
            ),
        )
        .with_for_update(read=True, of=Membership)
    )
    return identity if membership_id is not None else None


def _skip_reminder(reminder: ContributionCycleReminder, *, now: datetime) -> None:
    reminder.state = "skipped"
    reminder.completed_at = now


def dispatch_contribution_cycle_reminders(
    engine: Engine, protector: ProofProtector, *, limit: int = 50
) -> int:
    """Schedule and atomically deliver at most ``limit`` due reminder rows."""
    if not _limit_is_valid(limit):
        raise ValueError("finance_contribution_cycle_reminder_limit_invalid")
    processed = 0
    with Session(engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("finance_clock_unavailable")
        schedule_missing_contribution_cycle_reminders(session, now=now, limit=limit)

        candidates = _pending_cycle_candidates(session, now=now, limit=limit)
        for program_id, cycle_id in candidates:
            if processed >= limit:
                break
            program = session.scalar(
                select(ContributionProgram)
                .where(ContributionProgram.id == program_id)
                .with_for_update(skip_locked=True)
                .execution_options(populate_existing=True)
            )
            if program is None:
                continue
            cycle = session.scalar(
                select(ContributionCycle)
                .where(
                    ContributionCycle.id == cycle_id,
                    ContributionCycle.program_id == program_id,
                )
                .with_for_update(skip_locked=True)
                .execution_options(populate_existing=True)
            )
            if cycle is None:
                continue

            due_refs = _due_participant_refs(
                session, cycle_id=cycle.id, now=now, limit=limit - processed
            )
            if not due_refs:
                continue
            participation_ids = sorted({participation_id for _, participation_id in due_refs})
            participations = list(
                session.scalars(
                    select(ContributionParticipation)
                    .where(
                        ContributionParticipation.id.in_(participation_ids),
                        ContributionParticipation.program_id == program.id,
                    )
                    .order_by(ContributionParticipation.id)
                    .with_for_update(skip_locked=True)
                    .execution_options(populate_existing=True)
                )
            )
            locked_participation_ids = {row.id for row in participations}
            snapshot_ids = [
                snapshot_id
                for snapshot_id, participation_id in due_refs
                if participation_id in locked_participation_ids
            ]
            snapshots = list(
                session.scalars(
                    select(ContributionCycleParticipation)
                    .where(
                        ContributionCycleParticipation.id.in_(snapshot_ids),
                        ContributionCycleParticipation.cycle_id == cycle.id,
                    )
                    .order_by(
                        ContributionCycleParticipation.participation_id,
                        ContributionCycleParticipation.id,
                    )
                    .with_for_update(skip_locked=True)
                    .execution_options(populate_existing=True)
                )
            )
            participation_by_id = {row.id: row for row in participations}
            for snapshot in snapshots:
                if processed >= limit:
                    break
                reminders = list(
                    session.scalars(
                        select(ContributionCycleReminder)
                        .where(
                            ContributionCycleReminder.cycle_participation_id == snapshot.id,
                            ContributionCycleReminder.state == "pending",
                            ContributionCycleReminder.scheduled_at <= now,
                        )
                        .order_by(
                            ContributionCycleReminder.scheduled_at,
                            ContributionCycleReminder.id,
                        )
                        .limit(limit - processed)
                        .with_for_update(skip_locked=True)
                        .execution_options(populate_existing=True)
                    )
                )
                participation = participation_by_id.get(snapshot.participation_id)
                for reminder in reminders:
                    notice_kind = _NOTICE_KINDS.get(reminder.lead_time_seconds)
                    if notice_kind is None:
                        raise RuntimeError("finance_contribution_cycle_reminder_stage_invalid")
                    if (
                        program.state != "active"
                        or program.program_type == "merry_go_round"
                        or cycle.state != "active"
                        or (cycle.starts_at is not None and cycle.starts_at > now)
                        or cycle.due_at <= now
                        or reminder.due_at_snapshot != cycle.due_at
                        or snapshot.state != "enrolled"
                        or participation is None
                        or participation.target_type != "member"
                        or participation.state != "approved"
                        or participation.identity_id is None
                        or snapshot.assigned_minor
                        <= int(
                            session.scalar(
                                select(_net_paid_minor(cycle.id, snapshot.participation_id))
                            )
                            or 0
                        )
                    ):
                        _skip_reminder(reminder, now=now)
                        processed += 1
                        continue

                    identity = _active_member_identity(
                        session,
                        program=program,
                        identity_id=participation.identity_id,
                        now=now,
                    )
                    if identity is None:
                        _skip_reminder(reminder, now=now)
                        processed += 1
                        continue

                    audit = append_audit(
                        session,
                        actor_type="system",
                        action=notice_kind,
                        resource_type="finance_contribution_cycle_participation",
                        resource_id=snapshot.id,
                        scope_id=program.scope_organization_id,
                        request_id=uuid4(),
                        outcome="success",
                        details={
                            "purpose": "contribution_deadline",
                            "count": reminder.lead_time_seconds,
                        },
                    )
                    event = NotificationEvent(
                        event_id=audit.id,
                        recipient_id=identity.id,
                        audience=Audience.CLIENT,
                        notice_kind=notice_kind,
                        resource_type="finance_contribution_cycle_participation",
                        resource_id=snapshot.id,
                        organization_id=program.scope_organization_id,
                    )
                    NotificationInboxService(session).enqueue(event, audit_record_id=audit.id)
                    SqlEmailQueue(session, protector).enqueue_event_email(
                        recipient=identity.email,
                        event=event,
                        audit_record_id=audit.id,
                    )
                    reminder.state = "completed"
                    reminder.completed_at = now
                    processed += 1
    return processed
