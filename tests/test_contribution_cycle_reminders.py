"""Bounded contribution-cycle reminder scheduling and delivery."""

import base64
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timedelta
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, update
from sqlalchemy.orm import Session
from test_contribution_programs_schema import _accounting_goal_admission

from uvse_api.api.journeys.finance_contribution_cycle_reminders import (
    dispatch_contribution_cycle_reminders,
    schedule_missing_contribution_cycle_reminders,
)
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionCycleReminder,
    ContributionParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import (
    ensure_branch_escrow,
    post_contribution_payment,
)
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.outbox.models import OutboxEvent
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.infrastructure.workers import monitoring


@dataclass(frozen=True)
class CycleSeed:
    program_id: UUID
    cycle_id: UUID
    scope_id: UUID
    branch_id: UUID
    participation_ids: dict[str, UUID]
    snapshot_ids: dict[str, UUID]
    identity_ids: dict[str, UUID]


def _seed_cycle(
    session: Session,
    *,
    now: datetime,
    members: tuple[str, ...] = ("unpaid",),
    program_type: str = "personal_goal",
    due_after: timedelta = timedelta(days=5),
) -> CycleSeed:
    foundation = Organization(kind="foundation", name=f"Reminder Foundation {uuid4().hex[:8]}")
    session.add(foundation)
    session.flush()
    branch = Organization(
        kind="branch",
        name=f"Reminder Branch {uuid4().hex[:8]}",
        parent_id=foundation.id,
        parent_kind="foundation",
    )
    session.add(branch)
    session.flush()
    cbo = Organization(
        kind="cbo",
        name=f"Reminder CBO {uuid4().hex[:8]}",
        parent_id=branch.id,
        parent_kind="branch",
    )
    other_cbo = Organization(
        kind="cbo",
        name=f"Other Reminder CBO {uuid4().hex[:8]}",
        parent_id=branch.id,
        parent_kind="branch",
    )
    session.add_all((cbo, other_cbo))
    session.flush()
    escrow = ensure_branch_escrow(
        session,
        authority=SqlOrganizationAuthority(session),
        branch_organization_id=branch.id,
    )
    identities: dict[str, Identity] = {}
    for label in members:
        identity = create_identity(
            session,
            email=f"cycle-reminder-{label}-{uuid4().hex[:8]}@example.com",
            request_id=uuid4(),
        )
        identity.status = "active"
        identity.activated_at = now - timedelta(days=30)
        identities[label] = identity
    owner = next(iter(identities.values()))
    program = ContributionProgram(
        owner_type="member",
        owner_identity_id=owner.id,
        scope_organization_id=cbo.id,
        initiator_identity_id=owner.id,
        program_type=program_type,
        funding_mode="rotation" if program_type == "merry_go_round" else "fixed_total",
        title="Cycle reminder test",
        beneficiary_type="member",
        beneficiary_identity_id=owner.id,
        recurrence="weekly" if program_type == "merry_go_round" else None,
        state="active",
        version=1,
    )
    session.add(program)
    session.flush()
    cycle = ContributionCycle(
        program_id=program.id,
        cycle_number=1,
        program_version=1,
        target_minor=len(members) * 100,
        state="active",
        escrow_account_id=escrow.id,
        starts_at=now - timedelta(days=1),
        due_at=now + due_after,
    )
    session.add(cycle)
    session.flush()
    participation_ids: dict[str, UUID] = {}
    snapshot_ids: dict[str, UUID] = {}
    identity_ids: dict[str, UUID] = {}
    for label, identity in identities.items():
        membership_cbo_id = other_cbo.id if label == "wrong_scope" else cbo.id
        membership_state = "revoked" if label == "inactive" else "active"
        session.add(
            Membership(
                user_id=identity.id,
                cbo_id=membership_cbo_id,
                group_id=None,
                group_parent_id=None,
                state=membership_state,
                starts_at=now - timedelta(days=30),
                revoked_at=now - timedelta(days=1) if membership_state == "revoked" else None,
            )
        )
        participation = ContributionParticipation(
            program_id=program.id,
            target_type="member",
            identity_id=identity.id,
            state="approved",
            assigned_minor=100,
        )
        session.add(participation)
        session.flush()
        snapshot = ContributionCycleParticipation(
            cycle_id=cycle.id,
            participation_id=participation.id,
            assigned_minor=100,
            state="opted_out" if label == "opted_out" else "enrolled",
        )
        session.add(snapshot)
        session.flush()
        participation_ids[label] = participation.id
        snapshot_ids[label] = snapshot.id
        identity_ids[label] = identity.id
    session.flush()
    return CycleSeed(
        program_id=program.id,
        cycle_id=cycle.id,
        scope_id=cbo.id,
        branch_id=branch.id,
        participation_ids=participation_ids,
        snapshot_ids=snapshot_ids,
        identity_ids=identity_ids,
    )


def _protector() -> ProofProtector:
    return ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "r" * 64)


def _fund_and_pay(session: Session, seed: CycleSeed, *, member: str) -> None:
    identity_id = seed.identity_ids[member]
    wallet = ensure_personal_wallet(session, identity_id=identity_id)
    cash = ensure_account(
        session,
        code=f"finance:test:cycle-reminder:{uuid4()}",
        name="Cycle reminder test cash",
        account_type="asset",
        normal_side="debit",
    )
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.test.fund_wallet",
        resource_type="finance_wallet",
        resource_id=wallet.id,
        request_id=uuid4(),
        outcome="success",
    )
    post_journal(
        session,
        source_type="finance.test.cycle_reminder_funding",
        source_id=uuid4(),
        audit_record_id=audit.id,
        lines=(
            JournalLine(cash, "debit", 100),
            JournalLine(wallet.ledger_account_id, "credit", 100),
        ),
    )
    post_contribution_payment(
        session,
        payer_identity_id=identity_id,
        source_wallet_id=wallet.id,
        participation_id=seed.participation_ids[member],
        cycle_id=seed.cycle_id,
        amount_minor=100,
        idempotency_key=uuid4(),
        request_id=uuid4(),
        admit_personal_goal=_accounting_goal_admission(session),
    )


@pytest.mark.postgres
def test_scheduler_is_idempotent_for_new_members_and_snapshots_extensions(
    pg_engine: Engine,
) -> None:
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        seed = _seed_cycle(session, now=now, members=("first",))
        assert schedule_missing_contribution_cycle_reminders(session, now=now, limit=10) == 4
        assert schedule_missing_contribution_cycle_reminders(session, now=now, limit=10) == 0

        second = create_identity(
            session,
            email=f"cycle-reminder-second-{uuid4().hex[:8]}@example.com",
            request_id=uuid4(),
        )
        second.status = "active"
        second.activated_at = now - timedelta(days=30)
        session.add(
            Membership(
                user_id=second.id,
                cbo_id=seed.scope_id,
                group_id=None,
                group_parent_id=None,
                state="active",
                starts_at=now - timedelta(days=30),
            )
        )
        participation = ContributionParticipation(
            program_id=seed.program_id,
            target_type="member",
            identity_id=second.id,
            state="approved",
            assigned_minor=100,
        )
        session.add(participation)
        session.flush()
        snapshot = ContributionCycleParticipation(
            cycle_id=seed.cycle_id,
            participation_id=participation.id,
            assigned_minor=100,
        )
        session.add(snapshot)
        session.flush()
        assert schedule_missing_contribution_cycle_reminders(session, now=now, limit=10) == 4

        cycle = session.get(ContributionCycle, seed.cycle_id)
        assert cycle is not None
        old_due_at = cycle.due_at
        cycle.due_at = old_due_at + timedelta(days=4)
        assert schedule_missing_contribution_cycle_reminders(session, now=now, limit=10) == 8
        rows = list(
            session.scalars(
                select(ContributionCycleReminder).where(
                    ContributionCycleReminder.cycle_participation_id.in_(
                        (seed.snapshot_ids["first"], snapshot.id)
                    )
                )
            )
        )
        assert len(rows) == 16
        assert {row.due_at_snapshot for row in rows} == {old_due_at, cycle.due_at}


@pytest.mark.postgres
def test_scheduler_excludes_inactive_opted_out_wrong_scope_and_paid_members(
    pg_engine: Engine,
) -> None:
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        seed = _seed_cycle(
            session,
            now=now,
            members=("inactive", "opted_out", "wrong_scope", "paid"),
        )
        _fund_and_pay(session, seed, member="paid")
        assert schedule_missing_contribution_cycle_reminders(session, now=now, limit=10) == 0

        merry = _seed_cycle(session, now=now, members=("merry",), program_type="merry_go_round")
        assert schedule_missing_contribution_cycle_reminders(session, now=now, limit=10) == 4
        assert (
            session.scalar(
                select(func.count()).where(
                    ContributionCycleReminder.cycle_participation_id.in_(
                        tuple(seed.snapshot_ids.values()),
                    )
                )
            )
            == 0
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    ContributionCycleReminder.cycle_participation_id.in_(
                        tuple(merry.snapshot_ids.values()),
                    )
                )
            )
            == 4
        )


@pytest.mark.postgres
def test_dispatch_delivers_merry_go_round_contribution_reminders(pg_engine: Engine) -> None:
    protector = _protector()
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        seed = _seed_cycle(
            session,
            now=now,
            members=("merry",),
            program_type="merry_go_round",
        )
        assert schedule_missing_contribution_cycle_reminders(session, now=now, limit=10) == 4
        session.execute(
            update(ContributionCycleReminder)
            .where(ContributionCycleReminder.cycle_participation_id == seed.snapshot_ids["merry"])
            .values(scheduled_at=now - timedelta(seconds=1))
        )

    assert dispatch_contribution_cycle_reminders(pg_engine, protector, limit=10) == 4
    with Session(pg_engine) as session:
        reminders = list(
            session.scalars(
                select(ContributionCycleReminder).where(
                    ContributionCycleReminder.cycle_participation_id == seed.snapshot_ids["merry"]
                )
            )
        )
        assert len(reminders) == 4
        assert all(reminder.state == "completed" for reminder in reminders)
        notices = list(
            session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.recipient_id == seed.identity_ids["merry"],
                    NotificationInboxItem.notice_kind.like("finance.contribution.deadline_%"),
                )
            )
        )
        assert {notice.notice_kind for notice in notices} == {
            "finance.contribution.deadline_72h",
            "finance.contribution.deadline_24h",
            "finance.contribution.deadline_6h",
            "finance.contribution.deadline_1h",
        }


@pytest.mark.postgres
def test_scheduler_excludes_cycle_before_start(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        seed = _seed_cycle(session, now=now)
        cycle = session.get(ContributionCycle, seed.cycle_id)
        assert cycle is not None
        cycle.starts_at = now + timedelta(minutes=1)

        assert schedule_missing_contribution_cycle_reminders(session, now=now, limit=10) == 0
        assert (
            session.scalar(
                select(func.count()).where(
                    ContributionCycleReminder.cycle_participation_id == seed.snapshot_ids["unpaid"]
                )
            )
            == 0
        )


@pytest.mark.postgres
def test_dispatch_suppresses_fully_paid_participant(pg_engine: Engine) -> None:
    protector = _protector()
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        seed = _seed_cycle(session, now=now, members=("paid",))
        assert schedule_missing_contribution_cycle_reminders(session, now=now, limit=10) == 4
        _fund_and_pay(session, seed, member="paid")
        reminder_now = session.scalar(select(func.clock_timestamp()))
        assert reminder_now is not None
        session.execute(
            update(ContributionCycleReminder)
            .where(ContributionCycleReminder.cycle_participation_id == seed.snapshot_ids["paid"])
            .values(scheduled_at=reminder_now - timedelta(seconds=1))
        )

    assert dispatch_contribution_cycle_reminders(pg_engine, protector, limit=10) == 4
    with Session(pg_engine) as session:
        rows = list(
            session.scalars(
                select(ContributionCycleReminder).where(
                    ContributionCycleReminder.cycle_participation_id == seed.snapshot_ids["paid"]
                )
            )
        )
        assert len(rows) == 4
        assert all(row.state == "skipped" for row in rows)
        assert (
            session.scalar(
                select(func.count()).where(
                    NotificationInboxItem.recipient_id == seed.identity_ids["paid"],
                    NotificationInboxItem.notice_kind.like("finance.contribution.deadline_%"),
                )
            )
            == 0
        )


@pytest.mark.postgres
def test_dispatch_skips_old_deadline_snapshot_after_extension(pg_engine: Engine) -> None:
    protector = _protector()
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        seed = _seed_cycle(session, now=now, members=("unpaid",))
        assert schedule_missing_contribution_cycle_reminders(session, now=now, limit=10) == 4
        cycle = session.get(ContributionCycle, seed.cycle_id)
        assert cycle is not None
        old_due_at = cycle.due_at
        cycle.due_at = old_due_at + timedelta(days=4)
        reminder_now = session.scalar(select(func.clock_timestamp()))
        assert reminder_now is not None
        session.execute(
            update(ContributionCycleReminder)
            .where(ContributionCycleReminder.cycle_participation_id == seed.snapshot_ids["unpaid"])
            .values(scheduled_at=reminder_now - timedelta(seconds=1))
        )

    assert dispatch_contribution_cycle_reminders(pg_engine, protector, limit=10) == 4
    with Session(pg_engine) as session:
        rows = list(
            session.scalars(
                select(ContributionCycleReminder).where(
                    ContributionCycleReminder.cycle_participation_id == seed.snapshot_ids["unpaid"]
                )
            )
        )
        assert len(rows) == 8
        assert (
            sum(row.due_at_snapshot == old_due_at and row.state == "skipped" for row in rows) == 4
        )
        assert (
            sum(row.due_at_snapshot != old_due_at and row.state == "pending" for row in rows) == 4
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    NotificationInboxItem.recipient_id == seed.identity_ids["unpaid"],
                    NotificationInboxItem.notice_kind.like("finance.contribution.deadline_%"),
                )
            )
            == 0
        )


@pytest.mark.postgres
@pytest.mark.parametrize("disabled_target", ("program", "cycle", "membership", "before_start"))
def test_dispatch_suppresses_inactive_program_cycle_or_membership(
    pg_engine: Engine, disabled_target: str
) -> None:
    protector = _protector()
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        seed = _seed_cycle(
            session,
            now=now,
            members=("unpaid",),
            due_after=timedelta(days=3),
        )
        assert (
            schedule_missing_contribution_cycle_reminders(
                session, now=now - timedelta(seconds=1), limit=10
            )
            == 4
        )
        reminder = session.scalar(
            select(ContributionCycleReminder)
            .where(ContributionCycleReminder.cycle_participation_id == seed.snapshot_ids["unpaid"])
            .order_by(ContributionCycleReminder.lead_time_seconds.desc())
        )
        assert reminder is not None
        reminder.scheduled_at = now - timedelta(seconds=1)
        if disabled_target == "program":
            program = session.get(ContributionProgram, seed.program_id)
            assert program is not None
            program.state = "paused"
        elif disabled_target == "cycle":
            cycle = session.get(ContributionCycle, seed.cycle_id)
            assert cycle is not None
            cycle.state = "expired"
        elif disabled_target == "membership":
            membership = session.scalar(
                select(Membership).where(Membership.user_id == seed.identity_ids["unpaid"])
            )
            assert membership is not None
            membership.state = "revoked"
            membership.revoked_at = now
        else:
            cycle = session.get(ContributionCycle, seed.cycle_id)
            assert cycle is not None
            cycle.starts_at = now + timedelta(minutes=1)

    assert dispatch_contribution_cycle_reminders(pg_engine, protector, limit=10) == 1
    with Session(pg_engine) as session:
        reminder = session.scalar(
            select(ContributionCycleReminder).where(
                ContributionCycleReminder.cycle_participation_id == seed.snapshot_ids["unpaid"],
                ContributionCycleReminder.lead_time_seconds == 259200,
            )
        )
        assert reminder is not None and reminder.state == "skipped"
        assert (
            session.scalar(
                select(func.count()).where(
                    NotificationInboxItem.recipient_id == seed.identity_ids["unpaid"],
                    NotificationInboxItem.notice_kind == "finance.contribution.deadline_72h",
                )
            )
            == 0
        )


@pytest.mark.postgres
def test_worker_monitor_reports_due_cycle_reminder_rows(
    pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        seed = _seed_cycle(
            session,
            now=now,
            due_after=timedelta(days=3),
        )
        assert (
            schedule_missing_contribution_cycle_reminders(
                session, now=now - timedelta(seconds=1), limit=10
            )
            == 4
        )
        reminder = session.scalar(
            select(ContributionCycleReminder).where(
                ContributionCycleReminder.cycle_participation_id == seed.snapshot_ids["unpaid"],
                ContributionCycleReminder.lead_time_seconds == 259200,
            )
        )
        assert reminder is not None
        reminder.scheduled_at = now - timedelta(seconds=1)

    monkeypatch.setattr(monitoring, "get_engine", lambda: pg_engine)
    backlog = monitoring._database_backlog()
    assert backlog["cycle_reminders_due"] == 1
    assert backlog["durable_jobs_by_type"] == {}
    assert backlog["durable_jobs_oldest_due_age_seconds"] == 0


@pytest.mark.postgres
def test_competing_dispatchers_deliver_one_notice_email_and_safe_audit(pg_engine: Engine) -> None:
    protector = _protector()
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        seed = _seed_cycle(
            session,
            now=now,
            members=("unpaid",),
            due_after=timedelta(days=3),
        )
        assert (
            schedule_missing_contribution_cycle_reminders(
                session, now=now - timedelta(seconds=1), limit=10
            )
            == 4
        )
        row = session.scalar(
            select(ContributionCycleReminder)
            .where(ContributionCycleReminder.cycle_participation_id == seed.snapshot_ids["unpaid"])
            .order_by(ContributionCycleReminder.lead_time_seconds.desc())
        )
        assert row is not None
        row.scheduled_at = now - timedelta(seconds=1)

    barrier = Barrier(2)

    def dispatch() -> int:
        barrier.wait(timeout=10)
        return dispatch_contribution_cycle_reminders(pg_engine, protector, limit=10)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _index: dispatch(), range(2)))
    assert sum(results) == 1
    with Session(pg_engine) as session:
        assert dispatch_contribution_cycle_reminders(pg_engine, protector, limit=10) == 0
        notice = session.scalar(
            select(NotificationInboxItem).where(
                NotificationInboxItem.recipient_id == seed.identity_ids["unpaid"],
                NotificationInboxItem.notice_kind == "finance.contribution.deadline_72h",
            )
        )
        assert notice is not None
        assert "100" not in notice.message
        assert "@" not in notice.message
        audit = session.get(AuditRecord, notice.audit_record_id)
        assert audit is not None
        assert audit.resource_id == seed.snapshot_ids["unpaid"]
        assert "email" not in audit.details
        assert "amount" not in audit.details
        email = session.scalar(
            select(EmailDelivery).where(
                EmailDelivery.resource_id == seed.snapshot_ids["unpaid"],
                EmailDelivery.template == "notification",
            )
        )
        assert email is not None and email.state == "queued"
        assert email.sealed_payload is not None
        identity_email = session.scalar(
            select(Identity.email).where(Identity.id == seed.identity_ids["unpaid"])
        )
        assert identity_email is not None
        assert identity_email not in email.sealed_payload
        outbox = session.scalar(
            select(OutboxEvent).where(
                OutboxEvent.event_type == "email.deliver",
                OutboxEvent.resource_id == email.id,
            )
        )
        assert outbox is not None
        assert outbox.resource_type == "email_delivery"
        assert outbox.resource_id == email.id
        assert (
            session.scalar(
                select(func.count()).where(
                    AuditRecord.action == "finance.contribution.deadline_72h",
                    AuditRecord.resource_id == seed.snapshot_ids["unpaid"],
                )
            )
            == 1
        )


@pytest.mark.postgres
def test_dispatch_rolls_back_audit_and_inbox_when_email_queue_fails(
    pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    protector = _protector()
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        seed = _seed_cycle(session, now=now, due_after=timedelta(days=3))
        assert (
            schedule_missing_contribution_cycle_reminders(
                session, now=now - timedelta(seconds=1), limit=10
            )
            == 4
        )
        reminder = session.scalar(
            select(ContributionCycleReminder).where(
                ContributionCycleReminder.cycle_participation_id == seed.snapshot_ids["unpaid"],
                ContributionCycleReminder.lead_time_seconds == 259200,
            )
        )
        assert reminder is not None
        reminder.scheduled_at = now - timedelta(seconds=1)

    enqueue_email = SqlEmailQueue.enqueue_event_email

    def enqueue_then_fail(
        queue: SqlEmailQueue,
        *,
        recipient: str,
        event: NotificationEvent,
        audit_record_id: UUID,
    ) -> UUID:
        enqueue_email(
            queue,
            recipient=recipient,
            event=event,
            audit_record_id=audit_record_id,
        )
        raise RuntimeError("test_email_queue_failure")

    monkeypatch.setattr(SqlEmailQueue, "enqueue_event_email", enqueue_then_fail)
    with pytest.raises(RuntimeError, match="test_email_queue_failure"):
        dispatch_contribution_cycle_reminders(pg_engine, protector, limit=10)

    with Session(pg_engine) as session:
        reminder = session.scalar(
            select(ContributionCycleReminder).where(
                ContributionCycleReminder.cycle_participation_id == seed.snapshot_ids["unpaid"],
                ContributionCycleReminder.lead_time_seconds == 259200,
            )
        )
        assert reminder is not None and reminder.state == "pending"
        assert (
            session.scalar(
                select(func.count()).where(
                    AuditRecord.action == "finance.contribution.deadline_72h",
                    AuditRecord.resource_id == seed.snapshot_ids["unpaid"],
                )
            )
            == 0
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    NotificationInboxItem.recipient_id == seed.identity_ids["unpaid"],
                    NotificationInboxItem.notice_kind == "finance.contribution.deadline_72h",
                )
            )
            == 0
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    EmailDelivery.resource_id == seed.snapshot_ids["unpaid"],
                    EmailDelivery.template == "notification",
                )
            )
            == 0
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    OutboxEvent.event_type == "email.deliver",
                    OutboxEvent.resource_type == "email_delivery",
                )
            )
            == 0
        )
