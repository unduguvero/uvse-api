"""Recurring contribution cycle calendar and persistence behavior."""

import base64
import os
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_contribution_recurrence import (
    activate_scheduled_cycles,
    next_cycle_window,
    prepare_recurring_cycles,
)
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPayout,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import ensure_branch_escrow
from uvse_api.domains.finance.merry_go_round.models import (
    MerryGoRoundRecipient,
    MerryGoRoundRound,
)
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.security.proofs import ProofProtector


def test_weekly_recurrence_skips_missed_slots_without_overlapping() -> None:
    previous_start = datetime(2026, 11, 2, 9, tzinfo=UTC)
    previous_due = datetime(2026, 11, 9, 9, tzinfo=UTC)
    next_start, next_due = next_cycle_window(
        previous_start,
        previous_due,
        recurrence="weekly",
        now=datetime(2026, 11, 16, 12, tzinfo=UTC),
    )
    assert next_start == datetime(2026, 11, 23, 9, tzinfo=UTC)
    assert next_due == datetime(2026, 11, 30, 9, tzinfo=UTC)


def test_monthly_recurrence_clamps_month_end() -> None:
    previous_start = datetime(2026, 1, 31, 10, tzinfo=UTC)
    previous_due = datetime(2026, 2, 28, 10, tzinfo=UTC)
    next_start, next_due = next_cycle_window(
        previous_start,
        previous_due,
        recurrence="monthly",
        now=datetime(2026, 2, 1, 10, tzinfo=UTC),
    )
    assert next_start == datetime(2026, 2, 28, 10, tzinfo=UTC)
    assert next_due == datetime(2026, 3, 28, 10, tzinfo=UTC)


@pytest.mark.postgres
@pytest.mark.parametrize("blocked_cycle", ["enrolling", "no_participants", "paused"])
def test_recurring_cycle_is_created_once_with_approved_member_snapshot(
    pg_engine: Engine, blocked_cycle: str
) -> None:
    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name="Recurrence Foundation")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name="Recurrence Branch",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo = Organization(
            kind="cbo", name="Recurrence CBO", parent_id=branch.id, parent_kind="branch"
        )
        session.add(cbo)
        session.flush()
        escrow = ensure_branch_escrow(
            session,
            authority=SqlOrganizationAuthority(session),
            branch_organization_id=branch.id,
        )
        identities = [
            create_identity(session, email=f"recurrence-{index}@example.com", request_id=uuid4())
            for index in range(2)
        ]
        for identity in identities:
            identity.status = "active"
            identity.activated_at = now - timedelta(days=30)
        program = ContributionProgram(
            id=UUID(int=2),
            owner_type="member",
            owner_identity_id=identities[0].id,
            scope_organization_id=cbo.id,
            initiator_identity_id=identities[0].id,
            program_type="personal_goal",
            funding_mode="fixed_total",
            title="Weekly school fund",
            beneficiary_type="member",
            beneficiary_identity_id=identities[0].id,
            recurrence="weekly",
            state="active",
            version=2,
        )
        session.add(program)
        session.flush()
        previous_start = now - timedelta(days=14)
        previous_due = now - timedelta(days=7)
        previous_cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=1,
            program_version=2,
            target_minor=300,
            collected_minor=300,
            state="completed",
            escrow_account_id=escrow.id,
            starts_at=previous_start,
            due_at=previous_due,
            ended_at=previous_due,
        )
        session.add(previous_cycle)
        participations = [
            ContributionParticipation(
                program_id=program.id,
                target_type="member",
                identity_id=identity.id,
                state="approved",
                assigned_minor=amount,
            )
            for identity, amount in zip(identities, (200, 100), strict=True)
        ]
        session.add_all(participations)
        session.flush()
        for identity, participation in zip(identities, participations, strict=True):
            session.add(
                Membership(
                    user_id=identity.id,
                    cbo_id=cbo.id,
                    group_id=None,
                    group_parent_id=None,
                    state="active",
                    starts_at=now - timedelta(days=30),
                )
            )
        earlier_program = ContributionProgram(
            id=UUID(int=1),
            owner_type="member",
            owner_identity_id=identities[0].id,
            scope_organization_id=cbo.id,
            initiator_identity_id=identities[0].id,
            program_type="personal_goal",
            funding_mode="fixed_total",
            title="Earlier program that cannot advance",
            beneficiary_type="member",
            beneficiary_identity_id=identities[0].id,
            recurrence="weekly",
            state="paused" if blocked_cycle == "paused" else "active",
            version=2,
        )
        session.add(earlier_program)
        session.flush()
        earlier_cycle = ContributionCycle(
            program_id=earlier_program.id,
            cycle_number=1,
            program_version=2,
            target_minor=300,
            collected_minor=300 if blocked_cycle == "no_participants" else 0,
            state={
                "enrolling": "enrolling",
                "no_participants": "completed",
                "paused": "scheduled",
            }[blocked_cycle],
            escrow_account_id=escrow.id,
            starts_at=now - timedelta(days=2),
            due_at=now + timedelta(days=5),
        )
        session.add(earlier_cycle)
        session.flush()

        protector = ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "r" * 64)
        assert prepare_recurring_cycles(session, protector=protector, now=now, limit=1) == 1
        assert prepare_recurring_cycles(session, protector=protector, now=now, limit=1) == 0
        next_cycle = session.scalar(
            select(ContributionCycle).where(
                ContributionCycle.program_id == program.id,
                ContributionCycle.cycle_number == 2,
            )
        )
        assert next_cycle is not None
        assert next_cycle.state == "enrolling"
        assert next_cycle.collected_minor == 0
        assert next_cycle.target_minor == 300
        assert next_cycle.escrow_account_id == escrow.id
        snapshots = list(
            session.scalars(
                select(ContributionCycleParticipation).where(
                    ContributionCycleParticipation.cycle_id == next_cycle.id
                )
            )
        )
        assert {row.assigned_minor for row in snapshots} == {100, 200}
        assert all(row.state == "enrolled" for row in snapshots)
        audit = session.scalar(
            select(AuditRecord).where(
                AuditRecord.resource_type == "finance_contribution_cycle",
                AuditRecord.resource_id == next_cycle.id,
                AuditRecord.action == "finance.contribution.cycle_prepared",
            )
        )
        assert audit is not None
        stale_membership = session.scalar(
            select(Membership).where(Membership.user_id == identities[1].id)
        )
        assert stale_membership is not None
        stale_membership.state = "revoked"
        stale_membership.revoked_at = now
        next_cycle.state = "scheduled"
        next_cycle.starts_at = now - timedelta(minutes=1)
        next_cycle.due_at = now + timedelta(days=6)
        assert activate_scheduled_cycles(session, protector=protector, now=now, limit=1) == 1
        assert activate_scheduled_cycles(session, protector=protector, now=now, limit=1) == 0
        if blocked_cycle == "paused":
            assert earlier_program.state == "paused"
            assert earlier_cycle.state == "scheduled"
        assert next_cycle.state == "active"
        assert next_cycle.target_minor == 200
        snapshots_by_participation = {row.participation_id: row for row in snapshots}
        assert snapshots_by_participation[participations[0].id].state == "enrolled"
        assert snapshots_by_participation[participations[1].id].state == "opted_out"


@pytest.mark.postgres
def test_merry_go_round_next_cycle_starts_while_prior_payout_is_pending(
    pg_engine: Engine,
) -> None:
    now = datetime.now(UTC)
    protector = ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "p" * 64)
    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name="MGR Recurrence Foundation")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name="MGR Recurrence Branch",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo = Organization(
            kind="cbo", name="MGR Recurrence CBO", parent_id=branch.id, parent_kind="branch"
        )
        session.add(cbo)
        session.flush()
        group = Organization(
            kind="group", name="MGR Recurrence Group", parent_id=cbo.id, parent_kind="cbo"
        )
        session.add(group)
        session.flush()
        escrow = ensure_branch_escrow(
            session,
            authority=SqlOrganizationAuthority(session),
            branch_organization_id=branch.id,
        )
        identities = [
            create_identity(
                session, email=f"mgr-recurrence-{index}@example.com", request_id=uuid4()
            )
            for index in range(2)
        ]
        for identity in identities:
            identity.status = "active"
            identity.activated_at = now - timedelta(days=30)
        program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=group.id,
            scope_organization_id=group.id,
            initiator_identity_id=identities[0].id,
            program_type="merry_go_round",
            funding_mode="rotation",
            title="Recurring MGR with pending payout",
            beneficiary_type="member",
            beneficiary_identity_id=identities[0].id,
            recurrence="weekly",
            state="proposed",
            version=2,
            approved_by=identities[0].id,
            approved_at=now - timedelta(days=30),
        )
        session.add(program)
        session.flush()
        memberships = [
            Membership(
                user_id=identity.id,
                cbo_id=cbo.id,
                group_id=group.id,
                group_parent_id=cbo.id,
                state="active",
                starts_at=now - timedelta(days=30),
            )
            for identity in identities
        ]
        session.add_all(memberships)
        session.flush()
        participations = [
            ContributionParticipation(
                program_id=program.id,
                target_type="member",
                identity_id=identity.id,
                state="approved",
                assigned_minor=amount,
                approved_by=identities[0].id,
                approved_at=now - timedelta(days=30),
            )
            for identity, amount in zip(identities, (200, 100), strict=True)
        ]
        session.add_all(participations)
        previous_cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=1,
            program_version=2,
            target_minor=300,
            collected_minor=300,
            state="release_pending",
            escrow_account_id=escrow.id,
            starts_at=now - timedelta(days=14),
            due_at=now - timedelta(days=7),
        )
        recipients = [
            MerryGoRoundRecipient(
                program_id=program.id,
                rotation_number=1,
                position=position,
                membership_id=membership.id,
                identity_id=identity.id,
                approved_by=identities[0].id,
                approved_at=now - timedelta(days=30),
            )
            for position, (identity, membership) in enumerate(
                zip(identities, memberships, strict=True), start=1
            )
        ]
        session.add_all((previous_cycle, *recipients))
        session.flush()
        program.state = "active"
        snapshots = [
            ContributionCycleParticipation(
                cycle_id=previous_cycle.id,
                participation_id=participation.id,
                assigned_minor=participation.assigned_minor or 0,
                state="enrolled",
            )
            for participation in participations
        ]
        previous_round = MerryGoRoundRound(
            program_id=program.id,
            cycle_id=previous_cycle.id,
            round_number=1,
            recipient_id=recipients[0].id,
            state="release_pending",
        )
        recipient_wallet = ensure_personal_wallet(session, identity_id=identities[0].id)
        previous_payout = ContributionPayout(
            cycle_id=previous_cycle.id,
            beneficiary_identity_id=identities[0].id,
            beneficiary_organization_id=None,
            destination_wallet_id=recipient_wallet.id,
            amount_minor=75,
            state="pending_approval",
        )
        session.add_all((*snapshots, previous_round, previous_payout))
        session.flush()

        assert prepare_recurring_cycles(session, protector=protector, now=now, limit=10) == 1
        next_cycle = session.scalar(
            select(ContributionCycle).where(
                ContributionCycle.program_id == program.id,
                ContributionCycle.cycle_number == 2,
            )
        )
        assert next_cycle is not None and next_cycle.state == "enrolling"
        assert next_cycle.target_minor == 300
        assert next_cycle.starts_at is not None and next_cycle.starts_at > now
        next_round = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == next_cycle.id)
        )
        assert next_round is not None and next_round.state == "scheduled"
        next_recipient = session.get(MerryGoRoundRecipient, next_round.recipient_id)
        assert next_recipient is not None
        assert next_recipient.membership_id == memberships[1].id
        assert next_cycle.escrow_account_id == previous_cycle.escrow_account_id
        assert previous_cycle.state == "release_pending"
        assert previous_round.state == "release_pending"
        assert previous_payout.state == "pending_approval"

        next_cycle.state = "scheduled"
        next_cycle.starts_at = now - timedelta(minutes=1)
        next_cycle.due_at = now + timedelta(days=6)
        assert activate_scheduled_cycles(session, protector=protector, now=now, limit=10) == 1
        assert next_cycle.state == "active"
        assert next_round.state == "collecting"
        assert previous_cycle.state == "release_pending"
        assert previous_round.state == "release_pending"
        assert previous_payout.state == "pending_approval"

        next_cycle.collected_minor = next_cycle.target_minor
        next_cycle.state = "release_pending"
        next_round.state = "release_pending"
        second_wallet = ensure_personal_wallet(session, identity_id=identities[1].id)
        next_payout = ContributionPayout(
            cycle_id=next_cycle.id,
            beneficiary_identity_id=identities[1].id,
            beneficiary_organization_id=None,
            destination_wallet_id=second_wallet.id,
            amount_minor=75,
            state="pending_approval",
        )
        session.add(next_payout)
        session.flush()

        assert prepare_recurring_cycles(session, protector=protector, now=now, limit=10) == 1
        following_cycle = session.scalar(
            select(ContributionCycle).where(
                ContributionCycle.program_id == program.id,
                ContributionCycle.cycle_number == 3,
            )
        )
        assert following_cycle is not None and following_cycle.state == "enrolling"
        following_round = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == following_cycle.id)
        )
        assert following_round is not None and following_round.state == "scheduled"
        following_recipient = session.get(MerryGoRoundRecipient, following_round.recipient_id)
        assert following_recipient is not None and following_recipient.rotation_number == 2
        assert following_cycle.escrow_account_id == previous_cycle.escrow_account_id
        assert previous_cycle.state == "release_pending"
        assert previous_round.state == "release_pending"
        assert previous_payout.state == "pending_approval"
        assert next_cycle.state == "release_pending"
        assert next_round.state == "release_pending"
        assert next_payout.state == "pending_approval"

        following_cycle.state = "scheduled"
        following_cycle.starts_at = now - timedelta(minutes=1)
        following_cycle.due_at = now + timedelta(days=6)
        assert activate_scheduled_cycles(session, protector=protector, now=now, limit=10) == 1
        assert following_cycle.state == "active"
        assert following_round.state == "collecting"
        assert previous_cycle.state == "release_pending"
        assert previous_round.state == "release_pending"
        assert previous_payout.state == "pending_approval"
        assert next_cycle.state == "release_pending"
        assert next_round.state == "release_pending"
        assert next_payout.state == "pending_approval"
