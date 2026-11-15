"""Recurring contribution cycle calendar and persistence behavior."""

import base64
import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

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
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import ensure_branch_escrow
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
def test_recurring_cycle_is_created_once_with_approved_member_snapshot(pg_engine: Engine) -> None:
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
        session.flush()

        protector = ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "r" * 64)
        assert prepare_recurring_cycles(session, protector=protector, now=now, limit=10) == 1
        assert prepare_recurring_cycles(session, protector=protector, now=now, limit=10) == 0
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
        assert activate_scheduled_cycles(session, protector=protector, now=now, limit=10) == 1
        assert next_cycle.state == "active"
        assert next_cycle.target_minor == 200
        snapshots_by_participation = {row.participation_id: row for row in snapshots}
        assert snapshots_by_participation[participations[0].id].state == "enrolled"
        assert snapshots_by_participation[participations[1].id].state == "opted_out"
