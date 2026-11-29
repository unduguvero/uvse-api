"""Member-specific deadline assessment and concurrent replay for Group MGR."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from alembic import command
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import ensure_branch_escrow
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.organizations.models import Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


@pytest.mark.postgres
@pytest.mark.parametrize("payments_posted_after_deadline", (False, True))
def test_group_penalty_assesses_only_the_unpaid_enrolled_member_in_the_cycle(
    pg_engine, payments_posted_after_deadline: bool
) -> None:
    from uvse_api.api.journeys.finance_group_penalties import run_group_penalty_assessments
    from uvse_api.domains.finance.contributions.models import FinanceGroupPenaltyAssessment

    with Session(pg_engine) as session, session.begin():
        parent = None
        branch_id = None
        for kind in ("foundation", "branch", "cbo", "group"):
            row = Organization(
                kind=kind,
                name=f"Penalty {kind}",
                parent_id=parent.id if parent else None,
                parent_kind=parent.kind if parent else None,
            )
            session.add(row)
            session.flush()
            parent = row
            if kind == "branch":
                branch_id = row.id
        assert parent is not None and branch_id is not None
        group_id = parent.id
        member_rows = [
            create_identity(
                session, email=f"penalty-member-{index}@example.com", request_id=uuid4()
            )
            for index in range(3)
        ]
        program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=group_id,
            scope_organization_id=group_id,
            initiator_identity_id=member_rows[0].id,
            program_type="merry_go_round",
            funding_mode="rotation",
            title="Penalty cycle fixture",
            beneficiary_type="organization",
            beneficiary_organization_id=group_id,
            state="active",
        )
        session.add(program)
        session.flush()
        escrow = ensure_branch_escrow(
            session, authority=SqlOrganizationAuthority(session), branch_organization_id=branch_id
        )
        clock = datetime.now(UTC)
        due_at = (
            clock - timedelta(hours=1)
            if payments_posted_after_deadline
            else clock + timedelta(hours=1)
        )
        cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=1,
            program_version=1,
            target_minor=300_000,
            escrow_account_id=escrow.id,
            collected_minor=125_000,
            state="active",
            due_at=due_at,
        )
        session.add(cycle)
        session.flush()
        cash = ensure_account(
            session,
            code="test:penalty:cash",
            name="Penalty fixture cash",
            account_type="asset",
            normal_side="debit",
        )
        enrolled_members: list[tuple[UUID, UUID]] = []
        for index, (member, amount_minor) in enumerate(
            zip(member_rows, (100_000, 25_000, 0), strict=True)
        ):
            participation = ContributionParticipation(
                program_id=program.id,
                target_type="member",
                identity_id=member.id,
                state="approved",
                assigned_minor=100_000,
            )
            session.add(participation)
            session.flush()
            enrollment = ContributionCycleParticipation(
                cycle_id=cycle.id,
                participation_id=participation.id,
                assigned_minor=100_000,
                state="opted_out" if index == 2 else "enrolled",
            )
            session.add(enrollment)
            session.flush()
            enrolled_members.append((enrollment.id, member.id))
            if not amount_minor:
                continue
            wallet = ensure_personal_wallet(session, identity_id=member.id)
            payment_id = uuid4()
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.test.penalty_fixture",
                resource_type="finance_contribution_cycle",
                resource_id=cycle.id,
                scope_id=group_id,
                request_id=uuid4(),
                outcome="success",
            )
            post_journal(
                session,
                source_type="test.penalty.funded",
                source_id=wallet.id,
                audit_record_id=audit.id,
                lines=(
                    JournalLine(cash, "debit", amount_minor),
                    JournalLine(wallet.ledger_account_id, "credit", amount_minor),
                ),
            )
            journal = post_journal(
                session,
                source_type="finance.contribution.payment",
                source_id=payment_id,
                audit_record_id=audit.id,
                lines=(
                    JournalLine(wallet.ledger_account_id, "debit", amount_minor),
                    JournalLine(escrow.ledger_account_id, "credit", amount_minor),
                ),
            )
            session.add(
                ContributionPaymentCommand(
                    id=payment_id,
                    cycle_id=cycle.id,
                    participation_id=participation.id,
                    payer_identity_id=member.id,
                    source_wallet_id=wallet.id,
                    amount_minor=amount_minor,
                    idempotency_key=uuid4(),
                    state="posted",
                    journal_batch_id=journal,
                    audit_record_id=audit.id,
                )
            )
            session.flush()
            session.add(
                ContributionPaymentAllocation(
                    program_id=program.id,
                    cycle_id=cycle.id,
                    participation_id=participation.id,
                    payer_identity_id=member.id,
                    source_wallet_id=wallet.id,
                    escrow_account_id=escrow.id,
                    payment_command_id=payment_id,
                    journal_batch_id=journal,
                    amount_minor=amount_minor,
                )
            )

    assert run_group_penalty_assessments(pg_engine, now=due_at, limit=10) == 0
    now = due_at + timedelta(microseconds=1)
    with ThreadPoolExecutor(max_workers=2) as pool:
        assessed = sum(
            pool.map(
                lambda _: run_group_penalty_assessments(pg_engine, now=now, limit=10), range(2)
            )
        )
        assert assessed == (2 if payments_posted_after_deadline else 1)
    assert run_group_penalty_assessments(pg_engine, now=now, limit=10) == 0

    with Session(pg_engine) as session:
        assessments = list(session.scalars(select(FinanceGroupPenaltyAssessment)))
        observed = {
            (row.cycle_participation_id, row.member_id): row.outstanding_at_due_minor
            for row in assessments
        }
        expected = (
            {enrolled_members[0]: 100_000, enrolled_members[1]: 100_000}
            if payments_posted_after_deadline
            else {enrolled_members[1]: 75_000}
        )
        assert observed == expected
        assert all(
            row.group_id == group_id and row.amount_minor == 10_000 and row.due_at == due_at
            for row in assessments
        )
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 4
        assert session.scalar(select(func.count()).select_from(FinanceHold)) == 0

        with pytest.raises(DBAPIError, match="Group penalty assessment is immutable"):
            with session.begin_nested():
                session.execute(
                    text("UPDATE uvse_finance_group_penalty_assessment SET amount_minor = 1")
                )

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        with pytest.raises(RuntimeError, match="Group penalty assessment history must be retained"):
            command.downgrade(config, "0091_cbo_subscription_overdue")
