"""FastAPI-owned persistence for approved contribution programs."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from sqlalchemy import CheckConstraint, Engine, UniqueConstraint, func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionCycleReminder,
    ContributionEscrowAccount,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionProgram,
    ContributionRefund,
)
from uvse_api.domains.finance.contribution_programs.service import (
    approve_contribution_payout,
    approve_contribution_refund,
    ensure_branch_escrow,
    post_contribution_payment,
    reconcile_contribution_cycle,
    request_contribution_payout,
    request_contribution_refunds,
)
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.organizations.models import Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.database.base import Base
from uvse_api.infrastructure.database.ownership import owned_table_names
from uvse_api.infrastructure.outbox.models import OutboxEvent


def test_program_schema_is_registered_and_fastapi_owned() -> None:
    tables = {
        ContributionProgram.__tablename__,
        ContributionCycle.__tablename__,
        ContributionCycleParticipation.__tablename__,
        ContributionParticipation.__tablename__,
        ContributionEscrowAccount.__tablename__,
        ContributionPaymentAllocation.__tablename__,
        ContributionPaymentCommand.__tablename__,
        ContributionPayout.__tablename__,
        ContributionRefund.__tablename__,
    }
    assert tables <= owned_table_names()


def test_cycle_reminder_schema_is_registered_and_fastapi_owned() -> None:
    table = Base.metadata.tables.get(ContributionCycleReminder.__tablename__)
    assert table is not None
    unique_keys = {
        tuple(constraint.columns.keys())
        for constraint in table.constraints
        if isinstance(constraint, UniqueConstraint)
    }
    lead_time_checks = [
        str(constraint.sqltext)
        for constraint in table.constraints
        if isinstance(constraint, CheckConstraint)
    ]

    assert table.name == "uvse_finance_contribution_cycle_reminder"
    assert table.name in owned_table_names()
    assert (
        "cycle_participation_id",
        "due_at_snapshot",
        "lead_time_seconds",
    ) in unique_keys
    assert any(
        all(str(seconds) in expression for seconds in (259200, 86400, 21600, 3600))
        for expression in lead_time_checks
    )


@pytest.mark.postgres
def test_branch_escrow_is_restricted_and_idempotent(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name="Escrow Test Foundation")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name="Escrow Test Branch",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        authority = SqlOrganizationAuthority(session)
        escrow = ensure_branch_escrow(
            session, authority=authority, branch_organization_id=branch.id
        )
        same = ensure_branch_escrow(session, authority=authority, branch_organization_id=branch.id)
        assert escrow.id == same.id
        account = session.get(FinanceAccount, escrow.ledger_account_id)
        assert account is not None and account.account_type == "liability"
        assert (
            session.scalar(
                select(FinanceWallet.id).where(
                    FinanceWallet.ledger_account_id == escrow.ledger_account_id
                )
            )
            is None
        )
        with pytest.raises(ValueError, match="branch_scope_invalid"):
            ensure_branch_escrow(session, authority=authority, branch_organization_id=uuid4())


@pytest.mark.postgres
def test_concurrent_contribution_payment_replay_posts_once(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name="Concurrent Foundation")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name="Concurrent Branch",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo = Organization(
            kind="cbo", name="Concurrent CBO", parent_id=branch.id, parent_kind="branch"
        )
        session.add(cbo)
        session.flush()
        identity = create_identity(
            session, email="concurrent-payer@example.com", request_id=uuid4()
        )
        wallet = ensure_personal_wallet(session, identity_id=identity.id)
        escrow = ensure_branch_escrow(
            session,
            authority=SqlOrganizationAuthority(session),
            branch_organization_id=branch.id,
        )
        program = ContributionProgram(
            owner_type="member",
            owner_identity_id=identity.id,
            scope_organization_id=cbo.id,
            initiator_identity_id=identity.id,
            program_type="personal_goal",
            funding_mode="fixed_total",
            title="Concurrency goal",
            beneficiary_type="member",
            beneficiary_identity_id=identity.id,
            state="active",
            version=1,
        )
        session.add(program)
        session.flush()
        cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=1,
            program_version=1,
            target_minor=100,
            state="active",
            escrow_account_id=escrow.id,
            due_at=datetime.now(UTC) + timedelta(days=1),
        )
        participation = ContributionParticipation(
            program_id=program.id,
            target_type="member",
            identity_id=identity.id,
            state="approved",
            assigned_minor=100,
        )
        session.add_all((cycle, participation))
        session.flush()
        session.add(
            ContributionCycleParticipation(
                cycle_id=cycle.id,
                participation_id=participation.id,
                assigned_minor=100,
            )
        )
        cash_account = ensure_account(
            session,
            code="finance:test:contribution:concurrent-cash",
            name="Concurrent contribution test cash",
            account_type="asset",
            normal_side="debit",
        )
        funding_audit = append_audit(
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
            source_type="finance.test.contribution.concurrent_fund",
            source_id=uuid4(),
            audit_record_id=funding_audit.id,
            lines=(
                JournalLine(cash_account, "debit", 100),
                JournalLine(wallet.ledger_account_id, "credit", 100),
            ),
        )
        ids = (identity.id, wallet.id, participation.id, cycle.id)

    payer_id, wallet_id, participation_id, cycle_id = ids
    idempotency_key = uuid4()
    barrier = Barrier(2)

    def pay_once() -> UUID:
        barrier.wait(timeout=5)
        with Session(pg_engine) as session, session.begin():
            allocation = post_contribution_payment(
                session,
                payer_identity_id=payer_id,
                source_wallet_id=wallet_id,
                participation_id=participation_id,
                cycle_id=cycle_id,
                amount_minor=100,
                idempotency_key=idempotency_key,
                request_id=uuid4(),
            )
            return allocation.id

    with ThreadPoolExecutor(max_workers=2) as pool:
        result_ids = list(pool.map(lambda _index: pay_once(), range(2)))
    assert result_ids[0] == result_ids[1]
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(ContributionCycle.collected_minor).where(ContributionCycle.id == cycle_id)
            )
            == 100
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionPaymentCommand)
                .where(
                    ContributionPaymentCommand.payer_identity_id == payer_id,
                    ContributionPaymentCommand.idempotency_key == idempotency_key,
                )
            )
            == 1
        )
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and balance.posted_minor == 0


@pytest.mark.postgres
def test_contribution_payment_posts_once_and_caps_member_assignment(
    pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        foundation = Organization(kind="foundation", name="Contribution Foundation")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name="Contribution Branch",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo = Organization(
            kind="cbo", name="Contribution CBO", parent_id=branch.id, parent_kind="branch"
        )
        session.add(cbo)
        session.flush()
        identity = create_identity(session, email="payer@example.com", request_id=uuid4())
        wallet = ensure_personal_wallet(session, identity_id=identity.id)
        escrow = ensure_branch_escrow(
            session,
            authority=SqlOrganizationAuthority(session),
            branch_organization_id=branch.id,
        )
        program = ContributionProgram(
            owner_type="member",
            owner_identity_id=identity.id,
            scope_organization_id=cbo.id,
            initiator_identity_id=identity.id,
            program_type="personal_goal",
            funding_mode="fixed_total",
            title="School fees",
            beneficiary_type="member",
            beneficiary_identity_id=identity.id,
            state="active",
            version=1,
        )
        session.add(program)
        session.flush()
        cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=1,
            program_version=1,
            target_minor=600,
            state="active",
            escrow_account_id=escrow.id,
            due_at=datetime.now(UTC) + timedelta(days=7),
        )
        participation = ContributionParticipation(
            program_id=program.id,
            target_type="member",
            identity_id=identity.id,
            state="approved",
            assigned_minor=1_000,
        )
        session.add_all((cycle, participation))
        session.flush()
        session.add(
            ContributionCycleParticipation(
                cycle_id=cycle.id,
                participation_id=participation.id,
                assigned_minor=1_000,
            )
        )
        cash_account = ensure_account(
            session,
            code="finance:test:contribution:cash",
            name="Contribution test cash",
            account_type="asset",
            normal_side="debit",
        )
        seed_audit = append_audit(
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
            source_type="finance.test.contribution.fund",
            source_id=uuid4(),
            audit_record_id=seed_audit.id,
            lines=(
                JournalLine(cash_account, "debit", 1_000),
                JournalLine(wallet.ledger_account_id, "credit", 1_000),
            ),
        )
        idempotency_key = uuid4()
        cycle.due_at = datetime.now(UTC) - timedelta(seconds=1)
        session.flush()
        with pytest.raises(ValueError, match="contribution_cycle_deadline_elapsed"):
            post_contribution_payment(
                session,
                payer_identity_id=identity.id,
                source_wallet_id=wallet.id,
                participation_id=participation.id,
                cycle_id=cycle.id,
                amount_minor=100,
                idempotency_key=uuid4(),
                request_id=uuid4(),
            )
        cycle.due_at = datetime.now(UTC) + timedelta(days=7)
        session.flush()
        payment = post_contribution_payment(
            session,
            payer_identity_id=identity.id,
            source_wallet_id=wallet.id,
            participation_id=participation.id,
            cycle_id=cycle.id,
            amount_minor=600,
            idempotency_key=idempotency_key,
            request_id=uuid4(),
        )
        replay = post_contribution_payment(
            session,
            payer_identity_id=identity.id,
            source_wallet_id=wallet.id,
            participation_id=participation.id,
            cycle_id=cycle.id,
            amount_minor=600,
            idempotency_key=idempotency_key,
            request_id=uuid4(),
        )
        assert replay.id == payment.id
        assert reconcile_contribution_cycle(session, cycle_id=cycle.id) == 600
        with pytest.raises(ValueError, match="assignment_exceeded"):
            post_contribution_payment(
                session,
                payer_identity_id=identity.id,
                source_wallet_id=wallet.id,
                participation_id=participation.id,
                cycle_id=cycle.id,
                amount_minor=500,
                idempotency_key=uuid4(),
                request_id=uuid4(),
            )
        assert cycle.collected_minor == 600
        balance = session.get(FinanceWalletBalance, wallet.id)
        assert balance is not None and balance.posted_minor == 400
        assert (
            session.scalar(
                select(AuditRecord.id).where(
                    AuditRecord.action == "finance.contribution.payment_posted"
                )
            )
            is not None
        )
        assert (
            session.scalar(
                select(OutboxEvent.id).where(
                    OutboxEvent.event_type == "finance.contribution.payment_posted"
                )
            )
            is not None
        )
        rollback_cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=2,
            program_version=1,
            target_minor=100,
            state="active",
            escrow_account_id=escrow.id,
            due_at=datetime.now(UTC) + timedelta(days=14),
        )
        session.add(rollback_cycle)
        session.flush()
        session.add(
            ContributionCycleParticipation(
                cycle_id=rollback_cycle.id,
                participation_id=participation.id,
                assigned_minor=100,
            )
        )
        rollback_key = uuid4()

        def fail_enqueue(*_args, **_kwargs):
            raise RuntimeError("injected_outbox_failure")

        from uvse_api.domains.finance.contribution_programs import service as program_service

        with monkeypatch.context() as patch:
            patch.setattr(program_service, "enqueue", fail_enqueue)
            with (
                pytest.raises(RuntimeError, match="injected_outbox_failure"),
                session.begin_nested(),
            ):
                post_contribution_payment(
                    session,
                    payer_identity_id=identity.id,
                    source_wallet_id=wallet.id,
                    participation_id=participation.id,
                    cycle_id=rollback_cycle.id,
                    amount_minor=100,
                    idempotency_key=rollback_key,
                    request_id=uuid4(),
                )
        assert rollback_cycle.collected_minor == 0
        assert (
            session.scalar(
                select(ContributionPaymentCommand.id).where(
                    ContributionPaymentCommand.idempotency_key == rollback_key
                )
            )
            is None
        )
        unchanged_balance = session.get(FinanceWalletBalance, wallet.id)
        assert unchanged_balance is not None and unchanged_balance.posted_minor == 400
        branch_approver = create_identity(
            session, email="branch.approver@example.com", request_id=uuid4()
        )
        owner_approver = create_identity(
            session, email="owner.approver@example.com", request_id=uuid4()
        )
        payout = request_contribution_payout(
            session, cycle_id=cycle.id, actor_id=owner_approver.id, request_id=uuid4()
        )

        def authorize(user_id: UUID, side: str, scope_id: UUID) -> bool:
            return (
                user_id in {branch_approver.id, owner_approver.id}
                and side == "branch_custodian"
                and scope_id == branch.id
            ) or (
                user_id in {branch_approver.id, owner_approver.id}
                and side == "owner_admin"
                and scope_id == cbo.id
            )

        branch_review = approve_contribution_payout(
            session,
            payout_id=payout.id,
            approver_id=branch_approver.id,
            approval_side="branch_custodian",
            authority=SqlOrganizationAuthority(session),
            authorize=authorize,
            request_id=uuid4(),
        )
        assert branch_review.state == "approved"
        with pytest.raises(PermissionError, match="distinct_approver"):
            approve_contribution_payout(
                session,
                payout_id=payout.id,
                approver_id=branch_approver.id,
                approval_side="owner_admin",
                authority=SqlOrganizationAuthority(session),
                authorize=authorize,
                request_id=uuid4(),
            )
        posted = approve_contribution_payout(
            session,
            payout_id=payout.id,
            approver_id=owner_approver.id,
            approval_side="owner_admin",
            authority=SqlOrganizationAuthority(session),
            authorize=authorize,
            request_id=uuid4(),
        )
        assert posted.state == "posted"
        assert cycle.state == "completed"
        assert reconcile_contribution_cycle(session, cycle_id=cycle.id) == 0
        with pytest.raises(PermissionError, match="access_denied"):
            approve_contribution_payout(
                session,
                payout_id=payout.id,
                approver_id=branch_approver.id,
                approval_side="branch_custodian",
                authority=SqlOrganizationAuthority(session),
                authorize=lambda _user_id, _side, _scope_id: False,
                request_id=uuid4(),
            )
        balance = session.get(FinanceWalletBalance, wallet.id)
        assert balance is not None and balance.posted_minor == 1_000

        payer_two = create_identity(session, email="second.payer@example.com", request_id=uuid4())
        wallet_two = ensure_personal_wallet(session, identity_id=payer_two.id)
        refund_seed_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.fund_wallet",
            resource_type="finance_wallet",
            resource_id=wallet_two.id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="finance.test.contribution.refund.fund",
            source_id=uuid4(),
            audit_record_id=refund_seed_audit.id,
            lines=(
                JournalLine(cash_account, "debit", 500),
                JournalLine(wallet_two.ledger_account_id, "credit", 500),
            ),
        )
        program_two = ContributionProgram(
            owner_type="member",
            owner_identity_id=payer_two.id,
            scope_organization_id=cbo.id,
            initiator_identity_id=payer_two.id,
            program_type="personal_goal",
            funding_mode="fixed_total",
            title="Emergency fund",
            beneficiary_type="member",
            beneficiary_identity_id=payer_two.id,
            state="active",
            version=1,
        )
        session.add(program_two)
        session.flush()
        cycle_two = ContributionCycle(
            program_id=program_two.id,
            cycle_number=1,
            program_version=1,
            target_minor=500,
            state="active",
            escrow_account_id=escrow.id,
            due_at=datetime.now(UTC) + timedelta(days=3),
        )
        participation_two = ContributionParticipation(
            program_id=program_two.id,
            target_type="member",
            identity_id=payer_two.id,
            state="approved",
            assigned_minor=500,
        )
        session.add_all((cycle_two, participation_two))
        session.flush()
        session.add(
            ContributionCycleParticipation(
                cycle_id=cycle_two.id,
                participation_id=participation_two.id,
                assigned_minor=500,
            )
        )
        post_contribution_payment(
            session,
            payer_identity_id=payer_two.id,
            source_wallet_id=wallet_two.id,
            participation_id=participation_two.id,
            cycle_id=cycle_two.id,
            amount_minor=300,
            idempotency_key=uuid4(),
            request_id=uuid4(),
        )
        refunds = request_contribution_refunds(
            session, cycle_id=cycle_two.id, actor_id=owner_approver.id, request_id=uuid4()
        )
        assert len(refunds) == 1
        refund_first = approve_contribution_refund(
            session,
            refund_id=refunds[0].id,
            approver_id=branch_approver.id,
            approval_side="branch_custodian",
            authority=SqlOrganizationAuthority(session),
            authorize=authorize,
            request_id=uuid4(),
        )
        assert refund_first.state == "approved"
        refund_posted = approve_contribution_refund(
            session,
            refund_id=refunds[0].id,
            approver_id=owner_approver.id,
            approval_side="owner_admin",
            authority=SqlOrganizationAuthority(session),
            authorize=authorize,
            request_id=uuid4(),
        )
        assert refund_posted.state == "posted"
        assert cycle_two.state == "cancelled"
        assert reconcile_contribution_cycle(session, cycle_id=cycle_two.id) == 0
        with pytest.raises(PermissionError, match="access_denied"):
            approve_contribution_refund(
                session,
                refund_id=refunds[0].id,
                approver_id=branch_approver.id,
                approval_side="branch_custodian",
                authority=SqlOrganizationAuthority(session),
                authorize=lambda _user_id, _side, _scope_id: False,
                request_id=uuid4(),
            )
        balance_two = session.get(FinanceWalletBalance, wallet_two.id)
        assert balance_two is not None and balance_two.posted_minor == 500
