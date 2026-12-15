"""FastAPI-owned persistence for approved contribution programs."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from conftest import migration_config, migration_head
from sqlalchemy import CheckConstraint, Engine, UniqueConstraint, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_signup_http import _publish_synthetic_goal_debit_limits

from alembic import command
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.contribution_programs import service as contribution_program_service
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCloseoutRequest,
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionCycleReminder,
    ContributionEscrowAccount,
    ContributionGoalWithdrawal,
    ContributionGoalWithdrawalQuota,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionProgram,
    ContributionRefund,
)
from uvse_api.domains.finance.contribution_programs.service import (
    WalletCollectionPayment,
    approve_contribution_payout,
    approve_contribution_refund,
    ensure_branch_escrow,
    post_contribution_payment,
    reconcile_contribution_cycle,
    request_contribution_payout,
    request_contribution_refunds,
    request_personal_goal_withdrawal,
)
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.debit_limits import active_debit_limit_policy
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.organizations.models import Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.database.base import Base
from uvse_api.infrastructure.database.ownership import owned_table_names
from uvse_api.infrastructure.outbox.models import OutboxEvent


def _accounting_goal_admission(session: Session) -> Callable[[WalletCollectionPayment], str]:
    def admit(_payment: WalletCollectionPayment) -> str:
        if active_debit_limit_policy(session) is None:
            _publish_synthetic_goal_debit_limits(session)
        return "test"

    return admit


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
                admit_personal_goal=_accounting_goal_admission(session),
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
                admit_personal_goal=_accounting_goal_admission(session),
            )
        cycle.due_at = datetime.now(UTC) + timedelta(days=7)
        session.flush()
        with pytest.raises(ValueError, match="personal_goal_debit_admission_required"):
            post_contribution_payment(
                session,
                payer_identity_id=identity.id,
                source_wallet_id=wallet.id,
                participation_id=participation.id,
                cycle_id=cycle.id,
                amount_minor=600,
                idempotency_key=idempotency_key,
                request_id=uuid4(),
            )
        payment = post_contribution_payment(
            session,
            payer_identity_id=identity.id,
            source_wallet_id=wallet.id,
            participation_id=participation.id,
            cycle_id=cycle.id,
            amount_minor=600,
            idempotency_key=idempotency_key,
            request_id=uuid4(),
            admit_personal_goal=_accounting_goal_admission(session),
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
            admit_personal_goal=_accounting_goal_admission(session),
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
                admit_personal_goal=_accounting_goal_admission(session),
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
                    admit_personal_goal=_accounting_goal_admission(session),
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
        with pytest.raises(ValueError, match="personal_goal_completion_approval_required"):
            request_contribution_payout(
                session,
                cycle_id=cycle.id,
                actor_id=owner_approver.id,
                request_id=uuid4(),
            )
        end_closeout_id = uuid4()
        end_created_audit = append_audit(
            session,
            actor_type="user",
            actor_id=identity.id,
            action="finance.contribution.closeout_requested",
            resource_type="contribution_closeout_request",
            resource_id=end_closeout_id,
            scope_id=cbo.id,
            request_id=uuid4(),
            outcome="success",
            details={"request_type": "end", "state": "pending"},
        )
        end_decision_audit = append_audit(
            session,
            actor_type="user",
            actor_id=branch_approver.id,
            action="finance.contribution.closeout_approved",
            resource_type="contribution_closeout_request",
            resource_id=end_closeout_id,
            scope_id=cbo.id,
            request_id=uuid4(),
            outcome="success",
            details={"request_type": "end", "state": "approved"},
        )
        session.add(
            ContributionCloseoutRequest(
                id=end_closeout_id,
                cycle_id=cycle.id,
                requester_identity_id=identity.id,
                requester_person_key=identity.id,
                request_type="end",
                reason="Member requests an approved end for this test goal.",
                state="approved",
                reviewed_by=branch_approver.id,
                reviewed_at=datetime.now(UTC),
                created_audit_id=end_created_audit.id,
                decision_audit_id=end_decision_audit.id,
                version=2,
            )
        )
        session.flush()
        with pytest.raises(ValueError, match="personal_goal_completion_approval_required"):
            request_contribution_payout(
                session,
                cycle_id=cycle.id,
                actor_id=owner_approver.id,
                request_id=uuid4(),
            )
        preexisting_payout = ContributionPayout(
            cycle_id=cycle.id,
            beneficiary_identity_id=identity.id,
            beneficiary_organization_id=None,
            destination_wallet_id=wallet.id,
            amount_minor=600,
            state="pending_approval",
        )
        session.add(preexisting_payout)
        cycle.state = "release_pending"
        session.flush()
        with pytest.raises(ValueError, match="personal_goal_completion_approval_required"):
            with session.begin_nested():
                approve_contribution_payout(
                    session,
                    payout_id=preexisting_payout.id,
                    approver_id=branch_approver.id,
                    approval_side="branch_custodian",
                    authority=SqlOrganizationAuthority(session),
                    authorize=lambda *_args: True,
                    request_id=uuid4(),
                )
                approve_contribution_payout(
                    session,
                    payout_id=preexisting_payout.id,
                    approver_id=owner_approver.id,
                    approval_side="owner_admin",
                    authority=SqlOrganizationAuthority(session),
                    authorize=lambda *_args: True,
                    request_id=uuid4(),
                )
        closeout_id = uuid4()
        closeout_request_audit = append_audit(
            session,
            actor_type="user",
            actor_id=identity.id,
            action="finance.contribution.closeout_requested",
            resource_type="contribution_closeout_request",
            resource_id=closeout_id,
            scope_id=cbo.id,
            request_id=uuid4(),
            outcome="success",
            details={"request_type": "completion", "state": "pending"},
        )
        closeout_decision_audit = append_audit(
            session,
            actor_type="user",
            actor_id=branch_approver.id,
            action="finance.contribution.closeout_approved",
            resource_type="contribution_closeout_request",
            resource_id=closeout_id,
            scope_id=cbo.id,
            request_id=uuid4(),
            outcome="success",
            details={"request_type": "completion", "state": "approved"},
        )
        session.add(
            ContributionCloseoutRequest(
                id=closeout_id,
                cycle_id=cycle.id,
                requester_identity_id=identity.id,
                requester_person_key=identity.id,
                request_type="completion",
                reason="Goal reached and owner requests final settlement.",
                state="approved",
                reviewed_by=branch_approver.id,
                reviewed_at=datetime.now(UTC),
                created_audit_id=closeout_request_audit.id,
                decision_audit_id=closeout_decision_audit.id,
                version=2,
            )
        )
        session.flush()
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
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionGoalWithdrawal)
                .where(ContributionGoalWithdrawal.member_identity_id == identity.id)
            )
            == 0
        )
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
            admit_personal_goal=_accounting_goal_admission(session),
        )
        refunds = request_contribution_refunds(
            session,
            cycle_id=cycle_two.id,
            actor_id=owner_approver.id,
            request_id=uuid4(),
            timezone_name="Africa/Nairobi",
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
            timezone_name="Africa/Nairobi",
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
            timezone_name="Africa/Nairobi",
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


@pytest.mark.postgres
def test_personal_goal_partial_withdrawal_is_journaled_and_idempotent(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name="Goal withdrawal Foundation")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name="Goal withdrawal Branch",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo = Organization(
            kind="cbo", name="Goal withdrawal CBO", parent_id=branch.id, parent_kind="branch"
        )
        session.add(cbo)
        session.flush()
        identity = create_identity(
            session, email=f"goal-withdrawal-{uuid4()}@example.com", request_id=uuid4()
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
            title="Emergency goal",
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
            target_minor=1_000,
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
            code=f"finance:test:goal-withdrawal:{uuid4()}",
            name="Goal withdrawal test cash",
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
            source_type="finance.test.goal_withdrawal.fund",
            source_id=uuid4(),
            audit_record_id=funding_audit.id,
            lines=(
                JournalLine(cash_account, "debit", 1_000),
                JournalLine(wallet.ledger_account_id, "credit", 1_000),
            ),
        )
        post_contribution_payment(
            session,
            payer_identity_id=identity.id,
            source_wallet_id=wallet.id,
            participation_id=participation.id,
            cycle_id=cycle.id,
            amount_minor=600,
            idempotency_key=uuid4(),
            request_id=uuid4(),
            authority=SqlOrganizationAuthority(session),
            admit_personal_goal=_accounting_goal_admission(session),
        )
        ids = identity.id, wallet.id, cycle.id, cbo.id, escrow.id

    member_id, wallet_id, cycle_id, cbo_id, escrow_id = ids
    withdraw = request_personal_goal_withdrawal
    idempotency_key = uuid4()
    posted_at = datetime(2026, 12, 31, 22, 30, tzinfo=UTC)
    with Session(pg_engine) as session, session.begin():
        withdrawal = withdraw(
            session,
            member_identity_id=member_id,
            cycle_id=cycle_id,
            amount_minor=200,
            idempotency_key=idempotency_key,
            request_id=uuid4(),
            now=posted_at,
            timezone_name="Africa/Nairobi",
        )
        replay = withdraw(
            session,
            member_identity_id=member_id,
            cycle_id=cycle_id,
            amount_minor=200,
            idempotency_key=idempotency_key,
            request_id=uuid4(),
            now=posted_at,
            timezone_name="Africa/Nairobi",
        )
        assert replay.id == withdrawal.id
        with pytest.raises(ValueError, match="finance_goal_withdrawal_timezone_changed"):
            withdraw(
                session,
                member_identity_id=member_id,
                cycle_id=cycle_id,
                amount_minor=100,
                idempotency_key=uuid4(),
                request_id=uuid4(),
                now=posted_at,
                timezone_name="UTC",
            )
        assert (
            session.scalar(
                select(ContributionCycle.collected_minor).where(ContributionCycle.id == cycle_id)
            )
            == 400
        )
        assert reconcile_contribution_cycle(session, cycle_id=cycle_id) == 400
        assert (
            session.scalar(
                text(
                    "SELECT withdrawal_count FROM uvse_finance_goal_withdrawal_quota "
                    "WHERE member_identity_id = :member_id AND calendar_year = 2027"
                ),
                {"member_id": member_id},
            )
            == 1
        )
        assert withdrawal.timezone_name == "Africa/Nairobi"
        for statement in (
            "UPDATE uvse_finance_goal_withdrawal SET amount_minor=amount_minor+1 WHERE id=:id",
            "DELETE FROM uvse_finance_goal_withdrawal WHERE id=:id",
        ):
            with pytest.raises(DBAPIError, match="append-only"):
                with session.begin_nested():
                    session.execute(text(statement), {"id": withdrawal.id})
        with pytest.raises(DBAPIError, match="append-only"), session.begin_nested():
            session.execute(text("TRUNCATE TABLE uvse_finance_goal_withdrawal"))

    with Session(pg_engine) as session:
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and balance.posted_minor == 600

    with Session(pg_engine) as session, session.begin():
        collective_program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=cbo_id,
            scope_organization_id=cbo_id,
            initiator_identity_id=member_id,
            program_type="organization_goal",
            funding_mode="fixed_total",
            title="Collective goal",
            beneficiary_type="organization",
            beneficiary_organization_id=cbo_id,
            state="active",
            version=1,
        )
        session.add(collective_program)
        session.flush()
        collective_cycle = ContributionCycle(
            program_id=collective_program.id,
            cycle_number=1,
            program_version=1,
            target_minor=1_000,
            state="active",
            escrow_account_id=escrow_id,
            due_at=datetime.now(UTC) + timedelta(days=7),
        )
        session.add(collective_cycle)
        session.flush()
        with pytest.raises(ValueError, match="finance_goal_withdrawal_unavailable"):
            contribution_program_service.request_personal_goal_withdrawal(
                session,
                member_identity_id=member_id,
                cycle_id=collective_cycle.id,
                amount_minor=100,
                idempotency_key=uuid4(),
                request_id=uuid4(),
                now=posted_at,
                timezone_name="Africa/Nairobi",
            )

    with pytest.raises(RuntimeError, match="Goal withdrawal history must be retained"):
        with (
            pg_engine.begin() as connection,
            Operations.context(MigrationContext.configure(connection)),
        ):
            revision = ScriptDirectory.from_config(migration_config()).get_revision(
                "0073_goal_withdrawal_quota"
            )
            assert revision is not None
            revision.module.downgrade()
    with pytest.raises(RuntimeError, match="Wallet debit policy evidence must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0072_finance_savings_account")
    with pg_engine.connect() as connection:
        assert (
            connection.scalar(text("SELECT version_num FROM alembic_version")) == migration_head()
        )


@pytest.mark.postgres
def test_personal_goal_withdrawal_quota_is_shared_and_concurrency_safe(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name="Goal quota Foundation")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name="Goal quota Branch",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo = Organization(
            kind="cbo", name="Goal quota CBO", parent_id=branch.id, parent_kind="branch"
        )
        session.add(cbo)
        session.flush()
        identity = create_identity(
            session, email=f"goal-quota-{uuid4()}@example.com", request_id=uuid4()
        )
        wallet = ensure_personal_wallet(session, identity_id=identity.id)
        escrow = ensure_branch_escrow(
            session,
            authority=SqlOrganizationAuthority(session),
            branch_organization_id=branch.id,
        )
        cash_account = ensure_account(
            session,
            code=f"finance:test:goal-quota:{uuid4()}",
            name="Goal quota test cash",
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
            source_type="finance.test.goal_quota.fund",
            source_id=uuid4(),
            audit_record_id=funding_audit.id,
            lines=(
                JournalLine(cash_account, "debit", 2_000),
                JournalLine(wallet.ledger_account_id, "credit", 2_000),
            ),
        )
        cycle_ids: list[UUID] = []
        for index in range(2):
            program = ContributionProgram(
                owner_type="member",
                owner_identity_id=identity.id,
                scope_organization_id=cbo.id,
                initiator_identity_id=identity.id,
                program_type="personal_goal",
                funding_mode="fixed_total",
                title=f"Goal quota {index}",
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
                target_minor=1_000,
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
            post_contribution_payment(
                session,
                payer_identity_id=identity.id,
                source_wallet_id=wallet.id,
                participation_id=participation.id,
                cycle_id=cycle.id,
                amount_minor=600,
                idempotency_key=uuid4(),
                request_id=uuid4(),
                authority=SqlOrganizationAuthority(session),
                admit_personal_goal=_accounting_goal_admission(session),
            )
            cycle_ids.append(cycle.id)
        member_id = identity.id

    now = datetime(2026, 11, 28, 9, tzinfo=UTC)
    for cycle_id in cycle_ids:
        with Session(pg_engine) as session, session.begin():
            contribution_program_service.request_personal_goal_withdrawal(
                session,
                member_identity_id=member_id,
                cycle_id=cycle_id,
                amount_minor=100,
                idempotency_key=uuid4(),
                request_id=uuid4(),
                now=now,
                timezone_name="Africa/Nairobi",
            )

    barrier = Barrier(2)

    def withdraw_once(cycle_id: UUID) -> str:
        barrier.wait(timeout=5)
        try:
            with Session(pg_engine) as session, session.begin():
                contribution_program_service.request_personal_goal_withdrawal(
                    session,
                    member_identity_id=member_id,
                    cycle_id=cycle_id,
                    amount_minor=100,
                    idempotency_key=uuid4(),
                    request_id=uuid4(),
                    now=now,
                    timezone_name="Africa/Nairobi",
                )
            return "posted"
        except ValueError as error:
            if str(error) != "finance_goal_withdrawal_limit_reached":
                raise
            return "limit"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(withdraw_once, cycle_ids))
    assert sorted(results) == ["limit", "posted"]

    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(ContributionGoalWithdrawalQuota.withdrawal_count).where(
                    ContributionGoalWithdrawalQuota.member_identity_id == member_id,
                    ContributionGoalWithdrawalQuota.calendar_year == 2026,
                )
            )
            == 3
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionGoalWithdrawal)
                .where(ContributionGoalWithdrawal.member_identity_id == member_id)
            )
            == 3
        )
