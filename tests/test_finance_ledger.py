"""PostgreSQL invariants for the Phase 2 ledger and wallet projections."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from psycopg.errors import FeatureNotSupported
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.holds.service import create_hold, release_hold
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.reconciliation.models import FinanceReconciliationFinding
from uvse_api.domains.finance.reconciliation.service import (
    journal_batch_mismatches,
    persist_journal_batch_mismatches,
    persist_wallet_balance_mismatches,
    wallet_balance_mismatches,
)
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.organizations.contracts import OrganizationKind, OrganizationScope
from uvse_api.domains.organizations.models import Organization


def _scope(session: Session) -> OrganizationScope:
    foundation = Organization(kind="foundation", name="Finance Test Foundation")
    session.add(foundation)
    session.flush()
    branch = Organization(
        kind="branch", name="Finance Test Branch", parent_id=foundation.id, parent_kind="foundation"
    )

    session.add(branch)
    session.flush()
    cbo = Organization(
        kind="cbo", name="Finance Test CBO", parent_id=branch.id, parent_kind="branch"
    )
    session.add(cbo)
    session.flush()
    return OrganizationScope(
        organization_id=cbo.id,
        foundation_id=foundation.id,
        ancestry=(foundation.id, branch.id, cbo.id),
        kind=OrganizationKind.CBO,
        name=cbo.name,
    )


@pytest.mark.postgres
def test_branch_wallet_is_distinct_and_idempotent(pg_engine) -> None:
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        cbo_scope = _scope(session)
        branch_id = cbo_scope.ancestry[-2]
        branch = session.get(Organization, branch_id)
        assert branch is not None
        branch_scope = OrganizationScope(
            organization_id=branch.id,
            foundation_id=cbo_scope.foundation_id,
            ancestry=cbo_scope.ancestry[:-1],
            kind=OrganizationKind.BRANCH,
            name=branch.name,
        )
        first = ensure_organization_wallet(session, scope=branch_scope)
        second = ensure_organization_wallet(session, scope=branch_scope)
        cbo = ensure_organization_wallet(session, scope=cbo_scope)
        assert first.id == second.id
        assert first.organization_id == branch.id
        assert first.organization_kind == OrganizationKind.BRANCH.value
        assert first.id != cbo.id
        assert first.ledger_account_id != cbo.ledger_account_id


@pytest.mark.postgres
def test_foundation_wallet_is_distinct_and_idempotent(pg_engine) -> None:
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        cbo_scope = _scope(session)
        foundation = session.get(Organization, cbo_scope.foundation_id)
        assert foundation is not None
        foundation_scope = OrganizationScope(
            organization_id=foundation.id,
            foundation_id=foundation.id,
            ancestry=(foundation.id,),
            kind=OrganizationKind.FOUNDATION,
            name=foundation.name,
        )
        first = ensure_organization_wallet(session, scope=foundation_scope)
        second = ensure_organization_wallet(session, scope=foundation_scope)
        cbo = ensure_organization_wallet(session, scope=cbo_scope)

        assert first.id == second.id
        assert first.organization_id == foundation.id
        assert first.organization_kind == OrganizationKind.FOUNDATION.value
        assert first.purpose == "general"
        assert first.id != cbo.id
        assert first.ledger_account_id != cbo.ledger_account_id


@pytest.mark.postgres
def test_journal_posting_is_balanced_idempotent_and_keeps_projection_consistent(pg_engine) -> None:
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        scope = _scope(session)
        wallet = ensure_organization_wallet(session, scope=scope)
        cash_account = ensure_account(
            session,
            code="finance:test:cash",
            name="Finance test cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.posted",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            scope_id=scope.organization_id,
            request_id=uuid4(),
            outcome="success",
        )
        source_id = uuid4()
        lines = (
            JournalLine(account_id=cash_account, direction="debit", amount_minor=7_500),
            JournalLine(
                account_id=wallet.ledger_account_id, direction="credit", amount_minor=7_500
            ),
        )

        batch_id = post_journal(
            session,
            source_type="test.deposit",
            source_id=source_id,
            audit_record_id=audit.id,
            lines=lines,
        )
        assert (
            post_journal(
                session,
                source_type="test.deposit",
                source_id=source_id,
                audit_record_id=audit.id,
                lines=tuple(reversed(lines)),
            )
            == batch_id
        )
        balance = session.get(FinanceWalletBalance, wallet.id)
        assert balance is not None
        assert (balance.posted_minor, balance.held_minor) == (7_500, 0)

        with pytest.raises(ValueError, match="unbalanced"):
            post_journal(
                session,
                source_type="test.unbalanced",
                source_id=uuid4(),
                audit_record_id=audit.id,
                lines=(
                    JournalLine(account_id=cash_account, direction="debit", amount_minor=5),
                    JournalLine(
                        account_id=wallet.ledger_account_id, direction="credit", amount_minor=4
                    ),
                ),
            )
        with pytest.raises(ValueError, match="source_conflict"):
            post_journal(
                session,
                source_type="test.deposit",
                source_id=source_id,
                audit_record_id=audit.id,
                lines=(
                    JournalLine(account_id=cash_account, direction="debit", amount_minor=8_000),
                    JournalLine(
                        account_id=wallet.ledger_account_id, direction="credit", amount_minor=8_000
                    ),
                ),
            )


@pytest.mark.postgres
def test_journal_refuses_closed_accounts(pg_engine) -> None:
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        scope = _scope(session)
        wallet = ensure_organization_wallet(session, scope=scope)
        cash_account_id = ensure_account(
            session,
            code="finance:test:closed-cash",
            name="Finance test closed cash",
            account_type="asset",
            normal_side="debit",
        )
        account = session.get(FinanceAccount, cash_account_id)
        assert account is not None
        account.state = "closed"
        session.flush()
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.closed_account",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            scope_id=scope.organization_id,
            request_id=uuid4(),
            outcome="success",
        )
        with pytest.raises(ValueError, match="account_invalid"):
            post_journal(
                session,
                source_type="test.closed_account",
                source_id=uuid4(),
                audit_record_id=audit.id,
                lines=(
                    JournalLine(account_id=cash_account_id, direction="debit", amount_minor=10),
                    JournalLine(
                        account_id=wallet.ledger_account_id,
                        direction="credit",
                        amount_minor=10,
                    ),
                ),
            )


@pytest.mark.postgres
def test_journal_and_balance_projection_roll_back_with_the_caller_transaction(pg_engine) -> None:
    source_id = uuid4()
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        scope = _scope(session)
        wallet = ensure_organization_wallet(session, scope=scope)
        wallet_id = wallet.id
        cash_account = ensure_account(
            session,
            code="finance:test:rollback-cash",
            name="Finance test rollback cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.rollback",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            scope_id=scope.organization_id,
            request_id=uuid4(),
            outcome="success",
        )
        audit_id = audit.id

    with pytest.raises(RuntimeError, match="caller aborted"):
        with Session(pg_engine, expire_on_commit=False) as session, session.begin():
            post_journal(
                session,
                source_type="test.rollback",
                source_id=source_id,
                audit_record_id=audit_id,
                lines=(
                    JournalLine(account_id=cash_account, direction="debit", amount_minor=500),
                    JournalLine(
                        account_id=wallet.ledger_account_id,
                        direction="credit",
                        amount_minor=500,
                    ),
                ),
            )
            raise RuntimeError("caller aborted")

    with Session(pg_engine) as session:
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and balance.posted_minor == 0
        assert (
            session.scalar(
                select(FinanceJournalEntry.id).where(FinanceJournalEntry.account_id == cash_account)
            )
            is None
        )


@pytest.mark.postgres
def test_concurrent_journal_replay_posts_one_batch(pg_engine) -> None:
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        scope = _scope(session)
        wallet = ensure_organization_wallet(session, scope=scope)
        wallet_id = wallet.id
        wallet_account = wallet.ledger_account_id
        cash_account = ensure_account(
            session,
            code="finance:test:concurrent-posting-cash",
            name="Finance test concurrent posting cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.concurrent_posting",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            scope_id=scope.organization_id,
            request_id=uuid4(),
            outcome="success",
        )
        audit_id = audit.id

    source_id = uuid4()
    barrier = Barrier(2)

    def post() -> UUID:
        with Session(pg_engine) as session, session.begin():
            barrier.wait(timeout=5)
            return post_journal(
                session,
                source_type="test.concurrent_posting",
                source_id=source_id,
                audit_record_id=audit_id,
                lines=(
                    JournalLine(account_id=cash_account, direction="debit", amount_minor=900),
                    JournalLine(account_id=wallet_account, direction="credit", amount_minor=900),
                ),
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: post(), range(2)))
    assert results[0] == results[1]
    with Session(pg_engine) as session:
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and balance.posted_minor == 900
        assert (
            len(
                list(
                    session.scalars(
                        select(FinanceJournalEntry.id).where(
                            FinanceJournalEntry.account_id == wallet_account
                        )
                    )
                )
            )
            == 1
        )


@pytest.mark.postgres
def test_holds_reserve_available_funds_and_release_idempotently(pg_engine) -> None:
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        scope = _scope(session)
        wallet = ensure_organization_wallet(session, scope=scope)
        cash_account = ensure_account(
            session,
            code="finance:test:hold-cash",
            name="Finance test hold cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.funded",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            scope_id=scope.organization_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.fund",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(account_id=cash_account, direction="debit", amount_minor=9_000),
                JournalLine(
                    account_id=wallet.ledger_account_id, direction="credit", amount_minor=9_000
                ),
            ),
        )
        hold = create_hold(
            session,
            wallet_id=wallet.id,
            source_type="test.transfer",
            source_id=uuid4(),
            amount_minor=8_000,
            expires_at=datetime.now(UTC) + timedelta(days=1),
        )
        assert hold.state == "active"
        balance = session.get(FinanceWalletBalance, wallet.id)
        assert balance is not None and (balance.posted_minor, balance.held_minor) == (9_000, 8_000)
        with pytest.raises(ValueError, match="insufficient_available"):
            create_hold(
                session,
                wallet_id=wallet.id,
                source_type="test.transfer",
                source_id=uuid4(),
                amount_minor=1_001,
            )
        with pytest.raises(ValueError, match="expiry_not_reached"):
            release_hold(session, hold_id=hold.id, state="expired")
        assert hold.state == "active"
        assert release_hold(session, hold_id=hold.id)
        assert not release_hold(session, hold_id=hold.id)
        assert balance.held_minor == 0


@pytest.mark.postgres
def test_journal_is_append_only_and_reconciliation_detects_projection_drift(pg_engine) -> None:
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        scope = _scope(session)
        wallet = ensure_organization_wallet(session, scope=scope)
        cash_account = ensure_account(
            session,
            code="finance:test:reconciliation-cash",
            name="Finance test reconciliation cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.funded",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            scope_id=scope.organization_id,
            request_id=uuid4(),
            outcome="success",
        )
        batch_id = post_journal(
            session,
            source_type="test.reconciliation",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(account_id=cash_account, direction="debit", amount_minor=300),
                JournalLine(
                    account_id=wallet.ledger_account_id, direction="credit", amount_minor=300
                ),
            ),
        )
        assert wallet_balance_mismatches(session) == ()
        balance = session.get(FinanceWalletBalance, wallet.id)
        assert balance is not None
        balance.posted_minor -= 1
        balance.held_minor = 1
        session.flush()
        mismatches = wallet_balance_mismatches(session)
        assert [
            (item.finding_type, item.expected_minor, item.observed_minor) for item in mismatches
        ] == [
            ("wallet_balance_mismatch", 300, 299),
            ("hold_balance_mismatch", 0, 1),
        ]
        assert persist_wallet_balance_mismatches(session, detected_at=datetime.now(UTC)) == 2
        assert persist_wallet_balance_mismatches(session, detected_at=datetime.now(UTC)) == 0
        entry_id = session.scalar(
            select(FinanceJournalEntry.id).where(FinanceJournalEntry.journal_batch_id == batch_id)
        )

    with pg_engine.connect() as connection, pytest.raises(DBAPIError) as restricted:
        connection.execute(text("TRUNCATE uvse_finance_journal_entry"))
    cause = restricted.value.orig
    assert isinstance(cause, FeatureNotSupported)
    assert cause.diag.message_detail == (
        'Table "uvse_finance_exit_payout_case" references "uvse_finance_journal_entry".'
    )

    for statement, parameters in (
        (
            "UPDATE uvse_finance_journal_entry SET amount_minor=amount_minor+1 WHERE id=:id",
            {"id": entry_id},
        ),
        ("DELETE FROM uvse_finance_journal_batch WHERE id=:id", {"id": batch_id}),
        ("TRUNCATE uvse_finance_journal_entry CASCADE", {}),
    ):
        with (
            pg_engine.connect() as connection,
            pytest.raises(DBAPIError, match="finance journal is append-only"),
        ):
            connection.execute(text(statement), parameters)


@pytest.mark.postgres
def test_reconciliation_persists_unbalanced_posted_journal_findings(pg_engine) -> None:
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        scope = _scope(session)
        wallet = ensure_organization_wallet(session, scope=scope)
        cash_account = ensure_account(
            session,
            code="finance:test:unbalanced-reconciliation-cash",
            name="Finance test unbalanced reconciliation cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.unbalanced_journal",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            scope_id=scope.organization_id,
            request_id=uuid4(),
            outcome="success",
        )
        batch = FinanceJournalBatch(
            source_type="test.unbalanced_reconciliation",
            source_id=uuid4(),
            fingerprint="a" * 64,
            audit_record_id=audit.id,
        )
        session.add(batch)
        session.flush()
        session.add(
            FinanceJournalEntry(
                journal_batch_id=batch.id,
                line_number=1,
                account_id=cash_account,
                direction="debit",
                amount_minor=250,
            )
        )
        session.flush()

        mismatches = journal_batch_mismatches(session)
        assert [
            (item.journal_batch_id, item.debit_minor, item.credit_minor) for item in mismatches
        ] == [(batch.id, 250, 0)]

        assert persist_journal_batch_mismatches(session, detected_at=datetime.now(UTC)) == 1
        assert persist_journal_batch_mismatches(session, detected_at=datetime.now(UTC)) == 0
        finding = session.scalar(
            select(FinanceReconciliationFinding).where(
                FinanceReconciliationFinding.journal_batch_id == batch.id,
                FinanceReconciliationFinding.finding_type == "journal_batch_unbalanced",
                FinanceReconciliationFinding.state == "open",
            )
        )
        assert finding is not None
        assert finding.expected_minor == 250
        assert finding.observed_minor == 0


@pytest.mark.postgres
def test_journal_imbalance_finding_requires_a_batch_link(pg_engine) -> None:
    with pytest.raises(DBAPIError, match="finding_target"):
        with Session(pg_engine) as session, session.begin():
            session.add(
                FinanceReconciliationFinding(
                    finding_type="journal_batch_unbalanced",
                    expected_minor=250,
                    observed_minor=0,
                    state="open",
                )
            )
            session.flush()


@pytest.mark.postgres
def test_concurrent_journal_reconciliation_creates_one_open_finding(pg_engine) -> None:
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        scope = _scope(session)
        wallet = ensure_organization_wallet(session, scope=scope)
        account_id = ensure_account(
            session,
            code="finance:test:concurrent-unbalanced-cash",
            name="Finance test concurrent unbalanced cash",
            account_type="asset",
            normal_side="debit",
        )
        batch_id = uuid4()
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.concurrent_unbalanced_journal",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            scope_id=scope.organization_id,
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            FinanceJournalBatch(
                id=batch_id,
                source_type="test.concurrent_unbalanced_reconciliation",
                source_id=uuid4(),
                fingerprint="b" * 64,
                audit_record_id=audit.id,
            )
        )
        session.flush()
        session.add(
            FinanceJournalEntry(
                journal_batch_id=batch_id,
                line_number=1,
                account_id=account_id,
                direction="debit",
                amount_minor=125,
            )
        )

    barrier = Barrier(2)

    def persist_findings() -> int:
        with Session(pg_engine) as session, session.begin():
            barrier.wait(timeout=10)
            return persist_journal_batch_mismatches(session)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: persist_findings(), range(2)))

    assert sorted(results) == [0, 1]
    with Session(pg_engine) as session:
        findings = session.scalars(
            select(FinanceReconciliationFinding).where(
                FinanceReconciliationFinding.journal_batch_id == batch_id,
                FinanceReconciliationFinding.finding_type == "journal_batch_unbalanced",
                FinanceReconciliationFinding.state == "open",
            )
        ).all()
    assert len(findings) == 1


@pytest.mark.postgres
def test_concurrent_holds_cannot_over_reserve_wallet(pg_engine) -> None:
    with Session(pg_engine, expire_on_commit=False) as session, session.begin():
        scope = _scope(session)
        wallet = ensure_organization_wallet(session, scope=scope)
        cash_account = ensure_account(
            session,
            code="finance:test:concurrent-cash",
            name="Finance test concurrent cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.funded",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            scope_id=scope.organization_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.concurrent_fund",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(account_id=cash_account, direction="debit", amount_minor=1_000),
                JournalLine(
                    account_id=wallet.ledger_account_id, direction="credit", amount_minor=1_000
                ),
            ),
        )
        wallet_id = wallet.id

    barrier = Barrier(2)

    def reserve() -> str:
        try:
            with Session(pg_engine) as session, session.begin():
                barrier.wait(timeout=5)
                create_hold(
                    session,
                    wallet_id=wallet_id,
                    source_type="test.concurrent_hold",
                    source_id=uuid4(),
                    amount_minor=700,
                )
            return "created"
        except ValueError as error:
            if "insufficient_available" in str(error):
                return "insufficient"
            raise

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: reserve(), range(2)))
    assert sorted(results) == ["created", "insufficient"]
    with Session(pg_engine) as session:
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and balance.held_minor == 700
