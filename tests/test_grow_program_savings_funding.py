"""Guarded PostgreSQL evidence for authorized sandbox Grow savings custody."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_grow_contribution_mandates import _direct_obligation, _scheduled_grant, _wait_until_due
from test_grow_program_catalogue_http import _published_grow_program
from test_merry_go_round_wallet_collection import _publish_cap, _wait_for_backend_lock
from test_signup_http import Setup, _seed_contribution_client_member
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.api.journeys.finance_grow_contribution_schedule_worker import (
    _initialize_schedules,
    schedule_grow_contribution_obligations,
)
from uvse_api.api.journeys.finance_grow_savings_funding_worker import dispatch_grow_savings_funding
from uvse_api.core.config import Settings
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.service import create_hold, release_hold
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_member_wallet_for_movement,
)
from uvse_api.domains.finance.programs.contracts import GrowProgramContent
from uvse_api.domains.finance.programs.contribution_mandate_models import (
    FinanceGrowContributionMandate,
)
from uvse_api.domains.finance.programs.contribution_schedule_models import (
    FinanceGrowContributionObligation,
    FinanceGrowContributionSchedule,
)
from uvse_api.domains.finance.programs.models import FinanceGrowProgram, FinanceGrowProgramVersion
from uvse_api.domains.finance.programs.savings_funding import (
    grow_savings_account,
    provision_grow_savings_custody,
    record_grow_savings_outcome,
)
from uvse_api.domains.finance.programs.savings_funding_models import (
    GROW_SAVINGS_FUNDING_SOURCE,
    FinanceGrowSavingsCustody,
    FinanceGrowSavingsFunding,
)
from uvse_api.domains.finance.programs.service import (
    create_grow_program_revision,
    publish_grow_program_version,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.infrastructure.jobs.models import DurableJob
from uvse_api.infrastructure.outbox.models import OutboxEvent

_SETTINGS = Settings(environment="test")
_SAVINGS: dict[str, str | int] = {
    "purpose": "program_savings",
    "collection_window_seconds": 300,
    "savings_limit_minor": "5000",
}


@pytest.mark.postgres
def test_grow_custody_locks_its_account_and_rejects_wallet_bindings(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    due = datetime.now(UTC) + timedelta(days=1)
    _, product_id = _published_grow_program(
        setup,
        pg_engine,
        mode="open",
        capacity=None,
        recurring_contribution={
            **_SAVINGS,
            "amount_minor": "1500",
            "frequency": "monthly",
            "first_due_at": due.isoformat(),
            "installments": 2,
        },
    )
    program_id = UUID(product_id)
    _, owner_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="grow-custody-binding@example.test"
    )
    with Session(pg_engine) as session, session.begin():
        custody_id = ensure_account(
            session,
            code=f"finance:grow:{program_id}:savings",
            name="Grow program savings custody",
            account_type="liability",
            normal_side="credit",
        )

    error = "Grow savings custody cannot become a wallet"
    with pytest.raises(DBAPIError, match=error), Session(pg_engine) as session, session.begin():
        session.add(
            FinanceWallet(identity_id=owner_id, purpose="personal", ledger_account_id=custody_id)
        )

    def provision() -> UUID:
        with Session(pg_engine) as session, session.begin():
            return provision_grow_savings_custody(
                session, program_id=program_id, request_id=uuid4(), environment="test"
            ).ledger_account_id

    with ThreadPoolExecutor(max_workers=1) as worker, Session(pg_engine) as holder:
        with holder.begin():
            pid = holder.execute(select(func.pg_backend_pid())).scalar_one()
            account = holder.get(FinanceAccount, custody_id, with_for_update=True)
            assert account is not None
            account.state = "closed"
            holder.flush()
            pending = worker.submit(provision)
            _wait_for_backend_lock(pg_engine, pid)
        with pytest.raises(DBAPIError, match="requires a dedicated empty liability"):
            pending.result(timeout=10)

    with Session(pg_engine) as session, session.begin():
        account = session.get(FinanceAccount, custody_id)
        assert account is not None and session.get(FinanceGrowSavingsCustody, program_id) is None
        account.state = "active"
        normal_wallet = ensure_personal_wallet(session, identity_id=owner_id)
        wallet_id, original_account = normal_wallet.id, normal_wallet.ledger_account_id
    assert provision() == custody_id
    with pytest.raises(DBAPIError, match=error), Session(pg_engine) as session, session.begin():
        wallet = session.get(FinanceWallet, wallet_id)
        assert wallet is not None
        wallet.ledger_account_id = custody_id
    with Session(pg_engine) as session:
        wallet = session.get(FinanceWallet, wallet_id)
        assert wallet is not None and wallet.ledger_account_id == original_account


@pytest.mark.postgres
def test_sandbox_grow_savings_posts_once_after_technical_retry_and_counts_in_shared_caps(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    due = datetime.now(UTC) + timedelta(seconds=45)
    scheduled = _scheduled_grant(
        setup, pg_engine, label="funded", due=due, savings=_SAVINGS, seed_wallet_minor=2900
    )
    outsider, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="grow-savings-outsider@example.test"
    )
    with Session(pg_engine) as session, session.begin():
        policy_id = _publish_cap(session, 1800)
    assert schedule_grow_contribution_obligations(pg_engine, environment="test") == 0
    assert dispatch_grow_savings_funding(pg_engine, _SETTINGS) == 0
    _wait_until_due(pg_engine, due)
    assert schedule_grow_contribution_obligations(pg_engine, environment="test") == 1
    with Session(pg_engine) as holder, holder.begin():
        assert (
            holder.get(FinanceGrowProgram, scheduled.program_id, with_for_update=True) is not None
        )
        assert dispatch_grow_savings_funding(pg_engine, _SETTINGS) == 0
    with Session(pg_engine) as session, session.begin():
        job = session.scalars(
            select(DurableJob).where(DurableJob.job_type == "finance.grow.program_savings_funding")
        ).one()
        assert (
            job.attempts == 1
            and job.status == "pending"
            and job.last_error_code == "temporary_unavailable"
        )
        assert session.scalar(select(func.count()).select_from(FinanceGrowSavingsFunding)) == 0
        job.next_attempt_at = session.execute(select(func.clock_timestamp())).scalar_one()
    with (
        Session(pg_engine.execution_options(isolation_level="REPEATABLE READ")) as stale,
        stale.begin(),
    ):
        assert stale.get(FinanceGrowProgram, scheduled.program_id) is not None
        with ThreadPoolExecutor(max_workers=2) as workers:
            attempts = [
                workers.submit(dispatch_grow_savings_funding, pg_engine, _SETTINGS)
                for _ in range(2)
            ]
            assert sorted(attempt.result(timeout=12) for attempt in attempts) == [0, 1]
        with pytest.raises(DBAPIError) as conflict, stale.begin_nested():
            stale.get(
                FinanceGrowProgram,
                scheduled.program_id,
                with_for_update=True,
                populate_existing=True,
            )
        assert getattr(conflict.value.orig, "sqlstate", None) == "40001"
    assert dispatch_grow_savings_funding(pg_engine, _SETTINGS) == 0

    with Session(pg_engine) as session, session.begin():
        outcome = session.scalars(select(FinanceGrowSavingsFunding)).one()
        custody = session.get(FinanceGrowSavingsCustody, scheduled.program_id)
        wallet = lock_member_wallet_for_movement(session, scheduled.identity_id)
        balance = session.get(FinanceWalletBalance, wallet.id)
        assert outcome.outcome == "posted" and outcome.amount_minor == 1500
        assert outcome.wallet_id == wallet.id and outcome.debit_limit_policy_id == policy_id
        assert custody is not None and balance is not None and balance.posted_minor == 1400
        journal = session.get(FinanceJournalBatch, outcome.journal_batch_id)
        assert journal is not None and journal.source_type == GROW_SAVINGS_FUNDING_SOURCE
        assert (
            journal.source_id == outcome.obligation_id
            and journal.audit_record_id == outcome.audit_id
        )
        assert {
            (entry.account_id, entry.direction, entry.amount_minor)
            for entry in session.scalars(
                select(FinanceJournalEntry).where(
                    FinanceJournalEntry.journal_batch_id == journal.id
                )
            )
        } == {
            (wallet.ledger_account_id, "debit", 1500),
            (custody.ledger_account_id, "credit", 1500),
        }
        assert (
            authorize_wallet_debit(
                session, source=wallet, total_debit_minor=300, environment="test"
            )
            == policy_id
        )
        with pytest.raises(ValueError, match="finance_debit_daily_limit_exceeded"):
            authorize_wallet_debit(
                session, source=wallet, total_debit_minor=301, environment="test"
            )
        receipt = session.scalars(
            select(NotificationInboxItem).where(
                NotificationInboxItem.audit_record_id == outcome.audit_id
            )
        ).one()
        assert receipt.recipient_id == scheduled.identity_id and receipt.audience == "client"
        assert receipt.resource_id == outcome.obligation_id
        assert (
            session.scalar(
                select(func.count())
                .select_from(OutboxEvent)
                .where(OutboxEvent.audit_record_id == outcome.audit_id)
            )
            == 1
        )
        obligation_id, journal_id = outcome.obligation_id, journal.id

    path = f"{scheduled.catalogue_path}/contribution-mandates/{scheduled.mandate_id}/obligations"
    receipt = setup.client.get(path, headers=scheduled.headers)
    assert receipt.status_code == 200, receipt.text
    (item,) = receipt.json()["items"]
    assert item["obligation_id"] == str(obligation_id)
    assert item["funding"]["outcome"] == "posted" and item["funding"]["journal_batch_id"] == str(
        journal_id
    )
    assert setup.client.get(path, headers=outsider).status_code == 404

    with (
        pytest.raises(DBAPIError, match="require the exact immutable funding decision"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        wallet = lock_member_wallet_for_movement(session, scheduled.identity_id)
        custody = session.get(FinanceGrowSavingsCustody, scheduled.program_id)
        assert custody is not None
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.unsupported_grow_journal",
            resource_type="test",
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type=GROW_SAVINGS_FUNDING_SOURCE,
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(wallet.ledger_account_id, "debit", 1),
                JournalLine(custody.ledger_account_id, "credit", 1),
            ),
        )
    with (
        pytest.raises(DBAPIError, match="custody requires its designated funding journal"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        wallet = lock_member_wallet_for_movement(session, scheduled.identity_id)
        custody = session.get(FinanceGrowSavingsCustody, scheduled.program_id)
        assert custody is not None
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.misrouted_grow_journal",
            resource_type="test",
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="finance.test.misrouted_grow_journal",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(custody.ledger_account_id, "debit", 1),
                JournalLine(wallet.ledger_account_id, "credit", 1),
            ),
        )


@pytest.mark.postgres
def test_grow_savings_denials_preserve_wallet_and_legacy_due_history(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    due = datetime.now(UTC) + timedelta(seconds=90)
    grants = {
        mode: _scheduled_grant(
            setup,
            pg_engine,
            label=mode,
            due=due - timedelta(seconds=10) if mode == "missed_due" else due,
            seed_wallet_minor=2000,
            savings=None
            if mode == "legacy"
            else {
                **_SAVINGS,
                "collection_window_seconds": {"missed_due": 1, "window_closed": 12}.get(mode, 300),
            },
        )
        for mode in (
            "insufficient_funds",
            "revoked",
            "superseded",
            "window_closed",
            "missed_due",
            "drifted",
            "legacy",
        )
    }
    with Session(pg_engine) as session, session.begin():
        hold_id = create_hold(
            session,
            wallet_id=grants["insufficient_funds"].wallet_id,
            source_type="finance.test.grow_reserved",
            source_id=uuid4(),
            amount_minor=1200,
        ).id
        drifted_wallet = session.get(FinanceWallet, grants["drifted"].wallet_id)
        assert drifted_wallet is not None
        drifted_wallet.ledger_account_id = ensure_account(
            session,
            code="finance:test:unrelated-wallet-liability",
            name="Synthetic unrelated liability",
            account_type="liability",
            normal_side="credit",
        )
        _initialize_schedules(session, limit=20)
    _wait_until_due(pg_engine, due)
    with pytest.raises(DBAPIError, match="recorded in its authorized collection window"):
        _direct_obligation(pg_engine, grants["missed_due"])
    assert schedule_grow_contribution_obligations(pg_engine, environment="test") == len(grants) - 1
    _wait_until_due(pg_engine, due + timedelta(seconds=12))

    with (
        pytest.raises(
            DBAPIError, match="requires current consent and exact dedicated journal legs"
        ),
        Session(pg_engine) as session,
        session.begin(),
    ):
        drifted = grants["drifted"]
        source = lock_member_wallet_for_movement(session, drifted.identity_id)
        custody = grow_savings_account(session, drifted.program_id)
        mandate = session.get(FinanceGrowContributionMandate, drifted.mandate_id)
        obligation = session.scalars(
            select(FinanceGrowContributionObligation).where(
                FinanceGrowContributionObligation.mandate_id == drifted.mandate_id
            )
        ).one()
        assert mandate is not None and custody is not None
        record_grow_savings_outcome(
            session,
            obligation=obligation,
            mandate=mandate,
            outcome="posted",
            decided_at=session.execute(select(func.clock_timestamp())).scalar_one(),
            request_id=uuid4(),
            source=source,
            custody=custody,
        )

    superseded = grants["superseded"]
    with Session(pg_engine) as session, session.begin():
        version = session.scalars(
            select(FinanceGrowProgramVersion).where(
                FinanceGrowProgramVersion.program_id == superseded.program_id
            )
        ).one()
        create_grow_program_revision(
            session,
            program_id=superseded.program_id,
            expected_version=1,
            actor_id=version.created_by,
            request_id=uuid4(),
            content=GrowProgramContent(
                title=version.title,
                objective=version.objective,
                sponsor=version.sponsor,
                eligibility=version.eligibility,
                capacity=version.capacity,
                enrollment_mode=version.enrollment_mode,
                enrollment_opens_at=version.enrollment_opens_at,
                enrollment_closes_at=version.enrollment_closes_at,
                schedule=version.schedule,
                budget_minor=version.budget_minor,
                benefits=version.benefits,
                terms="A new publication requires fresh acceptance and authorization.",
            ),
        )
        publish_grow_program_version(
            session,
            program_id=superseded.program_id,
            expected_version=2,
            actor_id=version.created_by,
            request_id=uuid4(),
        )

    revoked = grants["revoked"]
    with Session(pg_engine) as holder, holder.begin():
        assert holder.get(FinanceGrowProgram, revoked.program_id, with_for_update=True) is not None
        assert dispatch_grow_savings_funding(pg_engine, _SETTINGS) == 4
    assert (
        setup.client.delete(
            f"{revoked.catalogue_path}/contribution-mandates/{revoked.mandate_id}",
            headers=revoked.headers,
        ).status_code
        == 200
    )
    with Session(pg_engine) as session, session.begin():
        retry = session.scalars(
            select(DurableJob).where(
                DurableJob.job_type == "finance.grow.program_savings_funding",
                DurableJob.scope_id == revoked.program_id,
            )
        ).one()
        assert retry.status == "pending" and retry.last_error_code == "temporary_unavailable"
        retry.next_attempt_at = session.execute(select(func.clock_timestamp())).scalar_one()
    assert dispatch_grow_savings_funding(pg_engine, _SETTINGS) == 1
    with Session(pg_engine) as session, session.begin():
        rows = {row.program_id: row for row in session.scalars(select(FinanceGrowSavingsFunding))}
        assert rows[grants["insufficient_funds"].program_id].outcome == "insufficient_funds"
        assert (
            rows[revoked.program_id].outcome
            == rows[superseded.program_id].outcome
            == "authorization_ended"
        )
        assert rows[grants["window_closed"].program_id].outcome == "window_closed"
        assert rows[grants["drifted"].program_id].outcome == "source_unavailable"
        assert grants["legacy"].program_id not in rows
        missed = grants["missed_due"]
        assert missed.program_id not in rows
        checkpoint = session.get(FinanceGrowContributionSchedule, missed.mandate_id)
        assert checkpoint is not None and checkpoint.next_installment == 2
        assert (
            session.scalar(
                select(FinanceGrowContributionObligation.id).where(
                    FinanceGrowContributionObligation.mandate_id == missed.mandate_id
                )
            )
            is None
        )
        for grant in grants.values():
            balance = session.get(FinanceWalletBalance, grant.wallet_id)
            assert balance is not None and balance.posted_minor == 2000
        assert release_hold(session, hold_id=hold_id)
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(FinanceJournalBatch.source_type == GROW_SAVINGS_FUNDING_SOURCE)
            )
            == 0
        )
    assert dispatch_grow_savings_funding(pg_engine, _SETTINGS) == 0
