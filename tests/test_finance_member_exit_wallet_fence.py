"""Permanent closure and wallet writes share the same accounting boundary."""

from concurrent.futures import Future, ThreadPoolExecutor
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_finance_former_member_receipts import (
    _completion_fixture,
    _historical_wallet_history,
    _reviewed_exit,
)
from test_finance_member_exit import ExitActors
from test_finance_member_exit import actors as actors
from test_signup_http import Setup, _fund_synthetic_personal_wallet
from test_signup_http import setup as setup

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.service import create_hold
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.member_exit.models import MemberExitCompletion
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance


def _wait_for_wallet_lock(engine: Engine, writer: int, blocker: int) -> None:
    deadline = monotonic() + 4
    with Session(engine) as observer:
        while monotonic() < deadline:
            blocked = observer.scalar(
                text("SELECT :blocker = ANY(pg_blocking_pids(:writer))"),
                {"writer": writer, "blocker": blocker},
            )
            if blocked:
                return
            sleep(0.02)
    pytest.fail("The competing wallet transaction did not wait on the settlement lock")


def _spend(session: Session, wallet_id: UUID, source_id: UUID) -> None:
    wallet = session.get_one(FinanceWallet, wallet_id)
    clearing = ensure_account(
        session,
        code="finance:test:exit-wallet-fence:clearing",
        name="Exit wallet fence test clearing",
        account_type="asset",
        normal_side="debit",
    )
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.test.wallet_spend",
        resource_type="finance_wallet",
        resource_id=wallet_id,
        request_id=uuid4(),
        outcome="success",
    )
    post_journal(
        session,
        source_type="finance.test.wallet_spend",
        source_id=source_id,
        audit_record_id=audit.id,
        lines=(
            JournalLine(wallet.ledger_account_id, "debit", 100),
            JournalLine(clearing, "credit", 100),
        ),
    )


@pytest.mark.postgres
def test_exit_commits_before_ordinary_debit_with_an_earlier_transaction_clock(
    setup: Setup, pg_engine: Engine, actors: ExitActors
) -> None:
    wallet_id = _historical_wallet_history(pg_engine, actors.member_id)
    case_id = _reviewed_exit(setup, pg_engine, actors)
    writer_pid: Future[int] = Future()
    may_write: Future[None] = Future()
    source_id = uuid4()

    def older_wallet_writer() -> None:
        with Session(pg_engine) as writer, writer.begin():
            writer.execute(text("SET LOCAL statement_timeout = '9s'"))
            writer_pid.set_result(writer.execute(select(func.pg_backend_pid())).scalar_one())
            may_write.result(timeout=6)
            _spend(writer, wallet_id, source_id)

    with ThreadPoolExecutor(max_workers=1) as pool:
        write = pool.submit(older_wallet_writer)
        competing_pid = writer_pid.result(timeout=6)
        with Session(pg_engine) as closer, closer.begin():
            closer_pid = closer.execute(select(func.pg_backend_pid())).scalar_one()
            closer.add(_completion_fixture(closer, actors, case_id, wallet_id))
            closer.flush()
            # Leave a synthetic late credit available. The old transaction started before
            # completion and could spend it if admission relied on timestamps or balances.
            assert (
                _fund_synthetic_personal_wallet(
                    closer, identity_id=actors.member_id, amount_minor=100
                )
                == wallet_id
            )
            may_write.set_result(None)
            _wait_for_wallet_lock(pg_engine, competing_pid, closer_pid)
        with pytest.raises(IntegrityError, match="Ordinary financial admission is closed"):
            write.result(timeout=6)

    with Session(pg_engine) as session:
        assert session.get_one(MemberExitCompletion, case_id).wallet_id == wallet_id
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 100
        assert (
            session.scalar(
                select(FinanceJournalBatch.id).where(FinanceJournalBatch.source_id == source_id)
            )
            is None
        )
        with pytest.raises(IntegrityError, match="Ordinary financial admission is closed"):
            create_hold(
                session,
                wallet_id=wallet_id,
                source_type="finance.test.hold",
                source_id=uuid4(),
                amount_minor=100,
            )


@pytest.mark.postgres
def test_exit_rechecks_wallet_after_an_already_admitted_credit(
    setup: Setup, pg_engine: Engine, actors: ExitActors
) -> None:
    wallet_id = _historical_wallet_history(pg_engine, actors.member_id)
    case_id = _reviewed_exit(setup, pg_engine, actors)
    closer_pid: Future[int] = Future()

    def finalize() -> None:
        with Session(pg_engine) as closer, closer.begin():
            closer.execute(text("SET LOCAL statement_timeout = '9s'"))
            closer_pid.set_result(closer.execute(select(func.pg_backend_pid())).scalar_one())
            closer.add(_completion_fixture(closer, actors, case_id, wallet_id))

    with ThreadPoolExecutor(max_workers=1) as pool:
        with Session(pg_engine) as writer, writer.begin():
            writer_pid = writer.execute(select(func.pg_backend_pid())).scalar_one()
            assert (
                _fund_synthetic_personal_wallet(
                    writer, identity_id=actors.member_id, amount_minor=100
                )
                == wallet_id
            )
            attempt = pool.submit(finalize)
            _wait_for_wallet_lock(pg_engine, closer_pid.result(timeout=6), writer_pid)
        with pytest.raises(IntegrityError, match="Permanent exit requires cleared wallet"):
            attempt.result(timeout=6)
    with Session(pg_engine) as session:
        assert session.get(MemberExitCompletion, case_id) is None
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 100


@pytest.mark.postgres
def test_admission_does_not_upgrade_shared_recipient_locks(
    pg_engine: Engine, actors: ExitActors
) -> None:
    wallet_id = _historical_wallet_history(pg_engine, actors.member_id)
    with Session(pg_engine) as first, first.begin(), Session(pg_engine) as second, second.begin():
        for writer in (first, second):
            writer.execute(text("SET LOCAL lock_timeout = '1s'"))
            writer.get_one(FinanceWallet, wallet_id, with_for_update={"read": True})
        for writer in (first, second):
            writer.execute(
                text(
                    "SELECT uvse_member_exit_wallet_admission(ARRAY[CAST(:wallet AS uuid)], false)"
                ),
                {"wallet": wallet_id},
            )


@pytest.mark.postgres
def test_exit_requires_the_canonical_personal_custody_account(
    setup: Setup, pg_engine: Engine, actors: ExitActors
) -> None:
    wallet_id = _historical_wallet_history(pg_engine, actors.member_id)
    case_id = _reviewed_exit(setup, pg_engine, actors)
    with Session(pg_engine) as session, session.begin():
        wallet = session.get_one(FinanceWallet, wallet_id)
        session.get_one(FinanceAccount, wallet.ledger_account_id).normal_side = "debit"
    with (
        pytest.raises(IntegrityError, match="Permanent exit requires cleared wallet"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        session.add(_completion_fixture(session, actors, case_id, wallet_id))
    with Session(pg_engine) as session:
        assert session.get(MemberExitCompletion, case_id) is None


@pytest.mark.postgres
def test_exit_without_a_wallet_cannot_establish_new_wallet_custody(
    setup: Setup, pg_engine: Engine, actors: ExitActors
) -> None:
    case_id = _reviewed_exit(setup, pg_engine, actors)
    with Session(pg_engine) as session, session.begin():
        session.add(_completion_fixture(session, actors, case_id, None))
    with (
        pytest.raises(
            IntegrityError, match="Closed identities cannot establish new wallet custody"
        ),
        Session(pg_engine) as session,
        session.begin(),
    ):
        account_id = ensure_account(
            session,
            code=f"wallet:identity:{actors.member_id}:personal",
            name="Client personal wallet liability",
            account_type="liability",
            normal_side="credit",
        )
        session.add(
            FinanceWallet(
                identity_id=actors.member_id, purpose="personal", ledger_account_id=account_id
            )
        )
    with Session(pg_engine) as session:
        assert session.get_one(MemberExitCompletion, case_id).wallet_id is None
        assert (
            session.scalar(
                select(FinanceWallet.id).where(FinanceWallet.identity_id == actors.member_id)
            )
            is None
        )
