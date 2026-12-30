"""Record real wallet ordering independently of a journal transaction's clock."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Event
from uuid import UUID

import pytest
from conftest import downgrade_migration_step
from httpx2 import Response
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_former_member_disputes import _retire_fixture_funds
from test_finance_former_member_receipts import _historical_wallet_history, _reviewed_exit
from test_finance_member_exit import _CLIENT, ExitActors, _key
from test_finance_member_exit import actors as actors
from test_finance_member_exit_completion import _terms
from test_finance_provider_payout_costs import _settled_payout
from test_finance_provider_payout_costs import (
    configured_sandbox_payout as configured_sandbox_payout,
)
from test_signup_http import Setup, _fund_synthetic_personal_wallet
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_reversals
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.member_exit.models import MemberExitCompletion
from uvse_api.domains.finance.requests.models import FinancePayoutReversalIntent, FinanceRequest
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.organizations.models import Membership

pytestmark = pytest.mark.postgres


def _complete(setup: Setup, engine: Engine, people: ExitActors, case_id: UUID) -> Response:
    return setup.client.post(
        f"{_CLIENT}/{case_id}/complete", headers=_key(people.member), json=_terms(engine, case_id)
    )


def test_long_running_credit_takes_origin_from_the_locked_wallet(
    setup: Setup, pg_engine: Engine, actors: ExitActors
) -> None:
    wallet_id = _historical_wallet_history(pg_engine, actors.member_id)
    case_id = _reviewed_exit(setup, pg_engine, actors)
    with Session(pg_engine) as early_writer, early_writer.begin():
        started = early_writer.scalar(select(func.transaction_timestamp()))
        completed = _complete(setup, pg_engine, actors, case_id)
        assert completed.status_code == 200, completed.text
        assert (
            _fund_synthetic_personal_wallet(
                early_writer, identity_id=actors.member_id, amount_minor=100
            )
            == wallet_id
        )
        wallet = early_writer.get_one(FinanceWallet, wallet_id)
        rows = early_writer.execute(
            select(FinanceJournalEntry, FinanceJournalBatch)
            .join(
                FinanceJournalBatch, FinanceJournalBatch.id == FinanceJournalEntry.journal_batch_id
            )
            .where(FinanceJournalEntry.account_id == wallet.ledger_account_id)
        ).all()
        closure = early_writer.get_one(MemberExitCompletion, case_id)
        assert started is not None and started < closure.completed_at
        late = [entry for entry, batch in rows if batch.created_at == started]
        assert len(late) == 1
        assert late[0].post_exit_case_id == case_id
        assert late[0].exit_credit_checked_at is not None
        assert late[0].exit_credit_checked_at > closure.completed_at
        historical = [entry for entry, batch in rows if batch.created_at != started]
        assert historical and all(entry.post_exit_case_id is None for entry in historical)
        # The ordering claim alone cannot make an arbitrary credit eligible for payout.
        assert (
            early_writer.scalar(select(func.uvse_exit_payout_credit(case_id, late[0].id))) is None
        )

    with (
        pytest.raises(RuntimeError, match="Retain the original custody"),
        pg_engine.begin() as connection,
    ):
        downgrade_migration_step(connection, "0182_exit_credit_origin")


@pytest.mark.usefixtures("configured_sandbox_payout")
@pytest.mark.parametrize("reversal_first", [True, False])
def test_reversal_and_exit_admit_only_one_operation(
    setup: Setup,
    pg_engine: Engine,
    actors: ExitActors,
    monkeypatch: pytest.MonkeyPatch,
    reversal_first: bool,
) -> None:
    _, wallet_id, withdrawal_id, member_headers = _settled_payout(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        member_id = session.get_one(FinanceRequest, withdrawal_id).requester_id
        membership_id = session.scalars(
            select(Membership.id).where(Membership.user_id == member_id)
        ).one()
        _retire_fixture_funds(session, wallet_id)
    people = replace(
        actors, member=member_headers, member_id=member_id, membership_id=membership_id
    )
    case_id = _reviewed_exit(setup, pg_engine, people, member_has_recent_proof=True)
    path = f"/api/v1/client/finance/withdrawals/{withdrawal_id}/reversal"
    if reversal_first:
        admitted = setup.client.post(path, headers=_key(member_headers))
        assert admitted.status_code == 201, admitted.text
        deferred = _complete(setup, pg_engine, people, case_id)
        assert deferred.status_code == 409, deferred.text
        assert deferred.json()["error"]["code"] == "finance_member_exit_checklist_changed"
    else:
        authenticated = Event()
        may_lock = Event()
        original = finance_reversals._owned_withdrawal

        def pause_before_wallet_lock(
            session: Session, *, request_id: UUID, member_id: UUID, lock: bool
        ):
            authenticated.set()
            assert may_lock.wait(timeout=8)
            return original(session, request_id=request_id, member_id=member_id, lock=lock)

        monkeypatch.setattr(finance_reversals, "_owned_withdrawal", pause_before_wallet_lock)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(setup.client.post, path, headers=_key(member_headers))
            try:
                assert authenticated.wait(timeout=8)
                completed = _complete(setup, pg_engine, people, case_id)
                assert completed.status_code == 200, completed.text
            finally:
                may_lock.set()
            refused = pending.result(timeout=8)
        assert refused.status_code == 401, refused.text
    with Session(pg_engine) as session:
        reversal = session.scalar(
            select(FinancePayoutReversalIntent).where(
                FinancePayoutReversalIntent.request_id == withdrawal_id
            )
        )
        if reversal_first:
            assert reversal is not None and reversal.state == "ready"
        else:
            assert reversal is None
        assert (session.get(MemberExitCompletion, case_id) is None) is reversal_first
