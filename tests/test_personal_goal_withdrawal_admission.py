"""Recheck ordinary withdrawal authority and the Nairobi year after a quota-row wait."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from time import monotonic, sleep
from zoneinfo import ZoneInfo

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session
from test_finance_goal_exceptions import Goal, _key, _session_record
from test_finance_goal_exceptions import goal as goal
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_contribution_programs
from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionGoalWithdrawal,
    ContributionGoalWithdrawalQuota,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.iam.mfa.models import MfaSessionProof


@pytest.mark.postgres
@pytest.mark.parametrize("change", ["totp_expiry", "calendar_year"])
def test_ordinary_goal_withdrawal_revalidates_after_quota_contention(
    setup: Setup, pg_engine: Engine, goal: Goal, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    nairobi = ZoneInfo("Africa/Nairobi")
    with Session(pg_engine) as session, session.begin():
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        year = clock.astimezone(nairobi).year
        journal_count = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
        member_session = _session_record(session, goal.owner).id
        session.add(
            ContributionGoalWithdrawalQuota(
                member_identity_id=goal.owner_id, calendar_year=year, withdrawal_count=0
            )
        )

    actual_clock = finance_contribution_programs._now
    clock_override: datetime | None = None

    def simulated_clock(workflow: CompletionWorkflow) -> datetime:
        return clock_override if clock_override is not None else actual_clock(workflow)

    monkeypatch.setattr(finance_contribution_programs, "_now", simulated_clock)
    path = f"{goal.cycle_path}/withdrawals"
    key = _key(goal.owner)
    body = {"amount_minor": "1000", "wallet_pin": "123456"}
    with ThreadPoolExecutor(max_workers=1) as pool:
        with pg_engine.begin() as connection:
            holder_pid = connection.execute(select(func.pg_backend_pid())).scalar_one()
            connection.execute(
                select(ContributionGoalWithdrawalQuota.calendar_year)
                .where(
                    ContributionGoalWithdrawalQuota.member_identity_id == goal.owner_id,
                    ContributionGoalWithdrawalQuota.calendar_year == year,
                )
                .with_for_update()
            ).scalar_one()
            incoming = pool.submit(setup.client.post, path, headers=key, json=body)
            deadline = monotonic() + 20
            with Session(pg_engine) as monitor:
                while monotonic() < deadline:
                    waiting = monitor.scalar(
                        text("""
                        SELECT EXISTS (
                            SELECT 1 FROM pg_locks
                            WHERE NOT granted AND :holder_pid = ANY(pg_blocking_pids(pid))
                        )
                    """),
                        {"holder_pid": holder_pid},
                    )
                    if waiting:
                        break
                    sleep(0.025)
                else:
                    pytest.fail("Ordinary withdrawal did not wait on its member-year quota")
            if change == "totp_expiry":
                with Session(pg_engine) as session, session.begin():
                    proof = session.get_one(MfaSessionProof, member_session)
                    proof.verified_at -= timedelta(seconds=301)
            else:
                clock_override = datetime(year + 1, 1, 1, 0, 0, 1, tzinfo=nairobi).astimezone(UTC)
        denied = incoming.result(timeout=20)

    expected = {
        "totp_expiry": (403, "mfa_recent_proof_required"),
        "calendar_year": (409, "finance_goal_withdrawal_calendar_changed"),
    }
    assert (denied.status_code, denied.json()["error"]["code"]) == expected[change], denied.text
    with Session(pg_engine) as session, session.begin():
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journal_count
        )
        assert session.scalar(select(func.count()).select_from(ContributionGoalWithdrawal)) == 0
        assert session.get_one(ContributionCycle, goal.cycle_id).collected_minor == 10_000
        assert session.get_one(FinanceWalletBalance, goal.wallet_id).posted_minor == 2_000
        assert (
            session.get_one(ContributionGoalWithdrawalQuota, (goal.owner_id, year)).withdrawal_count
            == 0
        )
        proof = session.get_one(MfaSessionProof, member_session)
        proof.verified_at = session.execute(select(func.clock_timestamp())).scalar_one()

    charged_year = year if change == "totp_expiry" else year + 1
    posted = setup.client.post(path, headers=key, json=body)
    assert posted.status_code == 201, posted.text
    assert posted.json()["calendar_year"] == charged_year
    with Session(pg_engine) as session:
        withdrawal = session.scalars(select(ContributionGoalWithdrawal)).one()
        journal = session.get_one(FinanceJournalBatch, withdrawal.journal_batch_id)
        assert journal.posted_at.astimezone(nairobi).year == charged_year
        assert (
            session.get_one(
                ContributionGoalWithdrawalQuota, (goal.owner_id, charged_year)
            ).withdrawal_count
            == 1
        )
        assert session.get_one(FinanceWalletBalance, goal.wallet_id).posted_minor == 3_000
    clock_override = datetime(charged_year + 1, 1, 1, 0, 0, 1, tzinfo=nairobi).astimezone(UTC)
    replay = setup.client.post(path, headers=key, json=body)
    assert replay.status_code == 201 and replay.json() == posted.json(), replay.text
