"""Exercise explicit personal-goal continuation through the existing funding path."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_goal_exceptions import Goal, _key
from test_finance_goal_exceptions import goal as goal
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
)
from test_signup_http import setup as setup

from uvse_api.domains.finance.contribution_programs.goal_continuation_models import (
    ContributionGoalContinuation,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionParticipation,
    ContributionPaymentAllocation,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch


def _complete_target(setup: Setup, pg_engine: Engine, goal: Goal) -> tuple[int, str]:
    with Session(pg_engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=goal.owner_id, amount_minor=30_000)
    paid = setup.client.post(
        f"{goal.cycle_path}/payments",
        headers=_key(goal.owner),
        json={"participation_id": str(goal.participation_id), "amount_minor": "10000"},
    )
    assert paid.status_code == 201, paid.text
    with Session(pg_engine) as session:
        cycle = session.get(ContributionCycle, goal.cycle_id)
        assert cycle is not None and cycle.collected_minor == cycle.target_minor == 20_000
        return cycle.version, (cycle.due_at + timedelta(days=7)).isoformat()


@pytest.mark.postgres
def test_owner_extends_and_rolls_completed_balance_into_revised_target(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    action = f"{goal.cycle_path}/goal-continuation"
    version, due_at = _complete_target(setup, pg_engine, goal)
    body = {
        "action": "extend",
        "expected_version": version,
        "due_at": due_at,
        "wallet_pin": "123456",
    }
    with Session(pg_engine) as session:
        before = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
    extended = setup.client.post(action, headers=_key(goal.owner), json=body)
    assert extended.status_code == 201, extended.text
    assert extended.json()["target_minor"] == extended.json()["retained_minor"] == "20000"
    rollover = {
        **body,
        "action": "rollover",
        "expected_version": extended.json()["cycle_version"],
        "target_minor": "25000",
    }
    headers = _key(goal.owner)
    continued = setup.client.post(action, headers=headers, json=rollover)
    assert continued.status_code == 201, continued.text
    assert continued.json()["target_minor"] == "25000"
    assert continued.json()["retained_minor"] == "20000"
    replay = setup.client.post(action, headers=headers, json=rollover)
    assert replay.status_code == 201 and replay.json() == continued.json()
    stale = setup.client.post(action, headers=_key(goal.owner), json=rollover)
    assert stale.status_code == 409, stale.text
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == before
        assert session.scalar(select(func.count()).select_from(ContributionPaymentAllocation)) == 2
        revisions = session.scalars(
            select(ContributionGoalContinuation).order_by(
                ContributionGoalContinuation.previous_version
            )
        ).all()
        assert [revision.action for revision in revisions] == ["extend", "rollover"]
        assert revisions[0].due_at == revisions[1].previous_due_at
        assert revisions[1].retained_minor == 20_000
        with pytest.raises(DBAPIError, match="Personal goal continuation history is immutable"):
            with session.begin_nested():
                session.execute(
                    text(
                        "UPDATE uvse_finance_goal_continuation SET retained_minor = retained_minor + 1"
                    )
                )
    new_payment = setup.client.post(
        f"{goal.cycle_path}/payments",
        headers=_key(goal.owner),
        json={"participation_id": str(goal.participation_id), "amount_minor": "5000"},
    )
    assert new_payment.status_code == 201, new_payment.text
    assert new_payment.json()["collected_minor"] == "25000"


@pytest.mark.postgres
def test_only_owner_can_continue_and_active_cosaver_rights_hold_rollover(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    action = f"{goal.cycle_path}/goal-continuation"
    version, due_at = _complete_target(setup, pg_engine, goal)
    body = {
        "action": "rollover",
        "expected_version": version,
        "target_minor": "25000",
        "due_at": due_at,
        "wallet_pin": "123456",
    }
    wrong_audience = setup.client.post(action, headers=_key(goal.branch), json=body)
    assert wrong_audience.status_code == 401, wrong_audience.text
    _, co_saver, _ = _seed_contribution_client_member(
        setup, pg_engine, email="continuation-cosaver@example.com"
    )
    with Session(pg_engine) as session, session.begin():
        session.add(
            ContributionParticipation(
                program_id=goal.program_id,
                target_type="member",
                identity_id=co_saver,
                state="accepted",
            )
        )
    rejected = setup.client.post(action, headers=_key(goal.owner), json=body)
    assert rejected.status_code == 409, rejected.text
    assert rejected.json()["error"]["code"] == "finance_goal_continuation_claims_pending"


@pytest.mark.postgres
def test_concurrent_continuations_cannot_apply_the_same_cycle_revision(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    action = f"{goal.cycle_path}/goal-continuation"
    version, due_at = _complete_target(setup, pg_engine, goal)
    body = {
        "action": "rollover",
        "expected_version": version,
        "due_at": due_at,
        "wallet_pin": "123456",
    }

    def continue_goal(amount: str) -> int:
        result = setup.client.post(
            action, headers=_key(goal.owner), json={**body, "target_minor": amount}
        )
        return result.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(continue_goal, ("25000", "28000"))) == [201, 409]


@pytest.mark.postgres
def test_continuation_preserves_a_pending_completion_closeout(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    initial_version, due_at = _complete_target(setup, pg_engine, goal)
    closeout = setup.client.post(
        f"{goal.cycle_path}/closeout",
        headers=_key(goal.owner),
        json={
            "request_type": "completion",
            "expected_cycle_version": initial_version,
            "reason": "Settle the fully funded synthetic goal",
        },
    )
    assert closeout.status_code == 201, closeout.text
    with Session(pg_engine) as session:
        cycle = session.get(ContributionCycle, goal.cycle_id)
        assert cycle is not None
        revision = cycle.version
    response = setup.client.post(
        f"{goal.cycle_path}/goal-continuation",
        headers=_key(goal.owner),
        json={
            "action": "rollover",
            "expected_version": revision,
            "due_at": due_at,
            "target_minor": "25000",
            "wallet_pin": "123456",
        },
    )
    assert response.status_code == 409, response.text
    with Session(pg_engine) as session:
        cycle = session.get(ContributionCycle, goal.cycle_id)
        assert cycle is not None and cycle.state == "completion_requested"
        assert cycle.target_minor == 20_000
        assert session.scalar(select(func.count()).select_from(ContributionGoalContinuation)) == 0
