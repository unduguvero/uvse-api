"""A continuation tranche leaves original funds and co-saver rights intact."""

from concurrent.futures import ThreadPoolExecutor
from queue import Queue
from threading import Event
from time import monotonic, sleep
from uuid import UUID

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session
from test_finance_goal_continuation import _complete_target
from test_finance_goal_exceptions import Goal, _key
from test_finance_goal_exceptions import goal as goal
from test_signup_http import Setup, _seed_contribution_client_member
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_contribution_programs
from uvse_api.domains.finance.contribution_programs.goal_tranche_models import (
    ContributionGoalTranche,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch


@pytest.mark.postgres
def test_new_tranche_carries_no_existing_balance_or_co_saver_rights(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    source_version, due_at = _complete_target(setup, pg_engine, goal)
    cosaver, cosaver_id, cosaver_membership = _seed_contribution_client_member(
        setup, pg_engine, email="goal-tranche-cosaver@example.com"
    )
    with Session(pg_engine) as session, session.begin():
        session.add(
            ContributionParticipation(
                program_id=goal.program_id,
                identity_id=cosaver_id,
                state="accepted",
                target_type="member",
            )
        )
        initial_batches = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
    route = f"{goal.cycle_path}/goal-tranches"
    body = {
        "expected_source_version": source_version,
        "target_minor": "7500",
        "due_at": due_at,
        "wallet_pin": "123456",
    }
    assert setup.client.post(route, headers=_key(goal.branch), json=body).status_code == 401
    headers = _key(goal.owner)
    response = setup.client.post(route, headers=headers, json=body)
    assert response.status_code == 201, response.text
    opened = response.json()
    assert setup.client.post(route, headers=headers, json=body).json() == opened
    new_cycle_id = UUID(opened["cycle_id"])
    new_program_id = UUID(opened["program_id"])
    with Session(pg_engine) as session:
        source = session.get(ContributionCycle, goal.cycle_id)
        tranche = session.get(ContributionCycle, new_cycle_id)
        assert source is not None and source.collected_minor == source.target_minor == 20_000
        assert source.version == source_version
        assert tranche is not None and tranche.collected_minor == 0 and tranche.target_minor == 7500
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == initial_batches
        )
        owner = session.execute(
            select(ContributionParticipation)
            .join(
                ContributionCycleParticipation,
                ContributionCycleParticipation.participation_id == ContributionParticipation.id,
            )
            .where(ContributionCycleParticipation.cycle_id == new_cycle_id)
        ).scalar_one()
        assert owner.identity_id == goal.owner_id
        assert (
            session.scalar(
                select(ContributionParticipation.state).where(
                    ContributionParticipation.program_id == goal.program_id,
                    ContributionParticipation.identity_id == cosaver_id,
                )
            )
            == "accepted"
        )
        lineage = session.get(ContributionGoalTranche, UUID(opened["tranche_id"]))
        assert lineage is not None and lineage.source_cycle_id == goal.cycle_id

    admin = f"/api/v1/admin/grow/contribution-programs/{new_program_id}/participants/{cosaver_membership}"
    ballot = {"assigned_minor": "1000", "expected_program_version": opened["program_version"]}
    premature = setup.client.post(f"{admin}/approve", headers=_key(goal.cbo), json=ballot)
    assert premature.status_code == 409, premature.text
    invited = setup.client.post(f"{admin}/invite", headers=_key(goal.cbo))
    assert invited.status_code == 201, invited.text
    not_accepted = setup.client.post(f"{admin}/approve", headers=_key(goal.cbo), json=ballot)
    assert not_accepted.status_code == 409, not_accepted.text
    accepted = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{new_program_id}/participation/respond",
        headers=_key(cosaver),
        json={"decision": "accept"},
    )
    assert accepted.status_code == 200, accepted.text
    approved = setup.client.post(f"{admin}/approve", headers=_key(goal.cbo), json=ballot)
    assert approved.status_code == 200, approved.text
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == initial_batches
        )


@pytest.mark.postgres
def test_owner_only_tranche_respects_the_shared_personal_goal_cap(
    setup: Setup, pg_engine: Engine, goal: Goal, monkeypatch: pytest.MonkeyPatch
) -> None:
    source_version, due_at = _complete_target(setup, pg_engine, goal)
    settings = application.get_settings().model_copy(update={"finance_max_open_personal_goals": 1})
    monkeypatch.setattr(
        application,
        "get_settings",
        lambda: settings,
    )
    denied = setup.client.post(
        f"{goal.cycle_path}/goal-tranches",
        headers=_key(goal.owner),
        json={
            "expected_source_version": source_version,
            "target_minor": "7500",
            "due_at": due_at,
            "wallet_pin": "123456",
        },
    )
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "personal_goal_creation_limit_reached"
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(ContributionGoalTranche)) == 0


@pytest.mark.postgres
def test_concurrent_ordinary_goal_and_tranche_share_capacity_without_deadlock(
    setup: Setup, pg_engine: Engine, goal: Goal, monkeypatch: pytest.MonkeyPatch
) -> None:
    source_version, due_at = _complete_target(setup, pg_engine, goal)
    settings = application.get_settings().model_copy(update={"finance_max_open_personal_goals": 2})
    monkeypatch.setattr(application, "get_settings", lambda: settings)
    original = finance_contribution_programs.has_personal_goal_capacity
    database_owner: Queue[int] = Queue()
    release = Event()

    def retain_cap(session: Session, *, owner_id: UUID, limit: int) -> bool:
        capacity = original(session, owner_id=owner_id, limit=limit)
        database_owner.put(session.execute(select(func.pg_backend_pid())).scalar_one())
        assert release.wait(10)
        return capacity

    monkeypatch.setattr(finance_contribution_programs, "has_personal_goal_capacity", retain_cap)
    with ThreadPoolExecutor(max_workers=2) as pool:
        proposal = pool.submit(
            setup.client.post,
            "/api/v1/client/grow/contribution-programs",
            headers=_key(goal.owner),
            json={
                "scope_organization_id": str(setup.cbo_id),
                "program_type": "personal_goal",
                "title": "Second synthetic goal",
                "target_minor": "7500",
                "due_at": due_at,
            },
        )
        try:
            holder = database_owner.get(timeout=8)
            tranche = pool.submit(
                setup.client.post,
                f"{goal.cycle_path}/goal-tranches",
                headers=_key(goal.owner),
                json={
                    "expected_source_version": source_version,
                    "target_minor": "7500",
                    "due_at": due_at,
                    "wallet_pin": "123456",
                },
            )
            deadline = monotonic() + 6
            with Session(pg_engine) as monitor:
                while monotonic() < deadline:
                    if monitor.scalar(
                        text(
                            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted "
                            "AND locktype = 'advisory' AND :holder = ANY(pg_blocking_pids(pid)))"
                        ),
                        {"holder": holder},
                    ):
                        break
                    sleep(0.025)
                else:
                    pytest.fail("The tranche did not wait on the ordinary goal capacity lock")
        finally:
            release.set()
        normal = proposal.result(timeout=12)
        denied = tranche.result(timeout=12)
    assert normal.status_code == 201, normal.text
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "personal_goal_creation_limit_reached"
