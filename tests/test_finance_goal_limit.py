"""Personal goal capacity is optional, per member and safe under retry."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from threading import Barrier

import pytest
from pydantic import ValidationError
from sqlalchemy import Engine
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import application
from uvse_api.core.config import Settings

GOALS_ROUTE = "/api/v1/client/grow/contribution-programs"


def _proposal(setup: Setup) -> dict[str, str]:
    return {
        "scope_organization_id": str(setup.cbo_id),
        "program_type": "personal_goal",
        "funding_mode": "matched_per_participant",
        "title": "Synthetic personal goal",
        "target_minor": "25000",
        "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
    }


def test_goal_creation_limit_requires_a_positive_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FINANCE_MAX_OPEN_PERSONAL_GOALS", "0")
    with pytest.raises(ValidationError, match="finance_max_open_personal_goals"):
        Settings()


@pytest.mark.postgres
def test_personal_goal_creation_is_unlimited_by_default(setup: Setup, pg_engine: Engine) -> None:
    member, _, _ = _seed_contribution_client_member(setup, pg_engine, email="goal-open@example.com")
    assert application.get_settings().finance_max_open_personal_goals is None
    proposal = _proposal(setup)
    for _ in range(2):
        response = setup.client.post(
            GOALS_ROUTE, json=proposal, headers={**member, "Idempotency-Key": token_urlsafe(24)}
        )
        assert response.status_code == 201, response.text


@pytest.mark.postgres
def test_personal_goal_capacity_serializes_creations_and_keeps_replays_available(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FINANCE_MAX_OPEN_PERSONAL_GOALS", "1")
    settings = Settings()
    assert settings.finance_max_open_personal_goals == 1
    workflow_settings = application.get_settings().model_copy(
        update={"finance_max_open_personal_goals": settings.finance_max_open_personal_goals}
    )
    monkeypatch.setattr(application, "get_settings", lambda: workflow_settings)
    member, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="goal-capacity-owner@example.com", group_id=setup.group_id
    )
    other, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="goal-capacity-other@example.com"
    )
    admin, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
        email="goal-capacity-reviewer@example.com",
    )
    proposal = _proposal(setup)
    requests = [{**member, "Idempotency-Key": token_urlsafe(24)} for _ in range(2)]
    barrier = Barrier(len(requests))

    def create(headers: dict[str, str]):
        barrier.wait(timeout=10)
        return setup.client.post(GOALS_ROUTE, json=proposal, headers=headers)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(create, headers) for headers in requests]
        responses = [future.result(timeout=20) for future in futures]
    assert sorted(response.status_code for response in responses) == [201, 409]
    accepted_index = next(index for index, response in enumerate(responses) if response.is_success)
    accepted = responses[accepted_index].json()
    rejected = responses[1 - accepted_index].json()
    assert rejected["error"]["code"] == "personal_goal_creation_limit_reached"

    replay = setup.client.post(GOALS_ROUTE, json=proposal, headers=requests[accepted_index])
    assert replay.status_code == 201 and replay.json() == accepted
    other_scope = setup.client.post(
        GOALS_ROUTE,
        json={**proposal, "scope_organization_id": str(setup.group_id)},
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
    )
    assert other_scope.status_code == 409, other_scope.text
    assert other_scope.json()["error"]["code"] == "personal_goal_creation_limit_reached"

    other_member = setup.client.post(
        GOALS_ROUTE, json=proposal, headers={**other, "Idempotency-Key": token_urlsafe(24)}
    )
    assert other_member.status_code == 201, other_member.text
    decline = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{accepted['program_id']}/decline",
        json={"expected_version": accepted["version"], "reason": "Synthetic goal declined."},
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert decline.status_code == 200, decline.text
    available = setup.client.post(GOALS_ROUTE, json=proposal, headers=requests[1 - accepted_index])
    assert available.status_code == 201, available.text
