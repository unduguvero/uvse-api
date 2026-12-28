from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys.finance_contribution_recurrence import prepare_recurring_cycles
from uvse_api.domains.finance.contribution_programs.models import ContributionCycle
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.models import ExecutiveAppointment


@pytest.mark.postgres
def test_client_merry_go_round_keeps_current_collecting_cycle_visible(
    setup: Setup, pg_engine: Engine
) -> None:
    chair_headers, chair_id, chair_membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="mgr-current-chair@example.com", group_id=setup.group_id
    )
    member_headers, _, member_membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="mgr-current-member@example.com", group_id=setup.group_id
    )
    outsider_headers, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="mgr-current-outsider@example.com", group_id=setup.group_id
    )
    cbo_headers, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="mgr-current-cbo@example.com"
    )
    admin_headers, _ = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="mgr-current-approver@example.com",
    )
    with Session(pg_engine) as session, session.begin():
        administrator = session.scalars(
            select(Identity).where(Identity.email == "admin@example.com")
        ).one()
        session.add(
            ExecutiveAppointment(
                membership_id=chair_membership_id,
                member_user_id=chair_id,
                organization_id=setup.group_id,
                organization_kind="group",
                office="chairperson",
                appointed_by=administrator.id,
                state="active",
            )
        )

    programs_url = "/api/v1/client/grow/contribution-programs"
    proposal = setup.client.post(
        programs_url,
        headers={**chair_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "scope_organization_id": str(setup.group_id),
            "program_type": "merry_go_round",
            "funding_mode": "rotation",
            "recurrence": "monthly",
            "title": "Current collecting MGR cycle",
            "target_minor": "50000",
            "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
    )
    assert proposal.status_code == 201, proposal.text
    program_id = UUID(proposal.json()["program_id"])
    for headers in (member_headers, outsider_headers):
        join = setup.client.post(
            f"{programs_url}/{program_id}/participation/request",
            headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        )
        assert join.status_code == 201, join.text
    approval = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{program_id}/approve",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "expected_program_version": proposal.json()["version"],
            "per_member_minor": "50000",
            "participant_membership_ids": [str(chair_membership_id), str(member_membership_id)],
        },
    )
    assert approval.status_code == 200, approval.text
    current_cycle_id = approval.json()["cycle_id"]

    with Session(pg_engine) as session, session.begin():
        now = datetime.now(UTC)
        assert prepare_recurring_cycles(session, protector=setup.crypto, now=now) == 1
        next_cycle = session.scalars(
            select(ContributionCycle).where(
                ContributionCycle.program_id == program_id, ContributionCycle.cycle_number == 2
            )
        ).one()
        assert next_cycle.state == "enrolling"
        assert next_cycle.starts_at is not None and next_cycle.starts_at > now
        next_cycle_id = str(next_cycle.id)

    mgr_url = f"/api/v1/client/grow/merry-go-rounds/{program_id}"
    enrollment = setup.client.get(f"{mgr_url}/next-rotation-enrollment", headers=member_headers)
    assert enrollment.status_code == 200, enrollment.text
    assert enrollment.json()["rotation_number"] == 2
    assert enrollment.json()["assigned_minor"] == "50000"

    history = setup.client.get(f"{mgr_url}/cycles", headers=member_headers)
    assert history.status_code == 200, history.text
    assert [item["cycle"]["cycle_id"] for item in history.json()["items"]] == [
        next_cycle_id,
        current_cycle_id,
    ]
    assert all(
        item["participant"]["membership_id"] == str(member_membership_id)
        for item in history.json()["items"]
    )

    listed = setup.client.get(programs_url, headers=member_headers)
    assert listed.status_code == 200, listed.text
    [program] = listed.json()["items"]
    assert program["program_id"] == str(program_id)
    assert program["cycle_id"] == current_cycle_id
    assert program["cycle_number"] == 1
    assert program["cycle_state"] == "active"
    assert program["cycle_participation_state"] == "enrolled"
    assert program["cycle_assigned_minor"] == "50000"

    status = setup.client.get(mgr_url, headers=member_headers)
    assert status.status_code == 200, status.text
    current = status.json()
    assert current["cycle_number"] == current["round_number"] == 1
    assert current["cycle_state"] == "active"
    assert current["round_state"] == "collecting"
    assert current["recipient_membership_id"] == approval.json()["recipient_membership_id"]
    assert current["assigned_minor"] == current["remaining_minor"] == "50000"
    assert current["paid_minor"] == "0"

    outsider_programs = setup.client.get(programs_url, headers=outsider_headers)
    assert outsider_programs.status_code == 200, outsider_programs.text
    [outsider_program] = outsider_programs.json()["items"]
    assert outsider_program["cycle_id"] is None
    assert outsider_program["participation_id"] is None
    outsider_status = setup.client.get(mgr_url, headers=outsider_headers)
    assert outsider_status.status_code == 200, outsider_status.text
    assert all(
        outsider_status.json()[field] is None
        for field in (
            "cycle_number",
            "round_number",
            "recipient_membership_id",
            "assigned_minor",
            "paid_minor",
            "remaining_minor",
        )
    )
    assert setup.client.get(f"{mgr_url}/cycles", headers=outsider_headers).status_code == 404
    assert setup.client.get(mgr_url, headers=cbo_headers).status_code == 404
