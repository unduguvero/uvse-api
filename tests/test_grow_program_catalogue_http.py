"""Foundation and Branch owned Grow program catalogue publication."""

import hashlib
import json
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.finance.programs.models import (
    FinanceGrowProgram,
    FinanceGrowProgramEnrollment,
)
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import AdminAssignment, Membership


@pytest.mark.postgres
def test_foundation_admin_publishes_catalogue_entry_for_scoped_members(
    setup: Setup, pg_engine: Engine
) -> None:
    now = datetime.now(UTC)
    body = {
        "title": "Community literacy pilot",
        "objective": "Improve local reading participation.",
        "sponsor": "Foundation learning team",
        "scope_organization_id": str(setup.foundation_id),
        "eligibility": "Active members in the Foundation.",
        "capacity": 24,
        "enrollment_mode": "open",
        "enrollment_opens_at": (now + timedelta(days=1)).isoformat(),
        "enrollment_closes_at": (now + timedelta(days=30)).isoformat(),
        "schedule": "Weekly sessions; exact dates agreed with the cohort.",
        "budget_minor": None,
        "benefits": "Facilitated literacy sessions.",
        "terms": "Participation terms v1.",
    }
    foundation_admin, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )

    created = setup.client.post(
        "/api/v1/admin/grow/program-catalogue",
        headers={**foundation_admin, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert created.status_code == 201, created.text
    draft = created.json()
    assert draft["state"] == "draft"
    assert draft["version"] == 1
    assert draft["scope_organization_id"] == str(setup.foundation_id)

    published = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{draft['program_id']}/publish",
        headers={**foundation_admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 1},
    )
    assert published.status_code == 200, published.text
    assert published.json()["state"] == "published"
    assert published.json()["version"] == 1

    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    catalogue = setup.client.get("/api/v1/client/grow/program-catalogue", headers=member)
    assert catalogue.status_code == 200, catalogue.text
    assert [item["program_id"] for item in catalogue.json()["items"]] == [draft["program_id"]]
    assert catalogue.json()["items"][0]["terms"] == "Participation terms v1."

    revision_body = {key: value for key, value in body.items() if key != "scope_organization_id"}
    revision_body.update(
        {
            "expected_version": 1,
            "title": "Community literacy pilot, revised",
            "terms": "Participation terms v2.",
        }
    )
    revision = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{draft['program_id']}/revisions",
        headers={**foundation_admin, "Idempotency-Key": token_urlsafe(24)},
        json=revision_body,
    )
    assert revision.status_code == 201, revision.text
    assert revision.json()["version"] == 2
    assert revision.json()["state"] == "draft"

    still_current = setup.client.get("/api/v1/client/grow/program-catalogue", headers=member)
    assert still_current.status_code == 200, still_current.text
    assert still_current.json()["items"][0]["version"] == 1
    assert still_current.json()["items"][0]["terms"] == "Participation terms v1."

    published_revision = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{draft['program_id']}/publish",
        headers={**foundation_admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 2},
    )
    assert published_revision.status_code == 200, published_revision.text
    current = setup.client.get("/api/v1/client/grow/program-catalogue", headers=member)
    assert current.status_code == 200, current.text
    assert current.json()["items"][0]["version"] == 2
    assert current.json()["items"][0]["terms"] == "Participation terms v2."

    history = setup.client.get(
        f"/api/v1/admin/grow/program-catalogue/{draft['program_id']}", headers=foundation_admin
    )
    assert history.status_code == 200, history.text
    assert [(item["version"], item["terms"]) for item in history.json()["items"]] == [
        (2, "Participation terms v2."),
        (1, "Participation terms v1."),
    ]

    with pytest.raises(DBAPIError, match="Published Grow program versions are immutable"):
        with pg_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE uvse_finance_grow_program_version "
                    "SET title = 'Overwritten published title' "
                    "WHERE program_id = :program_id AND version = 1"
                ),
                {"program_id": draft["program_id"]},
            )

    from conftest import migration_config, migration_head

    from alembic import command

    with pytest.raises(DBAPIError, match="Grow program catalogue history must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0079_finance_cbo_subscriptions")
    with pg_engine.connect() as connection:
        assert (
            connection.scalar(text("SELECT version_num FROM alembic_version")) == migration_head()
        )


@pytest.mark.postgres
def test_branch_program_catalogue_authority_is_bound_to_its_branch(
    setup: Setup, pg_engine: Engine
) -> None:
    from sqlalchemy.orm import Session

    from uvse_api.domains.organizations.models import Organization

    with Session(pg_engine) as session, session.begin():
        sibling = Organization(
            kind="branch",
            name="Sibling catalogue branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
        )
        session.add(sibling)
        session.flush()
        sibling_id = sibling.id

    branch_admin, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    sibling_admin, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=sibling_id, kind="branch"
    )
    now = datetime.now(UTC)
    body = {
        "title": "Branch mentorship program",
        "objective": "Support new local enterprises.",
        "sponsor": "Branch development team",
        "scope_organization_id": str(setup.branch_id),
        "eligibility": "Active members of this branch.",
        "capacity": 12,
        "enrollment_mode": "approval",
        "enrollment_opens_at": (now + timedelta(days=1)).isoformat(),
        "enrollment_closes_at": (now + timedelta(days=20)).isoformat(),
        "schedule": "Monthly cohort sessions.",
        "budget_minor": None,
        "benefits": "Business mentoring.",
        "terms": "Branch mentorship terms v1.",
    }
    wrong_scope = setup.client.post(
        "/api/v1/admin/grow/program-catalogue",
        headers={**branch_admin, "Idempotency-Key": token_urlsafe(24)},
        json={**body, "scope_organization_id": str(setup.foundation_id)},
    )
    assert wrong_scope.status_code == 403, wrong_scope.text

    created = setup.client.post(
        "/api/v1/admin/grow/program-catalogue",
        headers={**branch_admin, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert created.status_code == 201, created.text
    program_id = created.json()["program_id"]
    published = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{program_id}/publish",
        headers={**branch_admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 1},
    )
    assert published.status_code == 200, published.text

    denied = setup.client.get(
        f"/api/v1/admin/grow/program-catalogue/{program_id}", headers=sibling_admin
    )
    assert denied.status_code == 403, denied.text


@pytest.mark.postgres
def test_grow_catalogue_reports_private_cohort_eligibility_and_blocks_outside_members(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.organizations.models import Organization

    admin, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    now = datetime.now(UTC)
    body = {
        "title": "Group enterprise cohort",
        "objective": "Support members in the selected Group.",
        "sponsor": "Foundation Grow team",
        "scope_organization_id": str(setup.foundation_id),
        "eligibility": "Active members of the selected Group.",
        "eligibility_rules": {"eligible_organization_ids": [str(setup.group_id)]},
        "capacity": None,
        "enrollment_mode": "open",
        "enrollment_opens_at": (now - timedelta(days=1)).isoformat(),
        "enrollment_closes_at": (now + timedelta(days=30)).isoformat(),
        "schedule": "Monthly cohort sessions.",
        "budget_minor": None,
        "benefits": "Business mentoring.",
        "terms": "Participation terms v1.",
    }
    with Session(pg_engine) as session, session.begin():
        foreign_foundation = Organization(
            kind="foundation",
            name="Unrelated Grow foundation",
            parent_id=None,
            parent_kind=None,
        )
        session.add(foreign_foundation)
        session.flush()
        sibling = Organization(
            kind="branch",
            name="Unrelated Grow branch",
            parent_id=foreign_foundation.id,
            parent_kind="foundation",
        )
        session.add(sibling)
        session.flush()
        foreign_cbo = Organization(
            kind="cbo",
            name="Unrelated Grow CBO",
            parent_id=sibling.id,
            parent_kind="branch",
        )
        session.add(foreign_cbo)
        session.flush()
        foreign_cbo_id = foreign_cbo.id

    foreign_cohort = setup.client.post(
        "/api/v1/admin/grow/program-catalogue",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={
            **body,
            "eligibility_rules": {"eligible_organization_ids": [str(foreign_cbo_id)]},
        },
    )
    assert foreign_cohort.status_code == 422, foreign_cohort.text
    arbitrary_rule = setup.client.post(
        "/api/v1/admin/grow/program-catalogue",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={
            **body,
            "eligibility_rules": {
                "eligible_organization_ids": [str(setup.group_id)],
                "expression": "true",
            },
        },
    )
    assert arbitrary_rule.status_code == 422, arbitrary_rule.text

    created = setup.client.post(
        "/api/v1/admin/grow/program-catalogue",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert created.status_code == 201, created.text
    assert created.json()["eligibility_rules"] == {
        "eligible_organization_ids": [str(setup.group_id)]
    }
    program_id = created.json()["program_id"]
    published = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{program_id}/publish",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 1},
    )
    assert published.status_code == 200, published.text
    assert published.json()["eligibility_rules"] == {
        "eligible_organization_ids": [str(setup.group_id)]
    }

    group_member, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    _set_member_group(pg_engine, group_member, cbo_id=setup.cbo_id, group_id=setup.group_id)
    other_cbo_member, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    group_catalogue = setup.client.get(
        "/api/v1/client/grow/program-catalogue", headers=group_member
    )
    other_catalogue = setup.client.get(
        "/api/v1/client/grow/program-catalogue", headers=other_cbo_member
    )
    assert group_catalogue.status_code == other_catalogue.status_code == 200
    group_item = next(
        item for item in group_catalogue.json()["items"] if item["program_id"] == program_id
    )
    other_item = next(
        item for item in other_catalogue.json()["items"] if item["program_id"] == program_id
    )
    assert group_item["member_eligible"] is True
    assert group_item["member_eligibility_reason"] == "member_in_allowed_cohort"
    assert other_item["member_eligible"] is False
    assert other_item["member_eligibility_reason"] == "member_not_in_allowed_cohort"
    assert "eligibility_rules" not in group_item
    history = setup.client.get(f"/api/v1/admin/grow/program-catalogue/{program_id}", headers=admin)
    assert history.status_code == 200, history.text
    assert history.json()["items"][0]["eligibility_rules"] == {
        "eligible_organization_ids": [str(setup.group_id)]
    }
    assert str(setup.group_id) not in str(other_item)

    denied = setup.client.post(
        f"/api/v1/client/grow/program-catalogue/{program_id}/enroll",
        headers={**other_cbo_member, "Idempotency-Key": token_urlsafe(24)},
    )
    assert denied.status_code == 403, denied.text
    assert denied.json()["error"]["code"] == "grow_program_member_not_eligible"

    enrolled = setup.client.post(
        f"/api/v1/client/grow/program-catalogue/{program_id}/enroll",
        headers={**group_member, "Idempotency-Key": token_urlsafe(24)},
    )
    assert enrolled.status_code == 201, enrolled.text
    with pg_engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_journal_batch")) == 0


@pytest.mark.postgres
def test_grow_proposal_publishes_and_applies_its_exact_cohort_rule(
    setup: Setup, pg_engine: Engine
) -> None:
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    branch_admin, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    now = datetime.now(UTC)
    proposal_body = {
        "publisher_organization_id": str(setup.branch_id),
        "title": "Selected Group enterprise cohort",
        "objective": "Support selected Group participants.",
        "sponsor": "CBO member committee",
        "eligibility": "Active members in the selected Group.",
        "eligibility_rules": {"eligible_organization_ids": [str(setup.group_id)]},
        "capacity": 10,
        "enrollment_mode": "approval",
        "enrollment_opens_at": (now - timedelta(days=1)).isoformat(),
        "enrollment_closes_at": (now + timedelta(days=30)).isoformat(),
        "schedule": "Monthly sessions.",
        "budget_minor": None,
        "benefits": "Business mentoring.",
        "terms": "Participation terms v1.",
        "recurring_contribution": {
            "amount_minor": "2000",
            "frequency": "weekly",
            "first_due_at": (now + timedelta(days=8)).isoformat(),
            "installments": 4,
        },
    }
    submitted = setup.client.post(
        "/api/v1/client/grow/program-catalogue/proposals",
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
        json=proposal_body,
    )
    assert submitted.status_code == 201, submitted.text
    proposal_id = submitted.json()["proposal_id"]
    assert "eligibility_rules" not in submitted.json()

    queue = setup.client.get(
        f"/api/v1/admin/grow/program-catalogue/proposals?organization_id={setup.branch_id}",
        headers=branch_admin,
    )
    assert queue.status_code == 200, queue.text
    assert queue.json()["items"][0]["eligibility_rules"] == {
        "eligible_organization_ids": [str(setup.group_id)]
    }

    published = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/proposals/{proposal_id}/decision",
        headers={**branch_admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 1, "decision": "publish"},
    )
    assert published.status_code == 200, published.text
    assert published.json()["eligibility_rules"] == {
        "eligible_organization_ids": [str(setup.group_id)]
    }
    program_id = published.json()["published_program_id"]

    from uvse_api.domains.finance.programs.models import (
        FinanceGrowProgramProposal,
        FinanceGrowProgramVersion,
    )

    with Session(pg_engine) as session:
        proposal = session.get(FinanceGrowProgramProposal, UUID(proposal_id))
        version = session.scalar(
            select(FinanceGrowProgramVersion).where(
                FinanceGrowProgramVersion.program_id == UUID(program_id)
            )
        )
        assert proposal is not None and version is not None
        expected_rule = {"eligible_organization_ids": [str(setup.group_id)]}
        assert proposal.eligibility_rules == expected_rule
        assert version.eligibility_rules == expected_rule
        assert version.recurring_contribution == proposal.recurring_contribution
        assert version.recurring_contribution == proposal_body["recurring_contribution"]

    group_member, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    _set_member_group(pg_engine, group_member, cbo_id=setup.cbo_id, group_id=setup.group_id)
    for headers, expected_eligible in ((member, False), (group_member, True)):
        catalogue = setup.client.get("/api/v1/client/grow/program-catalogue", headers=headers)
        assert catalogue.status_code == 200, catalogue.text
        item = next(item for item in catalogue.json()["items"] if item["program_id"] == program_id)
        assert item["member_eligible"] is expected_eligible
        assert "eligibility_rules" not in item

    outside_request = setup.client.post(
        f"/api/v1/client/grow/program-catalogue/{program_id}/enroll",
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
    )
    assert outside_request.status_code == 403, outside_request.text
    inside_request = setup.client.post(
        f"/api/v1/client/grow/program-catalogue/{program_id}/enroll",
        headers={**group_member, "Idempotency-Key": token_urlsafe(24)},
    )
    assert inside_request.status_code == 201, inside_request.text
    assert inside_request.json()["state"] == "requested"


def _published_grow_program(
    setup: Setup,
    pg_engine: Engine,
    *,
    mode: str,
    capacity: int | None,
    eligibility: str = "Active members of a Foundation community.",
    recurring_contribution: dict[str, str | int] | None = None,
    eligible_organization_ids: tuple[UUID, ...] = (),
) -> tuple[dict[str, str], str]:
    admin, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    now = datetime.now(UTC)
    body = {
        "title": "Community enterprise cohort",
        "objective": "Support member-led local businesses.",
        "sponsor": "Foundation Grow team",
        "scope_organization_id": str(setup.foundation_id),
        "eligibility": eligibility,
        "eligibility_rules": (
            {
                "eligible_organization_ids": [
                    str(organization_id) for organization_id in eligible_organization_ids
                ]
            }
            if eligible_organization_ids
            else None
        ),
        "capacity": capacity,
        "enrollment_mode": mode,
        "enrollment_opens_at": (now - timedelta(days=1)).isoformat(),
        "enrollment_closes_at": (now + timedelta(days=30)).isoformat(),
        "schedule": "Monthly cohort sessions.",
        "budget_minor": None,
        "benefits": "Business mentoring.",
        "terms": "Participation terms v1.",
        "recurring_contribution": recurring_contribution,
    }
    created = setup.client.post(
        "/api/v1/admin/grow/program-catalogue",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert created.status_code == 201, created.text
    program_id = created.json()["program_id"]
    published = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{program_id}/publish",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 1},
    )
    assert published.status_code == 200, published.text
    return admin, program_id


def _membership_id_for(pg_engine: Engine, headers: dict[str, str]):
    from hashlib import sha256

    from uvse_api.domains.iam.sessions.models import IdentitySession

    token = headers["Authorization"].removeprefix("Bearer ")
    with Session(pg_engine) as session:
        row = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest == sha256(token.encode()).hexdigest()
            )
        )
        assert row is not None and row.membership_id is not None
        return row.membership_id


def _set_member_group(
    pg_engine: Engine, headers: dict[str, str], *, cbo_id: UUID, group_id: UUID
) -> None:
    from uvse_api.domains.organizations.models import Membership

    membership_id = _membership_id_for(pg_engine, headers)
    with Session(pg_engine) as session, session.begin():
        membership = session.get(Membership, membership_id)
        assert membership is not None and membership.cbo_id == cbo_id
        membership.group_id = group_id
        membership.group_parent_id = cbo_id


def _add_group_membership_as_selected(
    pg_engine: Engine,
    headers: dict[str, str],
    *,
    cbo_id: UUID,
    group_id: UUID,
) -> UUID:
    original_membership_id = _membership_id_for(pg_engine, headers)
    token = headers["Authorization"].removeprefix("Bearer ")
    second_membership_id = UUID(int=(1 << 128) - 1)
    with Session(pg_engine) as session, session.begin():
        original = session.get(Membership, original_membership_id)
        identity_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest == hashlib.sha256(token.encode()).hexdigest()
            )
        )
        assert original is not None and identity_session is not None
        second = Membership(
            id=second_membership_id,
            user_id=original.user_id,
            cbo_id=cbo_id,
            cbo_kind="cbo",
            group_id=group_id,
            group_parent_id=cbo_id,
            state="active",
            starts_at=datetime.now(UTC) - timedelta(days=1),
        )
        session.add(second)
        session.flush()
        identity_session.membership_id = second.id
    return second_membership_id


def _assignment_id_for(pg_engine: Engine, headers: dict[str, str]) -> UUID:
    token = headers["Authorization"].removeprefix("Bearer ")
    with Session(pg_engine) as session:
        assignment_id = session.scalar(
            select(IdentitySession.assignment_id).where(
                IdentitySession.token_digest == hashlib.sha256(token.encode()).hexdigest()
            )
        )
    assert assignment_id is not None
    return assignment_id


def _expire_assignment_in_two_seconds(pg_engine: Engine, assignment_id: UUID) -> None:
    with Session(pg_engine) as session, session.begin():
        assignment = session.get(AdminAssignment, assignment_id)
        assert assignment is not None
        assignment.expires_at = session.scalar(
            select(func.clock_timestamp() + text("interval '2 seconds'"))
        )


@pytest.mark.postgres
def test_grow_catalogue_uses_the_session_selected_membership(
    setup: Setup, pg_engine: Engine
) -> None:
    admin, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    now = datetime.now(UTC)
    body = {
        "title": "Selected membership Grow cohort",
        "objective": "Support members of one selected Group.",
        "sponsor": "Foundation Grow team",
        "scope_organization_id": str(setup.foundation_id),
        "eligibility": "Active members of the selected Group.",
        "eligibility_rules": {"eligible_organization_ids": [str(setup.group_id)]},
        "capacity": None,
        "enrollment_mode": "open",
        "enrollment_opens_at": (now - timedelta(days=1)).isoformat(),
        "enrollment_closes_at": (now + timedelta(days=30)).isoformat(),
        "schedule": "Monthly cohort sessions.",
        "budget_minor": None,
        "benefits": "Business mentoring.",
        "terms": "Participation terms v1.",
    }
    created = setup.client.post(
        "/api/v1/admin/grow/program-catalogue",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert created.status_code == 201, created.text
    program_id = created.json()["program_id"]
    published = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{program_id}/publish",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 1},
    )
    assert published.status_code == 200, published.text

    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    _add_group_membership_as_selected(
        pg_engine, member, cbo_id=setup.cbo_id, group_id=setup.group_id
    )
    catalogue = setup.client.get("/api/v1/client/grow/program-catalogue", headers=member)
    assert catalogue.status_code == 200, catalogue.text
    item = next(row for row in catalogue.json()["items"] if row["program_id"] == program_id)
    assert item["member_eligible"] is True
    assert item["member_eligibility_reason"] == "member_in_allowed_cohort"
    assert "eligibility_rules" not in item


@pytest.mark.postgres
def test_grow_replays_are_bound_to_the_current_selected_membership(
    setup: Setup, pg_engine: Engine
) -> None:
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    original_membership_id = _membership_id_for(pg_engine, member)
    _admin, program_id = _published_grow_program(setup, pg_engine, mode="open", capacity=5)
    catalogue = setup.client.get("/api/v1/client/grow/program-catalogue", headers=member)
    assert catalogue.status_code == 200, catalogue.text
    item = next(row for row in catalogue.json()["items"] if row["program_id"] == program_id)

    enrollment_key = token_urlsafe(24)
    enrolled = setup.client.post(
        f"/api/v1/client/grow/program-catalogue/{program_id}/enroll",
        headers={**member, "Idempotency-Key": enrollment_key},
    )
    assert enrolled.status_code == 201, enrolled.text
    assert enrolled.json()["membership_id"] == str(original_membership_id)

    terms_key = token_urlsafe(24)
    terms_body = {
        "accepted": True,
        "version_id": item["version_id"],
        "terms_sha256": hashlib.sha256(item["terms"].encode()).hexdigest(),
    }
    accepted = setup.client.post(
        f"/api/v1/client/grow/program-catalogue/{program_id}/terms/accept",
        headers={**member, "Idempotency-Key": terms_key},
        json=terms_body,
    )
    assert accepted.status_code == 201, accepted.text

    now = datetime.now(UTC)
    proposal_key = token_urlsafe(24)
    proposal_body = {
        "publisher_organization_id": str(setup.branch_id),
        "title": "Membership-bound proposal",
        "objective": "Test safe proposal replay for a selected membership.",
        "sponsor": "Synthetic member committee",
        "eligibility": "Current members of the proposing organization.",
        "capacity": 10,
        "enrollment_mode": "approval",
        "enrollment_opens_at": (now + timedelta(days=1)).isoformat(),
        "enrollment_closes_at": (now + timedelta(days=30)).isoformat(),
        "schedule": "Monthly sessions.",
        "budget_minor": None,
        "benefits": "Learning sessions.",
        "terms": "Proposed participation terms.",
    }
    proposal = setup.client.post(
        "/api/v1/client/grow/program-catalogue/proposals",
        headers={**member, "Idempotency-Key": proposal_key},
        json=proposal_body,
    )
    assert proposal.status_code == 201, proposal.text

    _add_group_membership_as_selected(
        pg_engine, member, cbo_id=setup.cbo_id, group_id=setup.group_id
    )
    enrollment_replay = setup.client.post(
        f"/api/v1/client/grow/program-catalogue/{program_id}/enroll",
        headers={**member, "Idempotency-Key": enrollment_key},
    )
    assert enrollment_replay.status_code == 409, enrollment_replay.text
    assert "enrollment_id" not in enrollment_replay.json()

    terms_replay = setup.client.post(
        f"/api/v1/client/grow/program-catalogue/{program_id}/terms/accept",
        headers={**member, "Idempotency-Key": terms_key},
        json=terms_body,
    )
    assert terms_replay.status_code == 409, terms_replay.text
    assert "acceptance_id" not in terms_replay.json()

    proposal_replay = setup.client.post(
        "/api/v1/client/grow/program-catalogue/proposals",
        headers={**member, "Idempotency-Key": proposal_key},
        json=proposal_body,
    )
    assert proposal_replay.status_code == 404, proposal_replay.text
    assert "proposal_id" not in proposal_replay.json()

    enrollment_history = setup.client.get(
        "/api/v1/client/grow/program-catalogue/enrollments", headers=member
    )
    assert enrollment_history.status_code == 200, enrollment_history.text
    assert enrollment_history.json()["items"] == []


def test_grow_eligibility_fingerprint_bounds_large_cohort_payloads() -> None:
    from uvse_api.api.journeys.finance_grow_program_catalogue import (
        GrowProgramCatalogueContentRequest,
        _grow_content_payload,
    )
    from uvse_api.infrastructure.safe_data import safe_json

    now = datetime.now(UTC)
    payload = {
        "title": "Large but bounded Grow cohort",
        "objective": "x" * 2000,
        "sponsor": "s" * 160,
        "eligibility": "e" * 2000,
        "capacity": None,
        "enrollment_mode": "open",
        "enrollment_opens_at": now.isoformat(),
        "enrollment_closes_at": (now + timedelta(days=1)).isoformat(),
        "schedule": "c" * 1000,
        "budget_minor": None,
        "benefits": "b" * 2000,
        "terms": "t" * 4000,
    }
    organization_ids = [UUID(int=index + 1) for index in range(500)]
    first = GrowProgramCatalogueContentRequest.model_validate(
        {
            **payload,
            "eligibility_rules": {"eligible_organization_ids": organization_ids},
        }
    )
    reversed_order = GrowProgramCatalogueContentRequest.model_validate(
        {
            **payload,
            "eligibility_rules": {"eligible_organization_ids": list(reversed(organization_ids))},
        }
    )
    request_payload = _grow_content_payload(first)
    assert request_payload == _grow_content_payload(reversed_order)
    assert len(json.dumps(request_payload, separators=(",", ":")).encode()) < 16384
    sixty_four = GrowProgramCatalogueContentRequest.model_validate(
        {
            **payload,
            "eligibility_rules": {"eligible_organization_ids": organization_ids[:64]},
        }
    )
    safe_json(_grow_content_payload(sixty_four))

    omitted = GrowProgramCatalogueContentRequest.model_validate(payload)
    explicit_null = GrowProgramCatalogueContentRequest.model_validate(
        {**payload, "eligibility_rules": None}
    )
    assert "eligibility_rules" not in _grow_content_payload(omitted)
    assert _grow_content_payload(explicit_null)["eligibility_rules"] is None


@pytest.mark.postgres
def test_open_grow_program_enrollment_is_idempotent_and_enforces_capacity(
    setup: Setup, pg_engine: Engine
) -> None:
    _, program_id = _published_grow_program(setup, pg_engine, mode="open", capacity=1)
    first_member, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    second_member, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    enrollment_url = f"/api/v1/client/grow/program-catalogue/{program_id}/enroll"
    key = token_urlsafe(24)
    first = setup.client.post(enrollment_url, headers={**first_member, "Idempotency-Key": key})
    assert first.status_code == 201, first.text
    assert first.json()["state"] == "enrolled"
    assert first.json()["catalogue_version"] == 1
    assert first.json()["state_revision"] == 1

    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE uvse_idempotency_record SET response = response - 'recurring_contribution' "
                "WHERE operation = 'finance.grow.program_enrollment.create'"
            )
        )
    replay = setup.client.post(enrollment_url, headers={**first_member, "Idempotency-Key": key})
    assert replay.status_code == 201, replay.text
    assert replay.json() == first.json()

    existing_key = token_urlsafe(24)
    existing = setup.client.post(
        enrollment_url, headers={**first_member, "Idempotency-Key": existing_key}
    )
    assert existing.status_code == 200, existing.text
    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "UPDATE uvse_idempotency_record SET response = response - 'recurring_contribution' "
                "WHERE operation = 'finance.grow.program_enrollment.create' AND status_code=200"
            )
        )
    existing_replay = setup.client.post(
        enrollment_url, headers={**first_member, "Idempotency-Key": existing_key}
    )
    assert existing_replay.status_code == 200
    assert existing_replay.json() == existing.json()

    full = setup.client.post(
        enrollment_url,
        headers={**second_member, "Idempotency-Key": token_urlsafe(24)},
    )
    assert full.status_code == 409, full.text
    assert full.json()["error"]["code"] == "grow_program_capacity_full"


@pytest.mark.postgres
def test_grow_program_enrollment_is_audited_immutable_and_keeps_history(
    setup: Setup, pg_engine: Engine
) -> None:
    _, program_id = _published_grow_program(setup, pg_engine, mode="open", capacity=None)
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    created = setup.client.post(
        f"/api/v1/client/grow/program-catalogue/{program_id}/enroll",
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
    )
    assert created.status_code == 201, created.text
    enrollment_id = UUID(created.json()["enrollment_id"])

    with pg_engine.connect() as connection:
        audit_action = connection.scalar(
            text(
                "SELECT action FROM uvse_audit_record "
                "WHERE resource_type = 'finance_grow_program_enrollment' AND resource_id = :id"
            ),
            {"id": enrollment_id},
        )
        outbox_event = connection.scalar(
            text(
                "SELECT event_type FROM uvse_outbox "
                "WHERE resource_type = 'finance_grow_program_enrollment' AND resource_id = :id"
            ),
            {"id": enrollment_id},
        )
        journal_count = connection.scalar(text("SELECT count(*) FROM uvse_finance_journal_batch"))
    assert audit_action == "finance.grow.program_enrollment.created"
    assert outbox_event == "finance.grow.program_enrollment.created"
    assert journal_count == 0

    with pytest.raises(DBAPIError, match="Grow program enrollment transition is invalid"):
        with pg_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE uvse_finance_grow_program_enrollment "
                    "SET state_revision = state_revision + 1 WHERE id = :id"
                ),
                {"id": enrollment_id},
            )

    from conftest import migration_config, migration_head

    from alembic import command

    with pytest.raises(DBAPIError, match="Grow program enrollment history must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0080_grow_program_catalogue")
    with pg_engine.connect() as connection:
        assert (
            connection.scalar(text("SELECT version_num FROM alembic_version")) == migration_head()
        )


@pytest.mark.postgres
def test_invitation_only_grow_program_requires_and_accepts_a_scoped_invitation(
    setup: Setup, pg_engine: Engine
) -> None:
    admin, program_id = _published_grow_program(setup, pg_engine, mode="invitation", capacity=1)
    invited_member, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    invited_membership_id = _membership_id_for(pg_engine, invited_member)
    other_member, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    assert invited_membership_id is not None
    enrollment_url = f"/api/v1/client/grow/program-catalogue/{program_id}/enroll"
    denied = setup.client.post(
        enrollment_url,
        headers={**other_member, "Idempotency-Key": token_urlsafe(24)},
    )
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "grow_program_invitation_required"

    invited = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{program_id}/participants/{invited_membership_id}/invite",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert invited.status_code == 201, invited.text
    assert invited.json()["state"] == "invited"
    assert invited.json()["catalogue_version"] == 1
    assert invited.json()["state_revision"] == 1
    invitation_list = setup.client.get(
        "/api/v1/client/grow/program-catalogue/enrollments", headers=invited_member
    )
    assert invitation_list.status_code == 200, invitation_list.text
    assert [item["state"] for item in invitation_list.json()["items"]] == ["invited"]

    accepted = setup.client.post(
        enrollment_url,
        headers={**invited_member, "Idempotency-Key": token_urlsafe(24)},
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["state"] == "enrolled"
    assert accepted.json()["catalogue_version"] == 1
    assert accepted.json()["state_revision"] == 2
    enrollment_list = setup.client.get(
        "/api/v1/client/grow/program-catalogue/enrollments", headers=invited_member
    )
    assert enrollment_list.status_code == 200, enrollment_list.text
    assert [item["state"] for item in enrollment_list.json()["items"]] == ["enrolled"]


@pytest.mark.postgres
def test_declining_grow_program_invitation_releases_the_reserved_seat(
    setup: Setup, pg_engine: Engine
) -> None:
    admin, program_id = _published_grow_program(setup, pg_engine, mode="invitation", capacity=1)
    first_member, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    first_membership_id = _membership_id_for(pg_engine, first_member)
    second_member, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    second_membership_id = _membership_id_for(pg_engine, second_member)
    invite_url = f"/api/v1/admin/grow/program-catalogue/{program_id}/participants"
    first_invitation = setup.client.post(
        f"{invite_url}/{first_membership_id}/invite",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert first_invitation.status_code == 201, first_invitation.text

    declined = setup.client.post(
        f"/api/v1/client/grow/program-catalogue/{program_id}/decline-invitation",
        headers={**first_member, "Idempotency-Key": token_urlsafe(24)},
    )
    assert declined.status_code == 200, declined.text
    assert declined.json()["state"] == "declined"

    second_invitation = setup.client.post(
        f"{invite_url}/{second_membership_id}/invite",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert second_invitation.status_code == 201, second_invitation.text


@pytest.mark.postgres
def test_approval_grow_program_enrollment_waits_for_admin_and_rechecks_capacity(
    setup: Setup, pg_engine: Engine
) -> None:
    admin, program_id = _published_grow_program(setup, pg_engine, mode="approval", capacity=1)
    first_member, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    second_member, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    first_membership_id = _membership_id_for(pg_engine, first_member)
    second_membership_id = _membership_id_for(pg_engine, second_member)
    assert first_membership_id is not None and second_membership_id is not None
    enrollment_url = f"/api/v1/client/grow/program-catalogue/{program_id}/enroll"
    first = setup.client.post(
        enrollment_url,
        headers={**first_member, "Idempotency-Key": token_urlsafe(24)},
    )
    second = setup.client.post(
        enrollment_url,
        headers={**second_member, "Idempotency-Key": token_urlsafe(24)},
    )
    assert first.status_code == second.status_code == 201
    assert first.json()["state"] == second.json()["state"] == "requested"
    member_queue = setup.client.get(
        "/api/v1/client/grow/program-catalogue/enrollments", headers=first_member
    )
    assert member_queue.status_code == 200, member_queue.text
    assert [item["state"] for item in member_queue.json()["items"]] == ["requested"]

    queue = setup.client.get(
        f"/api/v1/admin/grow/program-catalogue/{program_id}/participants",
        headers=admin,
    )
    assert queue.status_code == 200, queue.text
    assert {item["membership_id"] for item in queue.json()["items"]} == {
        str(first_membership_id),
        str(second_membership_id),
    }

    approved = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{program_id}/participants/{first_membership_id}/decision",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "approve"},
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["state"] == "enrolled"

    over_capacity = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{program_id}/participants/{second_membership_id}/decision",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "approve"},
    )
    assert over_capacity.status_code == 409, over_capacity.text
    assert over_capacity.json()["error"]["code"] == "grow_program_capacity_full"


@pytest.mark.postgres
def test_concurrent_open_grow_enrollment_cannot_exceed_capacity(
    setup: Setup, pg_engine: Engine
) -> None:
    _, program_id = _published_grow_program(setup, pg_engine, mode="open", capacity=1)
    members = [
        kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")[0]
        for _ in range(2)
    ]
    enrollment_url = f"/api/v1/client/grow/program-catalogue/{program_id}/enroll"

    def enroll(headers: dict[str, str]):
        return setup.client.post(
            enrollment_url,
            headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(enroll, members))
    assert sorted(response.status_code for response in responses) == [201, 409]
    with pg_engine.connect() as connection:
        count = connection.scalar(
            text(
                "SELECT count(*) FROM uvse_finance_grow_program_enrollment "
                "WHERE program_id = :program_id AND state = 'enrolled'"
            ),
            {"program_id": UUID(program_id)},
        )
    assert count == 1


@pytest.mark.postgres
def test_concurrent_grow_publication_serializes_program_then_version_locks(
    setup: Setup, pg_engine: Engine
) -> None:
    admin, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    now = datetime.now(UTC)
    created = setup.client.post(
        "/api/v1/admin/grow/program-catalogue",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={
            "title": "Concurrent publication candidate",
            "objective": "Exercise serialized publication under PostgreSQL locks.",
            "sponsor": "Synthetic Foundation team",
            "scope_organization_id": str(setup.foundation_id),
            "eligibility": "Current members of the Foundation community.",
            "capacity": 20,
            "enrollment_mode": "open",
            "enrollment_opens_at": (now + timedelta(days=1)).isoformat(),
            "enrollment_closes_at": (now + timedelta(days=30)).isoformat(),
            "schedule": "Monthly sessions.",
            "budget_minor": None,
            "benefits": "Learning sessions.",
            "terms": "Concurrent publication test terms.",
        },
    )
    assert created.status_code == 201, created.text
    program_id = created.json()["program_id"]
    url = f"/api/v1/admin/grow/program-catalogue/{program_id}/publish"

    def publish() -> int:
        response = setup.client.post(
            url,
            headers={**admin, "Idempotency-Key": token_urlsafe(24)},
            json={"expected_version": 1},
        )
        return response.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(lambda _index: publish(), range(2)))
    assert sorted(statuses) == [200, 409]
    with pg_engine.connect() as connection:
        state = connection.scalar(
            text(
                "SELECT state FROM uvse_finance_grow_program_version "
                "WHERE program_id = :program_id AND version = 1"
            ),
            {"program_id": program_id},
        )
    assert state == "published"


@pytest.mark.postgres
def test_grow_publication_rechecks_admin_assignment_after_program_lock_wait(
    setup: Setup, pg_engine: Engine
) -> None:
    admin, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    now = datetime.now(UTC)
    created = setup.client.post(
        "/api/v1/admin/grow/program-catalogue",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={
            "title": "Expiring publisher assignment candidate",
            "objective": "The Admin grant expires while publication is waiting.",
            "sponsor": "Synthetic Foundation team",
            "scope_organization_id": str(setup.foundation_id),
            "eligibility": "Current members of the Foundation community.",
            "capacity": 20,
            "enrollment_mode": "open",
            "enrollment_opens_at": (now + timedelta(days=1)).isoformat(),
            "enrollment_closes_at": (now + timedelta(days=30)).isoformat(),
            "schedule": "Monthly sessions.",
            "budget_minor": None,
            "benefits": "Learning sessions.",
            "terms": "Expiring assignment test terms.",
        },
    )
    assert created.status_code == 201, created.text
    program_id = created.json()["program_id"]
    assignment_id = _assignment_id_for(pg_engine, admin)
    _expire_assignment_in_two_seconds(pg_engine, assignment_id)

    blocker = Session(pg_engine)
    blocker.begin()
    blocker.scalar(
        select(FinanceGrowProgram)
        .where(FinanceGrowProgram.id == UUID(program_id))
        .with_for_update()
    )
    url = f"/api/v1/admin/grow/program-catalogue/{program_id}/publish"
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(
            setup.client.post,
            url,
            headers={**admin, "Idempotency-Key": token_urlsafe(24)},
            json={"expected_version": 1},
        )
        time.sleep(0.2)
        assert not future.done()
        time.sleep(2.0)
        blocker.commit()
        response = future.result(timeout=10)
    blocker.close()
    assert response.status_code == 403, response.text
    with pg_engine.connect() as connection:
        state = connection.scalar(
            text(
                "SELECT state FROM uvse_finance_grow_program_version "
                "WHERE program_id = :program_id AND version = 1"
            ),
            {"program_id": program_id},
        )
    assert state == "draft"


@pytest.mark.postgres
def test_grow_admin_replay_rechecks_assignment_after_program_lock_wait(
    setup: Setup, pg_engine: Engine
) -> None:
    admin, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    now = datetime.now(UTC)
    body = {
        "title": "Replay assignment freshness candidate",
        "objective": "Recheck publisher authority on stored response replay.",
        "sponsor": "Synthetic Foundation team",
        "scope_organization_id": str(setup.foundation_id),
        "eligibility": "Current members of the Foundation community.",
        "capacity": 20,
        "enrollment_mode": "open",
        "enrollment_opens_at": (now + timedelta(days=1)).isoformat(),
        "enrollment_closes_at": (now + timedelta(days=30)).isoformat(),
        "schedule": "Monthly sessions.",
        "budget_minor": None,
        "benefits": "Learning sessions.",
        "terms": "Replay assignment test terms.",
    }
    key = token_urlsafe(24)
    headers = {**admin, "Idempotency-Key": key}
    created = setup.client.post("/api/v1/admin/grow/program-catalogue", headers=headers, json=body)
    assert created.status_code == 201, created.text
    program_id = created.json()["program_id"]
    assignment_id = _assignment_id_for(pg_engine, admin)
    _expire_assignment_in_two_seconds(pg_engine, assignment_id)

    blocker = Session(pg_engine)
    blocker.begin()
    from uvse_api.domains.finance.programs.models import FinanceGrowProgramVersion

    blocker.scalar(
        select(FinanceGrowProgramVersion)
        .where(
            FinanceGrowProgramVersion.program_id == UUID(program_id),
            FinanceGrowProgramVersion.version == 1,
        )
        .with_for_update()
    )
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(
            setup.client.post,
            "/api/v1/admin/grow/program-catalogue",
            headers=headers,
            json=body,
        )
        time.sleep(0.2)
        assert not future.done()
        time.sleep(2.0)
        blocker.commit()
        response = future.result(timeout=10)
    blocker.close()
    assert response.status_code == 403, response.text
    assert "program_id" not in response.json()
    with pg_engine.connect() as connection:
        count = connection.scalar(text("SELECT count(*) FROM uvse_finance_grow_program"))
    assert count == 1


@pytest.mark.postgres
def test_grow_invitation_replay_rechecks_admin_after_target_lock_wait(
    setup: Setup, pg_engine: Engine
) -> None:
    admin, program_id = _published_grow_program(setup, pg_engine, mode="invitation", capacity=5)
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    membership_id = _membership_id_for(pg_engine, member)
    url = f"/api/v1/admin/grow/program-catalogue/{program_id}/participants/{membership_id}/invite"
    key = token_urlsafe(24)
    invited = setup.client.post(url, headers={**admin, "Idempotency-Key": key})
    assert invited.status_code == 201, invited.text
    _expire_assignment_in_two_seconds(pg_engine, _assignment_id_for(pg_engine, admin))

    blocker = Session(pg_engine)
    blocker.begin()
    blocker.scalar(select(Membership).where(Membership.id == membership_id).with_for_update())
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(
            setup.client.post,
            url,
            headers={**admin, "Idempotency-Key": key},
        )
        time.sleep(0.2)
        assert not future.done()
        time.sleep(2.0)
        blocker.commit()
        response = future.result(timeout=10)
    blocker.close()
    assert response.status_code == 403, response.text
    assert "membership_id" not in response.json()


@pytest.mark.postgres
def test_grow_participation_replay_rechecks_admin_after_enrollment_lock_wait(
    setup: Setup, pg_engine: Engine
) -> None:
    admin, program_id = _published_grow_program(setup, pg_engine, mode="approval", capacity=5)
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    membership_id = _membership_id_for(pg_engine, member)
    requested = setup.client.post(
        f"/api/v1/client/grow/program-catalogue/{program_id}/enroll",
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
    )
    assert requested.status_code == 201, requested.text
    decision_url = (
        f"/api/v1/admin/grow/program-catalogue/{program_id}/participants/{membership_id}/decision"
    )
    key = token_urlsafe(24)
    decided = setup.client.post(
        decision_url,
        headers={**admin, "Idempotency-Key": key},
        json={"decision": "decline"},
    )
    assert decided.status_code == 200, decided.text
    _expire_assignment_in_two_seconds(pg_engine, _assignment_id_for(pg_engine, admin))

    blocker = Session(pg_engine)
    blocker.begin()
    enrollment = blocker.scalar(
        select(FinanceGrowProgramEnrollment)
        .where(
            FinanceGrowProgramEnrollment.program_id == UUID(program_id),
            FinanceGrowProgramEnrollment.membership_id == membership_id,
        )
        .with_for_update()
    )
    assert enrollment is not None
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(
            setup.client.post,
            decision_url,
            headers={**admin, "Idempotency-Key": key},
            json={"decision": "decline"},
        )
        time.sleep(0.2)
        assert not future.done()
        time.sleep(2.0)
        blocker.commit()
        response = future.result(timeout=10)
    blocker.close()
    assert response.status_code == 403, response.text
    assert "enrollment_id" not in response.json()


@pytest.mark.postgres
def test_grow_terms_replay_rechecks_membership_after_acceptance_lock_wait(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.finance.programs.models import FinanceGrowProgramTermsAcceptance

    _admin, program_id = _published_grow_program(setup, pg_engine, mode="open", capacity=5)
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    membership_id = _membership_id_for(pg_engine, member)
    enrollment = setup.client.post(
        f"/api/v1/client/grow/program-catalogue/{program_id}/enroll",
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
    )
    assert enrollment.status_code == 201, enrollment.text
    catalogue = setup.client.get("/api/v1/client/grow/program-catalogue", headers=member)
    assert catalogue.status_code == 200, catalogue.text
    item = next(row for row in catalogue.json()["items"] if row["program_id"] == program_id)
    body = {
        "accepted": True,
        "version_id": item["version_id"],
        "terms_sha256": hashlib.sha256(item["terms"].encode()).hexdigest(),
    }
    key = token_urlsafe(24)
    url = f"/api/v1/client/grow/program-catalogue/{program_id}/terms/accept"
    accepted = setup.client.post(url, headers={**member, "Idempotency-Key": key}, json=body)
    assert accepted.status_code == 201, accepted.text
    acceptance_id = UUID(accepted.json()["acceptance_id"])
    with Session(pg_engine) as session, session.begin():
        membership = session.get(Membership, membership_id)
        assert membership is not None
        membership.expires_at = session.scalar(
            select(func.clock_timestamp() + text("interval '2 seconds'"))
        )

    blocker = Session(pg_engine)
    blocker.begin()
    blocker.scalar(
        select(FinanceGrowProgramTermsAcceptance)
        .where(FinanceGrowProgramTermsAcceptance.id == acceptance_id)
        .with_for_update()
    )
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(
            setup.client.post,
            url,
            headers={**member, "Idempotency-Key": key},
            json=body,
        )
        time.sleep(0.2)
        assert not future.done()
        time.sleep(2.0)
        blocker.commit()
        response = future.result(timeout=10)
    blocker.close()
    assert response.status_code == 403, response.text
    assert "acceptance_id" not in response.json()


@pytest.mark.postgres
def test_grow_enrollment_rechecks_member_expiry_after_program_lock_wait(
    setup: Setup, pg_engine: Engine
) -> None:
    _admin, program_id = _published_grow_program(setup, pg_engine, mode="open", capacity=5)
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    membership_id = _membership_id_for(pg_engine, member)
    blocker = Session(pg_engine)
    blocker.begin()
    blocker.scalar(
        select(FinanceGrowProgram)
        .where(FinanceGrowProgram.id == UUID(program_id))
        .with_for_update()
    )
    membership = blocker.get(Membership, membership_id)
    assert membership is not None
    membership.expires_at = blocker.scalar(
        select(func.clock_timestamp() + text("interval '1 second'"))
    )
    url = f"/api/v1/client/grow/program-catalogue/{program_id}/enroll"
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(
            setup.client.post,
            url,
            headers={**member, "Idempotency-Key": token_urlsafe(24)},
        )
        time.sleep(0.2)
        assert not future.done()
        time.sleep(1.1)
        blocker.commit()
        response = future.result(timeout=10)
    blocker.close()
    assert response.status_code == 403, response.text
    with pg_engine.connect() as connection:
        count = connection.scalar(
            text(
                "SELECT count(*) FROM uvse_finance_grow_program_enrollment "
                "WHERE program_id = :program_id"
            ),
            {"program_id": program_id},
        )
    assert count == 0


@pytest.mark.postgres
def test_grow_enrollment_replay_rechecks_membership_after_idempotency_lock_wait(
    setup: Setup, pg_engine: Engine
) -> None:
    _admin, program_id = _published_grow_program(setup, pg_engine, mode="open", capacity=5)
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    membership_id = _membership_id_for(pg_engine, member)
    key = token_urlsafe(24)
    url = f"/api/v1/client/grow/program-catalogue/{program_id}/enroll"
    created = setup.client.post(url, headers={**member, "Idempotency-Key": key})
    assert created.status_code == 201, created.text

    with Session(pg_engine) as session:
        membership = session.get(Membership, membership_id)
        assert membership is not None
        identity_id = membership.user_id
    key_digest = hashlib.sha256(key.encode()).hexdigest()
    lock_bytes = hashlib.sha256(
        f"{identity_id}:finance.grow.program_enrollment.create:{key_digest}".encode()
    ).digest()[:8]
    lock_id = int.from_bytes(lock_bytes, signed=True)

    blocker = Session(pg_engine)
    blocker.begin()
    blocker.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": lock_id})
    membership = blocker.get(Membership, membership_id)
    assert membership is not None
    membership.expires_at = blocker.scalar(
        select(func.clock_timestamp() + text("interval '1 second'"))
    )
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(
            setup.client.post,
            url,
            headers={**member, "Idempotency-Key": key},
        )
        time.sleep(0.2)
        assert not future.done()
        time.sleep(1.1)
        blocker.commit()
        response = future.result(timeout=10)
    blocker.close()
    assert response.status_code == 403, response.text
    assert "enrollment_id" not in response.json()
    with pg_engine.connect() as connection:
        count = connection.scalar(
            text(
                "SELECT count(*) FROM uvse_finance_grow_program_enrollment "
                "WHERE program_id = :program_id"
            ),
            {"program_id": program_id},
        )
    assert count == 1


@pytest.mark.postgres
def test_cbo_member_proposes_grow_program_for_ancestor_branch_catalogue(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.organizations.models import Organization

    with Session(pg_engine) as session, session.begin():
        sibling = Organization(
            kind="branch",
            name="Sibling proposal branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
        )
        session.add(sibling)
        session.flush()
        sibling_branch_id = sibling.id

    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    branch_admin, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    sibling_admin, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=sibling_branch_id, kind="branch"
    )
    now = datetime.now(UTC)
    body = {
        "publisher_organization_id": str(setup.branch_id),
        "title": "CBO agribusiness learning cohort",
        "objective": "Build practical farm planning skills.",
        "sponsor": "CBO member committee",
        "eligibility": "Active members of the proposing CBO.",
        "capacity": 18,
        "enrollment_mode": "approval",
        "enrollment_opens_at": (now + timedelta(days=1)).isoformat(),
        "enrollment_closes_at": (now + timedelta(days=45)).isoformat(),
        "schedule": "Monthly sessions at the CBO hall.",
        "budget_minor": None,
        "benefits": "Practical business planning support.",
        "terms": "Participation terms proposed by the CBO.",
    }
    outside_ancestry = setup.client.post(
        "/api/v1/client/grow/program-catalogue/proposals",
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
        json={**body, "publisher_organization_id": str(sibling_branch_id)},
    )
    assert outside_ancestry.status_code == 404, outside_ancestry.text

    key = token_urlsafe(24)
    submitted = setup.client.post(
        "/api/v1/client/grow/program-catalogue/proposals",
        headers={**member, "Idempotency-Key": key},
        json=body,
    )
    assert submitted.status_code == 201, submitted.text
    proposal = submitted.json()
    assert proposal["state"] == "submitted"
    assert proposal["proposer_organization_id"] == str(setup.cbo_id)
    assert proposal["publisher_organization_id"] == str(setup.branch_id)
    assert proposal["published_program_id"] is None

    wrong_scope_decision = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/proposals/{proposal['proposal_id']}/decision",
        headers={**sibling_admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 1, "decision": "publish"},
    )
    assert wrong_scope_decision.status_code == 403, wrong_scope_decision.text

    replay = setup.client.post(
        "/api/v1/client/grow/program-catalogue/proposals",
        headers={**member, "Idempotency-Key": key},
        json=body,
    )
    assert replay.status_code == 201, replay.text
    assert replay.json() == proposal

    own = setup.client.get("/api/v1/client/grow/program-catalogue/proposals", headers=member)
    assert own.status_code == 200, own.text
    assert [row["proposal_id"] for row in own.json()["items"]] == [proposal["proposal_id"]]

    queue = setup.client.get(
        f"/api/v1/admin/grow/program-catalogue/proposals?organization_id={setup.branch_id}",
        headers=branch_admin,
    )
    assert queue.status_code == 200, queue.text
    assert [row["proposal_id"] for row in queue.json()["items"]] == [proposal["proposal_id"]]

    decision_key = token_urlsafe(24)
    published = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/proposals/{proposal['proposal_id']}/decision",
        headers={**branch_admin, "Idempotency-Key": decision_key},
        json={"expected_version": 1, "decision": "publish"},
    )
    assert published.status_code == 200, published.text
    assert published.json()["state"] == "published"
    assert published.json()["published_program_id"]
    assert published.json()["state_revision"] == 2
    with pg_engine.connect() as connection:
        proposal_rules = connection.scalar(
            text("SELECT eligibility_rules FROM uvse_finance_grow_program_proposal WHERE id = :id"),
            {"id": proposal["proposal_id"]},
        )
        version_rules = connection.scalar(
            text(
                "SELECT eligibility_rules FROM uvse_finance_grow_program_version "
                "WHERE program_id = :id"
            ),
            {"id": published.json()["published_program_id"]},
        )
    assert proposal_rules is None
    assert version_rules is None
    replay_decision = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/proposals/{proposal['proposal_id']}/decision",
        headers={**branch_admin, "Idempotency-Key": decision_key},
        json={"expected_version": 1, "decision": "publish"},
    )
    assert replay_decision.status_code == 200, replay_decision.text
    assert replay_decision.json() == published.json()

    catalogue = setup.client.get("/api/v1/client/grow/program-catalogue", headers=member)
    assert catalogue.status_code == 200, catalogue.text
    assert [row["program_id"] for row in catalogue.json()["items"]] == [
        published.json()["published_program_id"]
    ]
    with pg_engine.connect() as connection:
        journal_count = connection.scalar(text("SELECT count(*) FROM uvse_finance_journal_batch"))
        proposal_audits = list(
            connection.scalars(
                text(
                    "SELECT action FROM uvse_audit_record "
                    "WHERE resource_type = 'finance_grow_program_proposal' AND resource_id = :id "
                    "ORDER BY occurred_at"
                ),
                {"id": proposal["proposal_id"]},
            )
        )
        outbox_events = list(
            connection.scalars(
                text(
                    "SELECT event_type FROM uvse_outbox "
                    "WHERE resource_type = 'finance_grow_program_proposal' AND resource_id = :id"
                ),
                {"id": proposal["proposal_id"]},
            )
        )
    assert journal_count == 0
    assert proposal_audits == [
        "finance.grow.program_proposal.submitted",
        "finance.grow.program_proposal.published",
    ]
    assert sorted(outbox_events) == sorted(proposal_audits)

    with pytest.raises(DBAPIError, match="Grow program proposal content is immutable"):
        with pg_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE uvse_finance_grow_program_proposal "
                    "SET title = 'Overwritten proposal' WHERE id = :id"
                ),
                {"id": proposal["proposal_id"]},
            )

    from conftest import migration_config, migration_head

    from alembic import command

    with pytest.raises(DBAPIError, match="Grow program proposal history must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0081_grow_program_enrollment")
    with pg_engine.connect() as connection:
        assert (
            connection.scalar(text("SELECT version_num FROM alembic_version")) == migration_head()
        )


@pytest.mark.postgres
def test_group_member_grow_proposal_decline_is_scoped_and_retained(
    setup: Setup, pg_engine: Engine
) -> None:
    from hashlib import sha256

    from uvse_api.domains.iam.sessions.models import IdentitySession
    from uvse_api.domains.organizations.models import Membership

    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    membership_id = _membership_id_for(pg_engine, member)
    token = member["Authorization"].removeprefix("Bearer ")
    with Session(pg_engine) as session, session.begin():
        membership = session.get(Membership, membership_id)
        identity_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest == sha256(token.encode()).hexdigest()
            )
        )
        assert membership is not None and identity_session is not None
        membership.group_id = setup.group_id
        membership.group_parent_id = setup.cbo_id
        identity_session.membership_id = membership.id

    branch_admin, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    now = datetime.now(UTC)
    body = {
        "publisher_organization_id": str(setup.branch_id),
        "title": "Group environmental learning cohort",
        "objective": "Develop practical community sustainability skills.",
        "sponsor": "Group member proposal",
        "eligibility": "Active members of the proposing group.",
        "capacity": None,
        "enrollment_mode": "open",
        "enrollment_opens_at": (now + timedelta(days=1)).isoformat(),
        "enrollment_closes_at": (now + timedelta(days=60)).isoformat(),
        "schedule": "Monthly sessions.",
        "budget_minor": None,
        "benefits": "Shared practical learning.",
        "terms": "Proposed Group programme terms.",
    }
    submitted = setup.client.post(
        "/api/v1/client/grow/program-catalogue/proposals",
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert submitted.status_code == 201, submitted.text
    assert submitted.json()["proposer_organization_id"] == str(setup.group_id)
    assert submitted.json()["proposer_organization_kind"] == "group"

    declined = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/proposals/{submitted.json()['proposal_id']}/decision",
        headers={**branch_admin, "Idempotency-Key": token_urlsafe(24)},
        json={
            "expected_version": 1,
            "decision": "decline",
            "reason": "Please provide a clearer delivery schedule.",
        },
    )
    assert declined.status_code == 200, declined.text
    assert declined.json()["state"] == "declined"
    assert declined.json()["published_program_id"] is None
    assert declined.json()["decline_reason"] == "Please provide a clearer delivery schedule."

    with pg_engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_grow_program")) == 0
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM uvse_finance_grow_program_proposal "
                    "WHERE id = :id AND state = 'declined'"
                ),
                {"id": submitted.json()["proposal_id"]},
            )
            == 1
        )


@pytest.mark.postgres
def test_grow_terms_acceptance_binds_member_to_exact_immutable_version(
    setup: Setup, pg_engine: Engine
) -> None:
    from hashlib import sha256

    admin, program_id = _published_grow_program(setup, pg_engine, mode="open", capacity=None)
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    enrolled = setup.client.post(
        f"/api/v1/client/grow/program-catalogue/{program_id}/enroll",
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
    )
    assert enrolled.status_code == 201, enrolled.text

    current = setup.client.get("/api/v1/client/grow/program-catalogue", headers=member)
    assert current.status_code == 200, current.text
    v1 = current.json()["items"][0]
    assert v1["program_id"] == program_id and v1["version"] == 1
    assert enrolled.json()["version_id"] == v1["version_id"]
    assert enrolled.json()["terms"] == v1["terms"]
    assert enrolled.json()["terms_sha256"] == sha256(v1["terms"].encode("utf-8")).hexdigest()

    now = datetime.now(UTC)
    revision = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{program_id}/revisions",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={
            "expected_version": 1,
            "title": "Community enterprise cohort, revised",
            "objective": "Support member-led local businesses.",
            "sponsor": "Foundation Grow team",
            "eligibility": "Active members of a Foundation community.",
            "capacity": None,
            "enrollment_mode": "open",
            "enrollment_opens_at": (now - timedelta(days=1)).isoformat(),
            "enrollment_closes_at": (now + timedelta(days=30)).isoformat(),
            "schedule": "Monthly cohort sessions.",
            "budget_minor": None,
            "benefits": "Business mentoring.",
            "terms": "Participation terms v2.",
        },
    )
    assert revision.status_code == 201, revision.text
    publish = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{program_id}/publish",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 2},
    )
    assert publish.status_code == 200, publish.text

    acceptance_url = f"/api/v1/client/grow/program-catalogue/{program_id}/terms/accept"
    stale_hash = setup.client.post(
        acceptance_url,
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
        json={"accepted": True, "version_id": v1["version_id"], "terms_sha256": "0" * 64},
    )
    assert stale_hash.status_code == 409, stale_hash.text

    body = {
        "accepted": True,
        "version_id": v1["version_id"],
        "terms_sha256": sha256(v1["terms"].encode("utf-8")).hexdigest(),
    }
    unenrolled_member, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    not_enrolled = setup.client.post(
        acceptance_url,
        headers={**unenrolled_member, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert not_enrolled.status_code == 409, not_enrolled.text

    key = token_urlsafe(24)
    accepted = setup.client.post(
        acceptance_url,
        headers={**member, "Idempotency-Key": key},
        json=body,
    )
    assert accepted.status_code == 201, accepted.text
    assert accepted.json()["program_id"] == program_id
    assert accepted.json()["version_id"] == v1["version_id"]
    assert accepted.json()["terms_sha256"] == body["terms_sha256"]

    replay = setup.client.post(
        acceptance_url, headers={**member, "Idempotency-Key": key}, json=body
    )
    assert replay.status_code == 201, replay.text
    assert replay.json() == accepted.json()
    existing = setup.client.post(
        acceptance_url,
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert existing.status_code == 200, existing.text
    assert existing.json() == accepted.json()

    with pg_engine.connect() as connection:
        stored = connection.execute(
            text(
                "SELECT program_id, version_id, terms_sha256 "
                "FROM uvse_finance_grow_program_terms_acceptance WHERE id = :id"
            ),
            {"id": accepted.json()["acceptance_id"]},
        ).one()
        journal_count = connection.scalar(text("SELECT count(*) FROM uvse_finance_journal_batch"))
        audit_action = connection.scalar(
            text(
                "SELECT action FROM uvse_audit_record "
                "WHERE resource_type = 'finance_grow_program_terms_acceptance' AND resource_id = :id"
            ),
            {"id": accepted.json()["acceptance_id"]},
        )
        outbox_event = connection.scalar(
            text(
                "SELECT event_type FROM uvse_outbox "
                "WHERE resource_type = 'finance_grow_program_terms_acceptance' AND resource_id = :id"
            ),
            {"id": accepted.json()["acceptance_id"]},
        )
    assert str(stored.program_id) == program_id
    assert str(stored.version_id) == v1["version_id"]
    assert stored.terms_sha256 == body["terms_sha256"]
    assert journal_count == 0
    assert audit_action == "finance.grow.program_terms.accepted"
    assert outbox_event == audit_action

    with pytest.raises(DBAPIError, match="Grow program terms acceptance must be retained"):
        with pg_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE uvse_finance_grow_program_terms_acceptance "
                    "SET terms_sha256 = :digest WHERE id = :id"
                ),
                {"id": accepted.json()["acceptance_id"], "digest": "a" * 64},
            )

    from conftest import migration_config, migration_head

    from alembic import command

    with pytest.raises(DBAPIError, match="Grow program terms acceptance must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0082_grow_program_proposals")
    with pg_engine.connect() as connection:
        assert (
            connection.scalar(text("SELECT version_num FROM alembic_version")) == migration_head()
        )


@pytest.mark.postgres
def test_grow_acceptance_seals_recurring_amount_schedule_and_count_without_debit(
    setup: Setup, pg_engine: Engine
) -> None:
    from datetime import timezone
    from uuid import uuid4

    from conftest import migration_config

    from alembic import command

    now = datetime.now(UTC)
    first_due = (now + timedelta(days=7)).astimezone(timezone(timedelta(hours=3)))
    terms = {
        "amount_minor": "25000",
        "frequency": "monthly",
        "first_due_at": first_due.isoformat(),
        "installments": 6,
    }
    admin, program_id = _published_grow_program(
        setup, pg_engine, mode="open", capacity=None, recurring_contribution=terms
    )
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    endpoint = f"/api/v1/client/grow/program-catalogue/{program_id}"
    enrolled = setup.client.post(
        f"{endpoint}/enroll", headers={**member, "Idempotency-Key": token_urlsafe(24)}
    )
    assert enrolled.status_code == 201, enrolled.text
    original = enrolled.json()
    revealed_terms = original["recurring_contribution"]
    assert {
        **revealed_terms,
        "first_due_at": datetime.fromisoformat(revealed_terms["first_due_at"]).isoformat(),
    } == {**terms, "first_due_at": first_due.astimezone(UTC).isoformat()}
    original_hash = original["terms_sha256"]
    text_only_hash = hashlib.sha256(original["terms"].encode("utf-8")).hexdigest()
    assert original_hash != text_only_hash

    start_amount = int(terms["amount_minor"])
    change = {
        "expected_version": 1,
        "title": "Community enterprise cohort",
        "objective": "Support member-led local businesses.",
        "sponsor": "Foundation Grow team",
        "eligibility": "Active members of a Foundation community.",
        "enrollment_mode": "open",
        "enrollment_opens_at": (now - timedelta(days=1)).isoformat(),
        "enrollment_closes_at": (now + timedelta(days=30)).isoformat(),
        "schedule": "Monthly cohort sessions.",
        "benefits": "Business mentoring.",
        "terms": original["terms"],
        "recurring_contribution": {**terms, "amount_minor": str(start_amount + 1)},
    }
    revisions = f"/api/v1/admin/grow/program-catalogue/{program_id}/revisions"
    invalid = setup.client.post(
        revisions,
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={**change, "recurring_contribution": {**terms, "amount_minor": "9223372036854775807"}},
    )
    assert invalid.status_code == 422, invalid.text
    revised = setup.client.post(
        revisions, headers={**admin, "Idempotency-Key": token_urlsafe(24)}, json=change
    )
    assert revised.status_code == 201, revised.text
    updated_hash = revised.json()["terms_sha256"]
    assert updated_hash not in {original_hash, text_only_hash}
    published = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{program_id}/publish",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 2},
    )
    assert published.status_code == 200, published.text
    assert published.json()["terms_sha256"] == updated_hash

    acceptance = {"accepted": True, "version_id": original["version_id"]}
    for submitted in (updated_hash, text_only_hash):
        denied = setup.client.post(
            f"{endpoint}/terms/accept",
            headers={**member, "Idempotency-Key": token_urlsafe(24)},
            json={**acceptance, "terms_sha256": submitted},
        )
        assert denied.status_code == 409, denied.text
    with (
        pytest.raises(DBAPIError, match="digest does not match published terms"),
        pg_engine.begin() as connection,
    ):
        connection.execute(
            text(
                """INSERT INTO uvse_finance_grow_program_terms_acceptance
                    (id,enrollment_id,program_id,version_id,identity_id,membership_id,
                     terms_sha256,created_audit_id)
                    SELECT :id,id,program_id,version_id,identity_id,membership_id,:wrong,:audit
                    FROM uvse_finance_grow_program_enrollment WHERE id=:enrollment"""
            ),
            {
                "id": uuid4(),
                "wrong": text_only_hash,
                "audit": uuid4(),
                "enrollment": original["enrollment_id"],
            },
        )
    accepted = setup.client.post(
        f"{endpoint}/terms/accept",
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
        json={**acceptance, "terms_sha256": original_hash},
    )
    assert accepted.status_code == 201, accepted.text
    assert accepted.json()["terms_sha256"] == original_hash
    with pg_engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_journal_batch")) == 0
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_hold")) == 0
    with (
        pytest.raises(
            RuntimeError, match="Grow recurring contribution terms history must be retained"
        ),
        pg_engine.begin() as connection,
    ):
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0116_collective_goal_plan")


@pytest.mark.postgres
def test_grow_eligibility_migration_preserves_populated_legacy_null_rules(
    setup: Setup, pg_engine: Engine
) -> None:
    from conftest import migration_config

    from alembic import command
    from uvse_api.domains.finance.programs.models import FinanceGrowProgramVersion

    _, program_id = _published_grow_program(
        setup,
        pg_engine,
        mode="open",
        capacity=None,
        eligibility="Only participants whose prose matches a named cohort.",
    )
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    catalogue_url = "/api/v1/client/grow/program-catalogue"
    before = setup.client.get(catalogue_url, headers=member)
    assert before.status_code == 200, before.text
    before_item = next(item for item in before.json()["items"] if item["program_id"] == program_id)
    assert before_item["member_eligible"] is True
    assert before_item["member_eligibility_reason"] == "active_member_in_publisher_scope"

    with Session(pg_engine) as session:
        version = session.scalar(
            select(FinanceGrowProgramVersion).where(
                FinanceGrowProgramVersion.program_id == UUID(program_id)
            )
        )
        assert version is not None and version.eligibility_rules is None

    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0103_mgr_cent_rounding")
    with pg_engine.connect() as connection:
        column_count = connection.scalar(
            text(
                "SELECT count(*) FROM information_schema.columns "
                "WHERE table_schema = current_schema() AND column_name = 'eligibility_rules' "
                "AND table_name IN ("
                "'uvse_finance_grow_program_version', 'uvse_finance_grow_program_proposal')"
            )
        )
    assert column_count == 0

    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
    with Session(pg_engine) as session:
        version = session.scalar(
            select(FinanceGrowProgramVersion).where(
                FinanceGrowProgramVersion.program_id == UUID(program_id)
            )
        )
        assert version is not None and version.eligibility_rules is None
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.check(config)
    after = setup.client.get(catalogue_url, headers=member)
    assert after.status_code == 200, after.text
    after_item = next(item for item in after.json()["items"] if item["program_id"] == program_id)
    assert after_item["member_eligible"] is True
    assert after_item["member_eligibility_reason"] == "active_member_in_publisher_scope"


@pytest.mark.postgres
def test_grow_eligibility_migration_refuses_to_drop_nonnull_rules(
    setup: Setup, pg_engine: Engine
) -> None:
    from conftest import migration_config, migration_head

    from alembic import command

    admin, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    now = datetime.now(UTC)
    body = {
        "title": "Explicit current-scope Grow program",
        "objective": "Publish an explicit current-scope rule.",
        "sponsor": "Foundation Grow team",
        "scope_organization_id": str(setup.foundation_id),
        "eligibility": "Active members in the Foundation.",
        "eligibility_rules": {"eligible_organization_ids": []},
        "capacity": None,
        "enrollment_mode": "open",
        "enrollment_opens_at": (now + timedelta(days=1)).isoformat(),
        "enrollment_closes_at": (now + timedelta(days=30)).isoformat(),
        "schedule": "Monthly cohort sessions.",
        "budget_minor": None,
        "benefits": "Business mentoring.",
        "terms": "Participation terms v1.",
    }
    created = setup.client.post(
        "/api/v1/admin/grow/program-catalogue",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert created.status_code == 201, created.text

    with pytest.raises(DBAPIError, match="Grow program eligibility rules must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0103_mgr_cent_rounding")
    with pg_engine.connect() as connection:
        assert (
            connection.scalar(text("SELECT version_num FROM alembic_version")) == migration_head()
        )
