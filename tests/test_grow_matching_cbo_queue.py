"""Selected CBO reviewers can discover private claims across sponsor programs."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_grow_matching_evidence import _key, _matching_request
from test_grow_program_catalogue_http import _published_grow_program
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup


@pytest.mark.postgres
def test_selected_cbo_queue_lists_private_claims_across_authorized_programs(
    setup: Setup, pg_engine: Engine
) -> None:
    first = _matching_request(setup, pg_engine)
    first_claim = setup.client.post(
        first.submission,
        headers=_key(first.member),
        json=first.request,
    )
    assert first_claim.status_code == 201, first_claim.text

    sponsor, second_program_id = _published_grow_program(
        setup, pg_engine, mode="open", capacity=None
    )
    _add_recent_totp_proof(pg_engine, sponsor)
    catalogue = f"/api/v1/client/grow/program-catalogue/{second_program_id}"
    enrollment = setup.client.post(f"{catalogue}/enroll", headers=_key(first.member))
    assert enrollment.status_code == 201, enrollment.text
    version_id = enrollment.json()["version_id"]
    accepted = setup.client.post(
        f"{catalogue}/terms/accept",
        headers=_key(first.member),
        json={
            "version_id": version_id,
            "accepted": True,
            "terms_sha256": enrollment.json()["terms_sha256"],
        },
    )
    assert accepted.status_code == 201, accepted.text
    now = datetime.now(UTC)
    milestone = setup.client.put(
        f"/api/v1/admin/grow/programs/{second_program_id}/versions/{version_id}/matching-milestones/equipment",
        headers=sponsor,
        json={
            "code": "equipment",
            "opens_at": (now - timedelta(hours=1)).isoformat(),
            "closes_at": (now + timedelta(days=1)).isoformat(),
            "cap_bps": 5000,
            "maximum_award_minor": 400,
        },
    )
    assert milestone.status_code == 200, milestone.text
    second_request = {
        "terms_sha256": milestone.json()["terms_sha256"],
        "expense_minor": 1100,
        "evidence_id": str(UUID(int=0xA11CE)),
        "evidence_sha256": "a" * 64,
    }
    second_claim = setup.client.post(
        f"/api/v1/client/grow/programs/{second_program_id}/matching-milestones/"
        f"{milestone.json()['milestone_id']}/claims",
        headers=_key(first.member),
        json=second_request,
    )
    assert second_claim.status_code == 201, second_claim.text

    queue_path = "/api/v1/admin/grow/matching-claims"
    first_page = setup.client.get(queue_path, headers=first.reviewer, params={"limit": 1})
    assert first_page.status_code == 200, first_page.text
    assert first_page.headers["cache-control"] == "no-store"
    assert len(first_page.json()["items"]) == 1
    first_item = first_page.json()["items"][0]
    assert first_item["member_id"] == str(first.member_id)
    assert first_item["program_id"] in {first.program_id.__str__(), second_program_id}
    assert first_page.json()["next_after"] == first_item["claim"]["claim_id"]

    second_page = setup.client.get(
        queue_path,
        headers=first.reviewer,
        params={"limit": 1, "after": first_page.json()["next_after"]},
    )
    assert second_page.status_code == 200, second_page.text
    assert len(second_page.json()["items"]) == 1
    second_item = second_page.json()["items"][0]
    assert second_item["member_id"] == str(first.member_id)
    assert second_item["program_id"] in {first.program_id.__str__(), second_program_id}
    assert second_item["program_id"] != first_item["program_id"]
    assert second_page.json()["next_after"] is None

    unrelated_cbo_reviewer, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
    )
    _add_recent_totp_proof(pg_engine, unrelated_cbo_reviewer)
    denied = setup.client.get(queue_path, headers=unrelated_cbo_reviewer)
    assert denied.status_code == 403
    assert denied.headers["cache-control"] == "no-store"

    # The same reviewer role in another selected CBO sees no claims and cannot use
    # an in-scope queue cursor to test whether the original CBO has more work.
    with Session(pg_engine) as session, session.begin():
        from uvse_api.domains.organizations.models import Organization

        branch = session.get_one(Organization, setup.branch_id)
        unrelated = Organization(
            kind="cbo",
            name="Grow matching unrelated CBO",
            parent_id=branch.id,
            parent_kind="branch",
        )
        session.add(unrelated)
        session.flush()
        unrelated_cbo_id = unrelated.id
    unrelated_cbo_reviewer, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=unrelated_cbo_id,
        kind="cbo",
    )
    _add_recent_totp_proof(pg_engine, unrelated_cbo_reviewer)
    empty = setup.client.get(queue_path, headers=unrelated_cbo_reviewer)
    assert empty.status_code == 200, empty.text
    assert empty.json() == {"items": [], "next_after": None}
    invalid_cursor = setup.client.get(
        queue_path,
        headers=unrelated_cbo_reviewer,
        params={"after": first_claim.json()["claim_id"]},
    )
    assert invalid_cursor.status_code == 422
    assert invalid_cursor.headers["cache-control"] == "no-store"
    assert invalid_cursor.json()["error"]["code"] == "grow_matching_claim_cursor_invalid"

    invalid_limit = setup.client.get(queue_path, headers=first.reviewer, params={"limit": 51})
    assert invalid_limit.status_code == 422
