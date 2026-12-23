"""Selected CBO reviewers can discover private claims across sponsor programs."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256
from secrets import token_urlsafe
from uuid import UUID

import pytest
from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_grow_matching_evidence import _key, _matching_request, _upload_claim_receipt
from test_grow_program_catalogue_http import _published_grow_program
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_grow_matching
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import Membership, Organization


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
    second_milestone_path = (
        f"/api/v1/client/grow/programs/{second_program_id}/matching-milestones/"
        f"{milestone.json()['milestone_id']}"
    )
    second_request = {
        "terms_sha256": milestone.json()["terms_sha256"],
        "expense_minor": 1100,
        **_upload_claim_receipt(setup, first.member, second_milestone_path),
    }
    second_claim = setup.client.post(
        f"{second_milestone_path}/claims",
        headers=_key(first.member),
        json=second_request,
    )
    assert second_claim.status_code == 201, second_claim.text

    now = datetime.now(UTC)
    revision = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{second_program_id}/revisions",
        headers={**sponsor, "Idempotency-Key": token_urlsafe(24)},
        json={
            "expected_version": 1,
            "title": "Revised enterprise cohort",
            "objective": "Support member-led local businesses.",
            "sponsor": "Foundation Grow team",
            "eligibility": "Eligible members of this Foundation community only.",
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
    published_revision = setup.client.post(
        f"/api/v1/admin/grow/program-catalogue/{second_program_id}/publish",
        headers={**sponsor, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 2},
    )
    assert published_revision.status_code == 200, published_revision.text

    queue_path = "/api/v1/admin/grow/matching-claims"
    first_page = setup.client.get(queue_path, headers=first.reviewer, params={"limit": 1})
    assert first_page.status_code == 200, first_page.text
    assert first_page.headers["cache-control"] == "no-store"
    assert len(first_page.json()["items"]) == 1
    first_item = first_page.json()["items"][0]
    assert set(first_item) == {"program_id", "member_id", "claim"}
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

    review_path = "/api/v1/admin/grow/matching-claims/review"
    contextual = setup.client.get(review_path, headers=first.reviewer, params={"limit": 50})
    assert contextual.status_code == 200, contextual.text
    assert contextual.headers["cache-control"] == "no-store"
    contextual_items = contextual.json()["items"]
    revised_program_items = [
        item for item in contextual_items if item["program_id"] == second_program_id
    ]
    assert len(revised_program_items) == 1
    old_context = revised_program_items[0]["verification_context"]
    assert old_context == {
        "program_title": "Community enterprise cohort",
        "program_version": 1,
        "eligibility": "Active members of a Foundation community.",
        "milestone_code": "equipment",
        "milestone_opens_at": milestone.json()["opens_at"],
        "milestone_closes_at": milestone.json()["closes_at"],
        "match_cap_bps": 5000,
        "maximum_award_minor": "400",
    }

    unrelated_cbo_reviewer, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
    )
    _add_recent_totp_proof(pg_engine, unrelated_cbo_reviewer)
    denied_context = setup.client.get(review_path, headers=unrelated_cbo_reviewer)
    assert denied_context.status_code == 403
    assert denied_context.headers["cache-control"] == "no-store"

    denied = setup.client.get(queue_path, headers=unrelated_cbo_reviewer)
    assert denied.status_code == 403
    assert denied.headers["cache-control"] == "no-store"

    # The same reviewer role in another selected CBO sees no claims and cannot use
    # an in-scope queue cursor to test whether the original CBO has more work.
    with Session(pg_engine) as session, session.begin():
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


@pytest.mark.postgres
def test_matching_review_queues_use_only_current_visible_claims_as_cursors(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = _matching_request(setup, pg_engine)
    available_member, _, available_membership = _seed_contribution_client_member(
        setup, pg_engine, email="matching-queue-visible@example.test", group_id=setup.group_id
    )
    catalogue = f"/api/v1/client/grow/program-catalogue/{fixture.program_id}"
    enrolled = setup.client.post(f"{catalogue}/enroll", headers=_key(available_member))
    assert enrolled.status_code == 201, enrolled.text
    accepted = setup.client.post(
        f"{catalogue}/terms/accept",
        headers=_key(available_member),
        json={
            "accepted": True,
            "version_id": str(fixture.version_id),
            "terms_sha256": enrolled.json()["terms_sha256"],
        },
    )
    assert accepted.status_code == 201, accepted.text

    milestone_path = fixture.submission.removesuffix("/claims")
    submitted: list[dict[str, str]] = []
    for suffix, owner, color in (
        (1, fixture.member, "red"),
        (2, available_member, "green"),
        (3, fixture.member, "orange"),
        (4, available_member, "purple"),
    ):
        attachment = _upload_claim_receipt(setup, owner, milestone_path, color=color)
        claim_id = UUID(f"00000000-0000-4000-8000-{suffix:012d}")
        with monkeypatch.context() as state:
            state.setattr(finance_grow_matching, "uuid4", lambda: claim_id)
            response = setup.client.post(
                fixture.submission, headers=_key(owner), json={**fixture.request, **attachment}
            )
        assert response.status_code == 201, response.text
        assert response.json()["claim_id"] == str(claim_id)
        submitted.append(response.json())

    reviewer_digest = sha256(
        fixture.reviewer["Authorization"].removeprefix("Bearer ").encode()
    ).hexdigest()
    with Session(pg_engine) as session, session.begin():
        reviewer_id = session.execute(
            select(IdentitySession.user_id).where(IdentitySession.token_digest == reviewer_digest)
        ).scalar_one()
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        session.add_all(
            [
                IdentityPersonBinding(identity_id=fixture.member_id, person_id=person.id),
                IdentityPersonBinding(identity_id=reviewer_id, person_id=person.id),
            ]
        )

    first_visible, second_visible = submitted[1], submitted[3]
    program_queue = f"/api/v1/admin/grow/programs/{fixture.program_id}/matching-claims"
    queue_paths = (program_queue, "/api/v1/admin/grow/matching-claims")
    for path in queue_paths:
        first_page = setup.client.get(path, headers=fixture.reviewer, params={"limit": 1})
        assert first_page.status_code == 200, first_page.text
        assert first_page.json()["items"][0]["claim"]["claim_id"] == first_visible["claim_id"]
        assert first_page.json()["next_after"] == first_visible["claim_id"]
        for hidden in (submitted[0], submitted[2]):
            denied = setup.client.get(
                path, headers=fixture.reviewer, params={"after": hidden["claim_id"]}
            )
            assert denied.status_code == 422, denied.text
            assert denied.json()["error"]["code"] == "grow_matching_claim_cursor_invalid"

    active_claim = f"{program_queue}/{first_visible['claim_id']}"
    assert setup.client.get(f"{active_claim}/evidence", headers=fixture.reviewer).status_code == 200
    verified = setup.client.put(
        f"{active_claim}/verification",
        headers=fixture.reviewer,
        json={
            "claim_sha256": first_visible["claim_sha256"],
            "evidence_id": first_visible["evidence_id"],
            "evidence_sha256": first_visible["evidence_sha256"],
            "eligible_minor": 850,
            "decision": "verified",
        },
    )
    assert verified.status_code == 200, verified.text
    for path in queue_paths:
        next_page = setup.client.get(
            path, headers=fixture.reviewer, params={"limit": 1, "after": first_visible["claim_id"]}
        )
        assert next_page.status_code == 200, next_page.text
        assert next_page.json()["items"][0]["claim"]["claim_id"] == second_visible["claim_id"]
        assert next_page.json()["next_after"] is None

    with Session(pg_engine) as session, session.begin():
        membership = session.get_one(Membership, available_membership)
        membership.expires_at = datetime.now(UTC) - timedelta(seconds=1)
    for path in queue_paths:
        empty = setup.client.get(path, headers=fixture.reviewer, params={"limit": 1})
        assert empty.status_code == 200, empty.text
        assert empty.json() == {"items": [], "next_after": None}
        denied = setup.client.get(
            path, headers=fixture.reviewer, params={"after": first_visible["claim_id"]}
        )
        assert denied.status_code == 422, denied.text
        assert denied.json()["error"]["code"] == "grow_matching_claim_cursor_invalid"


@pytest.mark.postgres
def test_denied_matching_evidence_downloads_consume_the_rate_budget(
    setup: Setup, pg_engine: Engine
) -> None:
    fixture = _matching_request(setup, pg_engine)
    unproved_reviewer, _ = kyc_reviewer(
        pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo"
    )
    submitted = setup.client.post(
        fixture.submission, headers=_key(fixture.member), json=fixture.request
    )
    assert submitted.status_code == 201, submitted.text
    prefix = f"/api/v1/admin/grow/programs/{fixture.program_id}/matching-claims"
    no_proof = setup.client.get(
        f"{prefix}/{submitted.json()['claim_id']}/evidence", headers=unproved_reviewer
    )
    assert no_proof.status_code == 403, no_proof.text
    assert no_proof.json()["error"]["code"] == "mfa_recent_proof_required"
    unknown_case = UUID("00000000-0000-4000-8000-000000000010")
    path = f"{prefix}/{unknown_case}/evidence"
    statuses = [setup.client.get(path, headers=unproved_reviewer).status_code for _ in range(25)]
    assert statuses == [404] * 24 + [429]
