"""Matching evidence needs current program terms and review by an independent CBO Admin."""

from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_grow_program_catalogue_http import _published_grow_program
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.programs.models import FinanceGrowProgramVersion
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.organizations.models import AdminAssignment


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


@pytest.mark.postgres
def test_matching_milestone_and_independent_cbo_evidence_are_private_and_make_no_payment(
    setup: Setup, pg_engine: Engine
) -> None:
    sponsor, program_id = _published_grow_program(setup, pg_engine, mode="open", capacity=None)
    _add_recent_totp_proof(pg_engine, sponsor)
    branch, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    _add_recent_totp_proof(pg_engine, branch)
    reviewer, assignment_id = kyc_reviewer(
        pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo"
    )
    assert assignment_id is not None
    _add_recent_totp_proof(pg_engine, reviewer)
    active, member_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="grow-matching-member@example.test", group_id=setup.group_id
    )
    other, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="grow-matching-nonowner@example.test", group_id=setup.group_id
    )
    with Session(pg_engine) as session:
        version_id = session.execute(
            select(FinanceGrowProgramVersion.id).where(
                FinanceGrowProgramVersion.program_id == UUID(program_id)
            )
        ).scalar_one()
    now = datetime.now(UTC)
    definition = {
        "code": "equipment",
        "opens_at": (now - timedelta(hours=1)).isoformat(),
        "closes_at": (now + timedelta(days=2)).isoformat(),
        "cap_bps": 5000,
        "maximum_award_minor": 400,
    }
    admin = f"/api/v1/admin/grow/programs/{program_id}"
    milestone_path = f"{admin}/versions/{version_id}/matching-milestones/equipment"
    assert setup.client.put(milestone_path, headers=branch, json=definition).status_code == 403
    assert (
        setup.client.put(
            milestone_path, headers=sponsor, json={**definition, "cap_bps": 10_001}
        ).status_code
        == 422
    )
    created = setup.client.put(milestone_path, headers=sponsor, json=definition)
    assert created.status_code == 200, created.text
    milestone = created.json()
    assert setup.client.put(milestone_path, headers=sponsor, json=definition).json() == milestone
    assert (
        setup.client.put(
            milestone_path, headers=sponsor, json={**definition, "maximum_award_minor": 401}
        ).status_code
        == 409
    )
    catalogue = f"/api/v1/client/grow/program-catalogue/{program_id}"
    enrolled = setup.client.post(f"{catalogue}/enroll", headers=_key(active))
    assert enrolled.status_code == 201, enrolled.text
    client = f"/api/v1/client/grow/programs/{program_id}"
    listing = setup.client.get(f"{client}/matching-milestones", headers=active)
    assert listing.status_code == 200, listing.text
    assert listing.json() == [milestone]
    claims = f"{client}/matching-milestones/{milestone['milestone_id']}/claims"
    expense = {
        "terms_sha256": milestone["terms_sha256"],
        "expense_minor": 1000,
        "evidence_id": str(uuid4()),
        "evidence_sha256": "e" * 64,
    }
    assert setup.client.post(claims, headers=_key(active), json=expense).status_code == 409
    accepted = setup.client.post(
        f"{catalogue}/terms/accept",
        headers=_key(active),
        json={
            "version_id": str(version_id),
            "accepted": True,
            "terms_sha256": enrolled.json()["terms_sha256"],
        },
    )
    assert accepted.status_code == 201, accepted.text
    key = _key(active)
    submitted = setup.client.post(claims, headers=key, json=expense)
    assert submitted.status_code == 201, submitted.text
    claim = submitted.json()
    assert setup.client.post(claims, headers=key, json=expense).json() == claim
    assert setup.client.post(claims, headers=_key(active), json=expense).status_code == 409
    claim_url = f"{client}/matching-claims/{claim['claim_id']}"
    admin_claim = f"{admin}/matching-claims/{claim['claim_id']}"
    assert setup.client.get(claim_url, headers=other).status_code == 404
    assert setup.client.get(admin_claim, headers=branch).status_code == 403
    assert setup.client.get(admin_claim, headers=reviewer).json() == claim
    review = {
        "claim_sha256": claim["claim_sha256"],
        "decision": "verified",
        "eligible_minor": 850,
        "evidence_id": str(uuid4()),
        "evidence_sha256": "f" * 64,
    }
    review_url = f"{admin_claim}/verification"
    assert setup.client.put(review_url, headers=sponsor, json=review).status_code == 403
    assert (
        setup.client.put(
            review_url, headers=reviewer, json={**review, "eligible_minor": 1001}
        ).status_code
        == 422
    )
    verified = setup.client.put(review_url, headers=reviewer, json=review)
    assert verified.status_code == 200, verified.text
    assert verified.json()["eligible_minor"] == "850"
    assert verified.json()["maximum_match_minor"] == "400"
    assert verified.json()["state"] == "verified"
    assert setup.client.get(claim_url, headers=active).json() == verified.json()
    assert setup.client.put(review_url, headers=reviewer, json=review).json() == verified.json()
    with Session(pg_engine) as session, session.begin():
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 0
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        reviewer_id = session.get_one(AdminAssignment, assignment_id).user_id
        session.add(IdentityPersonBinding(identity_id=member_id, person_id=person.id))
        session.add(IdentityPersonBinding(identity_id=reviewer_id, person_id=person.id))
    assert setup.client.get(admin_claim, headers=reviewer).status_code == 403
    assert setup.client.put(review_url, headers=reviewer, json=review).status_code == 403
    with pytest.raises(DBAPIError, match="Grow matching evidence is immutable"):
        with Session(pg_engine) as session, session.begin():
            session.execute(text("DELETE FROM uvse_finance_grow_matching_claim"))
