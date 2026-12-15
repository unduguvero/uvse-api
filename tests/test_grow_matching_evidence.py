"""Matching evidence needs current program terms and review by an independent CBO Admin."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from io import BytesIO
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from conftest import downgrade_migration_step, migration_config
from PIL import Image
from sqlalchemy import Engine, func, insert, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_grow_program_catalogue_http import _published_grow_program
from test_merry_go_round_wallet_collection import _wait_for_backend_lock
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys.finance_grow_matching import _digest
from uvse_api.api.journeys.finance_grow_matching_files import CBO_EVIDENCE_READ
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.programs.matching_models import (
    GrowMatchingClaim,
    GrowMatchingClaimFile,
    GrowMatchingVerification,
)
from uvse_api.domains.finance.programs.models import (
    FinanceGrowProgramEnrollment,
    FinanceGrowProgramVersion,
)
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization
from uvse_api.integrations.private_storage.cipher import MAX_DOCUMENT_BYTES


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


def _receipt_image(color: str = "blue") -> bytes:
    output = BytesIO()
    with Image.new("RGB", (8, 6), color=color) as image:
        image.save(output, format="PNG")
    return output.getvalue()


def _upload_claim_receipt(
    setup: Setup, member: dict[str, str], milestone_path: str, *, color: str = "blue"
) -> dict[str, str]:
    uploaded = setup.client.post(
        f"{milestone_path}/evidence",
        headers={**member, "Content-Type": "image/png"},
        content=_receipt_image(color),
    )
    assert uploaded.status_code == 201, uploaded.text
    assert uploaded.headers["cache-control"] == "no-store"
    return {
        "evidence_id": uploaded.json()["evidence_id"],
        "evidence_sha256": uploaded.json()["evidence_sha256"],
    }


@dataclass(frozen=True)
class _MatchingRequest:
    program_id: UUID
    milestone_id: UUID
    version_id: UUID
    member_id: UUID
    membership_id: UUID
    member: dict[str, str]
    reviewer: dict[str, str]
    reviewer_assignment_id: UUID
    sponsor: dict[str, str]
    request: dict[str, str | int]

    @property
    def client_path(self) -> str:
        return f"/api/v1/client/grow/programs/{self.program_id}"

    @property
    def submission(self) -> str:
        return f"{self.client_path}/matching-milestones/{self.milestone_id}/claims"


def _matching_request(setup: Setup, engine: Engine, *, with_file: bool = True) -> _MatchingRequest:
    sponsor, program_id = _published_grow_program(setup, engine, mode="open", capacity=None)
    member, member_id, membership_id = _seed_contribution_client_member(
        setup, engine, email="matching-transaction-member@example.test", group_id=setup.group_id
    )
    reviewer, reviewer_assignment_id = kyc_reviewer(
        engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo"
    )
    assert reviewer_assignment_id is not None
    _add_recent_totp_proof(engine, sponsor)
    _add_recent_totp_proof(engine, reviewer)
    catalogue = f"/api/v1/client/grow/program-catalogue/{program_id}"
    enrollment = setup.client.post(f"{catalogue}/enroll", headers=_key(member))
    assert enrollment.status_code == 201, enrollment.text
    version_id = enrollment.json()["version_id"]
    accepted = setup.client.post(
        f"{catalogue}/terms/accept",
        headers=_key(member),
        json={
            "version_id": version_id,
            "accepted": True,
            "terms_sha256": enrollment.json()["terms_sha256"],
        },
    )
    assert accepted.status_code == 201, accepted.text
    now = datetime.now(UTC)
    approved = setup.client.put(
        f"/api/v1/admin/grow/programs/{program_id}/versions/{version_id}/matching-milestones/equipment",
        headers=sponsor,
        json={
            "code": "equipment",
            "opens_at": (now - timedelta(hours=1)).isoformat(),
            "closes_at": (now + timedelta(days=1)).isoformat(),
            "cap_bps": 5000,
            "maximum_award_minor": 400,
        },
    )
    assert approved.status_code == 200, approved.text
    terms = approved.json()
    evidence = (
        _upload_claim_receipt(
            setup,
            member,
            f"/api/v1/client/grow/programs/{program_id}/matching-milestones/{terms['milestone_id']}",
        )
        if with_file
        else {"evidence_id": str(uuid4()), "evidence_sha256": "a" * 64}
    )
    return _MatchingRequest(
        UUID(program_id),
        UUID(terms["milestone_id"]),
        UUID(version_id),
        member_id,
        membership_id,
        member,
        reviewer,
        reviewer_assignment_id,
        sponsor,
        {
            "terms_sha256": terms["terms_sha256"],
            "expense_minor": 1000,
            **evidence,
        },
    )


@pytest.mark.postgres
def test_legacy_matching_verification_stays_readable_and_cannot_authorize_first_payment(
    setup: Setup, pg_engine: Engine
) -> None:
    case = _matching_request(setup, pg_engine, with_file=False)
    admin = f"/api/v1/admin/grow/programs/{case.program_id}"
    budget = setup.client.put(
        f"{admin}/versions/{case.version_id}/matching-budget",
        headers=case.sponsor,
        json={"ceiling_minor": 500},
    )
    assert budget.status_code == 200, budget.text
    claim_id = uuid4()
    attachment_id = UUID(str(case.request["evidence_id"]))
    attachment_digest = str(case.request["evidence_sha256"])
    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0163_mgr_guarantee_agreement")
    with Session(pg_engine) as session, session.begin():
        enrollment = session.execute(
            select(FinanceGrowProgramEnrollment).where(
                FinanceGrowProgramEnrollment.identity_id == case.member_id,
                FinanceGrowProgramEnrollment.program_id == case.program_id,
            )
        ).scalar_one()
        reviewer = session.get_one(AdminAssignment, case.reviewer_assignment_id)
        claim_digest = _digest(
            "uvse.grow.match.claim.v1",
            str(case.milestone_id),
            str(case.request["terms_sha256"]),
            str(enrollment.id),
            str(setup.cbo_id),
            "1000",
            str(attachment_id),
            attachment_digest,
        )
        claim_audit = append_audit(
            session,
            actor_type="user",
            actor_id=case.member_id,
            action="finance.grow.matching.claim_submitted",
            resource_type="finance_grow_matching_claim",
            resource_id=claim_id,
            scope_id=setup.cbo_id,
            request_id=uuid4(),
            outcome="success",
            details={"terms_sha256": f"sha256:{claim_digest}"},
        )
        session.add(
            GrowMatchingClaim(
                id=claim_id,
                milestone_id=case.milestone_id,
                program_id=case.program_id,
                version_id=case.version_id,
                enrollment_id=enrollment.id,
                subject_id=case.member_id,
                membership_id=case.membership_id,
                review_cbo_id=setup.cbo_id,
                expense_minor=1000,
                evidence_id=attachment_id,
                evidence_sha256=attachment_digest,
                claim_sha256=claim_digest,
                submitted_at=session.execute(select(func.clock_timestamp())).scalar_one(),
                audit_id=claim_audit.id,
            )
        )
        session.flush()
        verification_digest = _digest(
            "uvse.grow.match.verification.v1",
            claim_digest,
            "verified",
            "850",
            str(attachment_id),
            attachment_digest,
        )
        review_audit = append_audit(
            session,
            actor_type="user",
            actor_id=reviewer.user_id,
            action="finance.grow.matching.claim_verified",
            resource_type="finance_grow_matching_claim",
            resource_id=claim_id,
            scope_id=setup.cbo_id,
            request_id=uuid4(),
            outcome="success",
            details={
                "terms_sha256": f"sha256:{verification_digest}",
                "state": "verified",
                "assignment_id": str(reviewer.id),
            },
        )
        review_audit_id = review_audit.id
        session.execute(
            insert(GrowMatchingVerification).values(
                claim_id=claim_id,
                verified_by=reviewer.user_id,
                verified_assignment_id=reviewer.id,
                decision="verified",
                eligible_minor=850,
                claim_sha256=claim_digest,
                evidence_id=attachment_id,
                evidence_sha256=attachment_digest,
                verified_at=func.clock_timestamp(),
                audit_id=review_audit_id,
            )
        )
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
    with pytest.raises(RuntimeError, match="first-payment guards must be retained"):
        with pg_engine.begin() as connection:
            downgrade_migration_step(connection, "0164_grow_matching_claim_files")
    own_case = f"{case.client_path}/matching-claims/{claim_id}"
    admin_case = f"{admin}/matching-claims/{claim_id}"
    verified = setup.client.get(own_case, headers=case.member)
    assert verified.status_code == 200, verified.text
    assert verified.json()["state"] == "verified"
    assert setup.client.get(f"{own_case}/evidence", headers=case.member).status_code == 404
    replay = setup.client.put(
        f"{admin_case}/verification",
        headers=case.reviewer,
        json={
            "claim_sha256": claim_digest,
            "evidence_id": str(attachment_id),
            "evidence_sha256": attachment_digest,
            "eligible_minor": 850,
            "decision": "verified",
        },
    )
    assert replay.status_code == 200, replay.text
    assert replay.json() == verified.json()
    refused = setup.client.put(
        f"{admin_case}/grant-approval",
        headers=case.sponsor,
        json={
            "claim_sha256": claim_digest,
            "verification_audit_id": str(review_audit_id),
            "amount_minor": 400,
        },
    )
    assert refused.status_code == 409, refused.text
    assert refused.json()["error"]["code"] == "grow_matching_custodied_verification_required"
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 0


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
    target_milestone = f"{client}/matching-milestones/{milestone['milestone_id']}"
    claims = f"{target_milestone}/claims"
    upload = f"{target_milestone}/evidence"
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
    assert setup.client.post(claims, headers=_key(active), json=expense).status_code == 404
    assert (
        setup.client.post(
            upload, headers={**active, "Content-Type": "image/png"}, content=b"not an image"
        ).status_code
        == 422
    )
    assert (
        setup.client.post(
            upload, headers={**active, "Content-Type": "application/pdf"}, content=_receipt_image()
        ).status_code
        == 415
    )
    assert (
        setup.client.post(
            upload,
            headers={**active, "Content-Type": "image/png"},
            content=b"x" * (MAX_DOCUMENT_BYTES + 1),
        ).status_code
        == 413
    )
    evidence = _upload_claim_receipt(setup, active, target_milestone)
    assert _upload_claim_receipt(setup, active, target_milestone) == evidence
    expense.update(evidence)
    other_enrollment = setup.client.post(f"{catalogue}/enroll", headers=_key(other))
    assert other_enrollment.status_code == 201, other_enrollment.text
    enrolled_other = setup.client.post(
        f"{catalogue}/terms/accept",
        headers=_key(other),
        json={
            "version_id": str(version_id),
            "accepted": True,
            "terms_sha256": other_enrollment.json()["terms_sha256"],
        },
    )
    assert enrolled_other.status_code == 201, enrolled_other.text
    assert setup.client.post(claims, headers=_key(other), json=expense).status_code == 404
    key = _key(active)
    submitted = setup.client.post(claims, headers=key, json=expense)
    assert submitted.status_code == 201, submitted.text
    claim = submitted.json()
    assert setup.client.post(claims, headers=key, json=expense).json() == claim
    assert setup.client.post(claims, headers=_key(active), json=expense).status_code == 409
    same_reference = setup.client.post(
        claims, headers=_key(active), json={**expense, "evidence_sha256": "b" * 64}
    )
    assert same_reference.status_code == 404
    assert same_reference.json()["error"]["code"] == "grow_matching_evidence_unavailable"
    claim_url = f"{client}/matching-claims/{claim['claim_id']}"
    admin_claim = f"{admin}/matching-claims/{claim['claim_id']}"
    assert setup.client.get(claim_url, headers=other).status_code == 404
    assert setup.client.get(admin_claim, headers=branch).status_code == 403
    assert setup.client.get(admin_claim, headers=reviewer).json() == claim
    assert setup.client.get(f"{claim_url}/evidence", headers=other).status_code == 404
    assert setup.client.get(f"{admin_claim}/evidence", headers=sponsor).status_code == 404
    review = {
        "claim_sha256": claim["claim_sha256"],
        "decision": "verified",
        "eligible_minor": 850,
        **evidence,
    }
    review_url = f"{admin_claim}/verification"
    assert setup.client.put(review_url, headers=sponsor, json=review).status_code == 403
    assert (
        setup.client.put(
            review_url, headers=reviewer, json={**review, "eligible_minor": 1001}
        ).status_code
        == 422
    )
    missing_review = setup.client.put(review_url, headers=reviewer, json=review)
    assert missing_review.status_code == 409
    assert missing_review.json()["error"]["code"] == "grow_matching_evidence_review_required"
    own_file = setup.client.get(f"{claim_url}/evidence", headers=active)
    assert own_file.status_code == 200, own_file.text
    assert setup.client.put(review_url, headers=reviewer, json=review).status_code == 409
    reviewer_file = setup.client.get(f"{admin_claim}/evidence", headers=reviewer)
    assert reviewer_file.status_code == 200, reviewer_file.text
    assert reviewer_file.content == own_file.content
    assert reviewer_file.headers["Content-Type"] == "image/png"
    assert reviewer_file.headers["Cache-Control"] == "no-store"
    assert reviewer_file.headers["Content-Disposition"] == "attachment"
    assert reviewer_file.headers["X-Content-Type-Options"] == "nosniff"
    assert sha256(reviewer_file.content).hexdigest() == evidence["evidence_sha256"]
    assert (
        setup.client.put(
            review_url, headers=reviewer, json={**review, "evidence_id": str(uuid4())}
        ).status_code
        == 409
    )
    claim_id = UUID(claim["claim_id"])
    with Session(pg_engine) as session:
        evidence_read_id = session.execute(
            select(AuditRecord.id).where(
                AuditRecord.action == CBO_EVIDENCE_READ, AuditRecord.resource_id == claim_id
            )
        ).scalar_one()
    with (
        pytest.raises(DBAPIError, match="requires exact immutable audit evidence"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        auditor = session.get_one(AdminAssignment, assignment_id).user_id
        proof = _digest(
            "uvse.grow.match.verification.v1",
            claim["claim_sha256"],
            "verified",
            "850",
            review["evidence_id"],
            review["evidence_sha256"],
        )
        wrong_state = append_audit(
            session,
            actor_type="user",
            actor_id=auditor,
            action="finance.grow.matching.claim_verified",
            resource_type="finance_grow_matching_claim",
            resource_id=claim_id,
            scope_id=setup.cbo_id,
            request_id=uuid4(),
            outcome="success",
            details={
                "terms_sha256": f"sha256:{proof}",
                "state": "declined",
                "assignment_id": str(assignment_id),
            },
        )
        session.add(
            GrowMatchingVerification(
                claim_id=claim_id,
                verified_by=auditor,
                verified_assignment_id=assignment_id,
                decision="verified",
                eligible_minor=850,
                claim_sha256=claim["claim_sha256"],
                evidence_id=UUID(review["evidence_id"]),
                evidence_sha256=review["evidence_sha256"],
                verified_at=session.execute(select(func.clock_timestamp())).scalar_one(),
                evidence_read_audit_id=evidence_read_id,
                audit_id=wrong_state.id,
            )
        )
        session.flush()
    verified = setup.client.put(review_url, headers=reviewer, json=review)
    assert verified.status_code == 200, verified.text
    assert verified.json()["eligible_minor"] == "850"
    assert verified.json()["maximum_match_minor"] == "400"
    assert verified.json()["state"] == "verified"
    assert setup.client.get(claim_url, headers=active).json() == verified.json()
    assert setup.client.put(review_url, headers=reviewer, json=review).json() == verified.json()
    with Session(pg_engine) as session, session.begin():
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 0
        attachment = session.get_one(GrowMatchingClaimFile, UUID(evidence["evidence_id"]))
        assert reviewer_file.content not in attachment.ciphertext
        assert len(attachment.ciphertext) == len(reviewer_file.content) + 28
        verification = session.get_one(GrowMatchingVerification, UUID(claim["claim_id"]))
        assert verification.evidence_read_audit_id == evidence_read_id
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        reviewer_id = session.get_one(AdminAssignment, assignment_id).user_id
        session.add(IdentityPersonBinding(identity_id=member_id, person_id=person.id))
        session.add(IdentityPersonBinding(identity_id=reviewer_id, person_id=person.id))
    assert setup.client.get(admin_claim, headers=reviewer).status_code == 403
    assert setup.client.get(f"{admin_claim}/evidence", headers=reviewer).status_code == 404
    assert setup.client.put(review_url, headers=reviewer, json=review).status_code == 403
    with pytest.raises(DBAPIError, match="Grow matching evidence is immutable"):
        with Session(pg_engine) as session, session.begin():
            session.execute(text("DELETE FROM uvse_finance_grow_matching_claim"))
    with pytest.raises(DBAPIError, match="Grow matching claim files are immutable"):
        with Session(pg_engine) as session, session.begin():
            session.execute(text("DELETE FROM uvse_finance_grow_matching_claim_file"))


@pytest.mark.postgres
def test_matching_claim_pages_are_private_to_owner_and_current_independent_cbo_reviewer(
    setup: Setup, pg_engine: Engine
) -> None:
    fixture = _matching_request(setup, pg_engine)
    submission_path = fixture.submission
    first = setup.client.post(submission_path, headers=_key(fixture.member), json=fixture.request)
    assert first.status_code == 201, first.text
    second_request = {
        **fixture.request,
        **_upload_claim_receipt(
            setup, fixture.member, submission_path.removesuffix("/claims"), color="orange"
        ),
    }
    second = setup.client.post(submission_path, headers=_key(fixture.member), json=second_request)
    assert second.status_code == 201, second.text

    client_path = f"/api/v1/client/grow/programs/{fixture.program_id}/matching-claims"
    first_page = setup.client.get(client_path, headers=fixture.member, params={"limit": 1})
    assert first_page.status_code == 200, first_page.text
    assert first_page.headers["cache-control"] == "no-store"
    assert len(first_page.json()["items"]) == 1
    assert first_page.json()["next_after"] == first_page.json()["items"][0]["claim_id"]
    second_page = setup.client.get(
        client_path,
        headers=fixture.member,
        params={"limit": 1, "after": first_page.json()["next_after"]},
    )
    assert second_page.status_code == 200, second_page.text
    assert second_page.json()["next_after"] is None
    assert len(second_page.json()["items"]) == 1
    assert {
        item["claim_id"] for item in first_page.json()["items"] + second_page.json()["items"]
    } == {first.json()["claim_id"], second.json()["claim_id"]}
    assert (
        setup.client.get(
            client_path, headers=fixture.member, params={"after": str(uuid4())}
        ).json()["error"]["code"]
        == "grow_matching_claim_cursor_invalid"
    )
    assert (
        setup.client.get(client_path, headers=fixture.member, params={"limit": 51}).status_code
        == 422
    )

    other_member, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="matching-private-list-other@example.test", group_id=setup.group_id
    )
    other_page = setup.client.get(client_path, headers=other_member)
    assert other_page.status_code == 200, other_page.text
    assert other_page.json() == {"items": [], "next_after": None}
    assert (
        setup.client.get(
            client_path,
            headers=other_member,
            params={"after": first.json()["claim_id"]},
        ).json()["error"]["code"]
        == "grow_matching_claim_cursor_invalid"
    )

    admin_path = f"/api/v1/admin/grow/programs/{fixture.program_id}/matching-claims"
    admin_page = setup.client.get(admin_path, headers=fixture.reviewer, params={"limit": 1})
    assert admin_page.status_code == 200, admin_page.text
    assert admin_page.headers["cache-control"] == "no-store"
    assert admin_page.json()["items"][0]["member_id"] == str(fixture.member_id)
    assert (
        admin_page.json()["items"][0]["claim"]["claim_id"]
        == first_page.json()["items"][0]["claim_id"]
    )
    assert admin_page.json()["next_after"] == admin_page.json()["items"][0]["claim"]["claim_id"]
    next_admin_page = setup.client.get(
        admin_path,
        headers=fixture.reviewer,
        params={"limit": 1, "after": admin_page.json()["next_after"]},
    )
    assert next_admin_page.status_code == 200, next_admin_page.text
    assert len(next_admin_page.json()["items"]) == 1

    branch, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    _add_recent_totp_proof(pg_engine, branch)
    assert setup.client.get(admin_path, headers=branch).status_code == 403

    with Session(pg_engine) as session, session.begin():
        branch_organization = session.get_one(Organization, setup.branch_id)
        unrelated_cbo = Organization(
            kind="cbo",
            name="Unrelated matching review scope",
            parent_id=branch_organization.id,
            parent_kind="branch",
        )
        session.add(unrelated_cbo)
        session.flush()
        unrelated_cbo_id = unrelated_cbo.id
    unrelated_reviewer, _ = kyc_reviewer(
        pg_engine, role="cbo_admin", organization_id=unrelated_cbo_id, kind="cbo"
    )
    _add_recent_totp_proof(pg_engine, unrelated_reviewer)
    assert (
        setup.client.get(
            f"{admin_path}/{first.json()['claim_id']}/evidence", headers=unrelated_reviewer
        ).status_code
        == 404
    )
    unrelated_page = setup.client.get(admin_path, headers=unrelated_reviewer)
    assert unrelated_page.status_code == 200, unrelated_page.text
    assert unrelated_page.json() == {"items": [], "next_after": None}
    assert (
        setup.client.get(
            admin_path,
            headers=unrelated_reviewer,
            params={"after": first.json()["claim_id"]},
        ).json()["error"]["code"]
        == "grow_matching_claim_cursor_invalid"
    )

    reviewer_digest = sha256(
        fixture.reviewer["Authorization"].removeprefix("Bearer ").encode()
    ).hexdigest()
    with Session(pg_engine) as session, session.begin():
        reviewer_id = session.scalar(
            select(IdentitySession.user_id).where(IdentitySession.token_digest == reviewer_digest)
        )
        assert reviewer_id is not None
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        session.add_all(
            [
                IdentityPersonBinding(identity_id=fixture.member_id, person_id=person.id),
                IdentityPersonBinding(identity_id=reviewer_id, person_id=person.id),
            ]
        )
    conflicted_page = setup.client.get(admin_path, headers=fixture.reviewer)
    assert conflicted_page.status_code == 200, conflicted_page.text
    assert conflicted_page.json() == {"items": [], "next_after": None}
    assert (
        setup.client.get(
            f"/api/v1/admin/grow/programs/{fixture.program_id}/matching-claims/{first.json()['claim_id']}",
            headers=fixture.reviewer,
        ).status_code
        == 403
    )


@pytest.mark.postgres
@pytest.mark.parametrize("wait_on", ["rate_budget", "verification_read"])
def test_private_claim_rejects_a_bearer_revoked_during_a_real_wait(
    setup: Setup, pg_engine: Engine, wait_on: str
) -> None:
    fixture = _matching_request(setup, pg_engine)
    submitted = setup.client.post(
        fixture.submission, headers=_key(fixture.member), json=fixture.request
    )
    assert submitted.status_code == 201, submitted.text
    path = f"{fixture.client_path}/matching-claims/{submitted.json()['claim_id']}"
    with ThreadPoolExecutor(max_workers=1) as thread, Session(pg_engine) as blocker:
        with blocker.begin():
            pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            if wait_on == "rate_budget":
                digest = setup.crypto.digest(
                    str(fixture.member_id), context="rate-limit:finance_grow_matching:subject"
                )
                blocker.execute(
                    text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                    {"key": f"uvse.rate:{digest}"},
                )
            else:
                blocker.execute(
                    text(
                        "LOCK TABLE uvse_finance_grow_matching_verification IN ACCESS EXCLUSIVE MODE"
                    )
                )
            pending = thread.submit(setup.client.get, path, headers=fixture.member)
            _wait_for_backend_lock(pg_engine, pid)
            session_row = blocker.scalars(
                select(IdentitySession).where(IdentitySession.user_id == fixture.member_id)
            ).one()
            session_row.revoked_at = blocker.execute(select(func.clock_timestamp())).scalar_one()
        response = pending.result(timeout=10)
    assert response.status_code == 401, response.text
    assert response.json()["error"]["code"] == "authentication_required"


@pytest.mark.postgres
@pytest.mark.parametrize("replay", [False, True])
def test_matching_claim_requires_current_enrollment_after_idempotency_wait(
    setup: Setup, pg_engine: Engine, replay: bool
) -> None:
    fixture = _matching_request(setup, pg_engine)
    headers = _key(fixture.member)
    if replay:
        stored = setup.client.post(fixture.submission, headers=headers, json=fixture.request)
        assert stored.status_code == 201, stored.text
    key_digest = sha256(headers["Idempotency-Key"].encode()).hexdigest()
    lock_hash = sha256(
        f"{fixture.member_id}:finance.grow.matching.claim:{fixture.milestone_id}:{key_digest}".encode()
    )
    lock_id = int.from_bytes(lock_hash.digest()[:8], signed=True)
    with Session(pg_engine) as session, session.begin():
        expires_at = session.execute(
            select(func.clock_timestamp() + text("interval '6 seconds'"))
        ).scalar_one()
        session.get_one(Membership, fixture.membership_id).expires_at = expires_at
    with ThreadPoolExecutor(max_workers=1) as thread, Session(pg_engine) as blocker:
        with blocker.begin():
            pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            blocker.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": lock_id})
            pending = thread.submit(
                setup.client.post, fixture.submission, headers=headers, json=fixture.request
            )
            _wait_for_backend_lock(pg_engine, pid)
            blocker.execute(
                text("""
                SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM (CAST(:expiry AS timestamptz) - clock_timestamp())) + 0.02))
            """),
                {"expiry": expires_at},
            )
        response = pending.result(timeout=10)
    assert response.status_code == 403, response.text
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(GrowMatchingClaim)) == int(replay)


@pytest.mark.postgres
def test_matching_program_first_routes_return_retryable_busy_without_waiting_for_matching_identities(
    setup: Setup, pg_engine: Engine
) -> None:
    fixture = _matching_request(setup, pg_engine)
    claim_response = setup.client.post(
        fixture.submission, headers=_key(fixture.member), json=fixture.request
    )
    assert claim_response.status_code == 201, claim_response.text
    claim = claim_response.json()
    admin_path = (
        f"/api/v1/admin/grow/programs/{fixture.program_id}/matching-claims/{claim['claim_id']}"
    )
    with ThreadPoolExecutor(max_workers=1) as thread, Session(pg_engine) as holder:
        with holder.begin():
            assert holder.get(Identity, fixture.member_id, with_for_update=True) is not None
            for method, path, headers, body in (
                (
                    "GET",
                    f"{fixture.client_path}/matching-milestones",
                    fixture.member,
                    None,
                ),
                ("POST", fixture.submission, _key(fixture.member), fixture.request),
                ("GET", admin_path, fixture.reviewer, None),
                (
                    "PUT",
                    f"{admin_path}/verification",
                    fixture.reviewer,
                    {
                        "claim_sha256": claim["claim_sha256"],
                        "decision": "verified",
                        "eligible_minor": 850,
                        "evidence_id": str(uuid4()),
                        "evidence_sha256": "f" * 64,
                    },
                ),
            ):
                response = thread.submit(
                    setup.client.request, method, path, headers=headers, json=body
                ).result(timeout=5)
                assert response.status_code == 409, response.text
                assert response.json()["error"]["code"] == "grow_matching_authority_busy"
                assert response.headers["Retry-After"] == "1"
            # A losing matching command releases its program lock before returning busy.
            holder.execute(
                text("SELECT id FROM uvse_finance_grow_program WHERE id = :id FOR UPDATE NOWAIT"),
                {"id": fixture.program_id},
            )
    assert setup.client.get(admin_path, headers=fixture.reviewer).json() == claim
    missing = setup.client.get(
        f"/api/v1/client/grow/programs/{uuid4()}/matching-milestones", headers=fixture.member
    )
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "grow_program_catalogue_not_found"
