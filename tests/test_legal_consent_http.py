"""Exercise the current-document consent recovery path over real API HTTP."""

from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session
from test_signup_http import Setup

from uvse_api.domains.compliance.contracts import LegalDocumentType
from uvse_api.domains.compliance.models import ConsentEvidence
from uvse_api.domains.compliance.service import publish_document
from uvse_api.domains.iam.grants.bootstrap import bootstrap_first_admin

pytest_plugins = ("test_signup_http",)


def test_stale_onboarding_consent_is_denied_then_exact_current_evidence_is_recorded(
    setup: Setup, pg_engine
) -> None:
    password = "private synthetic admin password 123"
    with Session(pg_engine) as session, session.begin():
        boot = bootstrap_first_admin(
            session,
            email="legal-consent@example.com",
            password=password,
            operator_id=uuid4(),
            reason_code="test_fixture",
            request_id=uuid4(),
        )

    resumed = setup.client.post(
        "/api/v1/auth/onboarding/resume",
        json={"email": "legal-consent@example.com", "password": password, "audience": "admin"},
    )
    assert resumed.status_code == 200, resumed.text
    assert resumed.json()["next_action"] == "accept_legal"
    headers = {"Authorization": f"Bearer {resumed.json()['access_token']}"}

    stale_documents = setup.client.get("/api/v1/legal/current").json()["documents"]
    stale_body = {
        "legal_acceptances": [
            {
                "document_id": document["id"],
                "document_type": document["document_type"],
                "version": document["version"],
                "content_hash": document["content_hash"],
                "accepted": True,
            }
            for document in stale_documents
        ]
    }
    with Session(pg_engine) as session, session.begin():
        publish_document(
            session,
            document_type=LegalDocumentType.PRIVACY_POLICY,
            version="legal-consent-fresh-v2",
            title="Synthetic refreshed privacy policy",
            content="Synthetic test content only; no production policy.",
            operator_id=uuid4(),
            reason_code="test_fixture",
            request_id=uuid4(),
        )

    # Onboarding credentials and acceptance route are bound to the Admin audience.
    wrong_audience = setup.client.post(
        "/api/v1/onboarding/client/consent", headers=headers, json=stale_body
    )
    assert wrong_audience.status_code == 401, wrong_audience.text

    stale = setup.client.post("/api/v1/onboarding/admin/consent", headers=headers, json=stale_body)
    assert stale.status_code == 409, stale.text
    assert stale.json()["error"]["code"] == "legal_outdated"
    with Session(pg_engine) as session:
        assert (
            session.scalars(
                select(ConsentEvidence).where(ConsentEvidence.user_id == boot.identity_id)
            ).all()
            == []
        )

    fresh_documents = setup.client.get("/api/v1/legal/current").json()["documents"]
    fresh_body = {
        "legal_acceptances": [
            {
                "document_id": document["id"],
                "document_type": document["document_type"],
                "version": document["version"],
                "content_hash": document["content_hash"],
                "accepted": True,
            }
            for document in fresh_documents
        ]
    }
    accepted = setup.client.post(
        "/api/v1/onboarding/admin/consent", headers=headers, json=fresh_body
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["legal_current"] is True

    with Session(pg_engine) as session:
        evidence = session.scalars(
            select(ConsentEvidence)
            .where(ConsentEvidence.user_id == boot.identity_id)
            .order_by(ConsentEvidence.document_type)
        ).all()
        assert len(evidence) == 2
        assert {
            (str(row.document_id), row.document_type, row.version, row.content_hash)
            for row in evidence
        } == {
            (
                document["id"],
                document["document_type"],
                document["version"],
                document["content_hash"],
            )
            for document in fresh_documents
        }
        evidence_ids = [row.id for row in evidence]
        accepted_at = [row.accepted_at for row in evidence]

    # Replaying the exact current acceptance is safe and cannot append duplicate proof.
    replay = setup.client.post("/api/v1/onboarding/admin/consent", headers=headers, json=fresh_body)
    assert replay.status_code == 200, replay.text
    with Session(pg_engine) as session:
        replayed = session.scalars(
            select(ConsentEvidence)
            .where(ConsentEvidence.user_id == boot.identity_id)
            .order_by(ConsentEvidence.document_type)
        ).all()
        assert [row.id for row in replayed] == evidence_ids
        assert [row.accepted_at for row in replayed] == accepted_at
