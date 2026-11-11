"""An empty owned database reaches a real first-admin workspace through HTTP."""

import base64
import os
from uuid import uuid4

import pyotp
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine
from sqlalchemy.orm import Session
from test_signup_http import private_secret

from uvse_api.api.journeys import application, security, transport
from uvse_api.core.config import Settings
from uvse_api.domains.compliance.contracts import LegalDocumentType
from uvse_api.domains.compliance.service import publish_document
from uvse_api.domains.iam.grants.bootstrap import bootstrap_first_admin
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.main import create_app


def test_first_admin_operator_reservation_to_actual_workspace_and_hierarchy(
    pg_engine: Engine, monkeypatch
) -> None:
    key = base64.urlsafe_b64encode(os.urandom(32)).decode()
    settings = Settings(
        environment="test",
        proof_encryption_key=SecretStr(key),
        proof_integrity_key=SecretStr("i" * 64),
        wallet_pin_peppers={"v1": SecretStr("p" * 64)},
    )
    crypto = ProofProtector(key, "i" * 64)
    monkeypatch.setattr(transport, "get_engine", lambda: pg_engine)
    monkeypatch.setattr(application, "get_settings", lambda: settings)
    monkeypatch.setattr(security, "get_settings", lambda: settings)
    with Session(pg_engine) as session, session.begin():
        reserved = bootstrap_first_admin(
            session,
            email="first@example.com",
            password="first private password only 123",
            operator_id=uuid4(),
            reason_code="test_bootstrap",
            request_id=uuid4(),
        )
        identity_id, grant_id = reserved.identity_id, reserved.grant_id
        for kind in LegalDocumentType:
            publish_document(
                session,
                document_type=kind,
                version="test-1",
                title=f"TEST {kind}",
                content=f"TEST ONLY — {kind}",
                operator_id=uuid4(),
                reason_code="test_fixture",
                request_id=uuid4(),
            )
    with TestClient(create_app()) as client:
        resumed = client.post(
            "/api/v1/auth/onboarding/resume",
            json={
                "email": "first@example.com",
                "password": "first private password only 123",
                "audience": "admin",
            },
        )
        assert resumed.status_code == 200, resumed.text
        headers = {"Authorization": f"Bearer {resumed.json()['access_token']}"}
        base = "/api/v1/onboarding/admin"
        documents = client.get("/api/v1/legal/current").json()["documents"]
        acceptances = [
            {
                "document_id": doc["id"],
                "document_type": doc["document_type"],
                "version": doc["version"],
                "content_hash": doc["content_hash"],
                "accepted": True,
            }
            for doc in documents
        ]
        assert (
            client.post(
                base + "/consent", headers=headers, json={"legal_acceptances": acceptances}
            ).status_code
            == 200
        )
        issued = client.post(base + "/email-verification", headers=headers)
        assert issued.status_code == 200, issued.text
        challenge = issued.json()["challenge_id"]
        verified = client.post(
            base + "/email-verification/confirm",
            headers=headers,
            json={"challenge_id": challenge, "code": private_secret(pg_engine, crypto, challenge)},
        )
        assert verified.status_code == 200, verified.text
        assert (
            client.put(
                base + "/profile",
                headers=headers,
                json={
                    "first_name": "First",
                    "last_name": "Admin",
                    "phone": "+254700000001",
                    "expected_revision": 0,
                },
            ).status_code
            == 200
        )
        skipped = client.post(base + "/kyc/skip", headers=headers, json={"expected_revision": 0})
        assert skipped.status_code == 200, skipped.text
        enrollment = client.post(base + "/totp/enrollment", headers=headers)
        assert enrollment.status_code == 201, enrollment.text
        seed = enrollment.json()
        bundle = client.post(
            base + "/totp/confirm",
            headers=headers,
            json={"enrollment_id": seed["enrollment_id"], "code": pyotp.TOTP(seed["secret"]).now()},
        )
        assert bundle.status_code == 200, bundle.text
        assert (
            client.post(
                base + "/recovery/acknowledge",
                headers=headers,
                json={"bundle_id": bundle.json()["bundle_id"], "acknowledged": True},
            ).status_code
            == 200
        )
        assert (
            client.post(
                base + "/wallet-pin",
                headers=headers,
                json={"pin": "135790", "confirmation": "135790"},
            ).status_code
            == 200
        )
        summary = client.get(base + "/summary", headers=headers)
        assert summary.status_code == 200, summary.text
        account = summary.json()["account"]
        assert (
            account["source_type"] == "bootstrap"
            and account["scope_id"] is None
            and account["invitation_id"] is None
        )
        assert (
            account["platform_grant_id"] == str(grant_id)
            and account["assignment_id"] is None
            and account["membership_id"] is None
        )
        completed = client.post(
            base + "/confirm",
            headers={**headers, "Idempotency-Key": str(uuid4())},
            json={"state_version": summary.json()["state_version"], "confirmed": True},
        )
        assert completed.status_code == 200, completed.text
        business = completed.json()
        assert (
            business["user_id"] == str(identity_id)
            and business["role"] == "platform_admin"
            and business["organization_id"] is None
        )
        live = {"Authorization": f"Bearer {business['access_token']}"}
        workspace = client.get("/api/v1/admin/workspace", headers=live)
        assert workspace.status_code == 200, workspace.text
        assert (
            workspace.json()["organizations"] == []
            and workspace.json()["profile"]["first_name"] == "First"
        )
        parent_id = None
        for kind in ("foundation", "branch", "cbo", "group"):
            command_headers = {**live, "Idempotency-Key": str(uuid4())}
            body = {"kind": kind, "name": f"Test {kind}", "parent_id": parent_id}
            created = client.post("/api/v1/admin/organizations", headers=command_headers, json=body)
            assert created.status_code == 201, created.text
            replay = client.post("/api/v1/admin/organizations", headers=command_headers, json=body)
            assert replay.status_code == 201 and replay.json() == created.json()
            parent_id = created.json()["id"]
        workspace = client.get("/api/v1/admin/workspace", headers=live)
        assert workspace.status_code == 200 and len(workspace.json()["organizations"]) == 4
        assert (
            client.post("/api/v1/auth/logout", headers=live, json={"audience": "admin"}).status_code
            == 204
        )
        assert client.get("/api/v1/admin/workspace", headers=live).status_code == 401
