"""Exercise real HTTP/UOW/persistence boundaries using only owned disposable schemas."""

import base64
import hashlib
import json
import os
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys import application, transport
from uvse_api.core.config import Settings
from uvse_api.domains.compliance.contracts import LegalDocumentType
from uvse_api.domains.compliance.service import publish_document
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.invitations.models import Invitation
from uvse_api.domains.iam.registration.models import RegistrationReceipt
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.verification.models import EmailVerificationChallenge
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.infrastructure.security.rate_limits import RateLimitBucket
from uvse_api.main import create_app


@dataclass
class Setup:
    client: TestClient
    crypto: ProofProtector
    admin_token: str
    cbo_id: UUID
    group_id: UUID
    foundation_id: UUID

    @property
    def admin_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.admin_token}", "Idempotency-Key": token_urlsafe(24)}


def private_secret(engine: Engine, crypto: ProofProtector, resource_id: str) -> str:
    with Session(engine) as session:
        row = session.scalars(
            select(EmailDelivery).where(
                EmailDelivery.resource_id == UUID(resource_id), EmailDelivery.state == "queued"
            )
        ).one()
        assert row.sealed_payload is not None
        return str(json.loads(crypto.open(row.sealed_payload, f"email:{row.id}"))["secret"])


@pytest.fixture
def setup(pg_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Iterator[Setup]:
    encryption = base64.urlsafe_b64encode(os.urandom(32)).decode()
    settings = Settings(
        environment="test",
        proof_encryption_key=SecretStr(encryption),
        proof_integrity_key=SecretStr("i" * 64),
    )
    monkeypatch.setattr(transport, "get_engine", lambda: pg_engine)
    monkeypatch.setattr(application, "get_settings", lambda: settings)
    crypto = ProofProtector(encryption, "i" * 64)
    token = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        ids: list[UUID] = []
        parent: Organization | None = None
        for kind in ("foundation", "branch", "cbo", "group"):
            row = Organization(
                kind=kind,
                name=kind.title(),
                parent_id=parent.id if parent else None,
                parent_kind=parent.kind if parent else None,
            )
            session.add(row)
            session.flush()
            ids.append(row.id)
            parent = row
        clock = datetime.now(UTC) - timedelta(seconds=1)
        identity = Identity(
            email="admin@example.com", status="active", security_version=1, activated_at=clock
        )
        session.add(identity)
        session.flush()
        grant = PlatformGrant(user_id=identity.id, status="active", starts_at=clock)
        session.add(grant)
        session.flush()
        session.add(
            IdentitySession(
                user_id=identity.id,
                token_digest=hashlib.sha256(token.encode()).hexdigest(),
                audience="admin",
                purpose="business",
                security_version=1,
                platform_grant_id=grant.id,
                created_at=clock,
                expires_at=clock + timedelta(hours=1),
            )
        )
        for kind in LegalDocumentType:
            publish_document(
                session,
                document_type=kind,
                version="test-1",
                title=f"TEST {kind}",
                content=f"TEST ONLY — {kind}. Not approved production content.",
                operator_id=uuid4(),
                reason_code="test_fixture",
                request_id=uuid4(),
            )
    with TestClient(create_app()) as client:
        yield Setup(client, crypto, token, ids[2], ids[3], ids[0])


def registration_body(setup: Setup, proof: str, audience: str) -> dict[str, object]:
    documents = setup.client.get("/api/v1/legal/current").json()["documents"]
    return {
        "invitation_proof": proof,
        "audience": audience,
        "password": "correct private password 123",
        "legal_acceptances": [
            {
                "document_id": doc["id"],
                "document_type": doc["document_type"],
                "version": doc["version"],
                "content_hash": doc["content_hash"],
                "accepted": True,
            }
            for doc in documents
        ],
    }


def invite(
    setup: Setup, pg_engine: Engine, *, role: str = "member", audience: str = "client"
) -> tuple[str, str]:
    created = setup.client.post(
        "/api/v1/admin/invitations",
        headers=setup.admin_headers,
        json={
            "recipient_email": "new@example.com",
            "target_role": role,
            "organization_id": str(setup.cbo_id if role == "member" else setup.foundation_id),
        },
    )
    assert created.status_code == 201, created.text
    invitation_id = created.json()["id"]
    proof = private_secret(pg_engine, setup.crypto, invitation_id)
    resolved = setup.client.post(
        "/api/v1/invitations/resolve", json={"proof": proof, "audience": audience}
    )
    assert resolved.status_code == 200, resolved.text
    assert "new@example.com" not in resolved.text and proof not in created.text
    return invitation_id, proof


@pytest.mark.parametrize(
    ("role", "audience"), [("member", "client"), ("foundation_admin", "admin")]
)
def test_registration_retry_resume_verification_and_logout_remain_restricted(
    setup: Setup, pg_engine: Engine, role: str, audience: str
) -> None:
    invitation_id, proof = invite(setup, pg_engine, role=role, audience=audience)
    body = registration_body(setup, proof, audience)
    key = token_urlsafe(24)
    response = setup.client.post(
        "/api/v1/auth/register", json=body, headers={"Idempotency-Key": key}
    )
    assert response.status_code == 201, response.text
    first = response.json()
    assert first["purpose"] == "onboarding" and first["next_action"] == "verify_email"
    replay = setup.client.post("/api/v1/auth/register", json=body, headers={"Idempotency-Key": key})
    assert replay.status_code == 201, replay.text
    assert replay.json()["access_token"] != first["access_token"]
    denied = setup.client.post(
        "/api/v1/auth/register", json=body, headers={"Idempotency-Key": token_urlsafe(24)}
    )
    assert denied.status_code == 409
    headers = {"Authorization": f"Bearer {first['access_token']}"}
    state = setup.client.get(f"/api/v1/onboarding/{audience}/state", headers=headers)
    assert state.status_code == 200, state.text
    assert state.json()["capabilities"]["profile"]
    assert not state.json()["capabilities"]["complete"]
    challenge = state.json()["verification"]
    code = private_secret(pg_engine, setup.crypto, challenge["challenge_id"])
    wrong = "000000" if code != "000000" else "999999"
    invalid = setup.client.post(
        f"/api/v1/onboarding/{audience}/email-verification/confirm",
        headers=headers,
        json={"challenge_id": challenge["challenge_id"], "code": wrong},
    )
    assert invalid.status_code == 400, invalid.text
    with Session(pg_engine) as session:
        persisted_challenge = session.get(
            EmailVerificationChallenge, UUID(challenge["challenge_id"])
        )
        assert persisted_challenge is not None and persisted_challenge.attempts == 1
    confirmed = setup.client.post(
        f"/api/v1/onboarding/{audience}/email-verification/confirm",
        headers=headers,
        json={"challenge_id": challenge["challenge_id"], "code": code},
    )
    assert confirmed.status_code == 200, confirmed.text
    assert (
        confirmed.json()["email_verified"] and confirmed.json()["next_action"] == "complete_profile"
    )
    assert confirmed.json()["capabilities"]["profile"]
    assert not confirmed.json()["capabilities"]["complete"]
    other = "admin" if audience == "client" else "client"
    assert setup.client.get(f"/api/v1/onboarding/{other}/state", headers=headers).status_code == 401
    assert setup.client.get(
        f"/api/v1/admin/invitations?organization_id={setup.cbo_id}", headers=headers
    ).status_code in {401, 403}
    resumed = setup.client.post(
        "/api/v1/auth/onboarding/resume",
        json={"email": "NEW@example.com", "password": body["password"], "audience": audience},
    )
    assert resumed.status_code == 200, resumed.text
    assert (
        setup.client.post(
            "/api/v1/auth/logout", headers=headers, json={"audience": audience}
        ).status_code
        == 204
    )
    assert (
        setup.client.get(f"/api/v1/onboarding/{audience}/state", headers=headers).status_code == 401
    )
    with Session(pg_engine) as session:
        identity = session.get(Identity, UUID(first["user_id"]))
        assert identity is not None
        assert identity.status == "pending" and identity.activated_at is None
        placement = session.scalar(
            select(Membership if role == "member" else AdminAssignment).where(
                (Membership if role == "member" else AdminAssignment).user_id == identity.id
            )
        )
        assert placement is not None and placement.state == "pending"
        receipt = session.get(RegistrationReceipt, UUID(invitation_id))
        assert receipt is not None
        assert session.scalar(select(func.count()).select_from(RegistrationReceipt)) == 1
        assert (
            first["access_token"] not in receipt.request_fingerprint
            and str(body["password"]) not in receipt.request_fingerprint
        )


def test_stale_legal_failure_rolls_back_signup_but_keeps_budget(
    setup: Setup, pg_engine: Engine
) -> None:
    invitation_id, proof = invite(setup, pg_engine)
    body = registration_body(setup, proof, "client")
    acceptances = body["legal_acceptances"]
    assert isinstance(acceptances, list)
    acceptances[0]["content_hash"] = "0" * 64
    response = setup.client.post(
        "/api/v1/auth/register", json=body, headers={"Idempotency-Key": token_urlsafe(24)}
    )
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "legal_outdated"
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(Identity.id).where(Identity.email == "new@example.com")) is None
        )
        persisted_invitation = session.get(Invitation, UUID(invitation_id))
        assert persisted_invitation is not None and persisted_invitation.state == "pending"
        assert session.execute(select(func.count()).select_from(RateLimitBucket)).scalar_one() > 0


def test_failed_resume_budgets_survive_each_request_and_process_session(
    setup: Setup, pg_engine: Engine
) -> None:
    body = {
        "email": "unknown@example.com",
        "password": "private invalid password",
        "audience": "client",
    }
    for _ in range(5):
        response = setup.client.post("/api/v1/auth/onboarding/resume", json=body)
        assert response.status_code == 401, response.text
    response = setup.client.post("/api/v1/auth/onboarding/resume", json=body)
    assert response.status_code == 429 and int(response.headers["retry-after"]) > 0
    with Session(pg_engine) as session:
        assert sorted(session.scalars(select(RateLimitBucket.attempts)).all()) == [5, 6]


def test_resume_rate_budget_uses_same_canonical_email_as_credentials(
    setup: Setup, pg_engine: Engine
) -> None:
    for _ in range(5):
        response = setup.client.post(
            "/api/v1/auth/onboarding/resume",
            json={
                "email": "victim@example.com",
                "password": "wrong private password",
                "audience": "client",
            },
        )
        assert response.status_code == 401
    response = setup.client.post(
        "/api/v1/auth/onboarding/resume",
        json={
            "email": "victim@ｅｘａｍｐｌｅ.com",
            "password": "wrong private password",
            "audience": "client",
        },
    )
    assert response.status_code == 429
    with Session(pg_engine) as session:
        assert session.execute(select(func.count()).select_from(RateLimitBucket)).scalar_one() == 2


def test_peer_denial_does_not_create_new_arbitrary_subject_buckets(
    setup: Setup, pg_engine: Engine
) -> None:
    setup.client.post(
        "/api/v1/invitations/resolve", json={"proof": token_urlsafe(32), "audience": "client"}
    )
    peer_digest = setup.crypto.digest("testclient", context="rate-limit:resolve:peer")
    with Session(pg_engine) as session, session.begin():
        row = session.get(RateLimitBucket, peer_digest)
        assert row is not None
        row.attempts = 100
        before = session.execute(select(func.count()).select_from(RateLimitBucket)).scalar_one()
    for _ in range(3):
        denied = setup.client.post(
            "/api/v1/invitations/resolve", json={"proof": token_urlsafe(32), "audience": "client"}
        )
        assert denied.status_code == 429
    with Session(pg_engine) as session:
        assert (
            session.execute(select(func.count()).select_from(RateLimitBucket)).scalar_one()
            == before
        )


def test_invitation_delivery_and_history_are_authorized_and_resend_rotates_proof(
    setup: Setup, pg_engine: Engine
) -> None:
    invitation_id, proof = invite(setup, pg_engine)
    response = setup.client.get(
        f"/api/v1/admin/invitations/{invitation_id}", headers=setup.admin_headers
    )
    assert response.status_code == 200
    assert response.json()["delivery"]["state"] == "queued"
    replay_key = token_urlsafe(24)
    headers = {**setup.admin_headers, "Idempotency-Key": replay_key}
    resent = setup.client.post(f"/api/v1/admin/invitations/{invitation_id}/resend", headers=headers)
    assert resent.status_code == 200, resent.text
    assert resent.json()["revision"] == 2
    retry = setup.client.post(f"/api/v1/admin/invitations/{invitation_id}/resend", headers=headers)
    assert retry.status_code == 200 and retry.json()["revision"] == 2
    assert (
        setup.client.post(
            "/api/v1/invitations/resolve", json={"proof": proof, "audience": "client"}
        ).status_code
        == 404
    )
    fresh = private_secret(pg_engine, setup.crypto, invitation_id)
    assert fresh != proof
    history = setup.client.get(
        f"/api/v1/admin/invitations/{invitation_id}/history", headers=setup.admin_headers
    )
    assert history.status_code == 200, history.text
    assert {item["action"] for item in history.json()["events"]} == {
        "invitation.created",
        "invitation.reissued",
    }
    assert proof not in history.text and fresh not in history.text
    assert setup.client.get(f"/api/v1/admin/invitations/{invitation_id}/history").status_code == 401


def test_bootstrap_resume_is_admin_only_and_requires_real_consent(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.iam.grants.bootstrap import bootstrap_first_admin

    password = "private first admin password 123"
    with Session(pg_engine) as session, session.begin():
        boot = bootstrap_first_admin(
            session,
            email="first@example.com",
            password=password,
            operator_id=uuid4(),
            reason_code="test_fixture",
            request_id=uuid4(),
        )
    body = {"email": "first@example.com", "password": password, "audience": "client"}
    assert setup.client.post("/api/v1/auth/onboarding/resume", json=body).status_code == 401
    body["audience"] = "admin"
    response = setup.client.post("/api/v1/auth/onboarding/resume", json=body)
    assert response.status_code == 200, response.text
    assert response.json()["next_action"] == "accept_legal"
    headers = {"Authorization": f"Bearer {response.json()['access_token']}"}
    documents = registration_body(setup, token_urlsafe(32), "admin")["legal_acceptances"]
    consent = setup.client.post(
        "/api/v1/onboarding/admin/consent", headers=headers, json={"legal_acceptances": documents}
    )
    assert consent.status_code == 200 and consent.json()["legal_current"]
    verification = setup.client.post("/api/v1/onboarding/admin/email-verification", headers=headers)
    assert verification.status_code == 200, verification.text
    assert (
        setup.client.post(
            "/api/v1/admin/invitations",
            headers={**headers, "Idempotency-Key": token_urlsafe(24)},
            json={
                "recipient_email": "other@example.com",
                "organization_id": str(setup.cbo_id),
                "target_role": "member",
            },
        ).status_code
        == 403
    )
    with Session(pg_engine) as session:
        grant = session.get(PlatformGrant, boot.grant_id)
        assert grant is not None and grant.status == "pending"


@pytest.mark.parametrize("changed", ["password", "consent"])
def test_same_key_changed_sensitive_registration_request_is_denied(
    setup: Setup, pg_engine: Engine, changed: str
) -> None:
    _, proof = invite(setup, pg_engine)
    body = registration_body(setup, proof, "client")
    key = token_urlsafe(24)
    assert (
        setup.client.post(
            "/api/v1/auth/register", json=body, headers={"Idempotency-Key": key}
        ).status_code
        == 201
    )
    altered = json.loads(json.dumps(body))
    if changed == "password":
        altered["password"] = "another private password 123"
    else:
        altered["legal_acceptances"][0]["accepted"] = False
    denied = setup.client.post(
        "/api/v1/auth/register", json=altered, headers={"Idempotency-Key": key}
    )
    assert (
        denied.status_code == 409 and denied.json()["error"]["code"] == "registration_replay_denied"
    )
    with Session(pg_engine) as session:
        assert (
            session.execute(select(func.count()).select_from(RegistrationReceipt)).scalar_one() == 1
        )
        assert session.execute(select(func.count()).select_from(Membership)).scalar_one() == 1


@pytest.mark.parametrize("same_key", [True, False])
def test_concurrent_registration_has_one_identity_receipt_and_placement(
    setup: Setup, pg_engine: Engine, same_key: bool
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    _, proof = invite(setup, pg_engine)
    body = registration_body(setup, proof, "client")
    key = token_urlsafe(24)
    barrier = Barrier(2)

    # Construct ASGI apps serially: FastAPI schema construction uses process-global
    # warning contexts on Python 3.13. Only command execution is concurrent here.
    apps = [create_app(), create_app()]
    for app in apps:
        app.openapi()

    def register(index: int) -> tuple[int, str | None]:
        with TestClient(apps[index]) as client:
            barrier.wait(timeout=10)
            response = client.post(
                "/api/v1/auth/register",
                json=body,
                headers={"Idempotency-Key": key if same_key or index == 0 else token_urlsafe(24)},
            )
            return response.status_code, response.json().get("access_token")

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(register, index) for index in range(2)]
        results = [future.result(timeout=30) for future in futures]
    assert sorted(item[0] for item in results) == ([201, 201] if same_key else [201, 409])
    if same_key:
        assert results[0][1] != results[1][1]
    with Session(pg_engine) as session:
        assert (
            session.execute(select(func.count()).select_from(RegistrationReceipt)).scalar_one() == 1
        )
        assert session.execute(select(func.count()).select_from(Membership)).scalar_one() == 1
        assert (
            session.execute(
                select(func.count())
                .select_from(Identity)
                .where(Identity.email == "new@example.com")
            ).scalar_one()
            == 1
        )


def test_late_registration_failure_rolls_back_all_effects_but_retains_budgets(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from uvse_api.infrastructure.database.base import Base

    _, proof = invite(setup, pg_engine)

    def counts() -> dict[str, int]:
        with pg_engine.connect() as connection:
            return {
                table.name: connection.execute(select(func.count()).select_from(table)).scalar_one()
                for table in Base.metadata.sorted_tables
                if table.name != "uvse_rate_limit_bucket"
            }

    before = counts()

    def fail_late(*args: object, **kwargs: object) -> None:
        raise transport.JourneyError("test_late_failure", 503)

    monkeypatch.setattr(application, "issue_onboarding_session", fail_late)
    response = setup.client.post(
        "/api/v1/auth/register",
        json=registration_body(setup, proof, "client"),
        headers={"Idempotency-Key": token_urlsafe(24)},
    )
    assert response.status_code == 503, response.text
    assert counts() == before
    with Session(pg_engine) as session:
        assert session.execute(select(func.count()).select_from(RateLimitBucket)).scalar_one() >= 4


def test_new_evidence_tables_reject_update_delete_and_truncate(
    setup: Setup, pg_engine: Engine
) -> None:
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    _, proof = invite(setup, pg_engine)
    response = setup.client.post(
        "/api/v1/auth/register",
        json=registration_body(setup, proof, "client"),
        headers={"Idempotency-Key": token_urlsafe(24)},
    )
    assert response.status_code == 201, response.text
    for table, column in (
        ("uvse_legal_document", "version"),
        ("uvse_consent_evidence", "version"),
        ("uvse_registration_receipt", "key_digest"),
    ):
        for statement in (
            f"UPDATE {table} SET {column}={column}",
            f"DELETE FROM {table}",
            f"TRUNCATE {table} CASCADE",
        ):
            with pytest.raises(DBAPIError, match="append-only"):
                with pg_engine.begin() as connection:
                    connection.execute(text(statement))


def test_profile_http_uses_own_subject_and_monotonic_evidence_version(
    setup: Setup, pg_engine: Engine
) -> None:
    _, proof = invite(setup, pg_engine)
    created = setup.client.post(
        "/api/v1/auth/register",
        json=registration_body(setup, proof, "client"),
        headers={"Idempotency-Key": token_urlsafe(24)},
    )
    assert created.status_code == 201
    headers = {"Authorization": f"Bearer {created.json()['access_token']}"}
    state = setup.client.get("/api/v1/onboarding/client/state", headers=headers).json()
    first_version = state["state_version"]
    values = {
        "first_name": "Amina",
        "middle_name": None,
        "last_name": "Member",
        "phone": "+254712345678",
        "expected_revision": 0,
    }
    assert (
        setup.client.put(
            "/api/v1/onboarding/client/profile", headers=headers, json=values
        ).status_code
        == 403
    )
    challenge = state["verification"]
    code = private_secret(pg_engine, setup.crypto, challenge["challenge_id"])
    assert (
        setup.client.post(
            "/api/v1/onboarding/client/email-verification/confirm",
            headers=headers,
            json={"challenge_id": challenge["challenge_id"], "code": code},
        ).status_code
        == 200
    )
    assert (
        setup.client.put(
            "/api/v1/onboarding/client/profile",
            headers=headers,
            json={**values, "email": "forged@example.com"},
        ).status_code
        == 422
    )
    assert (
        setup.client.put(
            "/api/v1/onboarding/admin/profile", headers=headers, json=values
        ).status_code
        == 401
    )
    saved = setup.client.put("/api/v1/onboarding/client/profile", headers=headers, json=values)
    assert saved.status_code == 200, saved.text
    assert saved.json()["revision"] == 1 and saved.json()["email"] == "new@example.com"
    resumed = setup.client.get("/api/v1/onboarding/client/profile", headers=headers)
    assert resumed.status_code == 200 and resumed.json() == saved.json()
    current = setup.client.get("/api/v1/onboarding/client/state", headers=headers).json()
    assert current["state_version"] > first_version and current["gates"]["profile_complete"]
    assert current["next_action"] == "verify_totp" and not current["capabilities"]["totp"]
    assert current["capabilities"]["profile"] and "edit_profile" in current["allowed_actions"]
    assert (
        setup.client.get("/api/v1/onboarding/client/state", headers=headers).json()["state_version"]
        == current["state_version"]
    )
    assert (
        setup.client.put(
            "/api/v1/onboarding/client/profile",
            headers=headers,
            json={**values, "last_name": "Different", "expected_revision": 0},
        ).status_code
        == 409
    )
    with Session(pg_engine) as session:
        identity = session.get(Identity, UUID(created.json()["user_id"]))
        assert (
            identity is not None and identity.status == "pending" and identity.activated_at is None
        )
