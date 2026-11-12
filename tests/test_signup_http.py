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

from uvse_api.api.journeys import application, security, transport
from uvse_api.core.config import Settings
from uvse_api.domains.compliance.contracts import LegalDocumentType
from uvse_api.domains.compliance.service import publish_document
from uvse_api.domains.finance.holds.models import FinanceHold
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
        wallet_pin_peppers={"v1": SecretStr("p" * 64)},
        private_asset_encryption_key=SecretStr(base64.urlsafe_b64encode(os.urandom(32)).decode()),
    )
    monkeypatch.setattr(transport, "get_engine", lambda: pg_engine)
    monkeypatch.setattr(application, "get_settings", lambda: settings)
    monkeypatch.setattr(security, "get_settings", lambda: settings)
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
        # Seed actual current consent for the fixture's existing business administrator.
        from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy

        legal = get_legal_policy(session)
        legal.record_consents(
            identity.id,
            tuple(
                AcceptedLegalReference(
                    doc.id, doc.document_type, doc.version, doc.content_hash, True
                )
                for doc in legal.current_documents()
            ),
            uuid4(),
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
    assert state.json()["capabilities"]["complete"]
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
    assert confirmed.json()["capabilities"]["complete"]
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
    assert current["next_action"] == "verify_totp" and current["capabilities"]["totp"]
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


def test_real_totp_recovery_pin_http_gate_and_persistent_denials(
    setup: Setup, pg_engine: Engine
) -> None:
    import pyotp

    from uvse_api.domains.iam.mfa.models import MfaFactor

    _, proof = invite(setup, pg_engine)
    registered = setup.client.post(
        "/api/v1/auth/register",
        json=registration_body(setup, proof, "client"),
        headers={"Idempotency-Key": token_urlsafe(24)},
    )
    assert registered.status_code == 201, registered.text
    data = registered.json()
    headers = {"Authorization": f"Bearer {data['access_token']}"}
    base = "/api/v1/onboarding/client"
    state = setup.client.get(base + "/state", headers=headers).json()
    challenge = state["verification"]["challenge_id"]
    code = private_secret(pg_engine, setup.crypto, challenge)
    assert (
        setup.client.post(
            base + "/email-verification/confirm",
            headers=headers,
            json={"challenge_id": challenge, "code": code},
        ).status_code
        == 200
    )
    assert (
        setup.client.put(
            base + "/profile",
            headers=headers,
            json={
                "first_name": "Ada",
                "last_name": "Member",
                "phone": "+254712345678",
                "middle_name": None,
                "expected_revision": 0,
            },
        ).status_code
        == 200
    )
    enrollment = setup.client.post(base + "/totp/enrollment", headers=headers)
    assert enrollment.status_code == 201, enrollment.text
    issued = enrollment.json()
    assert issued["secret"] in issued["otpauth_uri"]
    assert enrollment.headers["cache-control"] == "no-store"
    for _ in range(2):
        denied = setup.client.post(
            base + "/totp/confirm",
            headers=headers,
            json={"enrollment_id": issued["enrollment_id"], "code": "wrong!"},
        )
        assert denied.status_code == 422
    # Valid syntax but wrong proof must persist attempts across HTTP transactions.
    otp = pyotp.TOTP(issued["secret"])
    correct = otp.now()
    wrong = next(f"{n:06d}" for n in range(10) if f"{n:06d}" != correct)
    denied = setup.client.post(
        base + "/totp/confirm",
        headers=headers,
        json={"enrollment_id": issued["enrollment_id"], "code": wrong},
    )
    assert denied.status_code == 422, denied.text
    with Session(pg_engine) as session:
        factor = session.scalar(select(MfaFactor).where(MfaFactor.user_id == UUID(data["user_id"])))
        assert factor and factor.attempts == 1
    confirmed = setup.client.post(
        base + "/totp/confirm",
        headers=headers,
        json={"enrollment_id": issued["enrollment_id"], "code": correct},
    )
    assert confirmed.status_code == 200, confirmed.text
    bundle = confirmed.json()
    assert len(bundle["codes"]) == 10
    state = setup.client.get(base + "/state", headers=headers).json()
    assert state["gates"]["totp_verified"] and not state["gates"]["recovery_codes_acknowledged"]
    assert issued["secret"] not in json.dumps(state) and bundle["codes"][0] not in json.dumps(state)
    blocked = setup.client.post(
        base + "/wallet-pin", headers=headers, json={"pin": "123456", "confirmation": "123456"}
    )
    assert blocked.status_code in {403, 409}
    rejected = setup.client.post(
        base + "/recovery/acknowledge",
        headers=headers,
        json={"bundle_id": bundle["bundle_id"], "acknowledged": False},
    )
    assert rejected.status_code == 422
    acknowledged = setup.client.post(
        base + "/recovery/acknowledge",
        headers=headers,
        json={"bundle_id": bundle["bundle_id"], "acknowledged": True},
    )
    assert acknowledged.status_code == 200, acknowledged.text
    assert acknowledged.json()["state_version"] > state["state_version"]
    configured = setup.client.post(
        base + "/wallet-pin", headers=headers, json={"pin": "123456", "confirmation": "123456"}
    )
    assert configured.status_code == 200, configured.text
    state = setup.client.get(base + "/state", headers=headers).json()
    assert state["gates"]["wallet_pin_configured"] and state["gates"]["recovery_codes_acknowledged"]
    assert state["capabilities"]["complete"]
    # Restricted credentials cannot reach the active-business reset endpoint.
    assert (
        setup.client.post(
            "/api/v1/security/client/wallet-pin/reset",
            headers=headers,
            json={
                "password": "correct private password 123",
                "new_pin": "654321",
                "confirmation": "654321",
            },
        ).status_code
        == 403
    )
    with Session(pg_engine) as session:
        identity = session.get(Identity, UUID(data["user_id"]))
        assert identity and identity.status == "pending"
        notices = list(
            session.scalars(
                select(EmailDelivery).where(EmailDelivery.template == "security_notice")
            )
        )
        assert len(notices) == 2


def test_sensitive_request_body_is_bounded_before_validation(setup: Setup) -> None:
    response = setup.client.post(
        "/api/v1/auth/onboarding/resume",
        content=b"x" * 65537,
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "request_too_large"


def test_original_issuer_revocation_blocks_continuation_state(
    setup: Setup, pg_engine: Engine
) -> None:
    _, proof = invite(setup, pg_engine)
    registered = setup.client.post(
        "/api/v1/auth/register",
        json=registration_body(setup, proof, "client"),
        headers={"Idempotency-Key": token_urlsafe(24)},
    )
    assert registered.status_code == 201, registered.text
    with Session(pg_engine) as session, session.begin():
        grant = session.scalars(select(PlatformGrant)).one()
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        grant.status = "revoked"
        grant.revoked_at = clock
    response = setup.client.get(
        "/api/v1/onboarding/client/state",
        headers={"Authorization": f"Bearer {registered.json()['access_token']}"},
    )
    assert response.status_code == 403, response.text


def test_optional_private_kyc_http_owner_review_and_revision(
    setup: Setup, pg_engine: Engine
) -> None:
    from io import BytesIO

    from PIL import Image

    _, proof = invite(setup, pg_engine)
    registered = setup.client.post(
        "/api/v1/auth/register",
        json=registration_body(setup, proof, "client"),
        headers={"Idempotency-Key": token_urlsafe(24)},
    )
    assert registered.status_code == 201, registered.text
    registered = registered.json()
    headers = {"Authorization": f"Bearer {registered['access_token']}"}
    base = "/api/v1/onboarding/client"
    state = setup.client.get(base + "/state", headers=headers).json()
    challenge = state["verification"]["challenge_id"]
    verified = setup.client.post(
        base + "/email-verification/confirm",
        headers=headers,
        json={
            "challenge_id": challenge,
            "code": private_secret(pg_engine, setup.crypto, challenge),
        },
    )
    assert verified.status_code == 200, verified.text
    skipped = setup.client.post(base + "/kyc/skip", headers=headers, json={"expected_revision": 0})
    assert skipped.status_code == 200, skipped.text
    assert skipped.json()["status"] == "skipped"
    image = BytesIO()
    Image.new("RGB", (10, 10), "red").save(image, format="PNG")
    uploaded = setup.client.put(
        base + "/kyc/documents/passport?expected_revision=1",
        headers={**headers, "Content-Type": "image/png"},
        content=image.getvalue(),
    )
    assert uploaded.status_code == 200, uploaded.text
    result = uploaded.json()
    asset_id = result["documents"][0]["id"]
    assert result["status"] == "pending_verification" and result["revision"] == 2
    assert "ciphertext" not in uploaded.text and "url" not in uploaded.text
    queue = setup.client.get(
        "/api/v1/admin/kyc/pending",
        params={"organization_id": str(setup.cbo_id), "limit": 20},
        headers=setup.admin_headers,
    )
    assert queue.status_code == 200, queue.text
    cases = queue.json()["cases"]
    assert len(cases) == 1
    assert cases[0]["subject_id"] == registered["user_id"]
    assert cases[0]["organization_id"] == str(setup.cbo_id)
    assert cases[0]["status"] == "pending_verification"
    assert cases[0]["revision"] == 2 and cases[0]["document_count"] == 1
    assert datetime.fromisoformat(cases[0]["updated_at"]).tzinfo is not None
    assert set(cases[0]) == {
        "subject_id",
        "organization_id",
        "status",
        "revision",
        "document_count",
        "updated_at",
    }
    assert asset_id not in queue.text and "ciphertext" not in queue.text
    downloaded = setup.client.get("/api/v1/kyc/client/documents/" + asset_id, headers=headers)
    assert downloaded.status_code == 200, downloaded.text
    assert downloaded.headers["x-content-type-options"] == "nosniff"
    assert downloaded.headers["cache-control"] == "no-store"
    assert Image.open(BytesIO(downloaded.content)).size == (10, 10)
    assert (
        setup.client.get("/api/v1/kyc/admin/documents/" + asset_id, headers=headers).status_code
        == 401
    )
    reviewed = setup.client.post(
        "/api/v1/admin/kyc/" + registered["user_id"] + "/review",
        headers=setup.admin_headers,
        json={"decision": "verified", "expected_revision": 2, "reason_code": "documents_match"},
    )
    assert reviewed.status_code == 200, reviewed.text
    emptied_queue = setup.client.get(
        "/api/v1/admin/kyc/pending",
        params={"organization_id": str(setup.cbo_id)},
        headers=setup.admin_headers,
    )
    assert emptied_queue.status_code == 200, emptied_queue.text
    assert emptied_queue.json()["cases"] == []
    updated = setup.client.get(base + "/state", headers=headers).json()
    assert updated["kyc_status"] == "verified" and updated["state_version"] > state["state_version"]
    assert not updated["gates"]["wallet_pin_configured"]
    with Session(pg_engine) as session:
        identity = session.get(Identity, UUID(registered["user_id"]))
        assert identity and identity.status == "pending"


def ready_for_completion(
    setup: Setup, pg_engine: Engine, *, audience: str = "client", role: str = "member"
) -> tuple[dict[str, str], str, str]:
    import pyotp

    _, proof = invite(setup, pg_engine, role=role, audience=audience)
    registered = setup.client.post(
        "/api/v1/auth/register",
        json=registration_body(setup, proof, audience),
        headers={"Idempotency-Key": token_urlsafe(24)},
    )
    assert registered.status_code == 201, registered.text
    data = registered.json()
    headers = {"Authorization": f"Bearer {data['access_token']}"}
    base = f"/api/v1/onboarding/{audience}"
    state = setup.client.get(base + "/state", headers=headers).json()
    challenge = state["verification"]["challenge_id"]
    assert (
        setup.client.post(
            base + "/email-verification/confirm",
            headers=headers,
            json={
                "challenge_id": challenge,
                "code": private_secret(pg_engine, setup.crypto, challenge),
            },
        ).status_code
        == 200
    )
    assert (
        setup.client.put(
            base + "/profile",
            headers=headers,
            json={
                "first_name": "Amina",
                "last_name": "User",
                "middle_name": None,
                "phone": "+254712345678",
                "expected_revision": 0,
            },
        ).status_code
        == 200
    )
    enrollment = setup.client.post(base + "/totp/enrollment", headers=headers)
    assert enrollment.status_code == 201, enrollment.text
    issued = enrollment.json()
    secret = issued["secret"]
    confirmed = setup.client.post(
        base + "/totp/confirm",
        headers=headers,
        json={"enrollment_id": issued["enrollment_id"], "code": pyotp.TOTP(secret).now()},
    )
    assert confirmed.status_code == 200, confirmed.text
    assert (
        setup.client.post(
            base + "/recovery/acknowledge",
            headers=headers,
            json={"bundle_id": confirmed.json()["bundle_id"], "acknowledged": True},
        ).status_code
        == 200
    )
    assert (
        setup.client.post(
            base + "/wallet-pin", headers=headers, json={"pin": "123456", "confirmation": "123456"}
        ).status_code
        == 200
    )
    return headers, data["user_id"], secret


@pytest.mark.parametrize(
    ("audience", "role"), [("client", "member"), ("admin", "foundation_admin")]
)
def test_exact_summary_activation_issues_actual_scoped_session(
    setup: Setup, pg_engine: Engine, audience: str, role: str
) -> None:
    from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
    from uvse_api.domains.iam.onboarding.completion_recovery_models import CompletionSessionIssuance

    headers, user_id, secret = ready_for_completion(setup, pg_engine, audience=audience, role=role)
    base = f"/api/v1/onboarding/{audience}"
    summary = setup.client.get(base + "/summary", headers=headers)
    assert summary.status_code == 200, summary.text
    assert (
        secret not in summary.text
        and "password" not in summary.text
        and '"123456"' not in summary.text
    )
    data = summary.json()
    key = token_urlsafe(24)
    stale = setup.client.post(
        base + "/confirm",
        headers={**headers, "Idempotency-Key": key},
        json={"state_version": data["state_version"] + 1, "confirmed": True},
    )
    assert stale.status_code == 409
    response = setup.client.post(
        base + "/confirm",
        headers={**headers, "Idempotency-Key": key},
        json={"state_version": data["state_version"], "confirmed": True},
    )
    assert response.status_code == 200, response.text
    business = response.json()
    assert (
        business["purpose"] == "business"
        and business["audience"] == audience
        and business["user_id"] == user_id
    )
    assert business["role"] == role and business["organization_id"] == str(
        setup.cbo_id if audience == "client" else setup.foundation_id
    )
    assert setup.client.get(base + "/state", headers=headers).status_code == 401
    current = setup.client.get(
        "/api/v1/auth/session",
        headers={"Authorization": f"Bearer {business['access_token']}"},
        params={"audience": audience},
    )
    assert current.status_code == 200, current.text
    assert current.json()["role"] == role and "access_token" not in current.json()
    with Session(pg_engine) as session:
        identity = session.get(Identity, UUID(user_id))
        assert identity and identity.status == "active"
        receipt = session.scalars(
            select(OnboardingCompletion).where(OnboardingCompletion.user_id == UUID(user_id))
        ).one()
        issued = session.scalars(
            select(CompletionSessionIssuance).where(
                CompletionSessionIssuance.completion_id == receipt.id
            )
        ).one()
        assert str(issued.session_id) == business["session_id"]
        assert business["access_token"] not in repr(receipt.__dict__) and business[
            "access_token"
        ] not in repr(issued.__dict__)


def test_lost_confirmation_response_recovers_with_new_totp_and_revokes_lost_session(
    setup: Setup, pg_engine: Engine
) -> None:
    import pyotp

    from uvse_api.domains.iam.mfa.models import MfaFactor
    from uvse_api.domains.iam.onboarding.completion_recovery_models import CompletionSessionIssuance

    headers, user_id, secret = ready_for_completion(setup, pg_engine)
    summary = setup.client.get("/api/v1/onboarding/client/summary", headers=headers).json()
    key = token_urlsafe(24)
    completed = setup.client.post(
        "/api/v1/onboarding/client/confirm",
        headers={**headers, "Idempotency-Key": key},
        json={"state_version": summary["state_version"], "confirmed": True},
    )
    assert completed.status_code == 200, completed.text
    lost = completed.json()
    old_credentials = [lost]
    for _ in range(2):
        rotated = setup.client.post(
            "/api/v1/auth/refresh",
            json={"audience": "client", "refresh_token": old_credentials[-1]["refresh_token"]},
        )
        assert rotated.status_code == 200, rotated.text
        old_credentials.append(rotated.json())
        assert rotated.json()["session_id"] == lost["session_id"]
    started = setup.client.post(
        "/api/v1/auth/onboarding/completion-recovery",
        headers={**headers, "Idempotency-Key": key},
        json={"audience": "client", "password": "correct private password 123"},
    )
    assert started.status_code == 200, started.text
    challenge = started.json()
    recovery_headers = {"Authorization": f"Bearer {challenge['access_token']}"}
    assert challenge["purpose"] == "activation_recovery"
    assert (
        setup.client.get(
            "/api/v1/auth/session?audience=client", headers=recovery_headers
        ).status_code
        == 403
    )
    assert (
        setup.client.get("/api/v1/onboarding/client/state", headers=recovery_headers).status_code
        == 403
    )
    with Session(pg_engine) as session:
        factor = session.scalars(select(MfaFactor).where(MfaFactor.user_id == UUID(user_id))).one()
        old_code = pyotp.TOTP(secret).at(factor.last_counter * 30)
        new_code = pyotp.TOTP(secret).at((factor.last_counter + 1) * 30)
    proof = {"audience": "client", "challenge_id": challenge["challenge_id"], "code": old_code}
    denied = setup.client.post(
        "/api/v1/auth/onboarding/completion-recovery/confirm", headers=recovery_headers, json=proof
    )
    assert denied.status_code == 422, denied.text
    proof["code"] = new_code
    response = setup.client.post(
        "/api/v1/auth/onboarding/completion-recovery/confirm", headers=recovery_headers, json=proof
    )
    assert response.status_code == 200, response.text
    recovered = response.json()
    from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily

    with Session(pg_engine) as session:
        old_family = session.get(RefreshFamily, UUID(lost["family_id"]))
        assert old_family is not None and old_family.revocation_reason == "security_changed"
        edges = list(session.scalars(select(CompletionSessionIssuance)))
        assert len(edges) == 2
        assert {str(row.replacement_of) for row in edges if row.replacement_of} == {
            lost["session_id"]
        }
    for credential in old_credentials:
        assert (
            setup.client.get(
                "/api/v1/auth/session?audience=client",
                headers={"Authorization": f"Bearer {credential['access_token']}"},
            ).status_code
            == 401
        )
        assert (
            setup.client.post(
                "/api/v1/auth/refresh",
                json={"audience": "client", "refresh_token": credential["refresh_token"]},
            ).status_code
            == 403
        )
    usable = setup.client.post(
        "/api/v1/auth/refresh",
        json={"audience": "client", "refresh_token": recovered["refresh_token"]},
    )
    assert usable.status_code == 200, usable.text
    recovered = {**recovered, **usable.json()}
    assert recovered["access_token"] != lost["access_token"] and recovered["purpose"] == "business"
    assert (
        setup.client.get(
            "/api/v1/auth/session?audience=client",
            headers={"Authorization": f"Bearer {lost['access_token']}"},
        ).status_code
        == 401
    )
    assert (
        setup.client.get(
            "/api/v1/auth/session?audience=client",
            headers={"Authorization": f"Bearer {recovered['access_token']}"},
        ).status_code
        == 200
    )
    assert (
        setup.client.post(
            "/api/v1/auth/onboarding/completion-recovery/confirm",
            headers=recovery_headers,
            json=proof,
        ).status_code
        == 401
    )
    with Session(pg_engine) as session:
        assert (
            len(
                list(
                    session.scalars(
                        select(CompletionSessionIssuance).where(
                            CompletionSessionIssuance.user_id == UUID(user_id)
                        )
                    )
                )
            )
            == 2
        )


def test_http_late_initial_issuer_failure_rolls_back_activation_and_effects(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
    from uvse_api.domains.iam.sessions.initial import InitialSessionIssuer

    headers, user_id, _ = ready_for_completion(setup, pg_engine)
    summary = setup.client.get("/api/v1/onboarding/client/summary", headers=headers).json()

    def fail(*args, **kwargs):
        raise RuntimeError("test issuer unavailable")

    monkeypatch.setattr(InitialSessionIssuer, "issue", fail)
    response = setup.client.post(
        "/api/v1/onboarding/client/confirm",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"state_version": summary["state_version"], "confirmed": True},
    )
    assert response.status_code == 503, response.text
    assert setup.client.get("/api/v1/onboarding/client/state", headers=headers).status_code == 200
    with Session(pg_engine) as session:
        identity = session.get(Identity, UUID(user_id))
        assert identity and identity.status == "pending"
        placement = session.scalars(
            select(Membership).where(Membership.user_id == UUID(user_id))
        ).one()
        assert placement.state == "pending"
        assert (
            session.scalar(
                select(OnboardingCompletion).where(OnboardingCompletion.user_id == UUID(user_id))
            )
            is None
        )
        notices = list(
            session.scalars(
                select(EmailDelivery).where(
                    EmailDelivery.resource_id == UUID(user_id),
                    EmailDelivery.template == "security_notice",
                )
            )
        )
        assert len(notices) == 2


def test_onboarding_recovery_regeneration_rechecks_proof_after_email_queue_wait(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy import text

    from uvse_api.domains.iam.mfa.models import MfaSessionProof, RecoveryBundle
    from uvse_api.domains.notifications.delivery.service import SqlEmailQueue

    headers, user_id, _ = ready_for_completion(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        proof = session.scalars(
            select(MfaSessionProof).where(MfaSessionProof.user_id == UUID(user_id))
        ).one()
        proof.verified_at = session.execute(
            select(func.clock_timestamp())
        ).scalar_one() - timedelta(seconds=298.5)
        before = len(
            list(
                session.scalars(
                    select(RecoveryBundle).where(RecoveryBundle.user_id == UUID(user_id))
                )
            )
        )
    original = SqlEmailQueue.enqueue_notice
    called = []

    def delay(queue, **kwargs):
        result = original(queue, **kwargs)
        if kwargs["notice_kind"] == "mfa.recovery_generated":
            called.append(True)
            queue.session.execute(text("SELECT pg_sleep(2)"))
        return result

    monkeypatch.setattr(SqlEmailQueue, "enqueue_notice", delay)
    response = setup.client.post("/api/v1/onboarding/client/recovery/regenerate", headers=headers)
    assert called == [True]
    assert response.status_code == 403, response.text
    with Session(pg_engine) as session:
        assert (
            len(
                list(
                    session.scalars(
                        select(RecoveryBundle).where(RecoveryBundle.user_id == UUID(user_id))
                    )
                )
            )
            == before
        )


def kyc_http_subject(setup: Setup, pg_engine: Engine) -> tuple[str, str]:
    from io import BytesIO

    from PIL import Image

    headers, user_id, _ = ready_for_completion(setup, pg_engine)
    image = BytesIO()
    Image.new("RGB", (4, 4), "blue").save(image, format="PNG")
    uploaded = setup.client.put(
        "/api/v1/onboarding/client/kyc/documents/passport?expected_revision=0",
        headers={**headers, "Content-Type": "image/png"},
        content=image.getvalue(),
    )
    assert uploaded.status_code == 200, uploaded.text
    return user_id, uploaded.json()["documents"][0]["id"]


def kyc_reviewer(
    pg_engine: Engine, *, role: str, organization_id: UUID, kind: str, expires_in: float = 600
) -> tuple[dict[str, str], UUID | None]:
    """Trusted fixture of an existing real persisted selected Business authority."""
    token = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        identity = Identity(
            email=f"{uuid4()}@example.test", status="active", security_version=1, activated_at=clock
        )
        session.add(identity)
        session.flush()
        assignment_id = None
        membership_id = None
        if role == "member":
            placement = Membership(
                user_id=identity.id,
                cbo_id=organization_id,
                cbo_kind="cbo",
                group_id=None,
                group_parent_id=None,
                state="active",
                starts_at=clock,
            )
            session.add(placement)
            session.flush()
            membership_id = placement.id
        else:
            placement = AdminAssignment(
                user_id=identity.id,
                organization_id=organization_id,
                scope_kind=kind,
                role=role,
                state="active",
                starts_at=clock,
            )
            session.add(placement)
            session.flush()
            assignment_id = placement.id
        session.add(
            IdentitySession(
                user_id=identity.id,
                token_digest=hashlib.sha256(token.encode()).hexdigest(),
                audience="client" if role == "member" else "admin",
                purpose="business",
                security_version=1,
                assignment_id=assignment_id,
                membership_id=membership_id,
                created_at=clock,
                expires_at=clock + timedelta(seconds=expires_in),
            )
        )
        # Existing review sessions must have real current legal evidence too.
        from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy

        legal = get_legal_policy(session)
        legal.record_consents(
            identity.id,
            tuple(
                AcceptedLegalReference(
                    doc.id, doc.document_type, doc.version, doc.content_hash, True
                )
                for doc in legal.current_documents()
            ),
            uuid4(),
        )
    return {"Authorization": f"Bearer {token}"}, assignment_id


def test_actual_kyc_http_denies_other_member_group_leader_and_other_foundation(
    setup: Setup, pg_engine: Engine
) -> None:
    subject_id, asset_id = kyc_http_subject(setup, pg_engine)
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    assert (
        setup.client.get("/api/v1/auth/session?audience=client", headers=member).status_code == 200
    )
    assert (
        setup.client.get("/api/v1/kyc/client/documents/" + asset_id, headers=member).status_code
        == 403
    )
    leader, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    assert (
        setup.client.get("/api/v1/auth/session?audience=admin", headers=leader).status_code == 200
    )
    with Session(pg_engine) as session, session.begin():
        parent = None
        for kind in ("foundation", "branch", "cbo"):
            row = Organization(
                kind=kind,
                name="Other " + kind,
                parent_id=parent.id if parent else None,
                parent_kind=parent.kind if parent else None,
            )
            session.add(row)
            session.flush()
            parent = row
        assert parent
        outside_id = parent.id
    outside, _ = kyc_reviewer(pg_engine, role="cbo_admin", organization_id=outside_id, kind="cbo")
    for actor in (leader, outside):
        assert (
            setup.client.get("/api/v1/auth/session?audience=admin", headers=actor).status_code
            == 200
        )
        assert (
            setup.client.get("/api/v1/kyc/admin/documents/" + asset_id, headers=actor).status_code
            == 403
        )
        assert setup.client.get("/api/v1/admin/kyc/" + subject_id, headers=actor).status_code == 403
        assert (
            setup.client.get(
                "/api/v1/admin/kyc/pending",
                params={"organization_id": str(setup.cbo_id)},
                headers=actor,
            ).status_code
            == 403
        )
        assert (
            setup.client.get(
                "/api/v1/admin/audit",
                params={"organization_id": str(setup.cbo_id)},
                headers=actor,
            ).status_code
            == 403
        )
        denied = setup.client.post(
            "/api/v1/admin/kyc/" + subject_id + "/review",
            headers=actor,
            json={"expected_revision": 1, "decision": "verified", "reason_code": "documents_match"},
        )
        assert denied.status_code == 403, denied.text
    allowed, assignment_id = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=setup.foundation_id, kind="foundation"
    )
    allowed_queue = setup.client.get(
        "/api/v1/admin/kyc/pending",
        params={"organization_id": str(setup.cbo_id)},
        headers=allowed,
    )
    assert allowed_queue.status_code == 200, allowed_queue.text
    assert [case["subject_id"] for case in allowed_queue.json()["cases"]] == [subject_id]
    assert (
        setup.client.get("/api/v1/kyc/admin/documents/" + asset_id, headers=allowed).status_code
        == 200
    )
    reviewed = setup.client.post(
        "/api/v1/admin/kyc/" + subject_id + "/review",
        headers=allowed,
        json={"expected_revision": 1, "decision": "verified", "reason_code": "documents_match"},
    )
    assert reviewed.status_code == 200, reviewed.text
    with Session(pg_engine) as session, session.begin():
        row = session.get(AdminAssignment, assignment_id)
        assert row
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        row.state = "revoked"
        row.revoked_at = clock
        row.version += 1
    assert (
        setup.client.get("/api/v1/kyc/admin/documents/" + asset_id, headers=allowed).status_code
        == 403
    )


def test_scoped_audit_reader_returns_only_safe_exact_scope_records(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.api.journeys.audit import _safe_details
    from uvse_api.domains.audit.records.service import append_audit

    assert _safe_details(
        {"state": "pending", "version": 3, "email": "private@example.test", "nested": {"x": 1}}
    ) == {"state": "pending", "version": 3}

    with Session(pg_engine) as session, session.begin():
        actor_id = session.scalar(select(Identity.id).where(Identity.email == "admin@example.com"))
        assert actor_id is not None
        in_scope = append_audit(
            session,
            actor_type="user",
            actor_id=actor_id,
            action="test.scope_event",
            resource_type="test_resource",
            resource_id=uuid4(),
            scope_id=setup.cbo_id,
            request_id=uuid4(),
            outcome="success",
            details={"state": "pending", "version": 3},
        )
        in_scope_id = in_scope.id
        append_audit(
            session,
            actor_type="user",
            actor_id=actor_id,
            action="test.child_scope_event",
            resource_type="test_resource",
            resource_id=uuid4(),
            scope_id=setup.group_id,
            request_id=uuid4(),
            outcome="success",
            details={"state": "pending"},
        )

    response = setup.client.get(
        "/api/v1/admin/audit",
        params={"organization_id": str(setup.cbo_id), "limit": 20},
        headers=setup.admin_headers,
    )
    assert response.status_code == 200, response.text
    assert response.json()["organization_id"] == str(setup.cbo_id)
    events = response.json()["events"]
    assert [event["id"] for event in events] == [str(in_scope_id)]
    assert events[0]["scope_id"] == str(setup.cbo_id)
    assert events[0]["details"] == {"state": "pending", "version": 3}
    assert "email" not in response.text and "secret" not in response.text
    assert (
        setup.client.get(
            "/api/v1/admin/audit",
            params={"organization_id": str(setup.cbo_id), "limit": 101},
            headers=setup.admin_headers,
        ).status_code
        == 422
    )


def test_admin_notification_inbox_is_owned_by_the_current_business_actor(setup: Setup) -> None:
    response = setup.client.get("/api/v1/admin/notifications?limit=25", headers=setup.admin_headers)

    assert response.status_code == 200, response.text
    assert response.json() == {"audience": "admin", "unread_count": 0, "items": []}


def test_finance_reads_are_audience_scoped_and_wallets_are_server_owned(
    setup: Setup, pg_engine: Engine
) -> None:
    member_token = token_urlsafe(32)
    now = datetime.now(UTC) - timedelta(seconds=1)
    with Session(pg_engine) as session, session.begin():
        member = Identity(
            email="finance-member@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(member)
        session.flush()
        membership = Membership(
            user_id=member.id,
            cbo_id=setup.cbo_id,
            cbo_kind="cbo",
            group_id=None,
            group_parent_id=None,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        session.add(
            IdentitySession(
                user_id=member.id,
                token_digest=hashlib.sha256(member_token.encode()).hexdigest(),
                audience="client",
                purpose="business",
                membership_id=membership.id,
                security_version=1,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy

        legal = get_legal_policy(session)
        legal.record_consents(
            member.id,
            tuple(
                AcceptedLegalReference(
                    document.id,
                    document.document_type,
                    document.version,
                    document.content_hash,
                    True,
                )
                for document in legal.current_documents()
            ),
            uuid4(),
        )
        member_id = member.id

    client_response = setup.client.get(
        "/api/v1/client/finance?limit=10",
        headers={"Authorization": f"Bearer {member_token}"},
    )
    assert client_response.status_code == 200, client_response.text
    client_json = client_response.json()
    assert client_json["wallet"]["owner_kind"] == "personal"
    assert client_json["wallet"]["organization_id"] is None
    assert client_json["wallet"]["available_minor"] == "0"
    assert client_json["metrics"] == {
        "period_days": 30,
        "inflow_minor": "0",
        "outflow_minor": "0",
    }
    assert client_response.headers["cache-control"] == "no-store"

    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.domains.finance.wallets.models import FinanceWallet

    with Session(pg_engine) as session, session.begin():
        wallet = session.scalar(select(FinanceWallet).where(FinanceWallet.identity_id == member_id))
        assert wallet is not None
        clearing = ensure_account(
            session,
            code="test:finance:http-clearing",
            name="Finance HTTP test clearing",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.posted",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.transfer",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(account_id=clearing, direction="debit", amount_minor=2_500),
                JournalLine(
                    account_id=wallet.ledger_account_id,
                    direction="credit",
                    amount_minor=2_500,
                ),
            ),
        )

    searched = setup.client.get(
        "/api/v1/client/finance",
        params={"search": "test.transfer", "direction": "credit", "limit": 10},
        headers={"Authorization": f"Bearer {member_token}"},
    )
    assert searched.status_code == 200, searched.text
    assert searched.json()["wallet"]["available_minor"] == "2500"
    assert searched.json()["metrics"]["inflow_minor"] == "2500"
    assert searched.json()["metrics"]["outflow_minor"] == "0"
    assert searched.json()["items"][0]["operation"] == "test.transfer"
    assert searched.json()["items"][0]["amount_minor"] == "2500"
    assert searched.json()["items"][0]["direction"] == "credit"

    admin_response = setup.client.get(
        "/api/v1/admin/finance",
        params={"organization_id": str(setup.cbo_id)},
        headers=setup.admin_headers,
    )
    assert admin_response.status_code == 200, admin_response.text
    assert admin_response.json()["wallet"]["owner_kind"] == "cbo"
    assert admin_response.json()["wallet"]["organization_id"] == str(setup.cbo_id)

    assert (
        setup.client.get(
            "/api/v1/admin/finance",
            params={"organization_id": str(setup.cbo_id)},
            headers={"Authorization": f"Bearer {member_token}"},
        ).status_code
        == 401
    )


def test_client_finance_quotes_snapshot_fee_and_source_approval_policy(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
    from uvse_api.domains.finance.wallets.service import (
        ensure_organization_wallet,
        ensure_personal_wallet,
    )
    from uvse_api.domains.organizations.contracts import OrganizationKind
    from uvse_api.domains.organizations.models import ExecutiveAppointment
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    member_token = token_urlsafe(32)
    now = datetime.now(UTC) - timedelta(seconds=1)
    with Session(pg_engine) as session, session.begin():
        member = Identity(
            email="finance-quote-member@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(member)
        session.flush()
        membership = Membership(
            user_id=member.id,
            cbo_id=setup.cbo_id,
            cbo_kind="cbo",
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        session.add(
            IdentitySession(
                user_id=member.id,
                token_digest=hashlib.sha256(member_token.encode()).hexdigest(),
                audience="client",
                purpose="business",
                membership_id=membership.id,
                security_version=1,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        administrator = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert administrator is not None
        session.add(
            ExecutiveAppointment(
                membership_id=membership.id,
                member_user_id=member.id,
                organization_id=setup.group_id,
                organization_kind="group",
                office="secretary",
                state="active",
                appointed_by=administrator.id,
                appointed_at=now,
                version=1,
            )
        )
        personal_wallet = ensure_personal_wallet(session, identity_id=member.id)
        group_scope = SqlOrganizationAuthority(session).scope(setup.group_id)
        assert group_scope is not None and group_scope.kind == OrganizationKind.GROUP
        group_wallet = ensure_organization_wallet(session, scope=group_scope)
        cbo_scope = SqlOrganizationAuthority(session).scope(setup.cbo_id)
        assert cbo_scope is not None and cbo_scope.kind == OrganizationKind.CBO
        cbo_wallet = ensure_organization_wallet(session, scope=cbo_scope)
        legal = get_legal_policy(session)
        legal.record_consents(
            member.id,
            tuple(
                AcceptedLegalReference(
                    document.id,
                    document.document_type,
                    document.version,
                    document.content_hash,
                    True,
                )
                for document in legal.current_documents()
            ),
            uuid4(),
        )
        personal_wallet_id, group_wallet_id, cbo_wallet_id = (
            personal_wallet.id,
            group_wallet.id,
            cbo_wallet.id,
        )

    withdrawal_key = token_urlsafe(24)
    headers = {"Authorization": f"Bearer {member_token}", "Idempotency-Key": withdrawal_key}
    withdrawal = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers=headers,
        json={
            "operation": "withdrawal",
            "source_wallet_id": str(personal_wallet_id),
            "amount_minor": "20100",
        },
    )
    assert withdrawal.status_code == 201, withdrawal.text
    withdrawal_json = withdrawal.json()
    assert withdrawal_json["amount_minor"] == "20100"
    assert withdrawal_json["platform_fee_minor"] == "402"
    assert withdrawal_json["provider_charge_minor"] == "0"
    assert withdrawal_json["total_debit_minor"] == "20502"
    assert withdrawal_json["required_source_approvals"] == 0
    replay = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers=headers,
        json={
            "operation": "withdrawal",
            "source_wallet_id": str(personal_wallet_id),
            "amount_minor": "20100",
        },
    )
    assert replay.status_code == 201
    assert replay.json()["quote_id"] == withdrawal_json["quote_id"]
    conflict = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers=headers,
        json={
            "operation": "withdrawal",
            "source_wallet_id": str(personal_wallet_id),
            "amount_minor": "20101",
        },
    )
    assert conflict.status_code == 409

    organization_withdrawal = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={"Authorization": f"Bearer {member_token}", "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "withdrawal",
            "source_wallet_id": str(group_wallet_id),
            "amount_minor": "20100",
        },
    )
    assert organization_withdrawal.status_code == 201, organization_withdrawal.text
    assert organization_withdrawal.json()["platform_fee_minor"] == "402"
    assert organization_withdrawal.json()["required_source_approvals"] == 1

    transfer = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={"Authorization": f"Bearer {member_token}", "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(group_wallet_id),
            "destination_wallet_id": str(cbo_wallet_id),
            "amount_minor": "100000",
        },
    )
    assert transfer.status_code == 201, transfer.text
    transfer_json = transfer.json()
    assert transfer_json["platform_fee_minor"] == "0"
    assert transfer_json["total_debit_minor"] == "100000"
    assert transfer_json["required_source_approvals"] == 1

    quote_id = transfer_json["quote_id"]
    detail = setup.client.get(
        f"/api/v1/client/finance/quotes/{quote_id}",
        headers={"Authorization": f"Bearer {member_token}"},
    )
    assert detail.status_code == 200, detail.text
    assert detail.json() == transfer_json
    foreign_member, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    foreign_detail = setup.client.get(
        f"/api/v1/client/finance/quotes/{quote_id}", headers=foreign_member
    )
    assert foreign_detail.status_code == 404
    valid = setup.client.post(
        f"/api/v1/client/finance/quotes/{quote_id}/validate",
        headers={"Authorization": f"Bearer {member_token}"},
    )
    assert valid.status_code == 200, valid.text
    assert valid.json()["valid"] is True
    admin_audience = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={
            "Authorization": f"Bearer {setup.admin_token}",
            "Idempotency-Key": token_urlsafe(24),
        },
        json={
            "operation": "withdrawal",
            "source_wallet_id": str(personal_wallet_id),
            "amount_minor": "100",
        },
    )
    assert admin_audience.status_code == 401

    with Session(pg_engine) as session, session.begin():
        appointment = session.scalar(
            select(ExecutiveAppointment).where(
                ExecutiveAppointment.member_user_id
                == session.scalar(
                    select(Identity.id).where(Identity.email == "finance-quote-member@example.com")
                ),
                ExecutiveAppointment.organization_id == setup.group_id,
            )
        )
        assert appointment is not None
        appointment.state = "revoked"
        appointment.revoked_at = datetime.now(UTC)
    invalid_after_revoke = setup.client.post(
        f"/api/v1/client/finance/quotes/{quote_id}/validate",
        headers={"Authorization": f"Bearer {member_token}"},
    )
    assert invalid_after_revoke.status_code == 200, invalid_after_revoke.text
    assert invalid_after_revoke.json() == {
        "valid": False,
        "reason": "authorization_changed",
    }

    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceHold)) == 0
        from uvse_api.domains.audit.records.models import AuditRecord
        from uvse_api.domains.finance.policies.models import FinanceQuote

        invalidated_quote = session.get(FinanceQuote, UUID(quote_id))
        assert invalidated_quote is not None
        assert invalidated_quote.state == "invalidated"
        assert invalidated_quote.invalidation_reason == "authorization_changed"
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(
                    AuditRecord.action == "finance.quote.invalidated",
                    AuditRecord.resource_id == UUID(quote_id),
                )
            )
            == 1
        )


def test_group_transfer_request_holds_funds_and_group_leader_posts_once(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hmac
    import time

    from pydantic import SecretStr

    from uvse_api.api.journeys import finance_requests
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.domains.finance.requests.models import FinanceApprovalDecision, FinanceRequest
    from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
    from uvse_api.domains.finance.wallets.service import (
        ensure_organization_wallet,
        ensure_personal_wallet,
    )
    from uvse_api.domains.iam.credentials.passwords import hash_password
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
    from uvse_api.domains.iam.wallet_pin.models import WalletPin
    from uvse_api.domains.organizations.models import ExecutiveAppointment
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    settings = Settings(
        environment="test",
        proof_encryption_key=SecretStr(base64.urlsafe_b64encode(os.urandom(32)).decode()),
        proof_integrity_key=SecretStr("i" * 64),
        wallet_pin_peppers={"v1": SecretStr("p" * 64)},
        private_asset_encryption_key=SecretStr(base64.urlsafe_b64encode(os.urandom(32)).decode()),
    )
    monkeypatch.setattr(finance_requests, "get_settings", lambda: settings)
    original_budget = finance_requests.RequestWorkflow.budget

    def test_budget(
        workflow: finance_requests.RequestWorkflow,
        operation: str,
        subject: str,
        *,
        limit: int = 10,
    ) -> None:
        original_budget(workflow, operation, subject, limit=20)

    monkeypatch.setattr(finance_requests.RequestWorkflow, "budget", test_budget)
    member_token = token_urlsafe(32)
    now = datetime.now(UTC) - timedelta(seconds=1)
    with Session(pg_engine) as session, session.begin():
        member = Identity(
            email="finance-request-member@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(member)
        session.flush()
        membership = Membership(
            user_id=member.id,
            cbo_id=setup.cbo_id,
            cbo_kind="cbo",
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        client_session = IdentitySession(
            user_id=member.id,
            token_digest=hashlib.sha256(member_token.encode()).hexdigest(),
            audience="client",
            purpose="business",
            membership_id=membership.id,
            security_version=1,
            created_at=now,
            expires_at=now + timedelta(hours=1),
        )
        session.add(client_session)
        session.flush()
        client_factor = MfaFactor(
            user_id=member.id,
            enrollment_session_id=client_session.id,
            state="verified",
            sealed_secret="test-encrypted-secret",
            created_at=now - timedelta(days=1),
            expires_at=now + timedelta(days=1),
            verified_at=now,
            last_counter=1,
            revision=1,
        )
        session.add(client_factor)
        session.flush()
        session.add(
            MfaSessionProof(
                session_id=client_session.id,
                user_id=member.id,
                factor_id=client_factor.id,
                factor_revision=1,
                security_version=1,
                audience="client",
                method="totp",
                verified_at=now,
            )
        )
        pin_digest = hmac.new(
            b"p" * 64,
            b"uvse.wallet-pin.v1\0" + member.id.bytes + b"\0" + b"123456",
            hashlib.sha256,
        ).hexdigest()
        session.add(
            WalletPin(
                user_id=member.id,
                password_hash=hash_password(pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        assert session.scalar(select(Identity).where(Identity.email == "admin@example.com"))
        session.add(
            ExecutiveAppointment(
                membership_id=membership.id,
                member_user_id=member.id,
                organization_id=setup.group_id,
                organization_kind="group",
                office="secretary",
                state="active",
                appointed_by=session.scalar(
                    select(Identity.id).where(Identity.email == "admin@example.com")
                ),
                appointed_at=now,
                version=1,
            )
        )
        legal = get_legal_policy(session)
        legal.record_consents(
            member.id,
            tuple(
                AcceptedLegalReference(
                    doc.id, doc.document_type, doc.version, doc.content_hash, True
                )
                for doc in legal.current_documents()
            ),
            uuid4(),
        )
        group_scope = SqlOrganizationAuthority(session).scope(setup.group_id)
        cbo_scope = SqlOrganizationAuthority(session).scope(setup.cbo_id)
        assert group_scope is not None and cbo_scope is not None
        group_wallet = ensure_organization_wallet(session, scope=group_scope)
        cbo_wallet = ensure_organization_wallet(session, scope=cbo_scope)
        personal_wallet = ensure_personal_wallet(session, identity_id=member.id)
        cash = ensure_account(
            session,
            code="finance:test:transfer-request-cash",
            name="Finance request test cash",
            account_type="asset",
            normal_side="debit",
        )
        funding_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.funded",
            resource_type="finance_wallet",
            resource_id=group_wallet.id,
            scope_id=setup.group_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="finance.test.funding",
            source_id=uuid4(),
            audit_record_id=funding_audit.id,
            lines=(
                JournalLine(cash, "debit", 30_000),
                JournalLine(group_wallet.ledger_account_id, "credit", 30_000),
            ),
        )
        personal_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.funded",
            resource_type="finance_wallet",
            resource_id=personal_wallet.id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="finance.test.personal_funding",
            source_id=uuid4(),
            audit_record_id=personal_audit.id,
            lines=(
                JournalLine(cash, "debit", 2_000),
                JournalLine(personal_wallet.ledger_account_id, "credit", 2_000),
            ),
        )
        group_wallet_id, cbo_wallet_id, personal_wallet_id = (
            group_wallet.id,
            cbo_wallet.id,
            personal_wallet.id,
        )

    approver_headers, assignment_id = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    assert assignment_id is not None
    with Session(pg_engine) as session, session.begin():
        approver_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest
                == hashlib.sha256(
                    approver_headers["Authorization"].split(" ", 1)[1].encode()
                ).hexdigest()
            )
        )
        assert approver_session is not None
        approver = session.get(Identity, approver_session.user_id)
        assert approver is not None
        approver.email = f"finance-approver-{approver.id}@example.com"
        clock = session.scalar(select(func.clock_timestamp()))
        assert clock is not None
        factor = MfaFactor(
            user_id=approver_session.user_id,
            enrollment_session_id=approver_session.id,
            state="verified",
            sealed_secret="test-encrypted-secret",
            created_at=clock - timedelta(days=1),
            expires_at=clock + timedelta(days=1),
            verified_at=clock,
            last_counter=1,
            revision=1,
        )
        session.add(factor)
        session.flush()
        session.add(
            MfaSessionProof(
                session_id=approver_session.id,
                user_id=approver_session.user_id,
                factor_id=factor.id,
                factor_revision=1,
                security_version=1,
                audience="admin",
                method="totp",
                verified_at=clock,
            )
        )

    member_headers = {"Authorization": f"Bearer {member_token}"}
    destinations = setup.client.get(
        "/api/v1/client/finance/transfer-destinations", headers=member_headers
    )
    assert destinations.status_code == 200, destinations.text
    assert {item["organization_id"] for item in destinations.json()["items"]} == {
        str(setup.cbo_id),
        str(setup.group_id),
    }
    assert (
        next(
            item
            for item in destinations.json()["items"]
            if item["organization_id"] == str(setup.group_id)
        )["can_initiate"]
        is True
    )
    quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(group_wallet_id),
            "destination_wallet_id": str(cbo_wallet_id),
            "amount_minor": "10000",
        },
    )
    assert quote.status_code == 201, quote.text
    quote_id = quote.json()["quote_id"]
    create_headers = {**member_headers, "Idempotency-Key": token_urlsafe(24)}
    created = setup.client.post(
        "/api/v1/client/finance/requests",
        headers=create_headers,
        json={"quote_id": quote_id, "wallet_pin": "123456", "justification": "Group transfer"},
    )
    assert created.status_code == 201, created.text
    request_json = created.json()
    assert request_json["state"] == "pending_approval"
    assert request_json["required_approvals"] == 1
    assert request_json["platform_fee_minor"] == "0"
    replay = setup.client.post(
        "/api/v1/client/finance/requests",
        headers=create_headers,
        json={"quote_id": quote_id, "wallet_pin": "123456", "justification": "Group transfer"},
    )
    assert replay.status_code == 201 and replay.json()["request_id"] == request_json["request_id"]
    with Session(pg_engine) as session:
        group_balance = session.get(FinanceWalletBalance, group_wallet_id)
        assert group_balance is not None
        assert (group_balance.posted_minor, group_balance.held_minor) == (30_000, 10_000)

    request_id = request_json["request_id"]
    decision_key = token_urlsafe(24)
    decision_headers = {**approver_headers, "Idempotency-Key": decision_key}
    decision = setup.client.post(
        f"/api/v1/admin/finance/requests/{request_id}/decision",
        headers=decision_headers,
        json={"approve": True},
    )
    assert decision.status_code == 200, decision.text
    assert decision.json()["request"]["state"] == "posted"
    duplicate = setup.client.post(
        f"/api/v1/admin/finance/requests/{request_id}/decision",
        headers=decision_headers,
        json={"approve": True},
    )
    assert duplicate.status_code == 200 and duplicate.json() == decision.json()
    with Session(pg_engine) as session:
        group_balance = session.get(FinanceWalletBalance, group_wallet_id)
        cbo_balance = session.get(FinanceWalletBalance, cbo_wallet_id)
        request_row = session.get(FinanceRequest, UUID(request_id))
        assert group_balance is not None and cbo_balance is not None and request_row is not None
        assert (group_balance.posted_minor, group_balance.held_minor) == (20_000, 0)
        assert (cbo_balance.posted_minor, cbo_balance.held_minor) == (10_000, 0)
        assert request_row.state == "posted" and request_row.journal_batch_id is not None
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceApprovalDecision)
                .where(FinanceApprovalDecision.request_id == UUID(request_id))
            )
            == 1
        )

    member_headers = {"Authorization": f"Bearer {member_token}"}

    def request_transfer(amount_minor: str) -> str:
        next_quote = setup.client.post(
            "/api/v1/client/finance/quotes",
            headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
            json={
                "operation": "internal_transfer",
                "source_wallet_id": str(group_wallet_id),
                "destination_wallet_id": str(cbo_wallet_id),
                "amount_minor": amount_minor,
            },
        )
        assert next_quote.status_code == 201, next_quote.text
        next_request = setup.client.post(
            "/api/v1/client/finance/requests",
            headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
            json={"quote_id": next_quote.json()["quote_id"], "wallet_pin": "123456"},
        )
        assert next_request.status_code == 201, next_request.text
        return next_request.json()["request_id"]

    rejected_request_id = request_transfer("4000")
    rejected = setup.client.post(
        f"/api/v1/admin/finance/requests/{rejected_request_id}/decision",
        headers={**approver_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"approve": False, "reason": "Recipient details need correction"},
    )
    assert rejected.status_code == 200, rejected.text
    assert rejected.json()["request"]["state"] == "rejected"

    cancelled_request_id = request_transfer("3000")
    cancelled = setup.client.post(
        f"/api/v1/client/finance/requests/{cancelled_request_id}/cancel",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["state"] == "cancelled"
    with Session(pg_engine) as session:
        group_balance = session.get(FinanceWalletBalance, group_wallet_id)
        assert group_balance is not None
        assert (group_balance.posted_minor, group_balance.held_minor) == (20_000, 0)

    monkeypatch.setattr(finance_requests, "FINANCE_REQUEST_TTL", timedelta(seconds=2))
    expiring_request_id = request_transfer("2500")
    time.sleep(2.1)
    from uvse_api.api.journeys.finance_request_expiry import expire_pending_finance_requests
    from uvse_api.infrastructure.security.proofs import ProofProtector

    assert settings.proof_encryption_key is not None
    assert settings.proof_integrity_key is not None
    expired_count = expire_pending_finance_requests(
        pg_engine,
        ProofProtector(
            settings.proof_encryption_key.get_secret_value(),
            settings.proof_integrity_key.get_secret_value(),
        ),
    )
    assert expired_count == 1
    expired_page = setup.client.get("/api/v1/client/finance/requests", headers=member_headers)
    assert expired_page.status_code == 200, expired_page.text
    assert (
        next(
            item
            for item in expired_page.json()["items"]
            if item["request_id"] == expiring_request_id
        )["state"]
        == "expired"
    )
    with Session(pg_engine) as session:
        group_balance = session.get(FinanceWalletBalance, group_wallet_id)
        assert group_balance is not None
        assert (group_balance.posted_minor, group_balance.held_minor) == (20_000, 0)

    personal_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(personal_wallet_id),
            "destination_wallet_id": str(cbo_wallet_id),
            "amount_minor": "2000",
        },
    )
    assert personal_quote.status_code == 201, personal_quote.text
    assert personal_quote.json()["required_source_approvals"] == 0
    personal_transfer = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"quote_id": personal_quote.json()["quote_id"], "wallet_pin": "123456"},
    )
    assert personal_transfer.status_code == 201, personal_transfer.text
    assert personal_transfer.json()["state"] == "posted"
    with Session(pg_engine) as session:
        personal_balance = session.get(FinanceWalletBalance, personal_wallet_id)
        cbo_balance = session.get(FinanceWalletBalance, cbo_wallet_id)
        assert personal_balance is not None and cbo_balance is not None
        assert (personal_balance.posted_minor, personal_balance.held_minor) == (0, 0)
        assert (cbo_balance.posted_minor, cbo_balance.held_minor) == (12_000, 0)


def test_finance_policy_changes_require_platform_grant_and_recent_totp(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof

    draft_key = token_urlsafe(24)
    response = setup.client.post(
        "/api/v1/admin/finance/policies/fee/drafts",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 1, "threshold_minor": 20_000, "rate_basis_points": 300},
    )
    assert response.status_code == 403, response.text
    assert response.json()["error"]["code"] == "mfa_recent_proof_required"

    branch_headers, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
    )
    assigned_admin = setup.client.post(
        "/api/v1/admin/finance/policies/fee/drafts",
        headers={**branch_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 1, "threshold_minor": 20_000, "rate_basis_points": 300},
    )
    assert assigned_admin.status_code == 403
    assert assigned_admin.json()["error"]["code"] == "finance_policy_access_denied"

    with Session(pg_engine) as session, session.begin():
        identity_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest
                == hashlib.sha256(setup.admin_token.encode()).hexdigest()
            )
        )
        assert identity_session is not None
        clock = session.scalar(select(func.clock_timestamp()))
        assert clock is not None
        factor = MfaFactor(
            user_id=identity_session.user_id,
            enrollment_session_id=identity_session.id,
            state="verified",
            sealed_secret="encrypted-test-secret",
            created_at=clock - timedelta(days=1),
            expires_at=clock + timedelta(days=1),
            verified_at=clock,
            last_counter=1,
            revision=1,
        )
        session.add(factor)
        session.flush()
        session.add(
            MfaSessionProof(
                session_id=identity_session.id,
                user_id=identity_session.user_id,
                factor_id=factor.id,
                factor_revision=1,
                security_version=identity_session.security_version,
                audience="admin",
                method="totp",
                verified_at=clock,
            )
        )
    draft = setup.client.post(
        "/api/v1/admin/finance/policies/fee/drafts",
        headers={**setup.admin_headers, "Idempotency-Key": draft_key},
        json={"expected_version": 1, "threshold_minor": 20_000, "rate_basis_points": 250},
    )
    assert draft.status_code == 201, draft.text
    draft_json = draft.json()
    assert draft_json["version"] == 2 and draft_json["state"] == "draft"
    replayed_draft = setup.client.post(
        "/api/v1/admin/finance/policies/fee/drafts",
        headers={**setup.admin_headers, "Idempotency-Key": draft_key},
        json={"expected_version": 1, "threshold_minor": 20_000, "rate_basis_points": 250},
    )
    assert replayed_draft.status_code == 201
    assert replayed_draft.json() == draft_json
    conflicting_draft = setup.client.post(
        "/api/v1/admin/finance/policies/fee/drafts",
        headers={**setup.admin_headers, "Idempotency-Key": draft_key},
        json={"expected_version": 1, "threshold_minor": 20_000, "rate_basis_points": 300},
    )
    assert conflicting_draft.status_code == 409
    assert conflicting_draft.json()["error"]["code"] == "idempotency_payload_conflict"
    publish_key = token_urlsafe(24)
    published = setup.client.post(
        f"/api/v1/admin/finance/policies/fee/{draft_json['policy_id']}/publish",
        headers={**setup.admin_headers, "Idempotency-Key": publish_key},
        json={"expected_version": 2},
    )
    assert published.status_code == 200, published.text
    assert published.json()["state"] == "published"
    replayed_publish = setup.client.post(
        f"/api/v1/admin/finance/policies/fee/{draft_json['policy_id']}/publish",
        headers={**setup.admin_headers, "Idempotency-Key": publish_key},
        json={"expected_version": 2},
    )
    assert replayed_publish.status_code == 200
    assert replayed_publish.json() == published.json()
    history = setup.client.get("/api/v1/admin/finance/policies", headers=setup.admin_headers)
    assert history.status_code == 200, history.text
    assert any(
        item["version"] == 2 and item["state"] == "published" for item in history.json()["items"]
    )
    approval_draft = setup.client.post(
        "/api/v1/admin/finance/policies/approval/drafts",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "expected_version": 1,
            "tiers": [
                {"minimum_amount_minor": 0, "additional_approvals": 0},
                {"minimum_amount_minor": 500_000, "additional_approvals": 2},
            ],
        },
    )
    assert approval_draft.status_code == 201, approval_draft.text
    approval_json = approval_draft.json()
    assert approval_json["version"] == 2 and approval_json["state"] == "draft"
    approval_published = setup.client.post(
        f"/api/v1/admin/finance/policies/approval/{approval_json['policy_id']}/publish",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 2},
    )
    assert approval_published.status_code == 200, approval_published.text
    assert approval_published.json()["state"] == "published"
    with Session(pg_engine) as session, session.begin():
        identity_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest
                == hashlib.sha256(setup.admin_token.encode()).hexdigest()
            )
        )
        assert identity_session is not None
        grant = session.scalar(
            select(PlatformGrant).where(PlatformGrant.user_id == identity_session.user_id)
        )
        assert grant is not None
        revoked_at = session.scalar(select(func.clock_timestamp()))
        assert revoked_at is not None
        grant.status = "revoked"
        grant.revoked_at = revoked_at
    revoked_replay = setup.client.post(
        f"/api/v1/admin/finance/policies/fee/{draft_json['policy_id']}/publish",
        headers={**setup.admin_headers, "Idempotency-Key": publish_key},
        json={"expected_version": 2},
    )
    assert revoked_replay.status_code == 403
    assert revoked_replay.json()["error"]["code"] == "finance_policy_access_denied"


def test_verified_person_identity_links_need_both_audiences_and_allow_mutual_unlink(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
    from uvse_api.domains.compliance.kyc.models import KycCase
    from uvse_api.domains.iam.grants.models import PlatformGrant
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
    from uvse_api.domains.iam.persons.models import (
        IdentityLinkRequest,
        IdentityPersonBinding,
        IdentityPersonEvent,
    )
    from uvse_api.domains.iam.persons.service import SqlPersonLinkAuthority
    from uvse_api.domains.notifications.inbox.models import NotificationInboxItem

    client_token, admin_token = token_urlsafe(32), token_urlsafe(32)
    now = datetime.now(UTC) - timedelta(seconds=1)
    with Session(pg_engine) as session, session.begin():
        identities = [
            Identity(
                email="linked-client@example.com",
                status="active",
                security_version=1,
                activated_at=now,
                email_verified_at=now,
            ),
            Identity(
                email="linked-admin@example.com",
                status="active",
                security_version=1,
                activated_at=now,
                email_verified_at=now,
            ),
        ]
        session.add_all(identities)
        session.flush()
        client_identity_id, admin_identity_id = identities[0].id, identities[1].id
        membership = Membership(
            user_id=identities[0].id,
            cbo_id=setup.cbo_id,
            cbo_kind="cbo",
            group_id=None,
            group_parent_id=None,
            state="active",
            starts_at=now,
        )
        grant = PlatformGrant(user_id=identities[1].id, status="active", starts_at=now)
        session.add_all([membership, grant])
        session.flush()
        sessions = [
            IdentitySession(
                user_id=identities[0].id,
                token_digest=hashlib.sha256(client_token.encode()).hexdigest(),
                audience="client",
                purpose="business",
                security_version=1,
                membership_id=membership.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            ),
            IdentitySession(
                user_id=identities[1].id,
                token_digest=hashlib.sha256(admin_token.encode()).hexdigest(),
                audience="admin",
                purpose="business",
                security_version=1,
                platform_grant_id=grant.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            ),
        ]
        session.add_all(sessions)
        session.flush()
        for identity, identity_session in zip(identities, sessions, strict=True):
            factor = MfaFactor(
                user_id=identity.id,
                enrollment_session_id=identity_session.id,
                state="verified",
                sealed_secret="encrypted-test-secret",
                created_at=now - timedelta(days=1),
                expires_at=now + timedelta(days=1),
                verified_at=now,
                last_counter=1,
                revision=1,
            )
            session.add(factor)
            session.flush()
            session.add(
                MfaSessionProof(
                    session_id=identity_session.id,
                    user_id=identity.id,
                    factor_id=factor.id,
                    factor_revision=1,
                    security_version=1,
                    audience=identity_session.audience,
                    method="totp",
                    verified_at=now,
                )
            )
            session.add(KycCase(user_id=identity.id, state="verified", revision=1, updated_at=now))
        legal = get_legal_policy(session)
        references = tuple(
            AcceptedLegalReference(
                document.id,
                document.document_type,
                document.version,
                document.content_hash,
                True,
            )
            for document in legal.current_documents()
        )
        legal.record_consents(identities[0].id, references, uuid4())
        legal.record_consents(identities[1].id, references, uuid4())

    client_headers = {"Authorization": f"Bearer {client_token}"}
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    unknown = setup.client.post(
        "/api/v1/client/identity-links",
        headers=client_headers,
        json={"target_email": "not-present@example.com", "target_audience": "admin"},
    )
    assert unknown.status_code == 202, unknown.text
    assert setup.client.get(
        "/api/v1/admin/identity-links/pending", headers=admin_headers
    ).json() == {"items": []}
    requested = setup.client.post(
        "/api/v1/client/identity-links",
        headers=client_headers,
        json={"target_email": "linked-admin@example.com", "target_audience": "admin"},
    )
    assert requested.status_code == 202, requested.text
    pending = setup.client.get("/api/v1/admin/identity-links/pending", headers=admin_headers)
    assert pending.status_code == 200, pending.text
    request_id = pending.json()["items"][0]["request_id"]
    accepted = setup.client.post(
        f"/api/v1/admin/identity-links/{request_id}/accept", headers=admin_headers
    )
    assert accepted.status_code == 200, accepted.text
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(IdentityPersonBinding)) == 2
        assert session.scalar(select(func.count()).select_from(IdentityPersonEvent)) == 2
        notification_count = session.scalar(select(func.count()).select_from(NotificationInboxItem))
        assert notification_count is not None and notification_count >= 3
        assert (
            SqlPersonLinkAuthority(session).shared_person(
                admin_identity_id,
                client_identity_id,
            )
            is not None
        )

    unlink = setup.client.post(
        "/api/v1/client/identity-links/unlink-request",
        headers=client_headers,
        json={"target_identity_id": str(admin_identity_id), "target_audience": "admin"},
    )
    assert unlink.status_code == 202, unlink.text
    admin_pending = setup.client.get("/api/v1/admin/identity-links/pending", headers=admin_headers)
    unlink_id = next(
        item["request_id"] for item in admin_pending.json()["items"] if item["kind"] == "unlink"
    )
    unlinked = setup.client.post(
        f"/api/v1/admin/identity-links/{unlink_id}/unlink-accept", headers=admin_headers
    )
    assert unlinked.status_code == 200, unlinked.text
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(IdentityPersonBinding)) == 1
        assert session.scalar(select(func.count()).select_from(IdentityPersonEvent)) == 3
        assert session.scalar(select(func.count()).select_from(IdentityLinkRequest)) == 2
        assert (
            SqlPersonLinkAuthority(session).shared_person(client_identity_id, admin_identity_id)
            is None
        )


def test_admin_finance_wallet_selection_stays_within_assigned_cbo(
    setup: Setup, pg_engine: Engine
) -> None:
    headers, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
    )
    with Session(pg_engine) as session, session.begin():
        branch_id = session.scalar(
            select(Organization.parent_id).where(Organization.id == setup.cbo_id)
        )
        assert branch_id is not None
        sibling = Organization(
            kind="cbo",
            name="Out of Scope CBO",
            parent_id=branch_id,
            parent_kind="branch",
        )
        session.add(sibling)
        session.flush()
        sibling_id = sibling.id

    own = setup.client.get("/api/v1/admin/finance", headers=headers)
    assert own.status_code == 200, own.text
    assert own.json()["wallet"]["organization_id"] == str(setup.cbo_id)
    denied = setup.client.get(
        "/api/v1/admin/finance",
        params={"organization_id": str(sibling_id)},
        headers=headers,
    )
    assert denied.status_code == 403
    assert (
        setup.client.get(
            "/api/v1/client/finance",
            headers=setup.admin_headers,
        ).status_code
        == 401
    )


def test_notification_inbox_isolated_by_identity_and_audience(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.iam.contracts import Audience
    from uvse_api.domains.iam.identities.service import create_identity
    from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
    from uvse_api.domains.notifications.inbox.models import NotificationInboxItem

    other_email = "another-admin@example.com"
    with Session(pg_engine) as session, session.begin():
        own_id = session.scalar(select(Identity.id).where(Identity.email == "admin@example.com"))
        assert own_id is not None
        other = create_identity(session, email=other_email, request_id=uuid4())
        queue = SqlEmailQueue(session, setup.crypto)
        queue.enqueue_notice(
            recipient="admin@example.com",
            notice_kind="wallet_pin.changed",
            resource_type="identity",
            resource_id=own_id,
            audience=Audience.ADMIN,
            request_id=uuid4(),
        )
        queue.enqueue_notice(
            recipient="admin@example.com",
            notice_kind="mfa.verified",
            resource_type="identity",
            resource_id=own_id,
            audience=Audience.ADMIN,
            request_id=uuid4(),
        )
        queue.enqueue_notice(
            recipient="admin@example.com",
            notice_kind="sessions.signed_in",
            resource_type="identity",
            resource_id=own_id,
            audience=Audience.CLIENT,
            request_id=uuid4(),
        )
        queue.enqueue_notice(
            recipient=other_email,
            notice_kind="mfa.verified",
            resource_type="identity",
            resource_id=other.id,
            audience=Audience.ADMIN,
            request_id=uuid4(),
        )
        other_notice = session.scalar(
            select(NotificationInboxItem.id).where(NotificationInboxItem.recipient_id == other.id)
        )
        assert other_notice is not None
        own_admin_notice = session.scalar(
            select(NotificationInboxItem.id).where(
                NotificationInboxItem.recipient_id == own_id,
                NotificationInboxItem.audience == Audience.ADMIN.value,
                NotificationInboxItem.notice_kind == "wallet_pin.changed",
            )
        )
        client_notice = session.scalar(
            select(NotificationInboxItem.id).where(
                NotificationInboxItem.recipient_id == own_id,
                NotificationInboxItem.audience == Audience.CLIENT.value,
            )
        )
        assert own_admin_notice is not None and client_notice is not None

    response = setup.client.get("/api/v1/admin/notifications?limit=1", headers=setup.admin_headers)
    assert response.status_code == 200, response.text
    assert response.json()["audience"] == "admin"
    assert response.json()["unread_count"] == 2
    assert len(response.json()["items"]) == 1

    own_read = setup.client.post(
        f"/api/v1/admin/notifications/{own_admin_notice}/read", headers=setup.admin_headers
    )
    assert own_read.status_code == 200, own_read.text
    repeated_read = setup.client.post(
        f"/api/v1/admin/notifications/{own_admin_notice}/read", headers=setup.admin_headers
    )
    assert repeated_read.json()["read_at"] == own_read.json()["read_at"]
    assert (
        setup.client.post(
            f"/api/v1/admin/notifications/{other_notice}/read", headers=setup.admin_headers
        ).status_code
        == 404
    )
    assert (
        setup.client.post(
            f"/api/v1/admin/notifications/{client_notice}/read", headers=setup.admin_headers
        ).status_code
        == 404
    )
    assert (
        setup.client.get("/api/v1/client/notifications", headers=setup.admin_headers).status_code
        == 401
    )
    marked_all = setup.client.post(
        "/api/v1/admin/notifications/read-all", headers=setup.admin_headers
    )
    assert marked_all.status_code == 200, marked_all.text
    assert marked_all.json() == {"updated_count": 1}
    final = setup.client.get("/api/v1/admin/notifications", headers=setup.admin_headers)
    assert final.json()["unread_count"] == 0
    archived = setup.client.post(
        f"/api/v1/admin/notifications/{own_admin_notice}/archive", headers=setup.admin_headers
    )
    assert archived.status_code == 200, archived.text
    assert archived.json()["id"] == str(own_admin_notice)
    assert (
        setup.client.post(
            f"/api/v1/admin/notifications/{other_notice}/archive", headers=setup.admin_headers
        ).status_code
        == 404
    )
    remaining = setup.client.get("/api/v1/admin/notifications", headers=setup.admin_headers)
    assert own_admin_notice not in {item["id"] for item in remaining.json()["items"]}


def test_actual_reviewer_session_expiry_after_private_case_wait_denies_without_review(
    setup: Setup, pg_engine: Engine
) -> None:
    import time
    from concurrent.futures import ThreadPoolExecutor

    from sqlalchemy import text

    from uvse_api.domains.compliance.kyc.models import KycCase, KycReview

    subject_id, _ = kyc_http_subject(setup, pg_engine)
    actor, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
        expires_in=0.8,
    )
    with Session(pg_engine) as blocker, ThreadPoolExecutor(max_workers=1) as pool:
        blocker.begin()
        blocker.scalar(select(KycCase).where(KycCase.user_id == UUID(subject_id)).with_for_update())
        future = pool.submit(
            setup.client.post,
            "/api/v1/admin/kyc/" + subject_id + "/review",
            headers=actor,
            json={"expected_revision": 1, "decision": "verified", "reason_code": "documents_match"},
        )
        try:
            waited = False
            for _ in range(100):
                with pg_engine.connect() as connection:
                    waited = bool(
                        connection.scalar(
                            text(
                                "SELECT count(*) FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND wait_event_type='Lock' AND query LIKE '%uvse_kyc_case%'"
                            )
                        )
                    )
                if waited:
                    break
                time.sleep(0.01)
            assert waited, "HTTP review did not reach an actual KYC row wait"
            blocker.execute(text("SELECT pg_sleep(1)"))
        finally:
            blocker.commit()
        response = future.result(timeout=10)
        assert response.status_code == 403, response.text
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(KycReview).where(KycReview.user_id == UUID(subject_id))) is None
        )
