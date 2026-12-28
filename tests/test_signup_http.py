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
from sqlalchemy import Engine, func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from uvse_api.api.journeys import application, security, transport
from uvse_api.core.config import Settings
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.compliance.contracts import LegalDocumentType
from uvse_api.domains.compliance.service import publish_document
from uvse_api.domains.finance.contributions.models import (
    ContributionObligation,
    ContributionPayment,
    ContributionSubscription,
)
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.wallets.destinations import (
    record_sandbox_withdrawal_destination,
    revoke_withdrawal_destination,
)
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.invitations.models import Invitation
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.registration.models import RegistrationReceipt
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.verification.models import EmailVerificationChallenge
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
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
    branch_id: UUID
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
        yield Setup(client, crypto, token, ids[2], ids[3], ids[1], ids[0])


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
    setup: Setup,
    pg_engine: Engine,
    *,
    role: str = "member",
    audience: str = "client",
    organization_id: UUID | None = None,
) -> tuple[str, str]:
    created = setup.client.post(
        "/api/v1/admin/invitations",
        headers=setup.admin_headers,
        json={
            "recipient_email": "new@example.com",
            "target_role": role,
            "organization_id": str(
                organization_id
                or {
                    "member": setup.cbo_id,
                    "foundation_admin": setup.foundation_id,
                    "branch_admin": setup.branch_id,
                    "cbo_admin": setup.cbo_id,
                    "group_leader": setup.group_id,
                }[role]
            ),
        },
    )
    assert created.status_code == 201, created.text
    invitation_id = created.json()["id"]
    proof = private_secret(pg_engine, setup.crypto, invitation_id)
    resolved = setup.client.post(
        "/api/v1/invitations/resolve",
        json={"proof": proof, "audience": audience, "email": "new@example.com"},
    )
    assert resolved.status_code == 200, resolved.text
    assert "new@example.com" not in resolved.text and proof not in created.text
    assert "assigned_email" not in resolved.json()
    return invitation_id, proof


def test_invitation_resolution_hides_recipient_mismatch(setup: Setup, pg_engine: Engine) -> None:
    _, proof = invite(setup, pg_engine)
    response = setup.client.post(
        "/api/v1/invitations/resolve",
        json={"proof": proof, "audience": "client", "email": "other@example.com"},
    )
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "invitation_unavailable"
    assert "new@example.com" not in response.text


def test_business_avatar_revision_requires_the_matching_owner_session(
    setup: Setup, pg_engine: Engine
) -> None:
    with Session(pg_engine) as session, session.begin():
        identity = session.scalars(
            select(Identity).where(Identity.email == "admin@example.com")
        ).one()
        identity.email_verified_at = datetime.now(UTC) - timedelta(seconds=1)
        session.add(
            Profile(
                user_id=identity.id,
                first_name="Test",
                last_name="Admin",
                phone="+254712345678",
                revision=1,
            )
        )
    admin_route = "/api/v1/admin/profile/avatar"
    authorized = setup.client.get(admin_route, headers=setup.admin_headers)
    assert authorized.status_code == 200, authorized.text
    assert authorized.json() == {"version": 0}
    assert authorized.headers["cache-control"] == "no-store"
    assert setup.client.get(admin_route).status_code == 401
    assert (
        setup.client.get("/api/v1/client/profile/avatar", headers=setup.admin_headers).status_code
        == 401
    )


@pytest.mark.parametrize(
    ("role", "audience"), [("member", "client"), ("foundation_admin", "admin")]
)
def test_invitation_can_prefill_only_from_valid_audience_bound_proof(
    setup: Setup, pg_engine: Engine, role: str, audience: str
) -> None:
    _, proof = invite(setup, pg_engine, role=role, audience=audience)
    payload = {"proof": proof, "audience": audience}

    resolved = setup.client.post("/api/v1/invitations/resolve", json=payload)
    assert resolved.status_code == 200
    assert resolved.json()["assigned_email"] == "new@example.com"
    assert resolved.json()["masked_email"] == "n***@example.com"
    assert resolved.headers["cache-control"] == "no-store"
    assert proof not in resolved.text

    for invalid_payload in (
        {**payload, "audience": "admin" if audience == "client" else "client"},
        {**payload, "proof": token_urlsafe(32)},
    ):
        unavailable = setup.client.post("/api/v1/invitations/resolve", json=invalid_payload)
        assert unavailable.status_code == 404
        assert "new@example.com" not in unavailable.text

    registered = setup.client.post(
        "/api/v1/auth/register",
        json=registration_body(setup, proof, audience),
        headers={"Idempotency-Key": token_urlsafe(24)},
    )
    assert registered.status_code == 201, registered.text
    consumed = setup.client.post("/api/v1/invitations/resolve", json=payload)
    assert consumed.status_code == 404
    assert "new@example.com" not in consumed.text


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
    assert first["purpose"] == "onboarding" and first["next_action"] == "complete_profile"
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
    assert state.json()["email_verified"] is True
    assert state.json()["verification"] is None
    assert state.json()["next_action"] == "complete_profile"
    assert state.json()["capabilities"]["profile"]
    assert state.json()["capabilities"]["complete"]
    with Session(pg_engine) as session:
        identity = session.get(Identity, UUID(first["user_id"]))
        assert identity is not None and identity.email_verified_at is not None
        assert (
            session.scalar(
                select(func.count())
                .select_from(EmailVerificationChallenge)
                .where(EmailVerificationChallenge.user_id == identity.id)
            )
            == 0
        )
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
        assert identity.email_verified_at is not None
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


def test_registration_accepts_eight_character_password(setup: Setup, pg_engine: Engine) -> None:
    _, proof = invite(setup, pg_engine)
    body = registration_body(setup, proof, "client")
    body["password"] = "Abcdef!8"
    response = setup.client.post(
        "/api/v1/auth/register",
        json=body,
        headers={"Idempotency-Key": token_urlsafe(24)},
    )
    assert response.status_code == 201, response.text


def test_password_reset_uses_generic_start_and_revokes_existing_session(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.iam.contracts import Audience
    from uvse_api.domains.iam.credentials.models import PasswordCredential
    from uvse_api.domains.iam.credentials.passwords import hash_password, verify_password
    from uvse_api.domains.iam.sessions.service import issue_onboarding_session

    original_password = "Initial synthetic password 2026!"
    with Session(pg_engine) as session, session.begin():
        identity = session.scalar(select(Identity).where(Identity.email == "admin@example.com"))
        assert identity is not None
        identity.email_verified_at = datetime.now(UTC)
        session.add(
            PasswordCredential(user_id=identity.id, password_hash=hash_password(original_password))
        )
        existing = issue_onboarding_session(
            session,
            user_id=identity.id,
            audience=Audience.ADMIN,
            request_id=uuid4(),
        )
        existing_token = existing.token.get_secret_value()
        identity_id = identity.id

    unknown = setup.client.post(
        "/api/v1/auth/password-reset/start",
        json={"email": "unknown@example.com", "audience": "admin"},
    )
    known = setup.client.post(
        "/api/v1/auth/password-reset/start",
        json={"email": "admin@example.com", "audience": "admin"},
    )
    assert unknown.status_code == known.status_code == 202
    assert set(unknown.json()) == set(known.json()) == {"challenge_id", "expires_at"}
    assert "unknown@example.com" not in unknown.text
    assert "admin@example.com" not in known.text

    challenge_id = known.json()["challenge_id"]
    code = private_secret(pg_engine, setup.crypto, challenge_id)
    completed = setup.client.post(
        "/api/v1/auth/password-reset/confirm",
        json={
            "challenge_id": challenge_id,
            "code": code,
            "new_password": "Abcdef!8",
        },
    )
    assert completed.status_code == 204, completed.text
    replay = setup.client.post(
        "/api/v1/auth/password-reset/confirm",
        json={
            "challenge_id": challenge_id,
            "code": code,
            "new_password": "Another!Password8",
        },
    )
    assert replay.status_code == 403
    old_session = setup.client.get(
        "/api/v1/onboarding/admin/state",
        headers={"Authorization": f"Bearer {existing_token}"},
    )
    assert old_session.status_code == 401
    with Session(pg_engine) as session:
        identity = session.get(Identity, identity_id)
        credential = session.get(PasswordCredential, identity_id)
        assert identity is not None and identity.security_version == 2
        assert credential is not None
        assert verify_password(credential.password_hash, "Abcdef!8")
        assert not verify_password(credential.password_hash, original_password)


def test_password_reset_rejects_code_after_five_failed_attempts(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.iam.credentials.models import PasswordCredential
    from uvse_api.domains.iam.credentials.passwords import hash_password

    with Session(pg_engine) as session, session.begin():
        identity = session.scalar(select(Identity).where(Identity.email == "admin@example.com"))
        assert identity is not None
        identity.email_verified_at = datetime.now(UTC)
        session.add(
            PasswordCredential(
                user_id=identity.id,
                password_hash=hash_password("Initial synthetic password 2026!"),
            )
        )
    started = setup.client.post(
        "/api/v1/auth/password-reset/start",
        json={"email": "admin@example.com", "audience": "admin"},
    )
    assert started.status_code == 202, started.text
    challenge_id = started.json()["challenge_id"]
    actual = private_secret(pg_engine, setup.crypto, challenge_id)
    wrong = "000000" if actual != "000000" else "999999"
    for _ in range(5):
        denied = setup.client.post(
            "/api/v1/auth/password-reset/confirm",
            json={
                "challenge_id": challenge_id,
                "code": wrong,
                "new_password": "Abcdef!8",
            },
        )
        assert denied.status_code == 403
    correct_after_lockout = setup.client.post(
        "/api/v1/auth/password-reset/confirm",
        json={
            "challenge_id": challenge_id,
            "code": actual,
            "new_password": "Abcdef!8",
        },
    )
    assert correct_after_lockout.status_code == 403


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

    cbo_admin_headers, _ = kyc_reviewer(
        pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo"
    )
    listed = setup.client.get(
        "/api/v1/admin/invitations",
        headers=cbo_admin_headers,
        params={"organization_id": str(setup.cbo_id)},
    )
    assert listed.status_code == 200, listed.text
    assert [row["id"] for row in listed.json()["invitations"]] == [invitation_id]

    sibling_cbo = setup.client.post(
        "/api/v1/admin/organizations",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"kind": "cbo", "name": "Invitation Scope CBO", "parent_id": str(setup.branch_id)},
    )
    assert sibling_cbo.status_code == 201, sibling_cbo.text
    foreign_invitation = setup.client.post(
        "/api/v1/admin/invitations",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "recipient_email": "foreign-invitation@example.com",
            "target_role": "member",
            "organization_id": sibling_cbo.json()["id"],
        },
    )
    assert foreign_invitation.status_code == 201, foreign_invitation.text
    foreign_id = foreign_invitation.json()["id"]
    denied_list = setup.client.get(
        "/api/v1/admin/invitations",
        headers=cbo_admin_headers,
        params={"organization_id": sibling_cbo.json()["id"]},
    )
    assert denied_list.status_code == 403
    denied_revoke = setup.client.post(
        f"/api/v1/admin/invitations/{foreign_id}/revoke",
        headers={**cbo_admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert denied_revoke.status_code == 403
    assert (
        setup.client.get(
            f"/api/v1/admin/invitations/{foreign_id}", headers=setup.admin_headers
        ).json()["state"]
        == "pending"
    )

    revoke_key = token_urlsafe(24)
    revoked = setup.client.post(
        f"/api/v1/admin/invitations/{invitation_id}/revoke",
        headers={**cbo_admin_headers, "Idempotency-Key": revoke_key},
    )
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["state"] == "revoked"
    replayed_revoke = setup.client.post(
        f"/api/v1/admin/invitations/{invitation_id}/revoke",
        headers={**cbo_admin_headers, "Idempotency-Key": revoke_key},
    )
    assert replayed_revoke.status_code == 200, replayed_revoke.text
    assert replayed_revoke.json() == revoked.json()
    invalidated = setup.client.post(
        "/api/v1/invitations/resolve",
        json={"proof": fresh, "audience": "client"},
    )
    assert invalidated.status_code == 404
    final_history = setup.client.get(
        f"/api/v1/admin/invitations/{invitation_id}/history", headers=setup.admin_headers
    )
    assert final_history.status_code == 200, final_history.text
    assert {item["action"] for item in final_history.json()["events"]} == {
        "invitation.created",
        "invitation.reissued",
        "invitation.revoked",
    }
    assert fresh not in final_history.text


@pytest.mark.parametrize(
    ("admin_role", "admin_organization_id", "admin_kind", "target_role", "target_id"),
    [
        ("foundation_admin", "foundation_id", "foundation", "foundation_admin", "foundation_id"),
        ("branch_admin", "branch_id", "branch", "cbo_admin", "cbo_id"),
        ("cbo_admin", "cbo_id", "cbo", "group_leader", "group_id"),
        ("group_leader", "group_id", "group", "member", "group_id"),
    ],
)
def test_invitation_lifecycle_is_available_to_each_scoped_admin_role(
    setup: Setup,
    pg_engine: Engine,
    admin_role: str,
    admin_organization_id: str,
    admin_kind: str,
    target_role: str,
    target_id: str,
) -> None:
    organization_id = getattr(setup, target_id)
    invitation_id, original_proof = invite(
        setup,
        pg_engine,
        role=target_role,
        audience="client" if target_role == "member" else "admin",
        organization_id=organization_id,
    )
    admin_headers, _ = kyc_reviewer(
        pg_engine,
        role=admin_role,
        organization_id=getattr(setup, admin_organization_id),
        kind=admin_kind,
    )

    listed = setup.client.get(
        "/api/v1/admin/invitations",
        headers=admin_headers,
        params={"organization_id": str(organization_id)},
    )
    assert listed.status_code == 200, listed.text
    assert [row["id"] for row in listed.json()["invitations"]] == [invitation_id]

    resend_key = token_urlsafe(24)
    resent = setup.client.post(
        f"/api/v1/admin/invitations/{invitation_id}/resend",
        headers={**admin_headers, "Idempotency-Key": resend_key},
    )
    assert resent.status_code == 200, resent.text
    assert resent.json()["revision"] == 2
    assert (
        setup.client.post(
            "/api/v1/invitations/resolve",
            json={
                "proof": original_proof,
                "audience": "client" if target_role == "member" else "admin",
                "email": "new@example.com",
            },
        ).status_code
        == 404
    )
    current_proof = private_secret(pg_engine, setup.crypto, invitation_id)

    revoke_key = token_urlsafe(24)
    revoked = setup.client.post(
        f"/api/v1/admin/invitations/{invitation_id}/revoke",
        headers={**admin_headers, "Idempotency-Key": revoke_key},
    )
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["state"] == "revoked"
    assert (
        setup.client.post(
            f"/api/v1/admin/invitations/{invitation_id}/revoke",
            headers={**admin_headers, "Idempotency-Key": revoke_key},
        ).json()
        == revoked.json()
    )
    assert (
        setup.client.post(
            "/api/v1/invitations/resolve",
            json={
                "proof": current_proof,
                "audience": "client" if target_role == "member" else "admin",
                "email": "new@example.com",
            },
        ).status_code
        == 404
    )
    history = setup.client.get(
        f"/api/v1/admin/invitations/{invitation_id}/history", headers=admin_headers
    )
    assert history.status_code == 200, history.text
    assert {row["action"] for row in history.json()["events"]} == {
        "invitation.created",
        "invitation.reissued",
        "invitation.revoked",
    }
    assert original_proof not in history.text and current_proof not in history.text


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
    assert state["email_verified"] is True and state["verification"] is None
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
    assert state["email_verified"] is True and state["verification"] is None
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
    assert state["email_verified"] is True and state["verification"] is None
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
    assert result["status"] == "not_submitted" and result["revision"] == 2
    assert "ciphertext" not in uploaded.text and "url" not in uploaded.text
    submitted = setup.client.post(
        base + "/kyc/submit",
        headers=headers,
        json={
            "document_set_type": "passport",
            "passport_number": "X1234567",
            "expected_revision": 2,
            "confirm_combined_sides": False,
        },
    )
    assert submitted.status_code == 200, submitted.text
    assert submitted.json()["status"] == "pending_verification"
    assert submitted.json()["revision"] == 3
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
    assert cases[0]["revision"] == 3 and cases[0]["document_count"] == 1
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
        json={"decision": "verified", "expected_revision": 3, "reason_code": "documents_match"},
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


def test_national_id_and_optional_kra_pin_require_private_review(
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
    base = "/api/v1/onboarding/client/kyc"
    image = BytesIO()
    Image.new("RGB", (10, 10), "green").save(image, format="PNG")
    for revision, document_type in enumerate(
        ("national_id_front", "national_id_back", "kra_pin_certificate")
    ):
        uploaded = setup.client.put(
            f"{base}/documents/{document_type}?expected_revision={revision}",
            headers={**headers, "Content-Type": "image/png"},
            content=image.getvalue(),
        )
        assert uploaded.status_code == 200, uploaded.text
        assert uploaded.json()["status"] == "not_submitted"

    submitted = setup.client.post(
        base + "/submit",
        headers=headers,
        json={
            "document_set_type": "national_id",
            "expected_revision": 3,
            "national_id_number": "12345678",
            "kra_pin": "A123456789B",
            "confirm_combined_sides": False,
        },
    )
    assert submitted.status_code == 200, submitted.text
    result = submitted.json()
    subject_id = registered["user_id"]
    assert result["status"] == "pending_verification" and result["revision"] == 4
    assert result["document_set_type"] == "national_id"
    assert result["has_national_id_number"] is True
    assert result["kra_pin_status"] == "pending_verification"
    assert result["has_kra_pin_certificate"] is True
    assert "12345678" not in submitted.text and "A123456789B" not in submitted.text

    reviewer_view = setup.client.get("/api/v1/admin/kyc/" + subject_id, headers=setup.admin_headers)
    assert reviewer_view.status_code == 200, reviewer_view.text
    assert "no-store" in reviewer_view.headers.get("cache-control", "")
    assert reviewer_view.json()["national_id_number"] == "12345678"
    assert reviewer_view.json()["kra_pin"] == "A123456789B"

    rejected_pin = setup.client.post(
        f"/api/v1/admin/kyc/{subject_id}/kra-pin-review",
        headers=setup.admin_headers,
        json={
            "decision": "needs_changes",
            "expected_revision": 4,
            "reason_code": "kra_certificate_mismatch",
            "manual_check_completed": True,
        },
    )
    assert rejected_pin.status_code == 200, rejected_pin.text
    assert rejected_pin.json()["status"] == "needs_changes"
    assert rejected_pin.json()["kra_pin_status"] == "needs_changes"
    replacement = setup.client.put(
        f"{base}/documents/kra_pin_certificate?expected_revision=5",
        headers={**headers, "Content-Type": "image/png"},
        content=image.getvalue(),
    )
    assert replacement.status_code == 200, replacement.text
    assert replacement.json()["status"] == "not_submitted"
    assert replacement.json()["kra_pin_status"] == "not_provided"
    resubmitted = setup.client.post(
        base + "/submit",
        headers=headers,
        json={
            "document_set_type": "national_id",
            "expected_revision": 6,
            "national_id_number": "12345678",
            "kra_pin": "A123456789B",
            "confirm_combined_sides": False,
        },
    )
    assert resubmitted.status_code == 200, resubmitted.text
    assert resubmitted.json()["status"] == "pending_verification"
    assert resubmitted.json()["revision"] == 7

    approved_pin = setup.client.post(
        f"/api/v1/admin/kyc/{subject_id}/kra-pin-review",
        headers=setup.admin_headers,
        json={
            "decision": "verified",
            "expected_revision": 7,
            "reason_code": "kra_pin_checker_active",
            "manual_check_completed": True,
        },
    )
    assert approved_pin.status_code == 200, approved_pin.text
    assert approved_pin.json()["kra_pin_status"] == "verified"
    assert approved_pin.json()["revision"] == 8
    approved_kyc = setup.client.post(
        f"/api/v1/admin/kyc/{subject_id}/review",
        headers=setup.admin_headers,
        json={
            "decision": "verified",
            "expected_revision": 8,
            "reason_code": "identity_documents_match",
        },
    )
    assert approved_kyc.status_code == 200, approved_kyc.text
    assert approved_kyc.json()["status"] == "verified"
    with Session(pg_engine) as session:
        audit_details = json.dumps(
            [record.details for record in session.scalars(select(AuditRecord))]
        )
        assert "12345678" not in audit_details and "A123456789B" not in audit_details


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
    assert state["email_verified"] is True and state["verification"] is None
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
        proof.verified_at = session.execute(select(func.clock_timestamp())).scalar_one()
        proof_session_id = proof.session_id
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
            queue.session.execute(
                text(
                    "UPDATE uvse_mfa_session_proof "
                    "SET verified_at = clock_timestamp() - INTERVAL '301 seconds' "
                    "WHERE session_id = :session_id"
                ),
                {"session_id": proof_session_id},
            )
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
    submitted = setup.client.post(
        "/api/v1/onboarding/client/kyc/submit",
        headers=headers,
        json={
            "document_set_type": "passport",
            "passport_number": "X1234567",
            "expected_revision": uploaded.json()["revision"],
            "confirm_combined_sides": False,
        },
    )
    assert submitted.status_code == 200, submitted.text
    return user_id, uploaded.json()["documents"][0]["id"]


def kyc_reviewer(
    pg_engine: Engine,
    *,
    role: str,
    organization_id: UUID,
    kind: str,
    expires_in: float = 600,
    email: str | None = None,
) -> tuple[dict[str, str], UUID | None]:
    """Trusted fixture of an existing real persisted selected Business authority."""
    token = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        identity = Identity(
            email=email or f"{uuid4()}@example.test",
            status="active",
            security_version=1,
            activated_at=clock,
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
    member_denial = setup.client.get("/api/v1/kyc/client/documents/" + asset_id, headers=member)
    assert member_denial.status_code == 403
    assert member_denial.json()["error"]["code"] == "access_denied"
    missing_asset_id = str(uuid4())
    missing_asset = setup.client.get(
        "/api/v1/kyc/client/documents/" + missing_asset_id, headers=member
    )
    assert missing_asset.status_code == 403
    assert missing_asset.json()["error"]["code"] == member_denial.json()["error"]["code"]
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
        denied_document = setup.client.get("/api/v1/kyc/admin/documents/" + asset_id, headers=actor)
        assert denied_document.status_code == 403
        assert denied_document.json()["error"]["code"] == "access_denied"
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
            json={"expected_revision": 2, "decision": "verified", "reason_code": "documents_match"},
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
        json={"expected_revision": 2, "decision": "verified", "reason_code": "documents_match"},
    )
    assert reviewed.status_code == 200, reviewed.text
    with Session(pg_engine) as session, session.begin():
        row = session.get(AdminAssignment, assignment_id)
        assert row
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        row.state = "revoked"
        row.revoked_at = clock
        row.version += 1
    revoked_denial = setup.client.get("/api/v1/kyc/admin/documents/" + asset_id, headers=allowed)
    assert revoked_denial.status_code == 403
    assert revoked_denial.json()["error"]["code"] == "access_denied"
    with Session(pg_engine) as session:
        denied_reads = list(
            session.scalars(
                select(AuditRecord).where(
                    AuditRecord.action == "compliance.kyc.document_access_denied",
                    AuditRecord.resource_type == "kyc_asset",
                    AuditRecord.resource_id == UUID(asset_id),
                )
            )
        )
        assert len(denied_reads) == 4
        assert {record.outcome for record in denied_reads} == {"denied"}
        assert all(
            record.actor_type == "user" and record.actor_id is not None for record in denied_reads
        )
        assert all(record.scope_id is None for record in denied_reads)
        assert all(record.details == {"reason_code": "access_denied"} for record in denied_reads)
        missing_asset_audit = session.scalars(
            select(AuditRecord).where(
                AuditRecord.action == "compliance.kyc.document_access_denied",
                AuditRecord.resource_type == "kyc_asset",
                AuditRecord.resource_id == UUID(missing_asset_id),
            )
        ).one()
        assert missing_asset_audit.actor_type == "user"
        assert missing_asset_audit.scope_id is None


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


def test_member_transfer_recipient_directory_is_cbo_scoped_but_lookup_is_foundation_scoped(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hmac

    from uvse_api.api.journeys import finance_requests
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.domains.finance.requests.models import FinanceRequestAllocation
    from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
    from uvse_api.domains.finance.wallets.service import (
        ensure_organization_wallet,
        ensure_personal_wallet,
    )
    from uvse_api.domains.iam.credentials.passwords import hash_password
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
    from uvse_api.domains.iam.profiles.models import Profile
    from uvse_api.domains.iam.wallet_pin.models import WalletPin
    from uvse_api.domains.organizations.models import Organization
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)

    sender_token = token_urlsafe(32)
    now = datetime.now(UTC) - timedelta(seconds=1)
    with Session(pg_engine) as session, session.begin():
        sender = Identity(
            email="member-transfer-sender@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        recipient = Identity(
            email="member-transfer-recipient@example.com",
            username="recipientxmember",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add_all((sender, recipient))
        session.flush()
        sender_membership = Membership(
            user_id=sender.id,
            cbo_id=setup.cbo_id,
            cbo_kind="cbo",
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        recipient_membership = Membership(
            user_id=recipient.id,
            cbo_id=setup.cbo_id,
            cbo_kind="cbo",
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        sibling_cbo = Organization(
            kind="cbo",
            name="Sibling finance transfer CBO",
            parent_id=setup.branch_id,
            parent_kind="branch",
        )
        session.add(sibling_cbo)
        session.flush()
        foundation_recipient = Identity(
            email="foundation-transfer-recipient@example.com",
            username="foundxfermember",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(foundation_recipient)
        session.flush()
        foundation_recipient_membership = Membership(
            user_id=foundation_recipient.id,
            cbo_id=sibling_cbo.id,
            cbo_kind="cbo",
            group_id=None,
            group_parent_id=None,
            state="active",
            starts_at=now,
        )
        unrelated_foundation = Organization(kind="foundation", name="Unrelated foundation")
        session.add(unrelated_foundation)
        session.flush()
        unrelated_branch = Organization(
            kind="branch",
            name="Unrelated branch",
            parent_id=unrelated_foundation.id,
            parent_kind="foundation",
        )
        session.add(unrelated_branch)
        session.flush()
        unrelated_cbo = Organization(
            kind="cbo",
            name="Unrelated CBO",
            parent_id=unrelated_branch.id,
            parent_kind="branch",
        )
        unrelated_recipient = Identity(
            email="unrelated-transfer-recipient@example.net",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add_all((unrelated_cbo, unrelated_recipient))
        session.flush()
        unrelated_recipient_membership = Membership(
            user_id=unrelated_recipient.id,
            cbo_id=unrelated_cbo.id,
            cbo_kind="cbo",
            group_id=None,
            group_parent_id=None,
            state="active",
            starts_at=now,
        )
        session.add_all(
            (
                sender_membership,
                recipient_membership,
                foundation_recipient_membership,
                unrelated_recipient_membership,
            )
        )
        session.flush()
        session.add_all(
            (
                Profile(
                    user_id=sender.id,
                    first_name="Sender",
                    middle_name=None,
                    last_name="Member",
                    phone="+254711111111",
                    revision=1,
                ),
                Profile(
                    user_id=recipient.id,
                    first_name="Recipient",
                    middle_name="Greek",
                    last_name="Member",
                    phone="+254722222222",
                    revision=1,
                ),
                Profile(
                    user_id=foundation_recipient.id,
                    first_name="Foundation",
                    middle_name="Transfer",
                    last_name="Recipient",
                    phone="+254733333333",
                    revision=1,
                ),
                Profile(
                    user_id=unrelated_recipient.id,
                    first_name="Unrelated",
                    middle_name=None,
                    last_name="Recipient",
                    phone="+254744444444",
                    revision=1,
                ),
                IdentitySession(
                    user_id=sender.id,
                    token_digest=hashlib.sha256(sender_token.encode()).hexdigest(),
                    audience="client",
                    purpose="business",
                    membership_id=sender_membership.id,
                    security_version=1,
                    created_at=now,
                    expires_at=now + timedelta(hours=1),
                ),
            )
        )
        sender_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest == hashlib.sha256(sender_token.encode()).hexdigest()
            )
        )
        assert sender_session is not None
        factor = MfaFactor(
            user_id=sender.id,
            enrollment_session_id=sender_session.id,
            state="verified",
            sealed_secret="test-encrypted-secret",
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
                session_id=sender_session.id,
                user_id=sender.id,
                factor_id=factor.id,
                factor_revision=1,
                security_version=1,
                audience="client",
                method="totp",
                verified_at=now,
            )
        )
        source_wallet = ensure_personal_wallet(session, identity_id=sender.id)
        recipient_wallet = ensure_personal_wallet(session, identity_id=recipient.id)
        foundation_recipient_wallet = ensure_personal_wallet(
            session, identity_id=foundation_recipient.id
        )
        sibling_cbo_scope = SqlOrganizationAuthority(session).scope(sibling_cbo.id)
        assert sibling_cbo_scope is not None
        foundation_cbo_wallet = ensure_organization_wallet(session, scope=sibling_cbo_scope)
        pin_digest = hmac.new(
            b"p" * 64,
            b"uvse.wallet-pin.v1\0" + sender.id.bytes + b"\0" + b"123456",
            hashlib.sha256,
        ).hexdigest()
        session.add(
            WalletPin(
                user_id=sender.id,
                password_hash=hash_password(pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        cash = ensure_account(
            session,
            code="finance:test:member-split-cash",
            name="Member split test cash",
            account_type="asset",
            normal_side="debit",
        )
        funding_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.funded",
            resource_type="finance_wallet",
            resource_id=source_wallet.id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="finance.test.member_split_funding",
            source_id=uuid4(),
            audit_record_id=funding_audit.id,
            lines=(
                JournalLine(cash, "debit", 5_000),
                JournalLine(source_wallet.ledger_account_id, "credit", 5_000),
            ),
        )
        legal = get_legal_policy(session)
        legal.record_consents(
            sender.id,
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
        sender_id, recipient_id, source_wallet_id = sender.id, recipient.id, source_wallet.id
        recipient_wallet_id = recipient_wallet.id
        recipient_account_number = recipient_wallet.account_number
        foundation_recipient_id = foundation_recipient.id
        foundation_recipient_wallet_id = foundation_recipient_wallet.id
        foundation_cbo_wallet_id = foundation_cbo_wallet.id
        foundation_cbo_account_number = foundation_cbo_wallet.account_number
        unrelated_recipient_id = unrelated_recipient.id

    headers = {"Authorization": f"Bearer {sender_token}"}
    recipients = setup.client.get("/api/v1/client/finance/recipients", headers=headers)
    assert recipients.status_code == 200, recipients.text
    assert recipients.json()["items"] == [
        {
            "member_id": str(recipient_id),
            "display_name": "Recipient Greek Member",
            "group_id": str(setup.group_id),
        }
    ]
    assert "@example.com" not in recipients.text
    assert "+254" not in recipients.text

    lookup_response = setup.client.post(
        "/api/v1/finance/recipients/lookup",
        params={"audience": "client"},
        headers=headers,
        json={
            "source_wallet_id": str(source_wallet_id),
            "identifier": "member-transfer-recipient@example.com",
        },
    )
    assert lookup_response.status_code == 200, lookup_response.text
    assert lookup_response.headers["cache-control"] == "no-store"
    lookup_items = lookup_response.json()["items"]
    assert len(lookup_items) == 1
    assert lookup_items[0]["wallet_id"] == str(recipient_wallet_id)
    assert lookup_items[0]["account_number"] == recipient_account_number
    assert lookup_items[0]["currency"] == "KES"
    assert lookup_items[0]["username"] == "recipientxmember"
    assert "member-transfer-recipient@example.com" not in lookup_response.text

    foundation_lookup = setup.client.post(
        "/api/v1/finance/recipients/lookup",
        params={"audience": "client"},
        headers=headers,
        json={
            "source_wallet_id": str(source_wallet_id),
            "identifier": "foundation-transfer-recipient@example.com",
        },
    )
    assert foundation_lookup.status_code == 200, foundation_lookup.text
    assert [item["wallet_id"] for item in foundation_lookup.json()["items"]] == [
        str(foundation_recipient_wallet_id)
    ]

    for identifier in ("RECIPIENTXMEMBER", recipient_account_number.replace("-", "")):
        by_identifier = setup.client.post(
            "/api/v1/finance/recipients/lookup",
            params={"audience": "client"},
            headers=headers,
            json={"source_wallet_id": str(source_wallet_id), "identifier": identifier},
        )
        assert by_identifier.status_code == 200, by_identifier.text
        assert [item["wallet_id"] for item in by_identifier.json()["items"]] == [
            str(recipient_wallet_id)
        ]

    selected_wallet_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(source_wallet_id),
            "destination_wallet_id": str(recipient_wallet_id),
            "amount_minor": "1000",
        },
    )
    assert selected_wallet_quote.status_code == 201, selected_wallet_quote.text
    assert selected_wallet_quote.json()["destination_account_number"] == recipient_account_number

    foundation_member_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(source_wallet_id),
            "destination_member_id": str(foundation_recipient_id),
            "amount_minor": "1000",
        },
    )
    assert foundation_member_quote.status_code == 201, foundation_member_quote.text
    assert foundation_member_quote.json()["destination_wallet_id"] == str(
        foundation_recipient_wallet_id
    )
    foundation_transfer = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"quote_id": foundation_member_quote.json()["quote_id"], "wallet_pin": "123456"},
    )
    assert foundation_transfer.status_code == 201, foundation_transfer.text
    assert foundation_transfer.json()["state"] == "posted"

    organization_lookup = setup.client.post(
        "/api/v1/finance/recipients/lookup",
        params={"audience": "client"},
        headers=headers,
        json={
            "source_wallet_id": str(source_wallet_id),
            "identifier": foundation_cbo_account_number,
        },
    )
    assert organization_lookup.status_code == 200, organization_lookup.text
    assert [item["wallet_id"] for item in organization_lookup.json()["items"]] == [
        str(foundation_cbo_wallet_id)
    ]
    organization_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(source_wallet_id),
            "destination_wallet_id": str(foundation_cbo_wallet_id),
            "amount_minor": "500",
        },
    )
    assert organization_quote.status_code == 201, organization_quote.text
    organization_transfer = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"quote_id": organization_quote.json()["quote_id"], "wallet_pin": "123456"},
    )
    assert organization_transfer.status_code == 201, organization_transfer.text
    assert organization_transfer.json()["state"] == "posted"

    unrelated_lookup = setup.client.post(
        "/api/v1/finance/recipients/lookup",
        params={"audience": "client"},
        headers=headers,
        json={
            "source_wallet_id": str(source_wallet_id),
            "identifier": "unrelated-transfer-recipient@example.net",
        },
    )
    assert unrelated_lookup.status_code == 200, unrelated_lookup.text
    assert unrelated_lookup.json()["items"] == []
    assert "unrelated-transfer-recipient@example.net" not in unrelated_lookup.text
    unrelated_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(source_wallet_id),
            "destination_member_id": str(unrelated_recipient_id),
            "amount_minor": "1000",
        },
    )
    assert unrelated_quote.status_code == 422, unrelated_quote.text
    assert unrelated_quote.json()["error"]["code"] == "finance_destination_invalid"

    destinations = setup.client.get("/api/v1/client/finance/transfer-destinations", headers=headers)
    assert destinations.status_code == 200, destinations.text
    branch_destination = next(
        item for item in destinations.json()["items"] if item["organization_kind"] == "branch"
    )
    assert branch_destination["organization_id"]
    branch_admin_headers, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=UUID(branch_destination["organization_id"]),
        kind="branch",
    )
    branch_overview = setup.client.get(
        "/api/v1/admin/finance",
        params={"organization_id": branch_destination["organization_id"]},
        headers=branch_admin_headers,
    )
    assert branch_overview.status_code == 200, branch_overview.text
    assert branch_overview.json()["wallet"]["owner_kind"] == "branch"
    branch_lookup = setup.client.post(
        "/api/v1/finance/recipients/lookup",
        params={"audience": "admin"},
        headers=branch_admin_headers,
        json={
            "source_wallet_id": branch_destination["wallet_id"],
            "identifier": "member-transfer-recipient@example.com",
        },
    )
    assert branch_lookup.status_code == 200, branch_lookup.text
    assert [item["wallet_id"] for item in branch_lookup.json()["items"]] == [
        str(recipient_wallet_id)
    ]
    for role, organization_id, kind in (
        ("foundation_admin", setup.foundation_id, "foundation"),
        ("cbo_admin", setup.cbo_id, "cbo"),
        ("group_leader", setup.group_id, "group"),
    ):
        other_admin_headers, _ = kyc_reviewer(
            pg_engine,
            role=role,
            organization_id=organization_id,
            kind=kind,
        )
        denied_lookup = setup.client.post(
            "/api/v1/finance/recipients/lookup",
            params={"audience": "admin"},
            headers=other_admin_headers,
            json={
                "source_wallet_id": branch_destination["wallet_id"],
                "identifier": "member-transfer-recipient@example.com",
            },
        )
        assert denied_lookup.status_code == 403, denied_lookup.text

    with Session(pg_engine) as session, session.begin():
        sibling_branch = Organization(
            kind="branch",
            name="Sibling finance lookup branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
        )
        session.add(sibling_branch)
        session.flush()
        sibling_branch_id = sibling_branch.id
    sibling_branch_headers, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=sibling_branch_id,
        kind="branch",
    )
    sibling_branch_denial = setup.client.post(
        "/api/v1/finance/recipients/lookup",
        params={"audience": "admin"},
        headers=sibling_branch_headers,
        json={
            "source_wallet_id": branch_destination["wallet_id"],
            "identifier": "member-transfer-recipient@example.com",
        },
    )
    assert sibling_branch_denial.status_code == 403, sibling_branch_denial.text
    assert sibling_branch_denial.json()["error"]["code"] == "finance_branch_source_unavailable"
    assert "member-transfer-recipient@example.com" not in sibling_branch_denial.text

    platform_denied_lookup = setup.client.post(
        "/api/v1/finance/recipients/lookup",
        params={"audience": "admin"},
        headers=setup.admin_headers,
        json={
            "source_wallet_id": branch_destination["wallet_id"],
            "identifier": "member-transfer-recipient@example.com",
        },
    )
    assert platform_denied_lookup.status_code == 403, platform_denied_lookup.text
    branch_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(source_wallet_id),
            "destination_wallet_id": branch_destination["wallet_id"],
            "amount_minor": "1000",
        },
    )
    assert branch_quote.status_code == 201, branch_quote.text
    assert branch_quote.json()["platform_fee_minor"] == "0"
    foundation_allocation_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(source_wallet_id),
            "amount_minor": "1000",
            "allocations": [
                {"destination_member_id": str(foundation_recipient_id), "amount_minor": 500},
                {"destination_wallet_id": branch_destination["wallet_id"], "amount_minor": 500},
            ],
        },
    )
    assert foundation_allocation_quote.status_code == 201, foundation_allocation_quote.text
    foundation_allocation_transfer = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "quote_id": foundation_allocation_quote.json()["quote_id"],
            "wallet_pin": "123456",
        },
    )
    assert foundation_allocation_transfer.status_code == 201, foundation_allocation_transfer.text
    assert foundation_allocation_transfer.json()["state"] == "posted"
    split_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(source_wallet_id),
            "amount_minor": "2500",
            "allocations": [
                {"destination_wallet_id": str(recipient_wallet_id), "amount_minor": 1000},
                {
                    "destination_wallet_id": branch_destination["wallet_id"],
                    "amount_minor": 1500,
                },
            ],
        },
    )
    assert split_quote.status_code == 201, split_quote.text
    assert [leg["amount_minor"] for leg in split_quote.json()["allocations"]] == [
        "1000",
        "1500",
    ]
    transfer = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"quote_id": split_quote.json()["quote_id"], "wallet_pin": "123456"},
    )
    assert transfer.status_code == 201, transfer.text
    assert transfer.json()["state"] == "posted"
    with Session(pg_engine) as session:
        request_id = UUID(transfer.json()["request_id"])
        persisted_legs = list(
            session.scalars(
                select(FinanceRequestAllocation)
                .where(FinanceRequestAllocation.request_id == request_id)
                .order_by(FinanceRequestAllocation.leg_number)
            )
        )
        assert [leg.amount_minor for leg in persisted_legs] == [1_000, 1_500]
        recipient_wallet = session.scalar(
            select(FinanceWallet).where(FinanceWallet.identity_id == recipient_id)
        )
        assert recipient_wallet is not None
        recipient_balance = session.get(FinanceWalletBalance, recipient_wallet.id)
        branch_balance = session.get(FinanceWalletBalance, UUID(branch_destination["wallet_id"]))
        foundation_member_balance = session.get(
            FinanceWalletBalance, foundation_recipient_wallet_id
        )
        foundation_cbo_balance = session.get(FinanceWalletBalance, foundation_cbo_wallet_id)
        assert recipient_balance is not None and recipient_balance.posted_minor == 1_000
        assert branch_balance is not None and branch_balance.posted_minor == 2_000
        assert (
            foundation_member_balance is not None
            and foundation_member_balance.posted_minor == 1_500
        )
        assert foundation_cbo_balance is not None and foundation_cbo_balance.posted_minor == 500
        with pytest.raises(DBAPIError):
            with session.begin_nested():
                session.execute(
                    update(FinanceRequestAllocation)
                    .where(FinanceRequestAllocation.request_id == request_id)
                    .values(amount_minor=1)
                )
        inbox_notices = list(
            session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.recipient_id == recipient_id,
                    NotificationInboxItem.notice_kind == "finance.transfer.posted",
                )
            )
        )
        assert len(inbox_notices) == 1
    percentage_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(source_wallet_id),
            "amount_minor": "2500",
            "allocations": [
                {"destination_member_id": str(recipient_id), "basis_points": 5000},
                {
                    "destination_wallet_id": branch_destination["wallet_id"],
                    "basis_points": 5000,
                },
            ],
        },
    )
    assert percentage_quote.status_code == 201, percentage_quote.text
    assert [leg["amount_minor"] for leg in percentage_quote.json()["allocations"]] == [
        "1250",
        "1250",
    ]

    quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(source_wallet_id),
            "destination_member_id": str(recipient_id),
            "amount_minor": "2500",
        },
    )
    assert quote.status_code == 201, quote.text
    assert quote.json()["destination_wallet_id"]
    assert quote.json()["platform_fee_minor"] == "0"
    assert quote.json()["required_source_approvals"] == 0

    invalid = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(source_wallet_id),
            "destination_member_id": str(sender_id),
            "amount_minor": "2500",
        },
    )
    assert invalid.status_code == 422


def test_client_finance_quote_waits_for_membership_revocation_lock(
    setup: Setup, pg_engine: Engine
) -> None:
    import time
    from concurrent.futures import ThreadPoolExecutor

    from sqlalchemy import text

    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
    from uvse_api.domains.finance.policies.models import FinanceQuote
    from uvse_api.domains.finance.wallets.service import ensure_personal_wallet

    member_token = token_urlsafe(32)
    now = datetime.now(UTC) - timedelta(seconds=1)
    with Session(pg_engine) as session, session.begin():
        member = Identity(
            email="finance-membership-lock@example.com",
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
        wallet = ensure_personal_wallet(session, identity_id=member.id)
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
        member_id, membership_id, wallet_id = member.id, membership.id, wallet.id

    # Build the ASGI app before entering the worker thread. The request itself uses
    # the real PostgreSQL-backed route and waits on the exact membership row.
    app = create_app()
    app.openapi()

    def create_quote() -> int:
        with TestClient(app) as client:
            response = client.post(
                "/api/v1/client/finance/quotes",
                headers={
                    "Authorization": f"Bearer {member_token}",
                    "Idempotency-Key": token_urlsafe(24),
                },
                json={
                    "operation": "withdrawal",
                    "source_wallet_id": str(wallet_id),
                    "amount_minor": "100",
                    "recipient_phone": "+254712345678",
                },
            )
            return response.status_code

    with Session(pg_engine) as blocker, ThreadPoolExecutor(max_workers=1) as pool:
        blocker.begin()
        blocker.scalar(select(Membership).where(Membership.id == membership_id).with_for_update())
        future = pool.submit(create_quote)
        try:
            waited = False
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                with pg_engine.connect() as connection:
                    waited = bool(
                        connection.scalar(
                            text(
                                "SELECT count(*) FROM pg_stat_activity "
                                "WHERE pid<>pg_backend_pid() AND wait_event_type='Lock' "
                                "AND query LIKE '%uvse_membership%'"
                            )
                        )
                    )
                if waited or future.done():
                    break
                time.sleep(0.02)
            assert waited, "HTTP quote request did not wait on the active membership row"
            blocker.execute(
                update(Membership)
                .where(Membership.id == membership_id)
                .values(state="revoked", revoked_at=func.clock_timestamp(), version=2)
            )
        finally:
            blocker.commit()
        assert future.result(timeout=10) == 403

    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceQuote)
                .where(FinanceQuote.actor_id == member_id)
            )
            == 0
        )


def test_withdrawal_quote_requires_current_verification_for_the_exact_wallet(
    setup: Setup, pg_engine: Engine
) -> None:
    headers, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    foreign_headers, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    href = "/api/v1/client/finance"
    wallet = setup.client.get(href, headers=headers).json()["wallet"]
    foreign_wallet = setup.client.get(href, headers=foreign_headers).json()["wallet"]
    phone = "+254712345678"

    def make_quote():
        return setup.client.post(
            f"{href}/quotes",
            headers={**headers, "Idempotency-Key": token_urlsafe(24)},
            json={
                "operation": "withdrawal",
                "source_wallet_id": wallet["wallet_id"],
                "amount_minor": "100",
                "recipient_phone": phone,
            },
        )

    denied = make_quote()
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "finance_withdrawal_destination_unverified"

    with Session(pg_engine) as session, session.begin():
        record_sandbox_withdrawal_destination(
            session, setup.crypto, wallet_id=UUID(foreign_wallet["wallet_id"]), phone=phone
        )
    assert make_quote().status_code == 409

    with Session(pg_engine) as session, session.begin():
        first = record_sandbox_withdrawal_destination(
            session, setup.crypto, wallet_id=UUID(wallet["wallet_id"]), phone=phone
        )
        replay = record_sandbox_withdrawal_destination(
            session, setup.crypto, wallet_id=UUID(wallet["wallet_id"]), phone=phone
        )
        destination_id = first.id
        assert replay.id == destination_id
        audit = session.get(AuditRecord, first.verification_audit_id)
        assert audit is not None
        assert audit.action == "finance.withdrawal_destination.sandbox_verified"
        assert phone not in str(audit.details)

    quote = make_quote()
    assert quote.status_code == 201, quote.text
    assert phone not in quote.text
    assert quote.json()["recipient_preview"] == "••••••5678"
    quote_id = quote.json()["quote_id"]
    with pytest.raises(DBAPIError, match="(?:withdrawal|finance) quote .+ is immutable"):
        with Session(pg_engine) as session, session.begin():
            session.execute(
                text(
                    "UPDATE uvse_finance_quote SET withdrawal_destination_id = NULL WHERE id = :id"
                ),
                {"id": UUID(quote_id)},
            )
    with pytest.raises(DBAPIError, match="withdrawal destination evidence is immutable"):
        with Session(pg_engine) as session, session.begin():
            session.execute(
                text("DELETE FROM uvse_finance_withdrawal_destination WHERE id = :id"),
                {"id": destination_id},
            )
    url = f"{href}/quotes/{quote_id}/validate"
    assert setup.client.post(url, headers=headers).json()["valid"] is True
    with Session(pg_engine) as session, session.begin():
        revoke_withdrawal_destination(session, destination_id)
        replacement = record_sandbox_withdrawal_destination(
            session, setup.crypto, wallet_id=UUID(wallet["wallet_id"]), phone=phone
        )
        assert replacement.id != destination_id
    response = setup.client.post(url, headers=headers)
    assert response.status_code == 200, response.text
    assert response.json() == {"valid": False, "reason": "authorization_changed"}
    assert make_quote().status_code == 201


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
        for wallet_id in (personal_wallet_id, group_wallet_id):
            record_sandbox_withdrawal_destination(
                session, setup.crypto, wallet_id=wallet_id, phone="+254712345678"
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
            "recipient_phone": "+254712345678",
        },
    )
    assert withdrawal.status_code == 201, withdrawal.text
    withdrawal_json = withdrawal.json()
    assert withdrawal_json["amount_minor"] == "20100"
    assert withdrawal_json["platform_fee_minor"] == "402"
    assert withdrawal_json["provider_charge_minor"] == "0"
    assert withdrawal_json["total_debit_minor"] == "20502"
    assert withdrawal_json["required_source_approvals"] == 0
    assert withdrawal_json["recipient_preview"] == "••••••5678"
    assert "+254712345678" not in withdrawal.text
    replay = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers=headers,
        json={
            "operation": "withdrawal",
            "source_wallet_id": str(personal_wallet_id),
            "amount_minor": "20100",
            "recipient_phone": "+254712345678",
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
            "recipient_phone": "+254712345678",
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
            "recipient_phone": "+254712345678",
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
            "recipient_phone": "+254712345678",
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
        assert (
            session.scalar(
                select(func.count()).select_from(FinanceHold).where(FinanceHold.state == "active")
            )
            == 0
        )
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
    from uvse_api.api.journeys.completion import CompletionWorkflow
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
    from uvse_api.domains.finance.ledger.models import FinanceAccount
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.domains.finance.policies.debit_limits import authorize_wallet_debit
    from uvse_api.domains.finance.policies.models import FinanceDebitLimitPolicy
    from uvse_api.domains.finance.requests.models import FinanceApprovalDecision, FinanceRequest
    from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
    from uvse_api.domains.finance.wallets.service import (
        ensure_organization_wallet,
        ensure_personal_wallet,
    )
    from uvse_api.domains.iam.credentials.passwords import hash_password
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
    from uvse_api.domains.iam.profiles.models import Profile
    from uvse_api.domains.iam.wallet_pin.models import WalletPin
    from uvse_api.domains.organizations.models import ExecutiveAppointment
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    settings = Settings(
        environment="test",
        proof_encryption_key=SecretStr(base64.urlsafe_b64encode(os.urandom(32)).decode()),
        proof_integrity_key=SecretStr("i" * 64),
        wallet_pin_peppers={"v1": SecretStr("p" * 64)},
        private_asset_encryption_key=SecretStr(base64.urlsafe_b64encode(os.urandom(32)).decode()),
        daraja_sandbox_enabled=True,
        daraja_consumer_key=SecretStr("sandbox-consumer"),
        daraja_consumer_secret=SecretStr("sandbox-secret"),
        daraja_initiator_name="sandbox-initiator",
        daraja_security_credential=SecretStr("sandbox-credential"),
        daraja_business_shortcode="600000",
        daraja_callback_base_url="https://api.example.test",
        daraja_maximum_amount_minor=10_000_000,
    )
    monkeypatch.setattr(application, "get_settings", lambda: settings)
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
    original_completion_budget = CompletionWorkflow.budget

    def expanded_budget(
        workflow: CompletionWorkflow,
        operation: str,
        subject: str,
        *,
        limit: int = 10,
    ) -> None:
        original_completion_budget(workflow, operation, subject, limit=100)

    monkeypatch.setattr(CompletionWorkflow, "budget", expanded_budget)
    with Session(pg_engine) as session, session.begin():
        policy_admin_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest
                == hashlib.sha256(setup.admin_token.encode()).hexdigest()
            )
        )
        assert policy_admin_session is not None
        clock = session.scalar(select(func.clock_timestamp()))
        assert clock is not None
        policy_admin_factor = MfaFactor(
            user_id=policy_admin_session.user_id,
            enrollment_session_id=policy_admin_session.id,
            state="verified",
            sealed_secret="test-encrypted-secret",
            created_at=clock - timedelta(days=1),
            expires_at=clock + timedelta(days=1),
            verified_at=clock,
            last_counter=1,
            revision=1,
        )
        session.add(policy_admin_factor)
        session.flush()
        session.add(
            MfaSessionProof(
                session_id=policy_admin_session.id,
                user_id=policy_admin_session.user_id,
                factor_id=policy_admin_factor.id,
                factor_revision=1,
                security_version=policy_admin_session.security_version,
                audience="admin",
                method="totp",
                verified_at=clock,
            )
        )
    approval_policy_draft = setup.client.post(
        "/api/v1/admin/finance/policies/approval/drafts",
        headers=setup.admin_headers,
        json={
            "expected_version": 1,
            "approval_ttl_seconds": 4_200,
            "tiers": [
                {"minimum_amount_minor": 0, "additional_approvals": 0},
                {"minimum_amount_minor": 10_000, "additional_approvals": 1},
            ],
        },
    )
    assert approval_policy_draft.status_code == 201, approval_policy_draft.text
    approval_policy = approval_policy_draft.json()
    published_approval_policy = setup.client.post(
        f"/api/v1/admin/finance/policies/approval/{approval_policy['policy_id']}/publish",
        headers=setup.admin_headers,
        json={"expected_version": approval_policy["version"]},
    )
    assert published_approval_policy.status_code == 200, published_approval_policy.text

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
        session.add(
            Profile(
                user_id=member.id,
                first_name="Finance",
                middle_name=None,
                last_name="Member",
                phone="+254733333333",
                revision=1,
            )
        )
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
        group_wallet_id, cbo_wallet_id, personal_wallet_id, member_user_id, member_membership_id = (
            group_wallet.id,
            cbo_wallet.id,
            personal_wallet.id,
            member.id,
            membership.id,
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

    second_approver_headers, second_assignment_id = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    assert second_assignment_id is not None
    with Session(pg_engine) as session, session.begin():
        second_approver_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest
                == hashlib.sha256(
                    second_approver_headers["Authorization"].split(" ", 1)[1].encode()
                ).hexdigest()
            )
        )
        assert second_approver_session is not None
        second_approver = session.get(Identity, second_approver_session.user_id)
        assert second_approver is not None
        second_approver.email = f"finance-second-approver-{second_approver.id}@example.com"
        clock = session.scalar(select(func.clock_timestamp()))
        assert clock is not None
        second_factor = MfaFactor(
            user_id=second_approver_session.user_id,
            enrollment_session_id=second_approver_session.id,
            state="verified",
            sealed_secret="test-encrypted-secret",
            created_at=clock - timedelta(days=1),
            expires_at=clock + timedelta(days=1),
            verified_at=clock,
            last_counter=1,
            revision=1,
        )
        session.add(second_factor)
        session.flush()
        session.add(
            MfaSessionProof(
                session_id=second_approver_session.id,
                user_id=second_approver_session.user_id,
                factor_id=second_factor.id,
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
    assert all(
        not {"posted_minor", "held_minor", "available_minor"}.intersection(item)
        for item in destinations.json()["items"]
    )
    with Session(pg_engine) as session:
        cbo = session.get(Organization, setup.cbo_id)
        assert cbo is not None and cbo.parent_id is not None
        branch_id = cbo.parent_id
    assert {item["organization_id"] for item in destinations.json()["items"]} == {
        str(branch_id),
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
    assert quote.json()["required_source_approvals"] == 2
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
    assert request_json["required_approvals"] == 2
    assert request_json["platform_fee_minor"] == "0"
    assert (
        datetime.fromisoformat(request_json["expires_at"])
        - datetime.fromisoformat(request_json["created_at"])
    ) == timedelta(seconds=4_200)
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
    assert decision.json()["request"]["state"] == "pending_approval"
    assert decision.json()["completed_approvals"] == 1
    with Session(pg_engine) as session:
        group_balance = session.get(FinanceWalletBalance, group_wallet_id)
        request_row = session.get(FinanceRequest, UUID(request_id))
        assert group_balance is not None and request_row is not None
        assert (group_balance.posted_minor, group_balance.held_minor) == (30_000, 10_000)
        assert request_row.state == "pending_approval" and request_row.journal_batch_id is None
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceApprovalDecision)
                .where(FinanceApprovalDecision.request_id == UUID(request_id))
            )
            == 1
        )

    second_decision = setup.client.post(
        f"/api/v1/admin/finance/requests/{request_id}/decision",
        headers={**second_approver_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"approve": True},
    )
    assert second_decision.status_code == 200, second_decision.text
    assert second_decision.json()["request"]["state"] == "posted"
    assert second_decision.json()["completed_approvals"] == 2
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
            == 2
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

    short_ttl_draft = setup.client.post(
        "/api/v1/admin/finance/policies/approval/drafts",
        headers=setup.admin_headers,
        json={
            "expected_version": 2,
            "approval_ttl_seconds": 2,
            "tiers": [
                {"minimum_amount_minor": 0, "additional_approvals": 0},
                {"minimum_amount_minor": 10_000, "additional_approvals": 1},
            ],
        },
    )
    assert short_ttl_draft.status_code == 201, short_ttl_draft.text
    short_ttl_policy = short_ttl_draft.json()
    short_ttl_publish = setup.client.post(
        f"/api/v1/admin/finance/policies/approval/{short_ttl_policy['policy_id']}/publish",
        headers=setup.admin_headers,
        json={"expected_version": 3},
    )
    assert short_ttl_publish.status_code == 200, short_ttl_publish.text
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

    restored_ttl_draft = setup.client.post(
        "/api/v1/admin/finance/policies/approval/drafts",
        headers=setup.admin_headers,
        json={
            "expected_version": short_ttl_publish.json()["version"],
            "approval_ttl_seconds": 259_200,
            "tiers": [
                {"minimum_amount_minor": 0, "additional_approvals": 0},
                {"minimum_amount_minor": 10_000, "additional_approvals": 1},
            ],
        },
    )
    assert restored_ttl_draft.status_code == 201, restored_ttl_draft.text
    restored_ttl_policy = restored_ttl_draft.json()
    restored_ttl_publish = setup.client.post(
        f"/api/v1/admin/finance/policies/approval/{restored_ttl_policy['policy_id']}/publish",
        headers=setup.admin_headers,
        json={"expected_version": restored_ttl_policy["version"]},
    )
    assert restored_ttl_publish.status_code == 200, restored_ttl_publish.text
    assert restored_ttl_publish.json()["approval_ttl_seconds"] == 259_200

    obligation_response = setup.client.post(
        "/api/v1/admin/finance/contributions/obligations",
        headers=setup.admin_headers,
        json={
            "organization_id": str(setup.cbo_id),
            "title": "Verified member contribution",
            "target_minor": "4000",
            "due_at": (datetime.now(UTC) + timedelta(days=4)).isoformat(),
        },
    )
    assert obligation_response.status_code == 201, obligation_response.text
    obligation_id = obligation_response.json()["obligation_id"]
    member_id = member_user_id
    invitation = setup.client.post(
        f"/api/v1/admin/finance/contributions/{obligation_id}/subscriptions",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"membership_id": str(member_membership_id)},
    )
    assert invitation.status_code == 201, invitation.text
    assert invitation.json()["state"] == "invited"
    client_invitation = setup.client.post(
        f"/api/v1/client/finance/contributions/{obligation_id}/invitation",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"accept": True},
    )
    assert client_invitation.status_code == 200, client_invitation.text
    assert client_invitation.json()["state"] == "requested"
    pending_summary = setup.client.get(
        "/api/v1/client/finance/contributions", headers=member_headers
    )
    pending_item = next(
        item for item in pending_summary.json()["items"] if item["obligation_id"] == obligation_id
    )
    assert pending_item["subscription_state"] == "requested"
    assert pending_item["assigned_minor"] is None
    assert pending_item["can_pay"] is False
    approved = setup.client.post(
        f"/api/v1/admin/finance/contribution-subscriptions/{invitation.json()['subscription_id']}/decision",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"action": "approve", "assigned_amount_minor": "3000"},
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["state"] == "active"
    from uvse_api.api.journeys.finance_contribution_reminders import (
        dispatch_contribution_reminders,
    )
    from uvse_api.infrastructure.security.proofs import ProofProtector

    reminder_protector = ProofProtector(
        settings.proof_encryption_key.get_secret_value(),
        settings.proof_integrity_key.get_secret_value(),
    )
    other_member_token = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        from uvse_api.domains.finance.contributions.models import ContributionReminder

        reminder_rows = list(
            session.scalars(
                select(ContributionReminder)
                .where(ContributionReminder.obligation_id == UUID(obligation_id))
                .order_by(ContributionReminder.lead_time_seconds.desc())
            )
        )
        assert [row.lead_time_seconds for row in reminder_rows] == [259200, 86400, 21600, 3600]
        assert all(row.state == "pending" for row in reminder_rows)
        subscription_id = session.scalar(
            select(ContributionSubscription.id).where(
                ContributionSubscription.obligation_id == UUID(obligation_id),
                ContributionSubscription.member_id == member_id,
            )
        )
        assert subscription_id is not None
        email_count_before_reminder = session.scalar(
            select(func.count()).where(
                EmailDelivery.resource_id == subscription_id,
                EmailDelivery.template == "notification",
                EmailDelivery.audience == "client",
            )
        )
        assert email_count_before_reminder is not None
        reminder_now = session.scalar(select(func.clock_timestamp()))
        assert reminder_now is not None
        reminder_rows[0].scheduled_at = reminder_now - timedelta(seconds=1)
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    start_together = Barrier(2)

    def dispatch_after_barrier() -> int:
        start_together.wait(timeout=10)
        return dispatch_contribution_reminders(pg_engine, reminder_protector)

    with ThreadPoolExecutor(max_workers=2) as executor:
        concurrent_results = list(executor.map(lambda _: dispatch_after_barrier(), range(2)))
    assert sum(concurrent_results) == 1
    assert dispatch_contribution_reminders(pg_engine, reminder_protector) == 0
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(func.count()).where(
                    NotificationInboxItem.recipient_id == member_id,
                    NotificationInboxItem.notice_kind == "finance.contribution.deadline_72h",
                )
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    EmailDelivery.resource_id == subscription_id,
                    EmailDelivery.template == "notification",
                    EmailDelivery.audience == "client",
                )
            )
            == email_count_before_reminder + 1
        )
    limited_assignment = setup.client.post(
        f"/api/v1/admin/finance/contribution-subscriptions/{invitation.json()['subscription_id']}/decision",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"action": "approve", "assigned_amount_minor": "1500"},
    )
    assert limited_assignment.status_code == 200, limited_assignment.text
    over_assignment_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(personal_wallet_id),
            "destination_wallet_id": str(cbo_wallet_id),
            "amount_minor": "2000",
        },
    )
    assert over_assignment_quote.status_code == 201, over_assignment_quote.text
    over_assignment = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "quote_id": over_assignment_quote.json()["quote_id"],
            "wallet_pin": "123456",
            "contribution_obligation_id": obligation_id,
        },
    )
    assert over_assignment.status_code == 409, over_assignment.text
    assert (
        over_assignment.json()["error"]["code"]
        == "finance_contribution_member_amount_exceeds_remaining"
    )
    full_assignment = setup.client.post(
        f"/api/v1/admin/finance/contribution-subscriptions/{invitation.json()['subscription_id']}/decision",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"action": "approve", "assigned_amount_minor": "3000"},
    )
    assert full_assignment.status_code == 200, full_assignment.text

    join_obligation = setup.client.post(
        "/api/v1/admin/finance/contributions/obligations",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "organization_id": str(setup.cbo_id),
            "title": "Member requested contribution",
            "target_minor": "1000",
            "due_at": (datetime.now(UTC) + timedelta(days=2)).isoformat(),
        },
    )
    assert join_obligation.status_code == 201, join_obligation.text
    join_id = join_obligation.json()["obligation_id"]
    join_key = token_urlsafe(24)
    join_request = setup.client.post(
        f"/api/v1/client/finance/contributions/{join_id}/join",
        headers={**member_headers, "Idempotency-Key": join_key},
    )
    assert join_request.status_code == 201, join_request.text
    assert join_request.json()["state"] == "requested"
    join_replay = setup.client.post(
        f"/api/v1/client/finance/contributions/{join_id}/join",
        headers={**member_headers, "Idempotency-Key": join_key},
    )
    assert join_replay.status_code == 201
    assert join_replay.json() == join_request.json()
    subscriber_page = setup.client.get(
        f"/api/v1/admin/finance/contributions/{join_id}/subscriptions",
        headers={"Authorization": f"Bearer {setup.admin_token}"},
    )
    assert subscriber_page.status_code == 200, subscriber_page.text
    assert [item["member_id"] for item in subscriber_page.json()["items"]] == [str(member_id)]
    assert subscriber_page.json()["items"][0]["display_name"] == "Finance Member"
    join_approval = setup.client.post(
        f"/api/v1/admin/finance/contribution-subscriptions/{join_request.json()['subscription_id']}/decision",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"action": "approve", "assigned_amount_minor": "1000"},
    )
    assert join_approval.status_code == 200, join_approval.text
    assert join_approval.json()["state"] == "active"

    decline_obligation = setup.client.post(
        "/api/v1/admin/finance/contributions/obligations",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "organization_id": str(setup.cbo_id),
            "title": "Declined contribution invitation",
            "target_minor": "1000",
            "due_at": (datetime.now(UTC) + timedelta(days=2)).isoformat(),
        },
    )
    assert decline_obligation.status_code == 201, decline_obligation.text
    decline_id = decline_obligation.json()["obligation_id"]
    decline_invitation = setup.client.post(
        f"/api/v1/admin/finance/contributions/{decline_id}/subscriptions",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"membership_id": str(member_membership_id)},
    )
    assert decline_invitation.status_code == 201, decline_invitation.text
    declined = setup.client.post(
        f"/api/v1/client/finance/contributions/{decline_id}/invitation",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"accept": False},
    )
    assert declined.status_code == 200, declined.text
    assert declined.json()["state"] == "declined"

    split_contribution_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(personal_wallet_id),
            "amount_minor": "1000",
            "allocations": [
                {"destination_wallet_id": str(cbo_wallet_id), "amount_minor": 600},
                {"destination_wallet_id": str(group_wallet_id), "amount_minor": 400},
            ],
        },
    )
    assert split_contribution_quote.status_code == 201, split_contribution_quote.text
    with Session(pg_engine) as session:
        from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
        from uvse_api.domains.finance.wallets.models import FinanceWalletBalance

        before_balances: dict[UUID, tuple[int, int]] = {}
        for wallet_id in (personal_wallet_id, cbo_wallet_id, group_wallet_id):
            balance = session.get(FinanceWalletBalance, wallet_id)
            assert balance is not None
            before_balances[wallet_id] = (balance.posted_minor, balance.held_minor)
        before_journal_count = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
    split_contribution_payload = {
        "quote_id": split_contribution_quote.json()["quote_id"],
        "wallet_pin": "123456",
        "contribution_obligation_id": obligation_id,
    }
    split_contribution = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json=split_contribution_payload,
    )
    assert split_contribution.status_code == 409, split_contribution.text
    assert split_contribution.json()["error"]["code"] == "finance_contribution_split_not_allowed"
    with Session(pg_engine) as session:
        from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
        from uvse_api.domains.finance.policies.models import FinanceQuote
        from uvse_api.domains.finance.requests.models import FinanceRequest
        from uvse_api.domains.finance.wallets.models import FinanceWalletBalance

        rejected_quote_id = UUID(split_contribution_quote.json()["quote_id"])
        rejected_quote = session.get(FinanceQuote, rejected_quote_id)
        assert rejected_quote is not None and rejected_quote.state == "issued"
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceRequest)
                .where(FinanceRequest.quote_id == rejected_quote_id)
            )
            == 0
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionPayment)
                .where(ContributionPayment.obligation_id == UUID(obligation_id))
            )
            == 0
        )
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == before_journal_count
        )
        actual_balances: dict[UUID, tuple[int, int]] = {}
        for wallet_id in before_balances:
            balance = session.get(FinanceWalletBalance, wallet_id)
            assert balance is not None
            actual_balances[wallet_id] = (balance.posted_minor, balance.held_minor)
        assert actual_balances == before_balances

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
    personal_transfer_headers = {**member_headers, "Idempotency-Key": token_urlsafe(24)}
    personal_transfer_payload = {
        "quote_id": personal_quote.json()["quote_id"],
        "wallet_pin": "123456",
        "contribution_obligation_id": obligation_id,
    }
    personal_transfer = setup.client.post(
        "/api/v1/client/finance/requests",
        headers=personal_transfer_headers,
        json=personal_transfer_payload,
    )
    assert personal_transfer.status_code == 201, personal_transfer.text
    assert personal_transfer.json()["state"] == "posted"
    replayed_contribution = setup.client.post(
        "/api/v1/client/finance/requests",
        headers=personal_transfer_headers,
        json=personal_transfer_payload,
    )
    assert replayed_contribution.status_code == 201
    assert replayed_contribution.json() == personal_transfer.json()
    conflicting_contribution_replay = setup.client.post(
        "/api/v1/client/finance/requests",
        headers=personal_transfer_headers,
        json={**personal_transfer_payload, "contribution_obligation_id": join_id},
    )
    assert conflicting_contribution_replay.status_code == 409
    assert conflicting_contribution_replay.json()["error"]["code"] == "idempotency_payload_conflict"
    with Session(pg_engine) as session:
        obligation = session.get(ContributionObligation, UUID(obligation_id))
        payment = session.scalar(
            select(ContributionPayment).where(
                ContributionPayment.request_id == UUID(personal_transfer.json()["request_id"])
            )
        )
        assert obligation is not None and obligation.state == "open"
        assert obligation.version == 2
        assert payment is not None and payment.amount_minor == 2_000
        assert payment.journal_batch_id == UUID(personal_transfer.json()["journal_batch_id"])
        payment_notice = session.scalar(
            select(NotificationInboxItem).where(
                NotificationInboxItem.recipient_id == payment.payer_id,
                NotificationInboxItem.notice_kind == "finance.contribution.paid",
                NotificationInboxItem.resource_id == payment.id,
            )
        )
        assert payment_notice is not None and payment_notice.audience == "client"

    overpayment_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(personal_wallet_id),
            "destination_wallet_id": str(cbo_wallet_id),
            "amount_minor": "2000",
        },
    )
    assert overpayment_quote.status_code == 201, overpayment_quote.text
    overpayment = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "quote_id": overpayment_quote.json()["quote_id"],
            "wallet_pin": "123456",
            "contribution_obligation_id": obligation_id,
        },
    )
    assert overpayment.status_code == 409, overpayment.text
    assert (
        overpayment.json()["error"]["code"]
        == "finance_contribution_member_amount_exceeds_remaining"
    )

    with Session(pg_engine) as session, session.begin():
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
            resource_id=personal_wallet_id,
            request_id=uuid4(),
            outcome="success",
        )
        personal_wallet = session.scalar(
            select(FinanceWallet).where(FinanceWallet.id == personal_wallet_id)
        )
        assert personal_wallet is not None
        post_journal(
            session,
            source_type="finance.test.personal_funding",
            source_id=uuid4(),
            audit_record_id=funding_audit.id,
            lines=(
                JournalLine(cash, "debit", 1_000),
                JournalLine(personal_wallet.ledger_account_id, "credit", 1_000),
            ),
        )
    final_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(personal_wallet_id),
            "destination_wallet_id": str(cbo_wallet_id),
            "amount_minor": "1000",
        },
    )
    assert final_quote.status_code == 201, final_quote.text
    final_payment = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "quote_id": final_quote.json()["quote_id"],
            "wallet_pin": "123456",
            "contribution_obligation_id": obligation_id,
        },
    )
    assert final_payment.status_code == 201, final_payment.text
    assert final_payment.json()["state"] == "posted"
    payment_history_path = f"/api/v1/client/finance/contributions/{obligation_id}/payments"
    first_history_page = setup.client.get(
        payment_history_path,
        headers=member_headers,
        params={"limit": 1},
    )
    assert first_history_page.status_code == 200, first_history_page.text
    first_history = first_history_page.json()
    assert len(first_history["items"]) == 1
    assert first_history["items"][0]["amount_minor"] in {"1000", "2000"}
    assert first_history["has_more"] is True
    assert first_history["next_before_payment_id"] == first_history["items"][0]["payment_id"]
    assert "payer_display_name" not in first_history["items"][0]
    second_history_page = setup.client.get(
        payment_history_path,
        headers=member_headers,
        params={
            "limit": 1,
            "before_payment_id": first_history["next_before_payment_id"],
        },
    )
    assert second_history_page.status_code == 200, second_history_page.text
    second_history = second_history_page.json()
    assert len(second_history["items"]) == 1
    assert second_history["items"][0]["payment_id"] != first_history["items"][0]["payment_id"]
    assert second_history["items"][0]["amount_minor"] in {"1000", "2000"}
    assert second_history["has_more"] is False
    admin_history_page = setup.client.get(
        f"/api/v1/admin/finance/contributions/{obligation_id}/payments",
        headers=setup.admin_headers,
    )
    assert admin_history_page.status_code == 200, admin_history_page.text
    admin_history = admin_history_page.json()
    assert {item["payment_id"] for item in admin_history["items"]} == {
        first_history["items"][0]["payment_id"],
        second_history["items"][0]["payment_id"],
    }
    assert {item["payer_display_name"] for item in admin_history["items"]} == {"Finance Member"}
    with Session(pg_engine) as session:
        obligation = session.get(ContributionObligation, UUID(obligation_id))
        assert obligation is not None and obligation.state == "open"
        assert obligation.target_minor == 4_000
        assert (
            session.scalar(
                select(func.sum(ContributionPayment.amount_minor)).where(
                    ContributionPayment.obligation_id == UUID(obligation_id)
                )
            )
            == 3_000
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    NotificationInboxItem.recipient_id
                    == session.scalar(
                        select(Identity.id).where(
                            Identity.email == "finance-request-member@example.com"
                        )
                    ),
                    NotificationInboxItem.notice_kind == "finance.contribution.paid",
                )
            )
            == 2
        )
    with Session(pg_engine) as session, session.begin():
        from uvse_api.domains.finance.contributions.models import ContributionReminder

        reminder_now = session.scalar(select(func.clock_timestamp()))
        assert reminder_now is not None
        other_member = Identity(
            email="finance-reminder-member@example.com",
            status="active",
            security_version=1,
            activated_at=reminder_now,
        )
        session.add(other_member)
        session.flush()
        other_member_id = other_member.id
        session.add(
            Profile(
                user_id=other_member.id,
                first_name="Reminder",
                middle_name=None,
                last_name="Member",
                phone="+254733333334",
                revision=1,
            )
        )
        other_membership = Membership(
            user_id=other_member.id,
            cbo_id=setup.cbo_id,
            cbo_kind="cbo",
            group_id=None,
            group_parent_id=None,
            state="active",
            starts_at=reminder_now,
        )
        session.add(other_membership)
        session.flush()
        other_client_session = IdentitySession(
            user_id=other_member.id,
            token_digest=hashlib.sha256(other_member_token.encode()).hexdigest(),
            audience="client",
            purpose="business",
            security_version=1,
            credential_generation=1,
            created_at=reminder_now,
            expires_at=reminder_now + timedelta(hours=1),
            assignment_id=None,
            platform_grant_id=None,
            membership_id=other_membership.id,
        )
        session.add(other_client_session)
        session.flush()
        other_factor = MfaFactor(
            user_id=other_member.id,
            enrollment_session_id=other_client_session.id,
            state="verified",
            sealed_secret="test-encrypted-secret",
            created_at=reminder_now - timedelta(days=1),
            expires_at=reminder_now + timedelta(days=1),
            verified_at=reminder_now,
            last_counter=1,
            revision=1,
        )
        session.add(other_factor)
        session.flush()
        session.add(
            MfaSessionProof(
                session_id=other_client_session.id,
                user_id=other_member.id,
                factor_id=other_factor.id,
                factor_revision=1,
                security_version=1,
                audience="client",
                method="totp",
                verified_at=reminder_now,
            )
        )
        other_legal = get_legal_policy(session)
        other_legal.record_consents(
            other_member.id,
            tuple(
                AcceptedLegalReference(
                    document.id,
                    document.document_type,
                    document.version,
                    document.content_hash,
                    True,
                )
                for document in other_legal.current_documents()
            ),
            uuid4(),
        )
        other_subscription_id = uuid4()
        decision_audit = append_audit(
            session,
            actor_type="system",
            action="finance.contribution.test.approved",
            resource_type="finance_contribution_subscription",
            resource_id=other_subscription_id,
            scope_id=setup.cbo_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "contribution_subscription", "state": "active"},
        )
        session.add(
            ContributionSubscription(
                id=other_subscription_id,
                obligation_id=UUID(obligation_id),
                member_id=other_member.id,
                state="active",
                assigned_amount_minor=1_000,
                invited_by=None,
                invitation_audit_id=None,
                decision_audit_id=decision_audit.id,
                invited_at=None,
                requested_at=reminder_now,
                responded_at=reminder_now,
                decided_at=reminder_now,
            )
        )

        next_reminder = session.scalar(
            select(ContributionReminder)
            .where(
                ContributionReminder.obligation_id == UUID(obligation_id),
                ContributionReminder.lead_time_seconds == 86400,
            )
            .with_for_update()
        )
        assert next_reminder is not None
        reminder_now = session.scalar(select(func.clock_timestamp()))
        assert reminder_now is not None
        next_reminder.scheduled_at = reminder_now - timedelta(seconds=1)
    assert dispatch_contribution_reminders(pg_engine, reminder_protector) == 1
    with Session(pg_engine) as session:
        next_reminder = session.scalar(
            select(ContributionReminder).where(
                ContributionReminder.obligation_id == UUID(obligation_id),
                ContributionReminder.lead_time_seconds == 86400,
            )
        )
        assert next_reminder is not None and next_reminder.state == "completed"
        assert (
            session.scalar(
                select(func.count()).where(
                    NotificationInboxItem.recipient_id == member_id,
                    NotificationInboxItem.notice_kind == "finance.contribution.deadline_24h",
                )
            )
            == 0
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    NotificationInboxItem.recipient_id == other_member_id,
                    NotificationInboxItem.notice_kind == "finance.contribution.deadline_24h",
                )
            )
            == 1
        )
    member_contributions = setup.client.get(
        "/api/v1/client/finance/contributions", headers=member_headers
    )
    assert member_contributions.status_code == 200, member_contributions.text
    member_obligation = next(
        item
        for item in member_contributions.json()["items"]
        if item["obligation_id"] == obligation_id
    )
    assert member_obligation["paid_minor"] == "3000"
    assert member_obligation["remaining_minor"] == "1000"
    assert member_obligation["member_remaining_minor"] == "0"
    assert member_obligation["can_pay"] is False
    assert member_obligation["state"] == "open"
    with Session(pg_engine) as session:
        personal_balance = session.get(FinanceWalletBalance, personal_wallet_id)
        cbo_balance = session.get(FinanceWalletBalance, cbo_wallet_id)
        assert personal_balance is not None and cbo_balance is not None
        assert (personal_balance.posted_minor, personal_balance.held_minor) == (0, 0)
        assert (cbo_balance.posted_minor, cbo_balance.held_minor) == (13_000, 0)

    from sqlalchemy.orm import sessionmaker

    from uvse_api.api.journeys.finance_payouts import dispatch_next_payout
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.finance.reconciliation.models import FinanceProviderStatementResult
    from uvse_api.domains.finance.reconciliation.service import (
        NormalizedProviderStatementRecord,
        import_provider_statement,
        reconcile_provider_statement,
    )
    from uvse_api.domains.finance.requests.models import (
        FinancePayoutIntent,
        FinanceProviderEvent,
        FinanceRequest,
        FinanceStatusQuery,
    )
    from uvse_api.infrastructure.security.proofs import ProofProtector
    from uvse_api.integrations.payments.providers import PayoutAcceptance

    def reconcile_statement_record(
        session: Session,
        *,
        provider_key: str,
        statement_reference: str,
        record_kind: str,
        provider_reference: str,
        direction: str,
        amount_minor: int,
    ) -> FinanceProviderStatementResult:
        now = datetime.now(UTC)
        import_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.provider_statement.import",
            resource_type="finance_provider_statement",
            request_id=uuid4(),
            outcome="success",
        )
        batch = import_provider_statement(
            session,
            provider_key=provider_key,
            statement_reference=statement_reference,
            source_sha256=hashlib.sha256(statement_reference.encode()).hexdigest(),
            window_start=now - timedelta(days=1),
            window_end=now + timedelta(seconds=1),
            imported_audit_id=import_audit.id,
            records=(
                NormalizedProviderStatementRecord(
                    line_number=1,
                    record_kind=record_kind,
                    provider_reference=provider_reference,
                    direction=direction,
                    amount_minor=amount_minor,
                    currency="KES",
                    occurred_at=now,
                ),
            ),
        )
        run_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.provider_statement.reconcile",
            resource_type="finance_provider_statement",
            resource_id=batch.id,
            request_id=uuid4(),
            outcome="success",
        )
        run = reconcile_provider_statement(
            session,
            batch_id=batch.id,
            run_reference=f"run-{statement_reference}",
            audit_record_id=run_audit.id,
        )
        result = session.scalar(
            select(FinanceProviderStatementResult).where(
                FinanceProviderStatementResult.run_id == run.id
            )
        )
        assert result is not None
        return result

    def reconcile_empty_statement_window(
        session: Session, *, provider_key: str, statement_reference: str
    ):
        now = datetime.now(UTC)
        import_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.provider_statement.import_empty_window",
            resource_type="finance_provider_statement",
            request_id=uuid4(),
            outcome="success",
        )
        batch = import_provider_statement(
            session,
            provider_key=provider_key,
            statement_reference=statement_reference,
            source_sha256=hashlib.sha256(statement_reference.encode()).hexdigest(),
            window_start=now - timedelta(days=1),
            window_end=now + timedelta(seconds=1),
            imported_audit_id=import_audit.id,
            records=(),
        )
        run_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.provider_statement.reconcile_empty_window",
            resource_type="finance_provider_statement",
            resource_id=batch.id,
            request_id=uuid4(),
            outcome="success",
        )
        run = reconcile_provider_statement(
            session,
            batch_id=batch.id,
            run_reference=f"run-{statement_reference}",
            audit_record_id=run_audit.id,
        )
        return session.scalars(
            select(FinanceProviderStatementResult).where(
                FinanceProviderStatementResult.run_id == run.id
            )
        ).all()

    withdrawal_crypto = ProofProtector(
        settings.proof_encryption_key.get_secret_value(),
        settings.proof_integrity_key.get_secret_value(),
    )

    with Session(pg_engine) as session, session.begin():
        cash = session.scalar(
            select(FinanceAccount).where(
                FinanceAccount.code == "finance:test:transfer-request-cash"
            )
        )
        personal_wallet = session.get(FinanceWallet, personal_wallet_id)
        assert cash is not None and personal_wallet is not None
        funding_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.withdrawal_funding",
            resource_type="finance_wallet",
            resource_id=personal_wallet_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="finance.test.withdrawal_funding",
            source_id=uuid4(),
            audit_record_id=funding_audit.id,
            lines=(
                JournalLine(cash.id, "debit", 100_000),
                JournalLine(personal_wallet.ledger_account_id, "credit", 100_000),
            ),
        )

        record_sandbox_withdrawal_destination(
            session, withdrawal_crypto, wallet_id=personal_wallet_id, phone="+254712345678"
        )
        record_sandbox_withdrawal_destination(
            session, withdrawal_crypto, wallet_id=group_wallet_id, phone="+254799000111"
        )
        high_value_destination = record_sandbox_withdrawal_destination(
            session, withdrawal_crypto, wallet_id=group_wallet_id, phone="+254799000222"
        )
        high_value_destination_id = high_value_destination.id

    withdrawal_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "withdrawal",
            "source_wallet_id": str(personal_wallet_id),
            "amount_minor": "20100",
            "recipient_phone": "+254712345678",
        },
    )
    assert withdrawal_quote.status_code == 201, withdrawal_quote.text
    assert withdrawal_quote.json()["recipient_preview"] == "••••••5678"
    withdrawal_response = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"quote_id": withdrawal_quote.json()["quote_id"], "wallet_pin": "123456"},
    )
    assert withdrawal_response.status_code == 201, withdrawal_response.text
    withdrawal_json = withdrawal_response.json()
    assert withdrawal_json["operation"] == "withdrawal"
    assert withdrawal_json["state"] == "approved"
    assert withdrawal_json["destination_wallet_id"] is None
    assert withdrawal_json["platform_fee_minor"] == "402"
    assert "+254712345678" not in withdrawal_response.text

    with Session(pg_engine) as session:
        request_row = session.get(FinanceRequest, UUID(withdrawal_json["request_id"]))
        assert request_row is not None
        payout = session.scalar(
            select(FinancePayoutIntent).where(FinancePayoutIntent.request_id == request_row.id)
        )
        assert payout is not None and payout.state == "ready"
        payout_id = payout.id
        callback_token = withdrawal_crypto.open(
            payout.callback_token_ciphertext,
            f"finance.payout.callback:{request_row.id}",
        )

    dispatched_phones: list[str] = []

    class AcceptedSandboxProvider:
        provider_key = "mpesa_daraja_b2c"

        def initiate_payout(self, instruction):
            dispatched_phones.append(instruction.phone_number)
            assert instruction.phone_number == "254712345678"
            assert instruction.amount_minor == 20_100
            return PayoutAcceptance(
                state="processing",
                originator_conversation_id="originator-123",
                conversation_id="conversation-456",
            )

    sessions = sessionmaker(pg_engine, expire_on_commit=False)
    dispatched_id = dispatch_next_payout(sessions, AcceptedSandboxProvider(), withdrawal_crypto)
    assert dispatched_id == payout_id
    callback_path = f"/api/v1/integrations/payments/mpesa/callback/{callback_token}"
    timeout_callback = setup.client.post(f"{callback_path}/timeout")
    assert timeout_callback.status_code == 200
    query_url = f"/api/v1/client/finance/withdrawals/{withdrawal_json['request_id']}/status-query"
    query_key = token_urlsafe(24)
    owner_query_headers = {**member_headers, "Idempotency-Key": query_key}
    queued_query = setup.client.post(query_url, headers=owner_query_headers)
    assert queued_query.status_code == 202, queued_query.text
    assert queued_query.json()["state"] == "queued"
    replayed_query = setup.client.post(query_url, headers=owner_query_headers)
    assert replayed_query.status_code == 202
    assert replayed_query.json() == queued_query.json()
    foreign_query = setup.client.post(
        query_url,
        headers={
            "Authorization": f"Bearer {other_member_token}",
            "Idempotency-Key": token_urlsafe(24),
        },
    )
    assert foreign_query.status_code == 404
    admin_client_query = setup.client.post(
        query_url,
        headers={
            "Authorization": f"Bearer {setup.admin_token}",
            "Idempotency-Key": token_urlsafe(24),
        },
    )
    assert admin_client_query.status_code == 401

    from uvse_api.api.journeys.finance_payouts import dispatch_next_status_query
    from uvse_api.integrations.payments.providers import StatusQueryAcceptance

    class AcceptedStatusSandboxProvider:
        provider_key = "mpesa_daraja_b2c"

        def query_status(self, instruction):
            assert instruction.original_conversation_id == "originator-123"
            return StatusQueryAcceptance(
                originator_conversation_id="status-originator-123",
                conversation_id="status-conversation-456",
            )

    query_id = dispatch_next_status_query(
        sessions, AcceptedStatusSandboxProvider(), withdrawal_crypto
    )
    assert query_id == UUID(queued_query.json()["query_id"])
    callback_body = {
        "Result": {
            "ResultType": 0,
            "ResultCode": 0,
            "ResultDesc": "The service request is processed successfully.",
            "OriginatorConversationID": "status-originator-123",
            "ConversationID": "status-conversation-456",
            "ResultParameters": {
                "ResultParameter": [
                    {"Key": "TransactionStatus", "Value": "Completed"},
                    {"Key": "Amount", "Value": "201.00"},
                    {"Key": "ReceiptNo", "Value": "QKA81LK5CY"},
                    {"Key": "OriginatorConversationID", "Value": "originator-123"},
                    {"Key": "ConversationID", "Value": "conversation-456"},
                ]
            },
        }
    }
    callback = setup.client.post(f"{callback_path}/status-result", json=callback_body)
    assert callback.status_code == 200
    duplicate_callback = setup.client.post(f"{callback_path}/status-result", json=callback_body)
    assert duplicate_callback.status_code == 200
    with Session(pg_engine) as session:
        request_row = session.get(FinanceRequest, UUID(withdrawal_json["request_id"]))
        payout = session.get(FinancePayoutIntent, payout_id)
        personal_balance = session.get(FinanceWalletBalance, personal_wallet_id)
        assert request_row is not None and payout is not None and personal_balance is not None
        assert request_row.state == "posted" and request_row.journal_batch_id is not None
        assert payout.state == "settled" and payout.provider_receipt_id == "QKA81LK5CY"
        assert (personal_balance.posted_minor, personal_balance.held_minor) == (79_498, 0)
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceProviderEvent)
                .where(FinanceProviderEvent.payout_intent_id == payout_id)
            )
            == 2
        )

    with Session(pg_engine) as session, session.begin():
        payout_request = session.get(FinanceRequest, UUID(withdrawal_json["request_id"]))
        assert payout_request is not None and payout_request.journal_batch_id is not None
        payout_statement_result = reconcile_statement_record(
            session,
            provider_key="mpesa_daraja_b2c",
            statement_reference="payout-statement-QKA81LK5CY",
            record_kind="payout",
            provider_reference="QKA81LK5CY",
            direction="debit",
            amount_minor=20_100,
        )
        assert payout_statement_result.outcome == "matched"
        assert payout_statement_result.payout_intent_id == payout_id
        assert payout_statement_result.journal_batch_id == payout_request.journal_batch_id
        assert payout_statement_result.ledger_consistent is True
        missing_payout_result = reconcile_empty_statement_window(
            session,
            provider_key="mpesa_daraja_b2c",
            statement_reference="empty-payout-statement-window",
        )[0]
        assert missing_payout_result.outcome == "missing_external_statement_record"
        assert missing_payout_result.payout_intent_id == payout_id
        assert missing_payout_result.expected_amount_minor == 20_100
        assert missing_payout_result.observed_amount_minor is None
        assert missing_payout_result.ledger_consistent is True

    from uvse_api.api.journeys import finance_reversals
    from uvse_api.api.journeys.finance_reversals import dispatch_next_reversal
    from uvse_api.domains.finance.ledger.models import FinanceJournalEntry
    from uvse_api.domains.finance.requests.models import FinancePayoutReversalIntent
    from uvse_api.integrations.payments.providers import ProviderOperationError

    reversal_headers = {
        "Authorization": f"Bearer {member_token}",
        "Idempotency-Key": token_urlsafe(24),
    }
    reversal_url = f"/api/v1/client/finance/withdrawals/{withdrawal_json['request_id']}/reversal"
    eligibility = setup.client.get(reversal_url, headers=member_headers)
    assert eligibility.status_code == 200, eligibility.text
    assert eligibility.json() == {"eligible": True, "reason": "ready", "reversal": None}
    foreign_member_headers, _ = kyc_reviewer(
        pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo"
    )
    foreign_reversal = setup.client.post(
        reversal_url,
        headers={**foreign_member_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert foreign_reversal.status_code == 404
    reversal_response = setup.client.post(reversal_url, headers=reversal_headers)
    assert reversal_response.status_code == 201, reversal_response.text
    reversal = reversal_response.json()
    assert reversal["state"] == "ready"
    assert reversal["amount_minor"] == "20100"
    assert reversal["platform_fee_minor"] == "402"
    assert reversal["total_debit_minor"] == "20502"
    assert callback_token not in reversal_response.text
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(func.count()).where(
                    NotificationInboxItem.recipient_id == member_user_id,
                    NotificationInboxItem.notice_kind == "finance.withdrawal.reversal.requested",
                )
            )
            == 1
        )
    replayed_reversal = setup.client.post(reversal_url, headers=reversal_headers)
    assert replayed_reversal.status_code == 201
    assert replayed_reversal.json() == reversal
    duplicate_reversal = setup.client.post(
        reversal_url,
        headers={"Authorization": f"Bearer {member_token}", "Idempotency-Key": token_urlsafe(24)},
    )
    assert duplicate_reversal.status_code == 409
    admin_reversal = setup.client.post(
        reversal_url,
        headers={
            "Authorization": f"Bearer {setup.admin_token}",
            "Idempotency-Key": token_urlsafe(24),
        },
    )
    assert admin_reversal.status_code == 401

    with Session(pg_engine) as session:
        reversal_row = session.get(FinancePayoutReversalIntent, UUID(reversal["reversal_id"]))
        assert reversal_row is not None
        reversal_callback_token = withdrawal_crypto.open(
            reversal_row.callback_token_ciphertext,
            f"finance.payout.reversal.callback:{reversal_row.id}",
        )

    class AmbiguousReversalProvider:
        provider_key = "mpesa_daraja_b2c"

        def initiate_reversal(self, instruction):
            assert instruction.original_transaction_id == "QKA81LK5CY"
            assert instruction.amount_minor == 20_100
            raise ProviderOperationError("provider_ambiguous")

    reversal_dispatch_id = dispatch_next_reversal(
        sessions, AmbiguousReversalProvider(), withdrawal_crypto
    )
    assert reversal_dispatch_id == UUID(reversal["reversal_id"])
    assert dispatch_next_reversal(sessions, AmbiguousReversalProvider(), withdrawal_crypto) is None
    with Session(pg_engine) as session:
        reversal_row = session.get(FinancePayoutReversalIntent, UUID(reversal["reversal_id"]))
        assert reversal_row is not None
        assert reversal_row.state == "needs_reconciliation"
        assert reversal_row.dispatch_attempts == 1
    invalid_reversal_callback_body = {
        "Result": {
            "ResultType": 0,
            "ResultCode": 0,
            "ResultDesc": "The service request is processed successfully.",
            "OriginatorConversationID": "reversal-originator",
            "ConversationID": "reversal-conversation",
            "TransactionID": "REV123456",
            "ResultParameters": {
                "ResultParameter": [
                    {"Key": "Amount", "Value": "200.00"},
                    {"Key": "OriginalTransactionID", "Value": "QKA81LK5CY"},
                ]
            },
        }
    }
    reversal_callback_url = (
        f"/api/v1/integrations/payments/mpesa/reversal/callback/{reversal_callback_token}/result"
    )
    invalid_reversal_callback = setup.client.post(
        reversal_callback_url, json=invalid_reversal_callback_body
    )
    assert invalid_reversal_callback.status_code == 200
    invalid_capability_callback = setup.client.post(
        reversal_callback_url.replace(reversal_callback_token, "X" * len(reversal_callback_token)),
        json=invalid_reversal_callback_body,
    )
    assert invalid_capability_callback.status_code == 200
    with Session(pg_engine) as session:
        reversal_row = session.get(FinancePayoutReversalIntent, UUID(reversal["reversal_id"]))
        personal_balance = session.get(FinanceWalletBalance, personal_wallet_id)
        assert reversal_row is not None and personal_balance is not None
        assert reversal_row.state == "needs_reconciliation"
        assert (personal_balance.posted_minor, personal_balance.held_minor) == (79_498, 0)
    reversal_callback_body = {
        "Result": {
            "ResultType": 0,
            "ResultCode": 0,
            "ResultDesc": "The service request is processed successfully.",
            "OriginatorConversationID": "reversal-originator",
            "ConversationID": "reversal-conversation",
            "TransactionID": "REV123456",
            "ResultParameters": {
                "ResultParameter": [
                    {"Key": "Amount", "Value": "201.00"},
                    {"Key": "OriginalTransactionID", "Value": "QKA81LK5CY"},
                ]
            },
        }
    }
    original_post_journal = finance_reversals.post_journal

    def fail_reversal_journal(*_args, **_kwargs):
        raise RuntimeError("fault_injected_reversal_journal_failure")

    monkeypatch.setattr(finance_reversals, "post_journal", fail_reversal_journal)
    failed_journal_callback = setup.client.post(reversal_callback_url, json=reversal_callback_body)
    assert failed_journal_callback.status_code == 503
    with Session(pg_engine) as session:
        reversal_row = session.get(FinancePayoutReversalIntent, UUID(reversal["reversal_id"]))
        personal_balance = session.get(FinanceWalletBalance, personal_wallet_id)
        assert reversal_row is not None and personal_balance is not None
        assert reversal_row.state == "needs_reconciliation"
        assert reversal_row.journal_batch_id is None
        assert (personal_balance.posted_minor, personal_balance.held_minor) == (79_498, 0)
    monkeypatch.setattr(finance_reversals, "post_journal", original_post_journal)

    reversal_callback = setup.client.post(reversal_callback_url, json=reversal_callback_body)
    assert reversal_callback.status_code == 200
    duplicate_reversal_callback = setup.client.post(
        reversal_callback_url, json=reversal_callback_body
    )
    assert duplicate_reversal_callback.status_code == 200
    with Session(pg_engine) as session:
        reversal_row = session.get(FinancePayoutReversalIntent, UUID(reversal["reversal_id"]))
        personal_balance = session.get(FinanceWalletBalance, personal_wallet_id)
        assert reversal_row is not None and personal_balance is not None
        assert reversal_row.state == "settled"
        assert reversal_row.provider_receipt_id == "REV123456"
        assert (personal_balance.posted_minor, personal_balance.held_minor) == (100_000, 0)
        journal_lines = list(
            session.scalars(
                select(FinanceJournalEntry).where(
                    FinanceJournalEntry.journal_batch_id == reversal_row.journal_batch_id
                )
            )
        )
        assert (
            sum(line.amount_minor for line in journal_lines if line.direction == "credit") == 20_502
        )
        assert (
            sum(line.amount_minor for line in journal_lines if line.direction == "debit") == 20_502
        )
        assert (
            session.scalar(
                select(func.count()).where(
                    AuditRecord.action == "finance.withdrawal.reversal.settled",
                    AuditRecord.resource_id == reversal_row.id,
                )
            )
            == 1
        )

    with Session(pg_engine) as session, session.begin():
        reversal_row = session.get(FinancePayoutReversalIntent, UUID(reversal["reversal_id"]))
        assert reversal_row is not None and reversal_row.journal_batch_id is not None
        missing_b2c_results = reconcile_empty_statement_window(
            session,
            provider_key="mpesa_daraja_b2c",
            statement_reference="empty-reversal-statement-window",
        )
        missing_reversal_result = next(
            result
            for result in missing_b2c_results
            if result.payout_reversal_intent_id == reversal_row.id
        )
        missing_prior_payout_result = next(
            result for result in missing_b2c_results if result.payout_intent_id == payout_id
        )
        assert missing_reversal_result.outcome == "missing_external_statement_record"
        assert missing_reversal_result.expected_amount_minor == 20_100
        assert missing_reversal_result.observed_amount_minor is None
        assert missing_reversal_result.ledger_consistent is True
        assert missing_prior_payout_result.outcome == "missing_external_statement_record"
        reversal_statement_result = reconcile_statement_record(
            session,
            provider_key="mpesa_daraja_b2c",
            statement_reference="reversal-statement-REV123456",
            record_kind="payout_reversal",
            provider_reference="REV123456",
            direction="credit",
            amount_minor=20_100,
        )
        assert reversal_statement_result.outcome == "matched"
        assert reversal_statement_result.payout_reversal_intent_id == UUID(reversal["reversal_id"])
        assert reversal_statement_result.journal_batch_id == reversal_row.journal_batch_id
        assert reversal_statement_result.ledger_consistent is True
        assert (
            session.scalar(
                select(func.count()).where(
                    NotificationInboxItem.recipient_id == member_user_id,
                    NotificationInboxItem.notice_kind == "finance.withdrawal.reversal.completed",
                    NotificationInboxItem.resource_id == reversal_row.id,
                )
            )
            == 1
        )

    organization_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "withdrawal",
            "source_wallet_id": str(group_wallet_id),
            "amount_minor": "1000",
            "recipient_phone": "+254799000111",
        },
    )
    assert organization_quote.status_code == 201, organization_quote.text
    organization_request = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"quote_id": organization_quote.json()["quote_id"], "wallet_pin": "123456"},
    )
    assert organization_request.status_code == 201, organization_request.text
    organization_request_id = organization_request.json()["request_id"]
    assert organization_request.json()["state"] == "pending_approval"
    organization_approval = setup.client.post(
        f"/api/v1/admin/finance/requests/{organization_request_id}/decision",
        headers={**approver_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"approve": True},
    )
    assert organization_approval.status_code == 200, organization_approval.text

    organization_payout_id: UUID
    organization_callback_token: str
    organization_originator = f"originator-{organization_request_id[:8]}"
    organization_conversation = f"conversation-{organization_request_id[:8]}"
    with Session(pg_engine) as session:
        payout_request = session.get(FinanceRequest, UUID(organization_request_id))
        assert payout_request is not None
        payout_intent = session.scalar(
            select(FinancePayoutIntent).where(FinancePayoutIntent.request_id == payout_request.id)
        )
        assert payout_intent is not None
        organization_payout_id = payout_intent.id
        organization_callback_token = withdrawal_crypto.open(
            payout_intent.callback_token_ciphertext,
            f"finance.payout.callback:{payout_request.id}",
        )

    class AcceptedOrganizationSandboxProvider:
        provider_key = "mpesa_daraja_b2c"

        def initiate_payout(self, instruction):
            assert instruction.phone_number == "254799000111"
            assert instruction.amount_minor == 1000
            return PayoutAcceptance(
                state="processing",
                originator_conversation_id=organization_originator,
                conversation_id=organization_conversation,
            )

    assert (
        dispatch_next_payout(sessions, AcceptedOrganizationSandboxProvider(), withdrawal_crypto)
        == organization_payout_id
    )
    timeout_path = (
        f"/api/v1/integrations/payments/mpesa/callback/{organization_callback_token}/timeout"
    )
    assert setup.client.post(timeout_path, content=b"provider callback timeout").status_code == 200

    reconciliation_path = "/api/v1/admin/finance/reconciliation"
    reconciliation = setup.client.get(
        reconciliation_path,
        params={"organization_id": str(setup.group_id)},
        headers=approver_headers,
    )
    assert reconciliation.status_code == 200, reconciliation.text
    assert len(reconciliation.json()["items"]) == 1
    reconciliation_item = reconciliation.json()["items"][0]
    assert reconciliation_item["request"]["request_id"] == organization_request_id
    assert "+254799000111" not in reconciliation.text

    status_query = setup.client.post(
        f"{reconciliation_path}/{organization_request_id}/status-query",
        headers={**approver_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"organization_id": str(setup.group_id)},
    )
    assert status_query.status_code == 202, status_query.text
    status_query_id = UUID(status_query.json()["query_id"])

    from uvse_api.api.journeys.finance_payouts import dispatch_next_status_query

    class AcceptedStatusQueryProvider:
        provider_key = "mpesa_daraja_b2c"

        def query_status(self, instruction):
            assert instruction.original_conversation_id == organization_originator
            return StatusQueryAcceptance(
                originator_conversation_id="status-originator",
                conversation_id="status-conversation",
            )

    assert (
        dispatch_next_status_query(sessions, AcceptedStatusQueryProvider(), withdrawal_crypto)
        == status_query_id
    )
    status_result = {
        "Result": {
            "ResultType": 0,
            "ResultCode": 0,
            "OriginatorConversationID": "status-originator",
            "ConversationID": "status-conversation",
            "ResultParameters": {
                "ResultParameter": [
                    {"Key": "TransactionStatus", "Value": "Completed"},
                    {"Key": "OriginatorConversationID", "Value": organization_originator},
                    {"Key": "ConversationID", "Value": organization_conversation},
                    {"Key": "Amount", "Value": "10.00"},
                    {"Key": "ReceiptNo", "Value": "RCP723411"},
                ]
            },
        }
    }
    status_callback_path = (
        f"/api/v1/integrations/payments/mpesa/callback/{organization_callback_token}/status-result"
    )
    original_success = {
        "Result": {
            "ResultType": 0,
            "ResultCode": 0,
            "OriginatorConversationID": organization_originator,
            "ConversationID": organization_conversation,
            "TransactionID": "RCP723411",
            "ResultParameters": {
                "ResultParameter": [
                    {"Key": "Amount", "Value": "10.00"},
                    {"Key": "ReceiptNo", "Value": "RCP723411"},
                ]
            },
        }
    }
    assert (
        setup.client.post(
            f"/api/v1/integrations/payments/mpesa/callback/{organization_callback_token}/result",
            json=original_success,
        ).status_code
        == 200
    )
    status_callback = setup.client.post(status_callback_path, json=status_result)
    assert status_callback.status_code == 200
    duplicate_status_callback = setup.client.post(status_callback_path, json=status_result)
    assert duplicate_status_callback.status_code == 200
    with Session(pg_engine) as session:
        organization_row = session.get(FinanceRequest, UUID(organization_request_id))
        payout = session.get(FinancePayoutIntent, organization_payout_id)
        status_query_row = session.get(FinanceStatusQuery, status_query_id)
        group_balance = session.get(FinanceWalletBalance, group_wallet_id)
        assert (
            organization_row is not None
            and payout is not None
            and status_query_row is not None
            and group_balance is not None
        )
        assert organization_row.state == "posted"
        assert payout.state == "settled" and payout.provider_receipt_id == "RCP723411"
        assert status_query_row.state == "result_received"
        assert status_query_row.provider_status == "completed"
        assert (group_balance.posted_minor, group_balance.held_minor) == (19_000, 0)
        status_events = session.scalars(
            select(FinanceProviderEvent).where(
                FinanceProviderEvent.payout_intent_id == organization_payout_id,
                FinanceProviderEvent.event_kind == "status_result",
            )
        ).all()
        assert len(status_events) == 1
        assert status_events[0].provider_receipt_id is None

    high_value_withdrawal_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "withdrawal",
            "source_wallet_id": str(group_wallet_id),
            "amount_minor": "10000",
            "recipient_phone": "+254799000222",
        },
    )
    assert high_value_withdrawal_quote.status_code == 201, high_value_withdrawal_quote.text
    assert high_value_withdrawal_quote.json()["required_source_approvals"] == 2
    high_value_withdrawal = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "quote_id": high_value_withdrawal_quote.json()["quote_id"],
            "wallet_pin": "123456",
        },
    )
    assert high_value_withdrawal.status_code == 201, high_value_withdrawal.text
    high_value_request = high_value_withdrawal.json()
    assert high_value_request["state"] == "pending_approval"
    assert high_value_request["required_approvals"] == 2
    high_value_request_id = high_value_request["request_id"]
    first_withdrawal_approval = setup.client.post(
        f"/api/v1/admin/finance/requests/{high_value_request_id}/decision",
        headers={**approver_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"approve": True},
    )
    assert first_withdrawal_approval.status_code == 200, first_withdrawal_approval.text
    assert first_withdrawal_approval.json()["request"]["state"] == "pending_approval"
    assert first_withdrawal_approval.json()["completed_approvals"] == 1
    second_withdrawal_approval = setup.client.post(
        f"/api/v1/admin/finance/requests/{high_value_request_id}/decision",
        headers={**second_approver_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"approve": True},
    )
    assert second_withdrawal_approval.status_code == 200, second_withdrawal_approval.text
    assert second_withdrawal_approval.json()["request"]["state"] == "approved"
    assert second_withdrawal_approval.json()["completed_approvals"] == 2
    with Session(pg_engine) as session:
        high_value_request_row = session.get(FinanceRequest, UUID(high_value_request_id))
        high_value_payout = session.scalar(
            select(FinancePayoutIntent).where(
                FinancePayoutIntent.request_id == UUID(high_value_request_id)
            )
        )
        high_value_balance = session.get(FinanceWalletBalance, group_wallet_id)
        assert (
            high_value_request_row is not None
            and high_value_payout is not None
            and high_value_balance is not None
        )
        assert high_value_request_row.state == "approved"
        assert high_value_payout.state == "ready"
        assert (high_value_balance.posted_minor, high_value_balance.held_minor) == (19_000, 10_000)
        assert (
            session.scalar(
                select(func.count()).where(
                    FinanceProviderEvent.payout_intent_id == high_value_payout.id
                )
            )
            == 0
        )

    with Session(pg_engine) as session, session.begin():
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        from zoneinfo import ZoneInfo

        local_clock = clock.astimezone(ZoneInfo("Africa/Nairobi"))
        since = local_clock.replace(hour=0, minute=0, second=0, microsecond=0)
        already_posted = (
            session.scalar(
                select(func.coalesce(func.sum(FinanceRequest.total_debit_minor), 0)).where(
                    FinanceRequest.source_wallet_id == group_wallet_id,
                    FinanceRequest.state == "posted",
                    FinanceRequest.settled_at >= since,
                )
            )
            or 0
        )
        assert already_posted >= 1_000
        policy = FinanceDebitLimitPolicy(
            version=1,
            time_zone="Africa/Nairobi",
            member_transaction_minor=500,
            member_daily_minor=12_000,
            member_monthly_minor=15_000,
            organization_transaction_minor=2_000,
            organization_daily_minor=already_posted + 11_000,
            organization_monthly_minor=already_posted + 15_000,
            created_audit_id=high_value_request_row.created_audit_id,
        )
        session.add(policy)
        session.flush()
        policy.published_at = session.execute(select(func.clock_timestamp())).scalar_one()
        policy.published_audit_id = high_value_request_row.created_audit_id
        source = session.get(FinanceWallet, group_wallet_id, with_for_update=True)
        personal = session.get(FinanceWallet, personal_wallet_id, with_for_update=True)
        assert source is not None and personal is not None
        with pytest.raises(ValueError, match="finance_debit_daily_limit_exceeded"):
            authorize_wallet_debit(
                session, source=source, total_debit_minor=1_001, environment="test"
            )
        with pytest.raises(ValueError, match="finance_debit_transaction_limit_exceeded"):
            authorize_wallet_debit(
                session, source=personal, total_debit_minor=501, environment="test"
            )
        with pytest.raises(ValueError, match="finance_debit_limit_policy_unavailable"):
            authorize_wallet_debit(
                session, source=source, total_debit_minor=1, environment="production"
            )
        revoke_withdrawal_destination(session, high_value_destination_id)
    assert (
        dispatch_next_payout(sessions, AcceptedSandboxProvider(), withdrawal_crypto)
        == high_value_payout.id
    )
    assert dispatched_phones == ["254712345678"]
    assert dispatch_next_payout(sessions, AcceptedSandboxProvider(), withdrawal_crypto) is None
    with Session(pg_engine) as session:
        cancelled_payout = session.get(FinancePayoutIntent, high_value_payout.id)
        failed_request = session.get(FinanceRequest, UUID(high_value_request_id))
        balance = session.get(FinanceWalletBalance, group_wallet_id)
        assert cancelled_payout is not None and failed_request is not None and balance is not None
        assert cancelled_payout.state == "cancelled"
        assert cancelled_payout.dispatch_attempts == 0
        assert cancelled_payout.failure_code == "destination_unverified"
        assert failed_request.state == "failed" and failed_request.journal_batch_id is None
        assert (balance.posted_minor, balance.held_minor) == (19_000, 0)

    with Session(pg_engine) as session, session.begin():
        source = session.get(FinanceWallet, group_wallet_id, with_for_update=True)
        assert source is not None
        assert (
            authorize_wallet_debit(
                session, source=source, total_debit_minor=1_001, environment="staging"
            )
            is not None
        )


def test_client_stk_deposit_credits_only_after_matching_callback(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from uvse_api.api.journeys import finance_deposits
    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
    from uvse_api.domains.finance.requests.models import FinanceDepositIntent, FinanceProviderEvent
    from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
    from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
    from uvse_api.domains.iam.sessions.models import IdentitySession
    from uvse_api.infrastructure.security.proofs import ProofProtector
    from uvse_api.integrations.payments.providers import StkDepositAcceptance

    settings = Settings(
        environment="test",
        proof_encryption_key=SecretStr(base64.urlsafe_b64encode(os.urandom(32)).decode()),
        proof_integrity_key=SecretStr("i" * 64),
        daraja_sandbox_enabled=True,
        daraja_stk_enabled=True,
        daraja_maximum_amount_minor=10_000,
        daraja_stk_shortcode="174379",
        daraja_stk_passkey=SecretStr("test-passkey"),
        daraja_consumer_key=SecretStr("test-consumer"),
        daraja_consumer_secret=SecretStr("test-secret"),
        daraja_callback_base_url="https://api.example.test",
    )
    monkeypatch.setattr(application, "get_settings", lambda: settings)
    monkeypatch.setattr(finance_deposits, "get_settings", lambda: settings)
    monkeypatch.setattr(finance_deposits, "get_engine", lambda: pg_engine)
    assert settings.proof_encryption_key is not None
    assert settings.proof_integrity_key is not None
    finance_crypto = ProofProtector(
        settings.proof_encryption_key.get_secret_value(),
        settings.proof_integrity_key.get_secret_value(),
    )
    member_token = token_urlsafe(32)
    now = datetime.now(UTC) - timedelta(seconds=1)
    with Session(pg_engine) as session, session.begin():
        member = Identity(
            email="stk-member@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(member)
        session.flush()
        membership = Membership(
            user_id=member.id,
            cbo_id=setup.cbo_id,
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
                security_version=1,
                membership_id=membership.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        wallet = ensure_personal_wallet(session, identity_id=member.id)
        wallet_id, member_id = wallet.id, member.id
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

    class FakeStkProvider:
        provider_key = "mpesa_daraja_stk"

        def initiate_deposit(self, instruction):
            assert instruction.amount_minor == 1_000
            assert instruction.phone_number == "+254712345678"
            return StkDepositAcceptance("merchant-123", "checkout-456")

    monkeypatch.setattr(
        finance_deposits,
        "configured_daraja_stk_provider",
        lambda _settings: FakeStkProvider(),
    )
    member_headers = {"Authorization": f"Bearer {member_token}"}
    unauthorized = setup.client.post(
        "/api/v1/client/finance/deposits",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"amount_minor": "1000", "payer_phone": "+254712345678"},
    )
    assert unauthorized.status_code == 401

    created = setup.client.post(
        "/api/v1/client/finance/deposits",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"amount_minor": "1000", "payer_phone": "+254712345678"},
    )
    assert created.status_code == 202, created.text
    deposit_id = UUID(created.json()["deposit_id"])
    assert created.json()["state"] == "processing"
    with Session(pg_engine) as session:
        intent = session.get(FinanceDepositIntent, deposit_id)
        assert (
            intent is not None and intent.wallet_id == wallet_id and intent.member_id == member_id
        )
        assert "+254712345678" not in intent.payer_ciphertext
        callback_token = finance_crypto.open(
            intent.callback_token_ciphertext, f"finance.deposit.callback:{intent.id}"
        )
        pending_balance = session.get(FinanceWalletBalance, wallet_id)
        assert pending_balance is not None
        assert pending_balance.posted_minor == 0

    callback_path = f"/api/v1/integrations/payments/mpesa/stk/callback/{callback_token}"
    callback_body = {
        "Body": {
            "stkCallback": {
                "MerchantRequestID": "merchant-123",
                "CheckoutRequestID": "checkout-456",
                "ResultCode": 0,
                "CallbackMetadata": {
                    "Item": [
                        {"Name": "Amount", "Value": 10},
                        {"Name": "MpesaReceiptNumber", "Value": "QAB123XYZ"},
                    ]
                },
            }
        }
    }

    callback = setup.client.post(callback_path, json=callback_body)
    duplicate = setup.client.post(callback_path, json=callback_body)
    assert callback.status_code == duplicate.status_code == 200
    with Session(pg_engine) as session:
        intent = session.get(FinanceDepositIntent, deposit_id)
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert intent is not None and intent.state == "settled"
        assert intent.provider_receipt_id == "QAB123XYZ"
        assert balance is not None and balance.posted_minor == 1_000
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceProviderEvent)
                .where(FinanceProviderEvent.deposit_intent_id == deposit_id)
            )
            == 1
        )


def test_finance_policy_changes_require_platform_grant_and_recent_totp(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof

    limits_path = "/api/v1/admin/finance/debit-limit-policies"
    limit_terms = {
        "expected_version": 0,
        "time_zone": "Africa/Nairobi",
        "member": {
            "transaction_minor": "500000",
            "daily_minor": "1000000",
            "monthly_minor": "3000000",
        },
        "organization": {
            "transaction_minor": "2500000",
            "daily_minor": "5000000",
            "monthly_minor": "10000000",
        },
    }
    limit_draft_key = token_urlsafe(24)
    limit_headers = {**setup.admin_headers, "Idempotency-Key": limit_draft_key}
    step_up = setup.client.post(f"{limits_path}/drafts", headers=limit_headers, json=limit_terms)
    assert step_up.status_code == 403, step_up.text
    assert step_up.json()["error"]["code"] == "mfa_recent_proof_required"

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
    limited_access = setup.client.get(limits_path, headers=branch_headers)
    assert limited_access.status_code == 403, limited_access.text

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
    empty_limits = setup.client.get(limits_path, headers=setup.admin_headers)
    assert empty_limits.json() == {"active_policy": None, "items": []}
    limit_draft = setup.client.post(
        f"{limits_path}/drafts", headers=limit_headers, json=limit_terms
    )
    assert limit_draft.status_code == 201, limit_draft.text
    limit_version = limit_draft.json()
    assert limit_version["version"] == 1 and limit_version["state"] == "draft"
    assert limit_version["member"] == limit_terms["member"]
    assert (
        setup.client.get(limits_path, headers=setup.admin_headers).json()["active_policy"] is None
    )
    replayed_limits = setup.client.post(
        f"{limits_path}/drafts", headers=limit_headers, json=limit_terms
    )
    assert replayed_limits.status_code == 201 and replayed_limits.json() == limit_version
    limit_publish_path = f"{limits_path}/{limit_version['policy_id']}/publish"
    limits_published = setup.client.post(
        limit_publish_path, headers=setup.admin_headers, json={"expected_version": 1}
    )
    assert limits_published.status_code == 200, limits_published.text
    assert limits_published.json()["state"] == "published"
    history = setup.client.get(limits_path, headers=setup.admin_headers)
    assert history.json()["active_policy"] == limits_published.json()
    stale_limits = setup.client.post(
        f"{limits_path}/drafts", headers=setup.admin_headers, json=limit_terms
    )
    assert stale_limits.status_code == 409, stale_limits.text
    assert stale_limits.json()["error"]["code"] == "finance_policy_revision_conflict"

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
    assert approval_json["approval_ttl_seconds"] == 259_200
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


@pytest.mark.parametrize("notice_days", [None, (7, 14)])
def test_foundation_admin_versions_cbo_subscription_policy(
    setup: Setup, pg_engine: Engine, notice_days: tuple[int, int] | None
) -> None:
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof

    headers, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    collection = (
        f"/api/v1/admin/finance/foundations/{setup.foundation_id}/cbo-subscription-policies"
    )
    draft_url = f"{collection}/drafts"
    draft_body = {
        "expected_version": 0,
        "amount_minor": 400_000,
        "period_months": 5,
        "rationale": "Synthetic policy-change rationale for PostgreSQL acceptance.",
        "effective_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
    }
    if notice_days is not None:
        draft_body["reminder_after_days"], draft_body["escalation_after_days"] = notice_days
    no_mfa = setup.client.post(
        draft_url,
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json=draft_body,
    )
    assert no_mfa.status_code == 403
    assert no_mfa.json()["error"]["code"] == "mfa_recent_proof_required"

    token = headers["Authorization"].partition(" ")[2]
    with Session(pg_engine) as session, session.begin():
        identity_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest == hashlib.sha256(token.encode()).hexdigest()
            )
        )
        assert identity_session is not None
        policy_actor_id = identity_session.user_id
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        factor = MfaFactor(
            user_id=identity_session.user_id,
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
                user_id=identity_session.user_id,
                factor_id=factor.id,
                factor_revision=1,
                security_version=identity_session.security_version,
                audience="admin",
                method="totp",
                verified_at=now,
            )
        )

    past_effective = setup.client.post(
        draft_url,
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            **draft_body,
            "effective_at": (datetime.now(UTC) - timedelta(minutes=1)).isoformat(),
        },
    )
    assert past_effective.status_code == 422
    assert past_effective.json()["error"]["code"] == "finance_cbo_subscription_effective_not_future"

    current = setup.client.get(collection, headers=headers)
    assert current.status_code == 200, current.text
    effective = current.json()["effective_policy"]
    assert effective["scope"] == "global"
    assert effective["currency"] == "KES"
    assert effective["amount_minor"] == "300000"
    assert effective["period_months"] == 4

    assert effective["reminder_after_days"] is None
    assert effective["escalation_after_days"] is None

    for invalid in [
        {"reminder_after_days": 7, "escalation_after_days": None},
        {"reminder_after_days": 14, "escalation_after_days": 7},
    ]:
        rejected = setup.client.post(
            draft_url,
            headers={**headers, "Idempotency-Key": token_urlsafe(24)},
            json={**draft_body, **invalid},
        )
        assert rejected.status_code == 422, rejected.text

    draft_key = token_urlsafe(24)
    draft = setup.client.post(
        draft_url,
        headers={**headers, "Idempotency-Key": draft_key},
        json=draft_body,
    )
    assert draft.status_code == 201, draft.text
    draft_row = draft.json()
    assert draft_row["version"] == 1 and draft_row["state"] == "draft"
    assert draft_row["rationale"] == draft_body["rationale"]
    assert (draft_row["reminder_after_days"], draft_row["escalation_after_days"]) == (
        notice_days or (None, None)
    )
    replay = setup.client.post(
        draft_url,
        headers={**headers, "Idempotency-Key": draft_key},
        json=draft_body,
    )
    assert replay.status_code == 201
    assert replay.json() == draft_row

    published = setup.client.post(
        f"{collection}/{draft_row['policy_id']}/publish",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 1},
    )
    assert published.status_code == 200, published.text
    assert published.json()["state"] == "published"
    future_history = setup.client.get(collection, headers=headers)
    assert future_history.status_code == 200, future_history.text
    assert future_history.json()["effective_policy"]["scope"] == "global"
    assert any(
        item["policy_id"] == draft_row["policy_id"] for item in future_history.json()["items"]
    )

    from uvse_api.domains.finance.policies.models import FinanceCboSubscriptionPolicy
    from uvse_api.domains.finance.policies.service import get_effective_cbo_subscription_policy

    with Session(pg_engine) as session:
        policy_row = session.get(FinanceCboSubscriptionPolicy, UUID(draft_row["policy_id"]))
        assert policy_row is not None
        assert policy_row.rationale == draft_body["rationale"]
        assert policy_row.created_by == policy_actor_id
        assert policy_row.created_audit_record_id is not None
        assert policy_row.published_audit_record_id is not None
        policy_audits = session.scalars(
            select(AuditRecord).where(
                AuditRecord.id.in_(
                    [policy_row.created_audit_record_id, policy_row.published_audit_record_id]
                )
            )
        ).all()
        assert {row.action for row in policy_audits} == {
            "finance.cbo_subscription_policy.draft.created",
            "finance.cbo_subscription_policy.published",
        }
        assert {row.actor_id for row in policy_audits} == {policy_actor_id}
        effective_after = get_effective_cbo_subscription_policy(
            session,
            foundation_organization_id=setup.foundation_id,
            now=datetime.fromisoformat(draft_body["effective_at"]) + timedelta(seconds=1),
        )
        assert effective_after is not None and effective_after.id == policy_row.id
        assert (effective_after.reminder_after_days, effective_after.escalation_after_days) == (
            notice_days or (None, None)
        )

    with pytest.raises(DBAPIError, match="CBO subscription policy history is immutable"):
        with pg_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE uvse_finance_cbo_subscription_policy "
                    "SET amount_minor = 500000 WHERE id = :policy_id"
                ),
                {"policy_id": draft_row["policy_id"]},
            )

    if notice_days is not None:
        with pytest.raises(DBAPIError, match="CBO subscription notice policy history is immutable"):
            with pg_engine.begin() as connection:
                connection.execute(
                    text(
                        "UPDATE uvse_finance_cbo_subscription_policy "
                        "SET reminder_after_days = 9 WHERE id = :policy_id"
                    ),
                    {"policy_id": draft_row["policy_id"]},
                )

    cbo_headers, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
    )
    denied = setup.client.get(collection, headers=cbo_headers)
    assert denied.status_code == 403, denied.text

    stale = setup.client.post(
        draft_url,
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={**draft_body, "amount_minor": 500_000},
    )
    assert stale.status_code == 409
    assert stale.json()["error"]["code"] == "finance_cbo_subscription_revision_conflict"

    from conftest import migration_config

    from alembic import command

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        error = (
            "CBO subscription notice policy history must be retained"
            if notice_days is not None
            else "CBO subscription policy history must be retained"
        )
        with pytest.raises(RuntimeError, match=error):
            command.downgrade(config, "0077_finance_missing_stmt")
    with pg_engine.connect() as connection:
        assert connection.scalar(text("SELECT version_num FROM alembic_version")) == (
            "0087_cbo_sub_notice_policy" if notice_days is not None else "0078_cbo_sub_policy"
        )


@pytest.mark.postgres
def test_cbo_admin_reads_only_its_subscription_obligations(setup: Setup, pg_engine: Engine) -> None:
    from uvse_api.api.journeys.finance_cbo_subscription_worker import (
        run_cbo_subscription_scheduler,
    )
    from uvse_api.domains.finance.policies.models import FinanceCboSubscriptionPolicy
    from uvse_api.domains.finance.subscriptions.models import FinanceCboSubscriptionObligation
    from uvse_api.domains.finance.subscriptions.schedule import (
        advance_cbo_subscription_period,
    )

    with Session(pg_engine) as session, session.begin():
        cbo = session.get(Organization, setup.cbo_id)
        policy = session.scalar(
            select(FinanceCboSubscriptionPolicy).where(
                FinanceCboSubscriptionPolicy.foundation_organization_id.is_(None)
            )
        )
        assert cbo is not None and policy is not None
        anchor = max(cbo.created_at, policy.effective_at)
        due_at = advance_cbo_subscription_period(anchor, policy.period_months, 1)
        policy_id = policy.id
        outside_cbo = Organization(
            kind="cbo",
            name="Out of scope subscription CBO",
            parent_id=setup.branch_id,
            parent_kind="branch",
        )
        session.add(outside_cbo)
        session.flush()
        outside_cbo_id = outside_cbo.id

    assert run_cbo_subscription_scheduler(pg_engine, setup.crypto, now=due_at, limit=10) == 1
    cbo_headers, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
    )
    own = setup.client.get(
        f"/api/v1/admin/finance/cbos/{setup.cbo_id}/subscription-obligations",
        headers=cbo_headers,
    )
    assert own.status_code == 200, own.text
    assert own.json()["cbo_organization_id"] == str(setup.cbo_id)
    assert own.json()["items"][0]["amount_minor"] == "300000"
    assert own.json()["items"][0]["period_number"] == 1
    actual_due_at = datetime.fromisoformat(own.json()["items"][0]["due_at"].replace("Z", "+00:00"))
    assert actual_due_at == due_at
    assert own.json()["items"][0]["policy_id"] == str(policy_id)

    outside = setup.client.get(
        f"/api/v1/admin/finance/cbos/{outside_cbo_id}/subscription-obligations",
        headers=cbo_headers,
    )
    assert outside.status_code == 403, outside.text
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(FinanceCboSubscriptionObligation).where(
                    FinanceCboSubscriptionObligation.cbo_organization_id == outside_cbo_id
                )
            )
            is None
        )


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
        assert SqlPersonLinkAuthority(session).ever_shared_person(
            client_identity_id, admin_identity_id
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


def test_foundation_wallet_requires_its_selected_foundation_admin_scope(
    setup: Setup, pg_engine: Engine
) -> None:
    foundation_headers, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        kind="foundation",
        organization_id=setup.foundation_id,
    )
    branch_headers, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        kind="branch",
        organization_id=setup.branch_id,
    )
    with Session(pg_engine) as session, session.begin():
        other_foundation = Organization(kind="foundation", name="Other Foundation")
        session.add(other_foundation)
        session.flush()
        other_id = other_foundation.id

    route = "/api/v1/admin/finance"
    own = setup.client.get(route, headers=foundation_headers)
    assert own.status_code == 200, own.text
    wallet = own.json()["wallet"]
    assert wallet["owner_kind"] == "foundation"
    assert wallet["organization_id"] == str(setup.foundation_id)
    assert wallet["available_minor"] == "0"
    assert own.json()["items"] == []

    same = setup.client.get(
        route,
        headers=foundation_headers,
        params={"organization_id": str(setup.foundation_id)},
    )
    assert same.status_code == 200, same.text
    assert same.json()["wallet"]["wallet_id"] == wallet["wallet_id"]

    for headers, target in (
        (foundation_headers, other_id),
        (branch_headers, setup.foundation_id),
        (setup.admin_headers, setup.foundation_id),
    ):
        denied = setup.client.get(route, headers=headers, params={"organization_id": str(target)})
        assert denied.status_code == 403, denied.text
        assert wallet["account_number"] not in denied.text

    transfer = setup.client.post(
        "/api/v1/admin/finance/branch-transfers",
        headers={**foundation_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "source_wallet_id": wallet["wallet_id"],
            "amount_minor": "100",
            "destination_wallet_id": str(uuid4()),
        },
    )
    assert transfer.status_code == 403, transfer.text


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
        expires_in=5,
    )
    with Session(pg_engine) as blocker, ThreadPoolExecutor(max_workers=1) as pool:
        blocker.begin()
        blocker.scalar(select(KycCase).where(KycCase.user_id == UUID(subject_id)).with_for_update())
        future = pool.submit(
            setup.client.post,
            "/api/v1/admin/kyc/" + subject_id + "/review",
            headers=actor,
            json={"expected_revision": 2, "decision": "verified", "reason_code": "documents_match"},
        )
        try:
            waited = False
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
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
                time.sleep(0.02)
            assert waited, "HTTP review did not reach an actual KYC row wait"
            blocker.execute(text("SELECT pg_sleep(5.2)"))
        finally:
            blocker.commit()
        response = future.result(timeout=10)
        assert response.status_code == 403, response.text
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(KycReview).where(KycReview.user_id == UUID(subject_id))) is None
        )


def test_admin_contribution_obligation_is_idempotent_and_reports_exact_remaining(
    setup: Setup,
) -> None:
    key = token_urlsafe(24)
    payload = {
        "organization_id": str(setup.group_id),
        "title": "Monthly group contribution",
        "description": "April group contribution obligation",
        "target_minor": "10001",
        "due_at": (datetime.now(UTC) + timedelta(days=3)).isoformat(),
    }
    headers = {**setup.admin_headers, "Idempotency-Key": key}
    first = setup.client.post(
        "/api/v1/admin/finance/contributions/obligations", headers=headers, json=payload
    )
    assert first.status_code == 201, first.text
    result = first.json()
    assert result["organization_id"] == str(setup.group_id)
    assert result["organization_kind"] == "group"
    assert result["currency"] == "KES"
    assert result["target_minor"] == "10001"
    assert result["paid_minor"] == "0"
    assert result["remaining_minor"] == "10001"

    replay = setup.client.post(
        "/api/v1/admin/finance/contributions/obligations", headers=headers, json=payload
    )
    assert replay.status_code == 201
    assert replay.json() == result

    conflict = setup.client.post(
        "/api/v1/admin/finance/contributions/obligations",
        headers=headers,
        json={**payload, "target_minor": "10002"},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "idempotency_payload_conflict"

    listed = setup.client.get(
        "/api/v1/admin/finance/contributions",
        params={"organization_id": str(setup.group_id)},
        headers={"Authorization": f"Bearer {setup.admin_token}"},
    )
    assert listed.status_code == 200, listed.text
    assert listed.json()["items"] == [result]


def test_branch_admin_transfer_posts_once_without_approval(setup: Setup, pg_engine: Engine) -> None:
    from concurrent.futures import ThreadPoolExecutor

    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.domains.finance.policies.models import FinanceDebitLimitPolicy
    from uvse_api.domains.finance.requests.models import FinanceApprovalDecision, FinanceRequest
    from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
    from uvse_api.domains.finance.wallets.service import (
        ensure_organization_wallet,
        ensure_personal_wallet,
    )
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
    from uvse_api.domains.iam.profiles.models import Profile
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    with Session(pg_engine) as session:
        branch_id = session.scalar(
            select(Organization.parent_id).where(Organization.id == setup.cbo_id)
        )
    assert branch_id is not None
    admin_headers, assignment_id = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=branch_id, kind="branch"
    )
    assert assignment_id is not None
    branch_token = admin_headers["Authorization"].split(" ", 1)[1]
    recipient_id = uuid4()
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        admin_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest == hashlib.sha256(branch_token.encode()).hexdigest()
            )
        )
        assert admin_session is not None
        branch_admin = session.get(Identity, admin_session.user_id)
        assert branch_admin is not None
        branch_admin.email = "branch-admin-transfer@example.com"
        factor = MfaFactor(
            user_id=admin_session.user_id,
            enrollment_session_id=admin_session.id,
            state="verified",
            sealed_secret="test-encrypted-secret",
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
                session_id=admin_session.id,
                user_id=admin_session.user_id,
                factor_id=factor.id,
                factor_revision=1,
                security_version=1,
                audience="admin",
                method="totp",
                verified_at=now,
            )
        )
        member = Identity(
            id=recipient_id,
            email="branch-transfer-recipient@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(member)
        session.flush()
        session.add_all(
            [
                Membership(
                    user_id=recipient_id,
                    cbo_id=setup.cbo_id,
                    cbo_kind="cbo",
                    group_id=setup.group_id,
                    group_parent_id=setup.cbo_id,
                    state="active",
                    starts_at=now,
                ),
                Profile(
                    user_id=recipient_id,
                    first_name="Member",
                    middle_name=None,
                    last_name="Recipient",
                    phone="+254700123456",
                    revision=1,
                ),
            ]
        )
        authority = SqlOrganizationAuthority(session)
        branch_scope = authority.scope(branch_id)
        cbo_scope = authority.scope(setup.cbo_id)
        assert branch_scope is not None and cbo_scope is not None
        branch_wallet = ensure_organization_wallet(session, scope=branch_scope)
        cbo_wallet = ensure_organization_wallet(session, scope=cbo_scope)
        recipient_wallet = ensure_personal_wallet(session, identity_id=recipient_id)
        cash = ensure_account(
            session,
            code="finance:test:branch-admin-transfer-cash",
            name="Branch transfer test cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.funded",
            resource_type="finance_wallet",
            resource_id=branch_wallet.id,
            scope_id=branch_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="finance.test.branch_funding",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(cash, "debit", 5_000),
                JournalLine(branch_wallet.ledger_account_id, "credit", 5_000),
            ),
        )
        policy = FinanceDebitLimitPolicy(
            version=1,
            time_zone="Africa/Nairobi",
            member_transaction_minor=600,
            member_daily_minor=1_000,
            member_monthly_minor=2_000,
            organization_transaction_minor=1_000,
            organization_daily_minor=1_000,
            organization_monthly_minor=2_000,
            created_audit_id=audit.id,
        )
        session.add(policy)
        session.flush()
        policy.published_at = session.execute(select(func.clock_timestamp())).scalar_one()
        policy.published_audit_id = audit.id
        limit_policy_id = policy.id
        branch_wallet_id, cbo_wallet_id, recipient_wallet_id = (
            branch_wallet.id,
            cbo_wallet.id,
            recipient_wallet.id,
        )

    destinations = setup.client.get(
        "/api/v1/admin/finance/branch-transfer-destinations", headers=admin_headers
    )
    assert destinations.status_code == 200, destinations.text
    assert all("available_minor" not in item for item in destinations.json()["organizations"])
    assert any(
        item["wallet_id"] == str(cbo_wallet_id) for item in destinations.json()["organizations"]
    )
    listed_member = next(
        item for item in destinations.json()["members"] if item["member_id"] == str(recipient_id)
    )
    assert listed_member["display_name"] == "Member Recipient"
    assert "phone" not in listed_member and "email" not in listed_member
    payload = {
        "source_wallet_id": str(branch_wallet_id),
        "amount_minor": "1000",
        "allocations": [
            {"destination_wallet_id": str(cbo_wallet_id), "basis_points": 5000},
            {"destination_member_id": str(recipient_id), "basis_points": 5000},
        ],
        "justification": "Branch support allocation",
    }
    href = "/api/v1/admin/finance/branch-transfers"
    over_ceiling = setup.client.post(
        href,
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={**payload, "amount_minor": "1001"},
    )
    assert over_ceiling.status_code == 409, over_ceiling.text
    assert over_ceiling.json()["error"]["code"] == "finance_debit_transaction_limit_exceeded"

    def attempt(key: str):
        return setup.client.post(
            href, headers={**admin_headers, "Idempotency-Key": key}, json=payload
        )

    keys = (token_urlsafe(24), token_urlsafe(24))
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(attempt, keys))
    assert sorted(item.status_code for item in responses) == [201, 409]
    created = next(item for item in responses if item.status_code == 201)
    denied = next(item for item in responses if item.status_code == 409)
    assert denied.json()["error"]["code"] == "finance_debit_daily_limit_exceeded"
    headers = {**admin_headers, "Idempotency-Key": keys[responses.index(created)]}
    assert created.json()["state"] == "posted"
    assert created.json()["required_approvals"] == 0
    assert [leg["amount_minor"] for leg in created.json()["allocations"]] == ["500", "500"]
    replay = setup.client.post(
        "/api/v1/admin/finance/branch-transfers", headers=headers, json=payload
    )
    assert replay.status_code == 201 and replay.json() == created.json()
    with Session(pg_engine) as session:
        from uvse_api.domains.notifications.delivery.models import EmailDelivery

        row = session.get(FinanceRequest, UUID(created.json()["request_id"]))
        assert row is not None and row.requester_audience == "admin"
        assert row.debit_limit_policy_id == limit_policy_id
        assert row.requester_assignment_id == assignment_id
        assert row.requester_appointment_id is None and row.required_approvals == 0
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceApprovalDecision)
                .where(FinanceApprovalDecision.request_id == row.id)
            )
            == 0
        )
        branch_balance = session.get(FinanceWalletBalance, branch_wallet_id)
        cbo_balance = session.get(FinanceWalletBalance, cbo_wallet_id)
        recipient_balance = session.get(FinanceWalletBalance, recipient_wallet_id)
        assert (
            branch_balance is not None and cbo_balance is not None and recipient_balance is not None
        )
        assert branch_balance.posted_minor == 4_000
        assert branch_balance.held_minor == 0
        assert cbo_balance.posted_minor == 500
        assert recipient_balance.posted_minor == 500
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(FinanceJournalBatch.source_id == row.id)
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(NotificationInboxItem)
                .where(
                    NotificationInboxItem.recipient_id == row.requester_id,
                    NotificationInboxItem.audience == "admin",
                    NotificationInboxItem.resource_id == row.id,
                )
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(NotificationInboxItem)
                .where(
                    NotificationInboxItem.recipient_id == recipient_id,
                    NotificationInboxItem.audience == "client",
                    NotificationInboxItem.resource_id == row.id,
                )
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(EmailDelivery)
                .where(
                    EmailDelivery.resource_type == "finance_request",
                    EmailDelivery.resource_id == row.id,
                    EmailDelivery.state == "queued",
                )
            )
            == 2
        )


def test_branch_transfer_fails_closed_without_recent_mfa_or_exact_branch_source(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.finance.requests.models import FinanceRequest
    from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
    from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    with Session(pg_engine) as session:
        branch_id = session.scalar(
            select(Organization.parent_id).where(Organization.id == setup.cbo_id)
        )
    assert branch_id is not None
    headers, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=branch_id, kind="branch"
    )
    with Session(pg_engine) as session, session.begin():
        authority = SqlOrganizationAuthority(session)
        source_scope = authority.scope(branch_id)
        destination_scope = authority.scope(setup.cbo_id)
        assert source_scope is not None and destination_scope is not None
        source = ensure_organization_wallet(session, scope=source_scope)
        destination = ensure_organization_wallet(session, scope=destination_scope)
        sibling_branch = Organization(
            kind="branch",
            name="Sibling Branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
        )
        session.add(sibling_branch)
        session.flush()
        sibling_scope = authority.scope(sibling_branch.id)
        assert sibling_scope is not None
        sibling_source = ensure_organization_wallet(session, scope=sibling_scope)
        source_id, destination_id, sibling_source_id = source.id, destination.id, sibling_source.id

    payload = {
        "source_wallet_id": str(source_id),
        "destination_wallet_id": str(destination_id),
        "amount_minor": "100",
    }
    missing_mfa = setup.client.post(
        "/api/v1/admin/finance/branch-transfers",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json=payload,
    )
    assert missing_mfa.status_code == 403
    assert missing_mfa.json()["error"]["code"] == "mfa_recent_proof_required"
    wrong_source = setup.client.post(
        "/api/v1/admin/finance/branch-transfers",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={**payload, "source_wallet_id": str(sibling_source_id)},
    )
    assert wrong_source.status_code == 403
    assert wrong_source.json()["error"]["code"] == "finance_branch_source_unavailable"
    assert (
        setup.client.post(
            "/api/v1/admin/finance/branch-transfers",
            headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
            json=payload,
        ).status_code
        == 403
    )
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceRequest)) == 0
        source_balance = session.get(FinanceWalletBalance, source_id)
        sibling_balance = session.get(FinanceWalletBalance, sibling_source_id)
        assert source_balance is not None and source_balance.held_minor == 0
        assert sibling_balance is not None and sibling_balance.held_minor == 0


@pytest.mark.postgres
def test_member_grow_proposal_requires_client_membership_and_admin_approval(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from uvse_api.api.journeys import finance_contribution_programs as contribution_routes
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionCycle,
    )
    from uvse_api.domains.finance.money import MAX_MINOR_UNITS
    from uvse_api.domains.iam.persons.models import (
        IdentityLinkRequest,
        IdentityPersonBinding,
        IdentityPersonEvent,
        VerifiedPerson,
    )

    token = token_urlsafe(32)
    scoped_admin_token = token_urlsafe(32)
    self_review_admin_token = token_urlsafe(32)
    invited_member_token = token_urlsafe(32)
    suggested_member_token = token_urlsafe(32)
    outside_member_token = token_urlsafe(32)
    member_email = "grow-member@example.com"
    member_id = uuid4()
    invited_member_id = uuid4()
    suggested_member_id = uuid4()
    outside_member_id = uuid4()
    invited_membership_id = uuid4()
    suggested_membership_id = uuid4()
    outside_membership_id = uuid4()
    with Session(pg_engine) as session, session.begin():
        now = datetime.now(UTC) - timedelta(seconds=1)
        member = Identity(
            id=member_id,
            email=member_email,
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(member)
        linked_admin = Identity(
            email="grow-member-linked-admin@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(linked_admin)
        session.flush()
        linked_admin_id = linked_admin.id
        membership = Membership(
            user_id=member.id,
            cbo_id=setup.cbo_id,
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
                token_digest=hashlib.sha256(token.encode()).hexdigest(),
                audience="client",
                purpose="business",
                security_version=1,
                membership_id=membership.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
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
        legal.record_consents(
            linked_admin.id,
            tuple(
                AcceptedLegalReference(
                    doc.id, doc.document_type, doc.version, doc.content_hash, True
                )
                for doc in legal.current_documents()
            ),
            uuid4(),
        )
        invited_member = Identity(
            id=invited_member_id,
            email="grow-invitee@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(invited_member)
        session.flush()
        invited_membership = Membership(
            id=invited_membership_id,
            user_id=invited_member.id,
            cbo_id=setup.cbo_id,
            group_id=None,
            group_parent_id=None,
            state="active",
            starts_at=now,
        )
        session.add(invited_membership)
        session.flush()
        session.add(
            IdentitySession(
                user_id=invited_member.id,
                token_digest=hashlib.sha256(invited_member_token.encode()).hexdigest(),
                audience="client",
                purpose="business",
                security_version=1,
                membership_id=invited_membership.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        legal.record_consents(
            invited_member.id,
            tuple(
                AcceptedLegalReference(
                    doc.id, doc.document_type, doc.version, doc.content_hash, True
                )
                for doc in legal.current_documents()
            ),
            uuid4(),
        )
        suggested_member = Identity(
            id=suggested_member_id,
            email="grow-suggested@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(suggested_member)
        session.flush()
        suggested_membership = Membership(
            id=suggested_membership_id,
            user_id=suggested_member.id,
            cbo_id=setup.cbo_id,
            group_id=None,
            group_parent_id=None,
            state="active",
            starts_at=now,
        )
        session.add(suggested_membership)
        session.flush()
        session.add(
            IdentitySession(
                user_id=suggested_member.id,
                token_digest=hashlib.sha256(suggested_member_token.encode()).hexdigest(),
                audience="client",
                purpose="business",
                security_version=1,
                membership_id=suggested_membership.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        legal.record_consents(
            suggested_member.id,
            tuple(
                AcceptedLegalReference(
                    doc.id, doc.document_type, doc.version, doc.content_hash, True
                )
                for doc in legal.current_documents()
            ),
            uuid4(),
        )
        outside_member = Identity(
            id=outside_member_id,
            email="outside-grow-member@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(outside_member)
        session.flush()
        branch = session.get(Organization, setup.cbo_id)
        assert branch is not None and branch.parent_id is not None
        outside_cbo = Organization(
            kind="cbo",
            name="Outside CBO",
            parent_id=branch.parent_id,
            parent_kind="branch",
        )
        session.add(outside_cbo)
        session.flush()
        outside_membership = Membership(
            id=outside_membership_id,
            user_id=outside_member.id,
            cbo_id=outside_cbo.id,
            group_id=None,
            group_parent_id=None,
            state="active",
            starts_at=now,
        )
        session.add(outside_membership)
        session.flush()
        session.add(
            IdentitySession(
                user_id=outside_member.id,
                token_digest=hashlib.sha256(outside_member_token.encode()).hexdigest(),
                audience="client",
                purpose="business",
                security_version=1,
                membership_id=outside_membership.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        legal.record_consents(
            outside_member.id,
            tuple(
                AcceptedLegalReference(
                    doc.id, doc.document_type, doc.version, doc.content_hash, True
                )
                for doc in legal.current_documents()
            ),
            uuid4(),
        )
        scoped_admin = session.scalar(select(Identity).where(Identity.email == "admin@example.com"))
        assert scoped_admin is not None
        assignment = AdminAssignment(
            user_id=scoped_admin.id,
            organization_id=setup.cbo_id,
            scope_kind="cbo",
            role="cbo_admin",
            state="active",
            starts_at=now,
        )
        session.add(assignment)
        session.flush()
        session.add(
            IdentitySession(
                user_id=scoped_admin.id,
                token_digest=hashlib.sha256(scoped_admin_token.encode()).hexdigest(),
                audience="admin",
                purpose="business",
                security_version=1,
                assignment_id=assignment.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        self_review_assignment = AdminAssignment(
            user_id=linked_admin.id,
            organization_id=setup.cbo_id,
            scope_kind="cbo",
            role="cbo_admin",
            state="active",
            starts_at=now,
        )
        session.add(self_review_assignment)
        session.flush()
        session.add(
            IdentitySession(
                user_id=linked_admin.id,
                token_digest=hashlib.sha256(self_review_admin_token.encode()).hexdigest(),
                audience="admin",
                purpose="business",
                security_version=1,
                assignment_id=self_review_assignment.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        verified_person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(verified_person)
        session.flush()
        session.add_all(
            [
                IdentityPersonBinding(person_id=verified_person.id, identity_id=member.id),
                IdentityPersonBinding(person_id=verified_person.id, identity_id=linked_admin.id),
            ]
        )
        link_request_id = uuid4()
        link_audit = append_audit(
            session,
            actor_type="user",
            actor_id=linked_admin.id,
            action="identity.link.accepted",
            resource_type="verified_person",
            resource_id=verified_person.id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "person_link"},
        )
        session.add(
            IdentityLinkRequest(
                id=link_request_id,
                kind="link",
                state="accepted",
                requester_id=member.id,
                target_id=linked_admin.id,
                requester_audience="client",
                target_audience="admin",
                person_id=verified_person.id,
                audit_record_id=link_audit.id,
                created_at=now,
                expires_at=now + timedelta(days=7),
                accepted_at=now,
            )
        )
        session.add_all(
            [
                IdentityPersonEvent(
                    person_id=verified_person.id,
                    identity_id=member.id,
                    request_id=link_request_id,
                    event_type="linked",
                    actor_id=linked_admin.id,
                    audience="admin",
                    audit_record_id=link_audit.id,
                    created_at=now,
                ),
                IdentityPersonEvent(
                    person_id=verified_person.id,
                    identity_id=linked_admin.id,
                    request_id=link_request_id,
                    event_type="linked",
                    actor_id=linked_admin.id,
                    audience="admin",
                    audit_record_id=link_audit.id,
                    created_at=now,
                ),
            ]
        )

    member_headers = {
        "Authorization": f"Bearer {token}",
        "Idempotency-Key": token_urlsafe(24),
    }
    executive_required = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "scope_organization_id": str(setup.cbo_id),
            "program_type": "organization_goal",
            "title": "CBO project",
            "target_minor": "25000",
            "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
    )
    assert executive_required.status_code == 403
    assert (
        executive_required.json()["error"]["code"] == "contribution_executive_appointment_required"
    )
    payload = {
        "scope_organization_id": str(setup.cbo_id),
        "program_type": "personal_goal",
        "funding_mode": "matched_per_participant",
        "title": "School fees goal",
        "description": "Save toward term fees",
        "target_minor": "25000",
        "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
    }
    proposed = setup.client.post(
        "/api/v1/client/grow/contribution-programs", headers=member_headers, json=payload
    )
    assert proposed.status_code == 201, proposed.text
    assert proposed.json()["state"] == "proposed"
    assert proposed.json()["target_minor"] == "25000"
    client_programs = setup.client.get(
        "/api/v1/client/grow/contribution-programs", headers=member_headers
    )
    assert client_programs.status_code == 200, client_programs.text
    assert [item["program_id"] for item in client_programs.json()["items"]] == [
        proposed.json()["program_id"]
    ]
    replay = setup.client.post(
        "/api/v1/client/grow/contribution-programs", headers=member_headers, json=payload
    )
    assert replay.status_code == 201
    assert replay.json()["program_id"] == proposed.json()["program_id"]
    conflict = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers=member_headers,
        json={**payload, "title": "Different goal"},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "idempotency_payload_conflict"

    platform_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{proposed.json()['program_id']}/approve",
        headers=setup.admin_headers,
    )
    assert platform_approval.status_code == 403
    admin_headers = {
        "Authorization": f"Bearer {scoped_admin_token}",
        "Idempotency-Key": token_urlsafe(24),
    }
    admin_programs = setup.client.get(
        "/api/v1/admin/grow/contribution-programs",
        headers=admin_headers,
        params={"organization_id": str(setup.cbo_id)},
    )
    assert admin_programs.status_code == 200, admin_programs.text
    assert [item["program_id"] for item in admin_programs.json()["items"]] == [
        proposed.json()["program_id"]
    ]

    approved = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{proposed.json()['program_id']}/approve",
        headers=admin_headers,
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["state"] == "active"
    assert approved.json()["cycle_id"]
    second_proposal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={**payload, "title": "Roof repairs goal"},
    )
    assert second_proposal.status_code == 201, second_proposal.text
    second_approved = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{second_proposal.json()['program_id']}/approve",
        headers=admin_headers,
    )
    assert second_approved.status_code == 200, second_approved.text

    branch_headers, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
    )
    branch_escrow = setup.client.get(
        "/api/v1/admin/grow/branch-escrow-cycles",
        headers=branch_headers,
        params={"organization_id": str(setup.branch_id), "limit": 1},
    )
    assert branch_escrow.status_code == 200, branch_escrow.text
    assert branch_escrow.json() == {
        "organization_id": str(setup.branch_id),
        "items": [
            {
                "cycle_id": second_approved.json()["cycle_id"],
                "program_id": second_proposal.json()["program_id"],
                "program_type": "personal_goal",
                "title": "Roof repairs goal",
                "scope_organization_id": str(setup.cbo_id),
                "scope_organization_name": "Cbo",
                "cycle_number": 1,
                "cycle_state": "active",
                "target_minor": "25000",
                "collected_minor": "0",
            }
        ],
        "has_more": True,
        "next_before_cycle_id": second_approved.json()["cycle_id"],
    }
    branch_escrow_next_page = setup.client.get(
        "/api/v1/admin/grow/branch-escrow-cycles",
        headers=branch_headers,
        params={
            "organization_id": str(setup.branch_id),
            "limit": 1,
            "before_cycle_id": second_approved.json()["cycle_id"],
        },
    )
    assert branch_escrow_next_page.status_code == 200, branch_escrow_next_page.text
    assert branch_escrow_next_page.json()["items"][0]["cycle_id"] == approved.json()["cycle_id"]
    assert branch_escrow_next_page.json()["items"][0]["title"] == "School fees goal"
    assert branch_escrow_next_page.json()["has_more"] is False
    cbo_cannot_open_branch_escrow = setup.client.get(
        "/api/v1/admin/grow/branch-escrow-cycles",
        headers=admin_headers,
        params={"organization_id": str(setup.cbo_id)},
    )
    assert cbo_cannot_open_branch_escrow.status_code == 404
    branch_reconciliation = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{approved.json()['cycle_id']}/reconcile",
        headers={**branch_headers, "Idempotency-Key": token_urlsafe(24)},
        params={"organization_id": str(setup.branch_id)},
    )
    assert branch_reconciliation.status_code == 200, branch_reconciliation.text
    assert branch_reconciliation.json()["status"] == "balanced"

    release_queue = setup.client.get(
        "/api/v1/admin/grow/contribution-releases",
        headers=admin_headers,
        params={"organization_id": str(setup.cbo_id)},
    )
    assert release_queue.status_code == 200, release_queue.text
    assert release_queue.json() == {
        "organization_id": str(setup.cbo_id),
        "approval_side": "owner_admin",
        "items": [],
    }
    member_release_queue = setup.client.get(
        "/api/v1/admin/grow/contribution-releases",
        headers=member_headers,
        params={"organization_id": str(setup.cbo_id)},
    )
    assert member_release_queue.status_code == 401
    platform_release_queue = setup.client.get(
        "/api/v1/admin/grow/contribution-releases",
        headers=setup.admin_headers,
        params={"organization_id": str(setup.cbo_id)},
    )
    assert platform_release_queue.status_code == 403
    reconciliation_key = token_urlsafe(24)
    reconciliation = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{approved.json()['cycle_id']}/reconcile",
        headers={**admin_headers, "Idempotency-Key": reconciliation_key},
        params={"organization_id": str(setup.cbo_id)},
    )
    assert reconciliation.status_code == 200, reconciliation.text
    assert reconciliation.json()["status"] == "balanced"
    assert reconciliation.json()["ledger_balance_minor"] == "0"
    assert reconciliation.json()["collected_minor"] == "0"
    assert reconciliation.json()["ledger_balance_minor"] == "0"
    replayed_reconciliation = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{approved.json()['cycle_id']}/reconcile",
        headers={**admin_headers, "Idempotency-Key": reconciliation_key},
        params={"organization_id": str(setup.cbo_id)},
    )
    assert replayed_reconciliation.status_code == 200, replayed_reconciliation.text
    assert replayed_reconciliation.json() == reconciliation.json()
    platform_cannot_invite = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{approved.json()['program_id']}"
        f"/participants/{invited_membership_id}/invite",
        headers=setup.admin_headers,
    )
    assert platform_cannot_invite.status_code == 403
    outside_scope_invitation = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{approved.json()['program_id']}"
        f"/participants/{outside_membership_id}/invite",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert outside_scope_invitation.status_code == 404
    invited = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{approved.json()['program_id']}"
        f"/participants/{invited_membership_id}/invite",
        headers=admin_headers,
    )
    assert invited.status_code == 201, invited.text
    assert invited.json()["state"] == "invited"
    invitee_headers = {"Authorization": f"Bearer {invited_member_token}"}
    invitations = setup.client.get(
        "/api/v1/client/grow/contribution-invitations", headers=invitee_headers
    )
    assert invitations.status_code == 200, invitations.text
    assert [row["program_id"] for row in invitations.json()["items"]] == [
        approved.json()["program_id"]
    ]
    accepted = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{approved.json()['program_id']}"
        "/participation/respond",
        headers={**invitee_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "accept"},
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["state"] == "accepted"
    assignment_key = token_urlsafe(24)
    assignment_payload = {
        "assigned_minor": "5000",
        "expected_program_version": approved.json()["version"],
    }

    def read_cycle_version() -> int:
        with Session(pg_engine) as session:
            cycle = session.get(ContributionCycle, UUID(approved.json()["cycle_id"]))
            assert cycle is not None
            return cycle.version

    cycle_version_before_assignments = read_cycle_version()
    assigned = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{approved.json()['program_id']}"
        f"/participants/{invited_membership_id}/approve",
        headers={**admin_headers, "Idempotency-Key": assignment_key},
        json=assignment_payload,
    )
    assert assigned.status_code == 200, assigned.text
    assert assigned.json()["state"] == "approved"
    assert assigned.json()["assigned_minor"] == "5000"
    assert read_cycle_version() == cycle_version_before_assignments + 1
    replayed_assignment = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{approved.json()['program_id']}"
        f"/participants/{invited_membership_id}/approve",
        headers={**admin_headers, "Idempotency-Key": assignment_key},
        json=assignment_payload,
    )
    assert replayed_assignment.status_code == 200, replayed_assignment.text
    assert replayed_assignment.json()["participation_id"] == assigned.json()["participation_id"]
    assert read_cycle_version() == cycle_version_before_assignments + 1
    stale_assignment = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{approved.json()['program_id']}"
        f"/participants/{invited_membership_id}/approve",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json=assignment_payload,
    )
    assert stale_assignment.status_code == 409
    assert stale_assignment.json()["error"]["code"] == "contribution_program_version_conflict"
    updated_programs = setup.client.get(
        "/api/v1/client/grow/contribution-programs", headers=invitee_headers
    )
    assert updated_programs.status_code == 200, updated_programs.text
    matched_program = next(
        row
        for row in updated_programs.json()["items"]
        if row["program_id"] == approved.json()["program_id"]
    )
    assert matched_program["target_minor"] == "30000"
    suggestion = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{approved.json()['program_id']}"
        "/participation/suggestions",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"membership_id": str(suggested_membership_id)},
    )
    assert suggestion.status_code == 201, suggestion.text
    assert suggestion.json()["state"] == "suggested"
    suggested_invitation = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{approved.json()['program_id']}"
        f"/participants/{suggested_membership_id}/invite",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert suggested_invitation.status_code == 201, suggested_invitation.text
    assert suggested_invitation.json()["state"] == "invited"
    suggested_headers = {"Authorization": f"Bearer {suggested_member_token}"}
    suggested_acceptance = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{approved.json()['program_id']}"
        "/participation/respond",
        headers={**suggested_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "accept"},
    )
    assert suggested_acceptance.status_code == 200, suggested_acceptance.text
    suggested_assignment = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{approved.json()['program_id']}"
        f"/participants/{suggested_membership_id}/approve",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "assigned_minor": "2000",
            "expected_program_version": matched_program["version"],
        },
    )
    assert suggested_assignment.status_code == 200, suggested_assignment.text
    assert read_cycle_version() == cycle_version_before_assignments + 2
    expanded_page = setup.client.get(
        "/api/v1/client/grow/contribution-programs", headers=suggested_headers
    )
    expanded_program = next(
        row
        for row in expanded_page.json()["items"]
        if row["program_id"] == approved.json()["program_id"]
    )
    assert expanded_program["target_minor"] == "32000"

    overflow_goal_payload = {
        **payload,
        "title": "Maximum matched goal",
        "target_minor": "999999999999900",
    }
    overflow_goal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json=overflow_goal_payload,
    )
    assert overflow_goal.status_code == 201, overflow_goal.text
    active_overflow_goal = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{overflow_goal.json()['program_id']}/approve",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert active_overflow_goal.status_code == 200, active_overflow_goal.text
    with Session(pg_engine) as session, session.begin():
        overflow_cycle = session.get(
            ContributionCycle, UUID(active_overflow_goal.json()["cycle_id"])
        )
        assert overflow_cycle is not None
        overflow_cycle.target_minor = MAX_MINOR_UNITS - 107
    overflow_invitation = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{overflow_goal.json()['program_id']}"
        f"/participants/{invited_membership_id}/invite",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert overflow_invitation.status_code == 201, overflow_invitation.text
    overflow_acceptance = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{overflow_goal.json()['program_id']}"
        "/participation/respond",
        headers={**invitee_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "accept"},
    )
    assert overflow_acceptance.status_code == 200, overflow_acceptance.text
    over_limit_assignment = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{overflow_goal.json()['program_id']}"
        f"/participants/{invited_membership_id}/approve",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "assigned_minor": "108",
            "expected_program_version": active_overflow_goal.json()["version"],
        },
    )
    assert over_limit_assignment.status_code == 409
    assert over_limit_assignment.json()["error"]["code"] == "contribution_target_limit_exceeded"

    fixed_goal_payload = {
        **payload,
        "funding_mode": "fixed_total",
        "title": "Shared school fees goal",
        "target_minor": "12000",
    }
    fixed_goal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json=fixed_goal_payload,
    )
    assert fixed_goal.status_code == 201, fixed_goal.text
    active_fixed_goal = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{fixed_goal.json()['program_id']}/approve",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert active_fixed_goal.status_code == 200, active_fixed_goal.text
    fixed_join_request = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{fixed_goal.json()['program_id']}"
        "/participation/request",
        headers={**suggested_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert fixed_join_request.status_code == 201, fixed_join_request.text
    assert fixed_join_request.json()["state"] == "requested"
    fixed_request_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{fixed_goal.json()['program_id']}"
        f"/participants/{suggested_membership_id}/approve",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "assigned_minor": "2000",
            "expected_program_version": active_fixed_goal.json()["version"],
        },
    )
    assert fixed_request_approval.status_code == 200, fixed_request_approval.text
    fixed_invitation = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{fixed_goal.json()['program_id']}"
        f"/participants/{invited_membership_id}/invite",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert fixed_invitation.status_code == 201, fixed_invitation.text
    accepted_fixed = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{fixed_goal.json()['program_id']}"
        "/participation/respond",
        headers={**invitee_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "accept"},
    )
    assert accepted_fixed.status_code == 200, accepted_fixed.text
    fixed_assignment = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{fixed_goal.json()['program_id']}"
        f"/participants/{invited_membership_id}/approve",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "assigned_minor": "2000",
            "expected_program_version": fixed_request_approval.json()["program_version"],
        },
    )
    assert fixed_assignment.status_code == 200, fixed_assignment.text
    assert fixed_assignment.json()["assigned_minor"] == "2000"
    fixed_page = setup.client.get(
        "/api/v1/client/grow/contribution-programs", headers=invitee_headers
    )
    fixed_program_view = next(
        row
        for row in fixed_page.json()["items"]
        if row["program_id"] == fixed_goal.json()["program_id"]
    )
    assert fixed_program_view["target_minor"] == "12000"
    fixed_participants = setup.client.get(
        f"/api/v1/admin/grow/contribution-programs/{fixed_goal.json()['program_id']}/participants",
        headers=admin_headers,
    )
    assert fixed_participants.status_code == 200, fixed_participants.text
    assert (
        sum(int(row["assigned_minor"] or "0") for row in fixed_participants.json()["items"])
        == 12000
    )
    wrong_audience_admin_route = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{approved.json()['cycle_id']}/payout",
        headers=member_headers,
    )
    assert wrong_audience_admin_route.status_code == 401

    extension_key = token_urlsafe(24)
    extension_due_at = (datetime.now(UTC) + timedelta(days=28)).isoformat()
    extension = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{approved.json()['cycle_id']}/extensions",
        headers={**member_headers, "Idempotency-Key": extension_key},
        json={
            "requested_due_at": extension_due_at,
            "reason": "The school fee payment date changed.",
        },
    )
    assert extension.status_code == 201, extension.text
    assert extension.json()["state"] == "pending"
    assert datetime.fromisoformat(
        extension.json()["requested_due_at"].replace("Z", "+00:00")
    ) == datetime.fromisoformat(extension_due_at)
    other_member_programs = setup.client.get(
        "/api/v1/client/grow/contribution-programs", headers=invitee_headers
    )
    other_member_program = next(
        row
        for row in other_member_programs.json()["items"]
        if row["program_id"] == approved.json()["program_id"]
    )
    assert other_member_program["extension_request_id"] is None
    assert other_member_program["extension_reason"] is None
    assert other_member_program["can_request_extension"] is False
    wrong_member_extension = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{approved.json()['cycle_id']}/extensions",
        headers={**invitee_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "requested_due_at": (datetime.now(UTC) + timedelta(days=30)).isoformat(),
            "reason": "The school fee payment date changed.",
        },
    )
    assert wrong_member_extension.status_code == 404
    duplicate_pending_extension = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{approved.json()['cycle_id']}/extensions",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "requested_due_at": (datetime.now(UTC) + timedelta(days=31)).isoformat(),
            "reason": "The school fee payment date changed again.",
        },
    )
    assert duplicate_pending_extension.status_code == 409
    assert (
        duplicate_pending_extension.json()["error"]["code"]
        == "contribution_extension_already_pending"
    )
    extension_programs = setup.client.get(
        "/api/v1/admin/grow/contribution-programs",
        headers=admin_headers,
        params={"organization_id": str(setup.cbo_id)},
    )
    extension_program = next(
        row
        for row in extension_programs.json()["items"]
        if row["program_id"] == approved.json()["program_id"]
    )
    assert extension_program["extension_request_id"] == extension.json()["extension_id"]
    assert extension_program["extension_reason"] == "The school fee payment date changed."
    foundation_decision = setup.client.post(
        f"/api/v1/admin/grow/contribution-extensions/{extension.json()['extension_id']}/decision",
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "approve"},
    )
    assert foundation_decision.status_code == 403
    decision_key = token_urlsafe(24)
    decision = setup.client.post(
        f"/api/v1/admin/grow/contribution-extensions/{extension.json()['extension_id']}/decision",
        headers={**admin_headers, "Idempotency-Key": decision_key},
        json={"decision": "approve"},
    )
    assert decision.status_code == 200, decision.text
    assert decision.json()["state"] == "approved"
    assert datetime.fromisoformat(
        decision.json()["previous_due_at"].replace("Z", "+00:00")
    ) == datetime.fromisoformat(approved.json()["due_at"].replace("Z", "+00:00"))
    assert datetime.fromisoformat(
        decision.json()["requested_due_at"].replace("Z", "+00:00")
    ) == datetime.fromisoformat(extension_due_at)
    replayed_decision = setup.client.post(
        f"/api/v1/admin/grow/contribution-extensions/{extension.json()['extension_id']}/decision",
        headers={**admin_headers, "Idempotency-Key": decision_key},
        json={"decision": "approve"},
    )
    assert replayed_decision.status_code == 200
    assert replayed_decision.json() == decision.json()
    with Session(pg_engine) as session:
        extension_notices = list(
            session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.resource_id == UUID(extension.json()["extension_id"]),
                    NotificationInboxItem.notice_kind.in_(
                        (
                            "finance.contribution.extension_requested",
                            "finance.contribution.extension_approved",
                        )
                    ),
                )
            )
        )
        assert {row.notice_kind for row in extension_notices} == {
            "finance.contribution.extension_requested",
            "finance.contribution.extension_approved",
        }
        extension_emails = list(
            session.scalars(
                select(EmailDelivery).where(
                    EmailDelivery.resource_id == UUID(extension.json()["extension_id"]),
                    EmailDelivery.template == "notification",
                )
            )
        )
        assert len(extension_emails) >= 2
    declined_extension_request = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{approved.json()['cycle_id']}/extensions",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "requested_due_at": (datetime.now(UTC) + timedelta(days=35)).isoformat(),
            "reason": "The school fee payment date changed once more.",
        },
    )
    assert declined_extension_request.status_code == 201, declined_extension_request.text
    declined_extension = setup.client.post(
        f"/api/v1/admin/grow/contribution-extensions/{declined_extension_request.json()['extension_id']}/decision",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "decline"},
    )
    assert declined_extension.status_code == 200, declined_extension.text
    assert declined_extension.json()["state"] == "declined"
    declined_cycle = setup.client.get(
        "/api/v1/client/grow/contribution-programs", headers=member_headers
    )
    declined_program = next(
        row
        for row in declined_cycle.json()["items"]
        if row["program_id"] == approved.json()["program_id"]
    )
    assert declined_program["cycle_state"] == "active"
    member_programs_after_extension = setup.client.get(
        "/api/v1/client/grow/contribution-programs", headers=member_headers
    )
    extended_program = next(
        row
        for row in member_programs_after_extension.json()["items"]
        if row["program_id"] == approved.json()["program_id"]
    )
    assert datetime.fromisoformat(
        extended_program["due_at"].replace("Z", "+00:00")
    ) == datetime.fromisoformat(extension_due_at)
    assert extended_program["state"] == "active"
    from uvse_api.domains.finance.contribution_programs.models import ContributionCycle

    with Session(pg_engine) as session, session.begin():
        cycle = session.get(ContributionCycle, UUID(approved.json()["cycle_id"]))
        assert cycle is not None
        cycle.due_at = datetime.now(UTC) - timedelta(days=1)
    expired_extension_request = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{approved.json()['cycle_id']}/extensions",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "requested_due_at": (datetime.now(UTC) + timedelta(days=5)).isoformat(),
            "reason": "We need a few more days to finish this goal.",
        },
    )
    assert expired_extension_request.status_code == 201, expired_extension_request.text
    expired_extension = setup.client.post(
        f"/api/v1/admin/grow/contribution-extensions/{expired_extension_request.json()['extension_id']}/decision",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "decline"},
    )
    assert expired_extension.status_code == 200, expired_extension.text
    after_expired_decline = setup.client.get(
        "/api/v1/client/grow/contribution-programs", headers=member_headers
    )
    expired_program = next(
        row
        for row in after_expired_decline.json()["items"]
        if row["program_id"] == approved.json()["program_id"]
    )
    assert expired_program["cycle_state"] == "expired"
    with Session(pg_engine) as session:
        cycle_version = session.scalar(
            select(ContributionCycle.version).where(
                ContributionCycle.id == UUID(approved.json()["cycle_id"])
            )
        )
    assert cycle_version is not None
    monkeypatch.setattr(
        contribution_routes,
        "get_settings",
        lambda: Settings(environment="test", finance_calendar_timezone="Africa/Nairobi"),
    )
    closeout_url = f"/api/v1/client/grow/contribution-cycles/{approved.json()['cycle_id']}/closeout"
    closeout_key = token_urlsafe(24)
    closeout_payload = {
        "request_type": "end",
        "expected_cycle_version": cycle_version,
        "reason": "The group decided to end this school-fee goal.",
    }
    closeout = setup.client.post(
        closeout_url,
        headers={**member_headers, "Idempotency-Key": closeout_key},
        json=closeout_payload,
    )
    assert closeout.status_code == 201, closeout.text
    assert closeout.json()["state"] == "pending"
    assert closeout.json()["cycle_state"] == "end_requested"
    assert closeout.json()["request_type"] == "end"
    assert closeout.json()["reason"] == closeout_payload["reason"]
    replayed_closeout = setup.client.post(
        closeout_url,
        headers={**member_headers, "Idempotency-Key": closeout_key},
        json=closeout_payload,
    )
    assert replayed_closeout.status_code == 201
    assert replayed_closeout.json() == closeout.json()
    wrong_member_closeout = setup.client.post(
        closeout_url,
        headers={**invitee_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            **closeout_payload,
            "expected_cycle_version": closeout.json()["cycle_version"],
        },
    )
    assert wrong_member_closeout.status_code == 404
    pending_closeout = setup.client.post(
        closeout_url,
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            **closeout_payload,
            "expected_cycle_version": closeout.json()["cycle_version"],
            "reason": "A different reason for closing this goal.",
        },
    )
    assert pending_closeout.status_code == 409
    assert pending_closeout.json()["error"]["code"] == "contribution_closeout_already_pending"
    admin_closeouts = setup.client.get(
        "/api/v1/admin/grow/contribution-programs",
        headers=admin_headers,
        params={"organization_id": str(setup.cbo_id)},
    )
    assert admin_closeouts.status_code == 200, admin_closeouts.text
    admin_closeout = next(
        row
        for row in admin_closeouts.json()["items"]
        if row["program_id"] == approved.json()["program_id"]
    )
    assert admin_closeout["closeout_request_type"] == "end"
    assert admin_closeout["closeout_reason"] == closeout_payload["reason"]
    closeout_decision_url = (
        f"/api/v1/admin/grow/contribution-closeouts/{closeout.json()['closeout_id']}/decision"
    )
    closeout_decision_payload = {
        "decision": "approve",
        "expected_cycle_version": closeout.json()["cycle_version"],
    }
    with Session(pg_engine) as session, session.begin():
        for binding in session.scalars(
            select(IdentityPersonBinding).where(
                IdentityPersonBinding.identity_id.in_([member_id, linked_admin_id])
            )
        ):
            session.delete(binding)
    self_review_closeout = setup.client.post(
        closeout_decision_url,
        headers={
            "Authorization": f"Bearer {self_review_admin_token}",
            "Idempotency-Key": token_urlsafe(24),
        },
        json=closeout_decision_payload,
    )
    assert self_review_closeout.status_code == 403
    assert (
        self_review_closeout.json()["error"]["code"] == "contribution_closeout_self_review_denied"
    )
    foundation_closeout_decision = setup.client.post(
        closeout_decision_url,
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json=closeout_decision_payload,
    )
    assert foundation_closeout_decision.status_code == 403
    closeout_decision_key = token_urlsafe(24)
    closeout_decision = setup.client.post(
        closeout_decision_url,
        headers={**admin_headers, "Idempotency-Key": closeout_decision_key},
        json=closeout_decision_payload,
    )
    assert closeout_decision.status_code == 200, closeout_decision.text
    assert closeout_decision.json()["state"] == "approved"
    assert closeout_decision.json()["cycle_state"] == "cancelled"
    assert closeout_decision.json()["request_type"] == "end"
    closeout_decision_replay = setup.client.post(
        closeout_decision_url,
        headers={**admin_headers, "Idempotency-Key": closeout_decision_key},
        json=closeout_decision_payload,
    )
    assert closeout_decision_replay.status_code == 200
    assert closeout_decision_replay.json() == closeout_decision.json()
    closed_programs = setup.client.get(
        "/api/v1/client/grow/contribution-programs", headers=member_headers
    )
    closed_program = next(
        row
        for row in closed_programs.json()["items"]
        if row["program_id"] == approved.json()["program_id"]
    )
    assert closed_program["state"] == "cancelled"
    assert closed_program["cycle_state"] == "cancelled"
    decline_payload = {
        **payload,
        "title": "Revise the shared goal budget",
    }
    decline_proposal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json=decline_payload,
    )
    assert decline_proposal.status_code == 201, decline_proposal.text
    decline_path = (
        f"/api/v1/admin/grow/contribution-programs/{decline_proposal.json()['program_id']}/decline"
    )
    invalid_decline = setup.client.post(
        decline_path,
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": 1, "reason": "          "},
    )
    assert invalid_decline.status_code == 422
    platform_decline = setup.client.post(
        decline_path,
        headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "expected_version": 1,
            "reason": "Please revise the goal budget before resubmitting.",
        },
    )
    assert platform_decline.status_code == 403
    decline_key = token_urlsafe(24)
    decline_body = {
        "expected_version": 1,
        "reason": "  Please revise the goal budget before resubmitting.  ",
    }
    decline_headers = {**admin_headers, "Idempotency-Key": decline_key}
    declined = setup.client.post(
        decline_path,
        headers=decline_headers,
        json=decline_body,
    )
    assert declined.status_code == 200, declined.text
    assert declined.json()["state"] == "declined"
    assert declined.json()["version"] == 2
    assert declined.json()["participation_state"] == "declined"
    assert declined.json()["decline_reason"] == "Please revise the goal budget before resubmitting."
    replayed_decline = setup.client.post(
        decline_path,
        headers=decline_headers,
        json=decline_body,
    )
    assert replayed_decline.status_code == 200, replayed_decline.text
    assert replayed_decline.json() == declined.json()
    conflicting_decline = setup.client.post(
        decline_path,
        headers=decline_headers,
        json={
            "expected_version": 1,
            "reason": "Please update the supporting schedule.",
        },
    )
    assert conflicting_decline.status_code == 409
    assert conflicting_decline.json()["error"]["code"] == "idempotency_payload_conflict"
    after_decline = setup.client.get(
        "/api/v1/client/grow/contribution-programs", headers=member_headers
    )
    assert after_decline.status_code == 200, after_decline.text
    declined_client_view = next(
        row
        for row in after_decline.json()["items"]
        if row["program_id"] == decline_proposal.json()["program_id"]
    )
    assert (
        declined_client_view["decline_reason"]
        == "Please revise the goal budget before resubmitting."
    )
    unrelated_member_programs = setup.client.get(
        "/api/v1/client/grow/contribution-programs", headers=invitee_headers
    )
    assert unrelated_member_programs.status_code == 200, unrelated_member_programs.text
    assert decline_proposal.json()["program_id"] not in {
        row["program_id"] for row in unrelated_member_programs.json()["items"]
    }
    with Session(pg_engine) as session, session.begin():
        decline_audit = session.scalar(
            select(AuditRecord).where(
                AuditRecord.action == "finance.contribution.program_declined",
                AuditRecord.resource_id == UUID(decline_proposal.json()["program_id"]),
            )
        )
        assert decline_audit is not None
        assert decline_audit.details["reason_code"] == "admin_declined"
        assert decline_body["reason"].strip() not in json.dumps(decline_audit.details)
        decline_notice = session.scalar(
            select(NotificationInboxItem).where(
                NotificationInboxItem.recipient_id == member_id,
                NotificationInboxItem.notice_kind == "finance.contribution.program_declined",
                NotificationInboxItem.resource_id == UUID(decline_proposal.json()["program_id"]),
            )
        )
        assert decline_notice is not None
        program_emails = list(
            session.scalars(
                select(EmailDelivery).where(
                    EmailDelivery.resource_type == "finance_contribution_program",
                    EmailDelivery.resource_id == UUID(decline_proposal.json()["program_id"]),
                    EmailDelivery.template == "notification",
                )
            )
        )
        decline_email_payloads = [
            (
                delivery,
                json.loads(setup.crypto.open(delivery.sealed_payload, f"email:{delivery.id}")),
            )
            for delivery in program_emails
            if delivery.sealed_payload is not None
        ]
        matching_decline_emails = [
            (delivery, payload)
            for delivery, payload in decline_email_payloads
            if payload.get("notice_kind") == "finance.contribution.program_declined"
        ]
        assert len(matching_decline_emails) == 1
        decline_email, decline_email_payload = matching_decline_emails[0]
        assert decline_email.audience == "client"
        assert decline_email.state == "queued"
        assert decline_email_payload == {
            "recipient": member_email,
            "notice_kind": "finance.contribution.program_declined",
        }
    with Session(pg_engine) as session, session.begin():
        member = session.get(Identity, member_id)
        assert member is not None
        membership = session.scalar(select(Membership).where(Membership.user_id == member.id))
        assert membership is not None
        membership.state = "revoked"
        membership.revoked_at = datetime.now(UTC)
        scoped_admin = session.scalar(select(Identity).where(Identity.email == "admin@example.com"))
        assert scoped_admin is not None
        assignment = session.scalar(
            select(AdminAssignment).where(
                AdminAssignment.user_id == scoped_admin.id,
                AdminAssignment.organization_id == setup.cbo_id,
                AdminAssignment.role == "cbo_admin",
            )
        )
        assert assignment is not None
        assignment.state = "revoked"
        assignment.revoked_at = datetime.now(UTC)
    denied_request_replay = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{approved.json()['cycle_id']}/extensions",
        headers={**member_headers, "Idempotency-Key": extension_key},
        json={
            "requested_due_at": extension_due_at,
            "reason": "The school fee payment date changed.",
        },
    )
    assert denied_request_replay.status_code == 403
    denied_decision_replay = setup.client.post(
        f"/api/v1/admin/grow/contribution-extensions/{extension.json()['extension_id']}/decision",
        headers={**admin_headers, "Idempotency-Key": decision_key},
        json={"decision": "approve"},
    )
    assert denied_decision_replay.status_code == 403
    denied_decline_replay = setup.client.post(
        decline_path,
        headers=decline_headers,
        json=decline_body,
    )
    assert denied_decline_replay.status_code == 403


def test_recurring_cycle_requires_scoped_admin_schedule_and_allows_member_opt_out(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionCycle,
        ContributionCycleParticipation,
        ContributionParticipation,
        ContributionProgram,
    )
    from uvse_api.domains.finance.contribution_programs.service import ensure_branch_escrow
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    admin_token = token_urlsafe(32)
    member_token = token_urlsafe(32)
    member_id = uuid4()
    now = datetime.now(UTC) - timedelta(seconds=1)
    with Session(pg_engine) as session, session.begin():
        admin = session.scalar(select(Identity).where(Identity.email == "admin@example.com"))
        cbo = session.get(Organization, setup.cbo_id)
        assert admin is not None and cbo is not None and cbo.parent_id is not None
        assignment = AdminAssignment(
            user_id=admin.id,
            organization_id=cbo.id,
            scope_kind="cbo",
            role="cbo_admin",
            state="active",
            starts_at=now,
        )
        session.add(assignment)
        session.flush()
        session.add(
            IdentitySession(
                user_id=admin.id,
                token_digest=hashlib.sha256(admin_token.encode()).hexdigest(),
                audience="admin",
                purpose="business",
                security_version=1,
                assignment_id=assignment.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        member = Identity(
            id=member_id,
            email="recurring-member@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(member)
        session.flush()
        membership = Membership(
            user_id=member.id,
            cbo_id=cbo.id,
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
                security_version=1,
                membership_id=membership.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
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
        escrow = ensure_branch_escrow(
            session,
            authority=SqlOrganizationAuthority(session),
            branch_organization_id=cbo.parent_id,
        )
        program = ContributionProgram(
            owner_type="member",
            owner_identity_id=member.id,
            scope_organization_id=cbo.id,
            initiator_identity_id=member.id,
            program_type="personal_goal",
            funding_mode="fixed_total",
            title="Recurring school fund",
            beneficiary_type="member",
            beneficiary_identity_id=member.id,
            recurrence="weekly",
            state="active",
            version=1,
        )
        session.add(program)
        session.flush()
        previous_cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=1,
            program_version=1,
            target_minor=500,
            collected_minor=500,
            state="completed",
            escrow_account_id=escrow.id,
            starts_at=now - timedelta(days=9),
            due_at=now - timedelta(days=2),
            ended_at=now - timedelta(days=2),
        )
        cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=2,
            program_version=1,
            target_minor=500,
            state="enrolling",
            escrow_account_id=escrow.id,
            starts_at=now + timedelta(days=2),
            due_at=now + timedelta(days=9),
        )
        participation = ContributionParticipation(
            program_id=program.id,
            target_type="member",
            identity_id=member.id,
            state="approved",
            assigned_minor=500,
        )
        session.add_all((previous_cycle, cycle, participation))
        session.flush()
        snapshot = ContributionCycleParticipation(
            cycle_id=cycle.id,
            participation_id=participation.id,
            assigned_minor=500,
            state="enrolled",
        )
        session.add(snapshot)
        cycle_id = cycle.id

    admin_headers = {"Authorization": f"Bearer {admin_token}", "Idempotency-Key": token_urlsafe(24)}
    scheduled = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{cycle_id}/schedule",
        headers=admin_headers,
        json={},
    )
    assert scheduled.status_code == 200, scheduled.text
    assert scheduled.json()["state"] == "scheduled"

    invalid_next_cycle_id = uuid4()
    with Session(pg_engine) as session, session.begin():
        cycle = session.get(ContributionCycle, cycle_id)
        assert cycle is not None
        next_cycle = ContributionCycle(
            program_id=cycle.program_id,
            cycle_number=3,
            program_version=cycle.program_version,
            target_minor=500,
            state="enrolling",
            escrow_account_id=cycle.escrow_account_id,
            starts_at=now + timedelta(days=9),
            due_at=now + timedelta(days=16),
        )
        session.add(next_cycle)
        session.flush()
        invalid_next_cycle_id = next_cycle.id
    invalid_schedule = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{invalid_next_cycle_id}/schedule",
        headers={"Authorization": f"Bearer {admin_token}", "Idempotency-Key": token_urlsafe(24)},
        json={},
    )
    assert invalid_schedule.status_code == 409
    scheduled_replay = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{cycle_id}/schedule",
        headers=admin_headers,
        json={},
    )
    assert scheduled_replay.status_code == 200
    assert scheduled_replay.json() == scheduled.json()

    member_headers = {
        "Authorization": f"Bearer {member_token}",
        "Idempotency-Key": token_urlsafe(24),
    }
    opted_out = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{cycle_id}/opt-out",
        headers=member_headers,
    )
    assert opted_out.status_code == 200, opted_out.text
    assert opted_out.json()["state"] == "cancelled"
    opt_out_replay = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{cycle_id}/opt-out",
        headers=member_headers,
    )
    assert opt_out_replay.status_code == 200
    assert opt_out_replay.json() == opted_out.json()
    with Session(pg_engine) as session:
        persisted = session.get(ContributionCycle, cycle_id)
        assert persisted is not None and persisted.state == "cancelled"
        persisted_snapshot = session.scalar(
            select(ContributionCycleParticipation).where(
                ContributionCycleParticipation.cycle_id == cycle_id
            )
        )
        assert persisted_snapshot is not None and persisted_snapshot.state == "opted_out"


@pytest.mark.postgres
def test_merry_go_round_cycle_schedule_is_not_blocked_by_prior_pending_payout(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from uvse_api.api.journeys import finance_contribution_recurrence
    from uvse_api.api.journeys.finance_contribution_recurrence import (
        activate_scheduled_cycles,
        prepare_recurring_cycles,
    )
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionCycle,
        ContributionParticipation,
        ContributionPayout,
        ContributionProgram,
        MerryGoRoundObligationAllocation,
    )
    from uvse_api.domains.finance.contribution_programs.service import (
        ensure_branch_escrow,
        post_contribution_payment,
    )
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.domains.finance.merry_go_round.models import (
        MerryGoRoundRecipient,
        MerryGoRoundRound,
    )
    from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
    from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority
    from uvse_api.infrastructure.jobs.models import DurableJob
    from uvse_api.infrastructure.jobs.service import claim_jobs

    executive_headers, executive_id, executive_membership_id = _seed_contribution_client_member(
        setup,
        pg_engine,
        email=f"mgr-scheduled-payout-{uuid4()}@example.com",
        group_id=setup.group_id,
    )
    participant_headers, participant_id, participant_membership_id = (
        _seed_contribution_client_member(
            setup,
            pg_engine,
            email=f"mgr-scheduled-participant-{uuid4()}@example.com",
            group_id=setup.group_id,
        )
    )
    group_admin, _ = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email=f"mgr-cycle-scheduler-{uuid4()}@example.com",
    )
    del executive_headers, participant_headers

    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        escrow = ensure_branch_escrow(
            session,
            authority=SqlOrganizationAuthority(session),
            branch_organization_id=setup.branch_id,
        )
        executive = session.get(Identity, executive_id)
        participant = session.get(Identity, participant_id)
        assert executive is not None and participant is not None
        program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=setup.group_id,
            scope_organization_id=setup.group_id,
            initiator_identity_id=executive_id,
            program_type="merry_go_round",
            funding_mode="rotation",
            title="Pending payout does not block next MGR cycle",
            beneficiary_type="member",
            beneficiary_identity_id=executive_id,
            recurrence="weekly",
            state="proposed",
            version=2,
            approved_by=executive_id,
            approved_at=now - timedelta(days=30),
        )
        session.add(program)
        session.flush()
        participation_rows = [
            ContributionParticipation(
                program_id=program.id,
                target_type="member",
                identity_id=identity_id,
                state="approved",
                assigned_minor=50_000,
                approved_by=executive_id,
                approved_at=now - timedelta(days=30),
            )
            for identity_id in (executive_id, participant_id)
        ]
        recipients = [
            MerryGoRoundRecipient(
                program_id=program.id,
                rotation_number=1,
                position=position,
                membership_id=membership_id,
                identity_id=identity_id,
                approved_by=executive_id,
                approved_at=now - timedelta(days=30),
            )
            for position, (identity_id, membership_id) in enumerate(
                (
                    (executive_id, executive_membership_id),
                    (participant_id, participant_membership_id),
                ),
                start=1,
            )
        ]
        previous_cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=1,
            program_version=2,
            target_minor=100_000,
            collected_minor=100_000,
            state="release_pending",
            escrow_account_id=escrow.id,
            starts_at=now - timedelta(days=14),
            due_at=now - timedelta(days=7),
        )
        session.add_all((*participation_rows, previous_cycle, *recipients))
        session.flush()
        program.state = "active"
        previous_round = MerryGoRoundRound(
            program_id=program.id,
            cycle_id=previous_cycle.id,
            round_number=1,
            recipient_id=recipients[0].id,
            state="release_pending",
        )
        recipient_wallet = ensure_personal_wallet(session, identity_id=executive_id)
        previous_payout = ContributionPayout(
            cycle_id=previous_cycle.id,
            beneficiary_identity_id=executive_id,
            beneficiary_organization_id=None,
            destination_wallet_id=recipient_wallet.id,
            amount_minor=25_000,
            state="pending_approval",
        )
        session.add_all((previous_round, previous_payout))
        session.flush()
        program_id = program.id
        prior_cycle_id = previous_cycle.id
        previous_payout_id = previous_payout.id

        assert prepare_recurring_cycles(session, protector=setup.crypto, now=now, limit=10) == 1
        next_cycle = session.scalar(
            select(ContributionCycle).where(
                ContributionCycle.program_id == program.id,
                ContributionCycle.cycle_number == 2,
            )
        )
        assert next_cycle is not None and next_cycle.starts_at is not None
        next_cycle_id = next_cycle.id
        next_start = next_cycle.starts_at
        next_round = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == next_cycle.id)
        )
        assert next_round is not None
        next_recipient = session.get(MerryGoRoundRecipient, next_round.recipient_id)
        assert next_recipient is not None
        assert next_recipient.membership_id == participant_membership_id

    scheduled = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{next_cycle_id}/schedule",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={},
    )
    assert scheduled.status_code == 200, scheduled.text
    assert scheduled.json()["state"] == "scheduled"

    with Session(pg_engine) as session, session.begin():
        assert (
            activate_scheduled_cycles(
                session,
                protector=setup.crypto,
                now=next_start,
                limit=10,
            )
            == 1
        )
        next_cycle = session.get(ContributionCycle, next_cycle_id)
        next_round = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == next_cycle_id)
        )
        prior_cycle = session.scalar(
            select(ContributionCycle).where(
                ContributionCycle.program_id == program_id,
                ContributionCycle.cycle_number == 1,
            )
        )
        prior_payout = session.get(ContributionPayout, previous_payout_id)
        assert next_cycle is not None and next_cycle.state == "active"
        assert next_round is not None and next_round.state == "collecting"
        assert prior_cycle is not None and prior_cycle.state == "release_pending"
        assert prior_payout is not None and prior_payout.state == "pending_approval"

        # Fund the newly scheduled cycle from both members' own wallets. Its
        # payout must be independent of the earlier pending cycle's liability.
        cash_account_id = ensure_account(
            session,
            code="finance:test:merry-go-round:e07-recovery-cash",
            name="MGR E07 recovery test funding source",
            account_type="asset",
            normal_side="debit",
        )
        wallet_ids: dict[UUID, UUID] = {}
        participation_id_by_identity: dict[UUID, UUID] = {}
        for identity_id in (executive_id, participant_id):
            wallet = ensure_personal_wallet(session, identity_id=identity_id)
            wallet_ids[identity_id] = wallet.id
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.test.wallet_funded",
                resource_type="finance_wallet",
                resource_id=wallet.id,
                request_id=uuid4(),
                outcome="success",
                details={"purpose": "test_fixture"},
            )
            post_journal(
                session,
                source_type="test.merry_go_round.e07_funding",
                source_id=uuid4(),
                audit_record_id=audit.id,
                lines=(
                    JournalLine(cash_account_id, "debit", 50_000),
                    JournalLine(wallet.ledger_account_id, "credit", 50_000),
                ),
            )
            participation = session.scalar(
                select(ContributionParticipation).where(
                    ContributionParticipation.program_id == program_id,
                    ContributionParticipation.identity_id == identity_id,
                )
            )
            assert participation is not None
            participation_id_by_identity[identity_id] = participation.id
            post_contribution_payment(
                session,
                payer_identity_id=identity_id,
                source_wallet_id=wallet.id,
                participation_id=participation.id,
                cycle_id=next_cycle_id,
                amount_minor=50_000,
                idempotency_key=uuid4(),
                request_id=uuid4(),
                authority=SqlOrganizationAuthority(session),
            )

    # A separately claimed lease that expires models the worker process
    # disappearing after claim. The next worker must recover the same job.
    with Session(pg_engine) as session, session.begin():
        job = session.scalar(
            select(DurableJob).where(
                DurableJob.job_type == "finance.merry_go_round.payout",
                DurableJob.subject_id == next_cycle_id,
            )
        )
        assert job is not None and job.status == "pending"
        claimed_at = session.scalar(select(func.clock_timestamp()))
        assert claimed_at is not None
        expired_claim_time = claimed_at - timedelta(minutes=2)
        job.scheduled_at = expired_claim_time - timedelta(seconds=1)
        job.next_attempt_at = expired_claim_time - timedelta(seconds=1)
        leases = claim_jobs(
            session,
            worker_id="test.merry-go-round-crashed-worker",
            now=expired_claim_time,
            lease_seconds=1,
            job_type="finance.merry_go_round.payout",
        )
        assert len(leases) == 1 and leases[0].subject_id == next_cycle_id

    from uvse_api.api.journeys.finance_merry_go_round_payout_worker import (
        dispatch_merry_go_round_payout_jobs,
    )

    assert (
        dispatch_merry_go_round_payout_jobs(
            pg_engine, setup.crypto, worker_id="test.merry-go-round-restarted-worker"
        )
        == 2
    )
    with Session(pg_engine) as session:
        next_payout = session.scalar(
            select(ContributionPayout).where(ContributionPayout.cycle_id == next_cycle_id)
        )
        next_cycle = session.get(ContributionCycle, next_cycle_id)
        next_round = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == next_cycle_id)
        )
        prior_payout = session.get(ContributionPayout, previous_payout_id)
        job = session.scalar(
            select(DurableJob).where(
                DurableJob.job_type == "finance.merry_go_round.payout",
                DurableJob.subject_id == next_cycle_id,
            )
        )
        prior_job = session.scalar(
            select(DurableJob).where(
                DurableJob.job_type == "finance.merry_go_round.payout",
                DurableJob.subject_id == prior_cycle_id,
            )
        )
        assert next_payout is not None and next_payout.state == "posted"
        assert next_payout.amount_minor == 25_000
        assert next_payout.beneficiary_identity_id == participant_id
        assert next_payout.destination_wallet_id == wallet_ids[participant_id]
        assert next_payout.journal_batch_id is not None
        assert next_cycle is not None and next_cycle.state == "completed"
        assert next_round is not None and next_round.state == "completed"
        assert prior_payout is not None and prior_payout.state == "pending_approval"
        assert job is not None and job.status == "completed" and job.attempts == 2
        assert (
            prior_job is not None
            and prior_job.status == "pending"
            and prior_job.last_error_code == "dependency_unavailable"
        )
        participant_balance = session.get(FinanceWalletBalance, wallet_ids[participant_id])
        assert participant_balance is not None and participant_balance.posted_minor == 25_000

    # Complete the other participant's turn, then prove the next immutable
    # random rotation can pay into its own isolated pot while cycle 1 is still
    # pending. Sorting is only a deterministic test seam for the new rotation.
    monkeypatch.setattr(
        finance_contribution_recurrence,
        "generate_merry_go_round_order",
        lambda membership_ids: sorted(membership_ids, key=str),
    )
    with Session(pg_engine) as session, session.begin():
        assert (
            prepare_recurring_cycles(
                session,
                protector=setup.crypto,
                now=datetime.now(UTC),
                limit=10,
            )
            == 1
        )
        third_cycle = session.scalar(
            select(ContributionCycle).where(
                ContributionCycle.program_id == program_id,
                ContributionCycle.cycle_number == 3,
            )
        )
        assert third_cycle is not None
        third_cycle_id = third_cycle.id
        third_start = third_cycle.starts_at
        assert third_start is not None
        third_round = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == third_cycle.id)
        )
        assert third_round is not None
        third_recipient = session.get(MerryGoRoundRecipient, third_round.recipient_id)
        assert third_recipient is not None
        assert third_recipient.rotation_number == 2
        third_recipient_identity_id = third_recipient.identity_id

    third_scheduled = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{third_cycle_id}/schedule",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={},
    )
    assert third_scheduled.status_code == 200, third_scheduled.text
    with Session(pg_engine) as session, session.begin():
        assert (
            activate_scheduled_cycles(
                session,
                protector=setup.crypto,
                now=third_start,
                limit=10,
            )
            == 1
        )
        for identity_id in (executive_id, participant_id):
            wallet = session.get(FinanceWallet, wallet_ids[identity_id])
            assert wallet is not None
            funding_audit = append_audit(
                session,
                actor_type="system",
                action="finance.test.wallet_funded",
                resource_type="finance_wallet",
                resource_id=wallet.id,
                request_id=uuid4(),
                outcome="success",
                details={"purpose": "test_fixture"},
            )
            post_journal(
                session,
                source_type="test.merry_go_round.e07_funding",
                source_id=uuid4(),
                audit_record_id=funding_audit.id,
                lines=(
                    JournalLine(cash_account_id, "debit", 50_000),
                    JournalLine(wallet.ledger_account_id, "credit", 50_000),
                ),
            )
            post_contribution_payment(
                session,
                payer_identity_id=identity_id,
                source_wallet_id=wallet.id,
                participation_id=participation_id_by_identity[identity_id],
                cycle_id=third_cycle_id,
                amount_minor=50_000,
                idempotency_key=uuid4(),
                request_id=uuid4(),
                authority=SqlOrganizationAuthority(session),
            )

    assert (
        dispatch_merry_go_round_payout_jobs(
            pg_engine, setup.crypto, worker_id="test.merry-go-round-second-rotation"
        )
        == 1
    )
    with Session(pg_engine) as session:
        first_rotation_pots = set(
            session.scalars(
                select(MerryGoRoundObligationAllocation.cycle_pot_account_id).where(
                    MerryGoRoundObligationAllocation.cycle_id == next_cycle_id
                )
            )
        )
        second_rotation_pots = set(
            session.scalars(
                select(MerryGoRoundObligationAllocation.cycle_pot_account_id).where(
                    MerryGoRoundObligationAllocation.cycle_id == third_cycle_id
                )
            )
        )
        third_payout = session.scalar(
            select(ContributionPayout).where(ContributionPayout.cycle_id == third_cycle_id)
        )
        third_cycle = session.get(ContributionCycle, third_cycle_id)
        third_round = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == third_cycle_id)
        )
        prior_payout = session.get(ContributionPayout, previous_payout_id)
        recipient_wallet = session.scalar(
            select(FinanceWallet).where(
                FinanceWallet.identity_id == third_recipient_identity_id,
                FinanceWallet.purpose == "personal",
            )
        )
        assert first_rotation_pots and second_rotation_pots
        assert first_rotation_pots.isdisjoint(second_rotation_pots)
        assert third_payout is not None and third_payout.state == "posted"
        assert third_payout.amount_minor == 25_000
        assert third_payout.beneficiary_identity_id == third_recipient_identity_id
        assert recipient_wallet is not None
        assert third_payout.destination_wallet_id == recipient_wallet.id
        assert third_payout.journal_batch_id is not None
        assert third_cycle is not None and third_cycle.state == "completed"
        assert third_round is not None and third_round.state == "completed"
        assert prior_payout is not None and prior_payout.state == "pending_approval"
        program = session.get(ContributionProgram, program_id)
        assert program is not None and program.state == "active"

    # Model a separate pause while rotation one's first payout is still pending.
    with Session(pg_engine) as session, session.begin():
        program = session.get(ContributionProgram, program_id)
        assert program is not None
        program.state = "paused"
        paused_version = program.version

    stop = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{program_id}/stop",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_program_version": paused_version},
    )
    assert stop.status_code == 409, stop.text
    assert stop.json()["error"]["code"] == "merry_go_round_settlement_pending"
    with Session(pg_engine) as session:
        program = session.get(ContributionProgram, program_id)
        prior_payout = session.get(ContributionPayout, previous_payout_id)
        assert (
            program is not None and program.state == "paused" and program.version == paused_version
        )
        assert prior_payout is not None and prior_payout.state == "pending_approval"


def test_group_executive_can_propose_a_rotation_scheme(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from uvse_api.api.journeys import finance_merry_go_round
    from uvse_api.api.journeys.finance_contribution_recurrence import (
        activate_scheduled_cycles,
        prepare_recurring_cycles,
    )
    from uvse_api.api.journeys.finance_group_penalties import materialize_group_penalty_assessments
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionCycle,
        ContributionCycleParticipation,
        ContributionEscrowAccount,
        ContributionParticipation,
        ContributionPaymentAllocation,
        ContributionPayout,
        ContributionProgram,
        ContributionRefund,
        MerryGoRoundObligationAllocation,
    )
    from uvse_api.domains.finance.contribution_programs.service import (
        _require_merry_go_round_recipient_obligation,
    )
    from uvse_api.domains.finance.contributions.models import FinanceGroupPenaltyAssessment
    from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.domains.finance.merry_go_round.models import (
        MerryGoRoundRecipient,
        MerryGoRoundRound,
    )
    from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
    from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
    from uvse_api.domains.organizations.models import ExecutiveAppointment
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    monkeypatch.setattr(
        finance_merry_go_round,
        "generate_merry_go_round_order",
        lambda membership_ids: list(membership_ids),
    )
    member_id = uuid4()
    token = token_urlsafe(32)
    now = datetime.now(UTC) - timedelta(seconds=1)
    executive_membership_id: UUID

    def fund_personal_wallet(
        session: Session, identity_id: UUID, *, amount_minor: int = 50_000
    ) -> UUID:
        cash_account_id = ensure_account(
            session,
            code="finance:test:merry-go-round:cash",
            name="MGR test funding source",
            account_type="asset",
            normal_side="debit",
        )
        wallet = ensure_personal_wallet(session, identity_id=identity_id)
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.wallet_funded",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "test_fixture"},
        )
        post_journal(
            session,
            source_type="test.merry_go_round.funding",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(cash_account_id, "debit", amount_minor),
                JournalLine(wallet.ledger_account_id, "credit", amount_minor),
            ),
        )
        return wallet.id

    executive_wallet_id: UUID
    with Session(pg_engine) as session, session.begin():
        member = Identity(
            id=member_id,
            email="mgr-executive@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(member)
        session.flush()
        executive_wallet_id = fund_personal_wallet(session, member.id)
        membership = Membership(
            user_id=member.id,
            cbo_id=setup.cbo_id,
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        executive_membership_id = membership.id
        platform_admin = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert platform_admin is not None
        session.add(
            ExecutiveAppointment(
                membership_id=membership.id,
                member_user_id=member.id,
                organization_id=setup.group_id,
                organization_kind="group",
                office="chairperson",
                appointed_by=platform_admin.id,
                state="active",
            )
        )
        session.add(
            IdentitySession(
                user_id=member.id,
                token_digest=hashlib.sha256(token.encode()).hexdigest(),
                audience="client",
                purpose="business",
                security_version=1,
                membership_id=membership.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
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

    proposed = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={"Authorization": f"Bearer {token}", "Idempotency-Key": token_urlsafe(24)},
        json={
            "scope_organization_id": str(setup.group_id),
            "program_type": "merry_go_round",
            "funding_mode": "rotation",
            "recurrence": "monthly",
            "title": "Ithaca Group rotation",
            "description": "A monthly member rotation.",
            "target_minor": "50000",
            "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
    )
    assert proposed.status_code == 201, proposed.text
    assert proposed.json()["program_type"] == "merry_go_round"
    assert proposed.json()["funding_mode"] == "rotation"
    assert proposed.json()["state"] == "proposed"
    joiner_id = uuid4()
    joiner_token = token_urlsafe(32)
    joiner_membership_id: UUID
    joiner_wallet_id: UUID
    with Session(pg_engine) as session, session.begin():
        joiner = Identity(
            id=joiner_id,
            email="mgr-joiner@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(joiner)
        session.flush()
        joiner_wallet_id = fund_personal_wallet(session, joiner.id)
        membership = Membership(
            user_id=joiner.id,
            cbo_id=setup.cbo_id,
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        joiner_membership_id = membership.id
        session.add(
            IdentitySession(
                user_id=joiner.id,
                token_digest=hashlib.sha256(joiner_token.encode()).hexdigest(),
                audience="client",
                purpose="business",
                security_version=1,
                membership_id=membership.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        legal = get_legal_policy(session)
        legal.record_consents(
            joiner.id,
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
    group_admin, group_admin_assignment_id = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="mgr-group-leader@example.com",
    )
    decline_proposal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={"Authorization": f"Bearer {token}", "Idempotency-Key": token_urlsafe(24)},
        json={
            "scope_organization_id": str(setup.group_id),
            "program_type": "merry_go_round",
            "funding_mode": "rotation",
            "recurrence": "monthly",
            "title": "Ithaca Group rotation for review decline",
            "description": "A rotation proposal declined before activation.",
            "target_minor": "50000",
            "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
    )
    assert decline_proposal.status_code == 201, decline_proposal.text
    decline_program_id = UUID(decline_proposal.json()["program_id"])
    with Session(pg_engine) as session:
        escrow_count_before = session.scalar(
            select(func.count())
            .select_from(ContributionEscrowAccount)
            .where(ContributionEscrowAccount.branch_organization_id == setup.branch_id)
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionCycle)
                .where(ContributionCycle.program_id == decline_program_id)
            )
            == 0
        )
    decline_reason = "The group will revise this rotation proposal."
    declined_proposal = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{decline_program_id}/decline",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_version": decline_proposal.json()["version"], "reason": decline_reason},
    )
    assert declined_proposal.status_code == 200, declined_proposal.text
    assert declined_proposal.json()["state"] == "declined"
    assert declined_proposal.json()["decline_reason"] == decline_reason
    assert declined_proposal.json()["participation_state"] == "declined"
    with Session(pg_engine) as session:
        declined_row = session.get(ContributionProgram, decline_program_id)
        declined_participation = session.scalar(
            select(ContributionParticipation).where(
                ContributionParticipation.program_id == decline_program_id,
                ContributionParticipation.target_type == "member",
                ContributionParticipation.identity_id == member_id,
            )
        )
        decline_audit = session.scalar(
            select(AuditRecord).where(
                AuditRecord.action == "finance.contribution.program_declined",
                AuditRecord.resource_id == decline_program_id,
            )
        )
        decline_notices = list(
            session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.recipient_id == member_id,
                    NotificationInboxItem.notice_kind == "finance.contribution.program_declined",
                    NotificationInboxItem.resource_id == decline_program_id,
                )
            )
        )
        escrow_count_after = session.scalar(
            select(func.count())
            .select_from(ContributionEscrowAccount)
            .where(ContributionEscrowAccount.branch_organization_id == setup.branch_id)
        )
        assert declined_row is not None and declined_row.state == "declined"
        assert declined_row.decline_reason == decline_reason
        assert declined_participation is not None and declined_participation.state == "declined"
        assert decline_audit is not None and decline_audit.scope_id == setup.group_id
        assert decline_audit.details["reason_code"] == "admin_declined"
        assert len(decline_notices) == 1
        assert decline_notices[0].audit_record_id == decline_audit.id
        assert escrow_count_after == escrow_count_before
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionCycle)
                .where(ContributionCycle.program_id == decline_program_id)
            )
            == 0
        )

    invitation = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{proposed.json()['program_id']}/participants/{joiner_membership_id}/invite",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert invitation.status_code == 201, invitation.text
    assert invitation.json()["state"] == "invited"
    listed_invitation = setup.client.get(
        "/api/v1/client/grow/contribution-invitations",
        headers={"Authorization": f"Bearer {joiner_token}"},
    )
    assert listed_invitation.status_code == 200, listed_invitation.text
    assert (
        listed_invitation.json()["items"][0]["participation_id"]
        == invitation.json()["participation_id"]
    )
    join_request = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{proposed.json()['program_id']}/participation/respond",
        headers={
            "Authorization": f"Bearer {joiner_token}",
            "Idempotency-Key": token_urlsafe(24),
        },
        json={"decision": "accept"},
    )
    assert join_request.status_code == 200, join_request.text
    assert join_request.json()["state"] == "accepted"

    approval_key = token_urlsafe(24)
    approval_body = {
        "expected_program_version": proposed.json()["version"],
        "per_member_minor": "50000",
        "participant_membership_ids": [
            str(executive_membership_id),
            str(joiner_membership_id),
        ],
    }
    approval = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{proposed.json()['program_id']}/approve",
        headers={**group_admin, "Idempotency-Key": approval_key},
        json=approval_body,
    )
    assert approval.status_code == 200, approval.text
    assert approval.json()["round_number"] == 1
    assert approval.json()["recipient_membership_id"] == str(executive_membership_id)
    assert approval.json()["cycle_target_minor"] == "100000"
    assert approval.json()["state"] == "collecting"
    with Session(pg_engine) as session:
        first_turn_notices = list(
            session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.notice_kind
                    == "finance.contribution.merry_go_round.turn_scheduled",
                    NotificationInboxItem.resource_type == "finance_merry_go_round_round",
                    NotificationInboxItem.resource_id == UUID(approval.json()["round_id"]),
                )
            )
        )
        assert len(first_turn_notices) == 1
        assert first_turn_notices[0].recipient_id == member_id
        assert first_turn_notices[0].title == "Merry-go-round payout turn scheduled"
        first_turn_audit = session.get(AuditRecord, first_turn_notices[0].audit_record_id)
        assert first_turn_audit is not None
        assert first_turn_audit.action == "finance.contribution.merry_go_round_approved"
    with Session(pg_engine) as session, session.begin():
        cycle_row = session.get(ContributionCycle, UUID(approval.json()["cycle_id"]))
        assert cycle_row is not None
        cycle_row.due_at = datetime.now(UTC) - timedelta(minutes=10)
    client_round_status = setup.client.get(
        f"/api/v1/client/grow/merry-go-rounds/{proposed.json()['program_id']}",
        headers={"Authorization": f"Bearer {joiner_token}"},
    )
    assert client_round_status.status_code == 200, client_round_status.text
    assert client_round_status.json()["round_state"] == "collecting"
    assert client_round_status.json()["recipient_membership_id"] == str(executive_membership_id)
    assert client_round_status.json()["is_overdue"] is True
    admin_round_status = setup.client.get(
        f"/api/v1/admin/grow/merry-go-rounds/{proposed.json()['program_id']}",
        headers=group_admin,
    )
    assert admin_round_status.status_code == 200, admin_round_status.text
    assert len(admin_round_status.json()["participants"]) == 2
    assert all(
        participant["is_overdue"] for participant in admin_round_status.json()["participants"]
    )
    with Session(pg_engine) as session, session.begin():
        cycle_row = session.get(ContributionCycle, UUID(approval.json()["cycle_id"]))
        assert cycle_row is not None
        cycle_row.due_at = datetime.now(UTC) + timedelta(days=1)
    cbo_admin, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
        email="mgr-parent-cbo-admin@example.com",
    )
    denied_parent_scope = setup.client.get(
        f"/api/v1/admin/grow/merry-go-rounds/{proposed.json()['program_id']}",
        headers=cbo_admin,
    )
    assert denied_parent_scope.status_code == 403, denied_parent_scope.text
    approval_replay = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{proposed.json()['program_id']}/approve",
        headers={**group_admin, "Idempotency-Key": approval_key},
        json=approval_body,
    )
    assert approval_replay.status_code == 200, approval_replay.text
    assert approval_replay.json() == approval.json()
    partial_payment = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{approval.json()['cycle_id']}/payments",
        headers={
            "Authorization": f"Bearer {joiner_token}",
            "Idempotency-Key": token_urlsafe(24),
        },
        json={
            "participation_id": join_request.json()["participation_id"],
            "amount_minor": "49999",
        },
    )
    assert partial_payment.status_code == 201, partial_payment.text
    with Session(pg_engine) as session:
        partial_allocation_count = session.scalar(
            select(func.count())
            .select_from(MerryGoRoundObligationAllocation)
            .where(
                MerryGoRoundObligationAllocation.cycle_id == UUID(approval.json()["cycle_id"]),
                MerryGoRoundObligationAllocation.participation_id
                == UUID(join_request.json()["participation_id"]),
            )
        )
        assert partial_allocation_count == 0
    participant_status = setup.client.get(
        f"/api/v1/client/grow/merry-go-rounds/{proposed.json()['program_id']}",
        headers={"Authorization": f"Bearer {joiner_token}"},
    )
    assert participant_status.status_code == 200, participant_status.text
    assert participant_status.json()["paid_minor"] == "49999"
    assert participant_status.json()["remaining_minor"] == "1"
    assert participant_status.json()["is_overdue"] is False
    early_payout = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{approval.json()['cycle_id']}/payout",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert early_payout.status_code == 409, early_payout.text
    assert early_payout.json()["error"]["code"] == "contribution_cycle_not_releasable"
    final_joiner_payment = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{approval.json()['cycle_id']}/payments",
        headers={
            "Authorization": f"Bearer {joiner_token}",
            "Idempotency-Key": token_urlsafe(24),
        },
        json={
            "participation_id": join_request.json()["participation_id"],
            "amount_minor": "1",
        },
    )
    assert final_joiner_payment.status_code == 201, final_joiner_payment.text
    with Session(pg_engine) as session:
        joiner_allocation = session.scalar(
            select(MerryGoRoundObligationAllocation).where(
                MerryGoRoundObligationAllocation.cycle_id == UUID(approval.json()["cycle_id"]),
                MerryGoRoundObligationAllocation.participation_id
                == UUID(join_request.json()["participation_id"]),
            )
        )
        assert joiner_allocation is not None
        assert joiner_allocation.member_identity_id == joiner_id
        assert joiner_allocation.amount_minor == 50_000
        assert joiner_allocation.share_capital_minor == 25_000
        assert joiner_allocation.cbo_savings_minor == 12_500
        assert joiner_allocation.cycle_pot_minor == 12_500
        escrow = session.get(ContributionEscrowAccount, joiner_allocation.escrow_account_id)
        assert escrow is not None
        escrow_account = session.get(FinanceAccount, escrow.ledger_account_id)
        share_account = session.get(FinanceAccount, joiner_allocation.share_capital_account_id)
        savings_account = session.get(FinanceAccount, joiner_allocation.cbo_savings_account_id)
        pot_account = session.get(FinanceAccount, joiner_allocation.cycle_pot_account_id)
        assert escrow_account is not None
        assert share_account is not None and share_account.account_type == "liability"
        assert savings_account is not None and savings_account.account_type == "liability"
        assert pot_account is not None and pot_account.account_type == "liability"
        lines = list(
            session.scalars(
                select(FinanceJournalEntry).where(
                    FinanceJournalEntry.journal_batch_id == joiner_allocation.journal_batch_id
                )
            )
        )
        actual_split = set()
        for line in lines:
            account = session.get(FinanceAccount, line.account_id)
            assert account is not None
            actual_split.add((account.code, line.direction, line.amount_minor))
        assert actual_split == {
            (escrow_account.code, "debit", 50_000),
            (share_account.code, "credit", 25_000),
            (savings_account.code, "credit", 12_500),
            (pot_account.code, "credit", 12_500),
        }
    allocated_cycle_refund = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{approval.json()['cycle_id']}/refunds",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert allocated_cycle_refund.status_code == 409, allocated_cycle_refund.text
    assert (
        allocated_cycle_refund.json()["error"]["code"]
        == "merry_go_round_allocated_obligation_settlement_required"
    )
    with Session(pg_engine) as session, session.begin():
        cycle_row = session.get(ContributionCycle, UUID(approval.json()["cycle_id"]))
        assert cycle_row is not None
        cycle_row.due_at = datetime.now(UTC) - timedelta(minutes=10)
    paid_participant_status = setup.client.get(
        f"/api/v1/client/grow/merry-go-rounds/{proposed.json()['program_id']}",
        headers={"Authorization": f"Bearer {joiner_token}"},
    )
    assert paid_participant_status.status_code == 200, paid_participant_status.text
    assert paid_participant_status.json()["remaining_minor"] == "0"
    assert paid_participant_status.json()["is_overdue"] is False
    with Session(pg_engine) as session, session.begin():
        cycle_row = session.get(ContributionCycle, UUID(approval.json()["cycle_id"]))
        assert cycle_row is not None
        cycle_row.due_at = datetime.now(UTC) + timedelta(days=1)
    executive_payment = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{approval.json()['cycle_id']}/payments",
        headers={
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": token_urlsafe(24),
        },
        json={
            "participation_id": proposed.json()["participation_id"],
            "amount_minor": "50000",
        },
    )
    assert executive_payment.status_code == 201, executive_payment.text
    with Session(pg_engine) as session:
        allocation_rows = list(
            session.scalars(
                select(MerryGoRoundObligationAllocation)
                .where(
                    MerryGoRoundObligationAllocation.cycle_id == UUID(approval.json()["cycle_id"])
                )
                .order_by(MerryGoRoundObligationAllocation.member_identity_id)
            )
        )
        assert len(allocation_rows) == 2
        assert {row.member_identity_id for row in allocation_rows} == {member_id, joiner_id}
        assert sum(row.amount_minor for row in allocation_rows) == 100_000
        assert sum(row.share_capital_minor for row in allocation_rows) == 50_000
        assert sum(row.cbo_savings_minor for row in allocation_rows) == 25_000
        assert sum(row.cycle_pot_minor for row in allocation_rows) == 25_000
        assert len({row.cycle_pot_account_id for row in allocation_rows}) == 1
        assert len({row.cbo_savings_account_id for row in allocation_rows}) == 1
        assert len({row.share_capital_account_id for row in allocation_rows}) == 2
    share_capital_endpoint = "/api/v1/admin/finance/share-capital"
    group_capital = setup.client.get(
        share_capital_endpoint,
        params={"organization_id": str(setup.group_id)},
        headers=group_admin,
    )
    assert group_capital.status_code == 200, group_capital.text
    assert group_capital.json() == {
        "organization_id": str(setup.group_id),
        "organization_kind": "group",
        "total_capital_minor": "50000",
        "contributor_count": 2,
    }
    cbo_capital = setup.client.get(
        share_capital_endpoint,
        params={"organization_id": str(setup.cbo_id)},
        headers=cbo_admin,
    )
    assert cbo_capital.status_code == 200, cbo_capital.text
    assert cbo_capital.json() == {
        "organization_id": str(setup.cbo_id),
        "organization_kind": "cbo",
        "total_capital_minor": "50000",
        "contributor_count": 2,
    }
    reconciliation = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{approval.json()['cycle_id']}/reconcile",
        params={"organization_id": str(setup.group_id)},
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert reconciliation.status_code == 200, reconciliation.text
    assert reconciliation.json()["status"] == "balanced"
    assert reconciliation.json()["ledger_balance_minor"] == "0"
    with Session(pg_engine) as session, session.begin():
        round_row = session.scalar(
            select(MerryGoRoundRound).where(
                MerryGoRoundRound.cycle_id == UUID(approval.json()["cycle_id"])
            )
        )
        assert round_row is not None
        scheduled_recipient = session.get(MerryGoRoundRecipient, round_row.recipient_id)
        assert scheduled_recipient is not None
        scheduled_payment = session.scalar(
            select(ContributionPaymentAllocation)
            .join(
                ContributionParticipation,
                ContributionParticipation.id == ContributionPaymentAllocation.participation_id,
            )
            .where(
                ContributionPaymentAllocation.cycle_id == UUID(approval.json()["cycle_id"]),
                ContributionParticipation.identity_id == scheduled_recipient.identity_id,
            )
            .order_by(ContributionPaymentAllocation.id)
        )
        assert scheduled_payment is not None
        original_payer_id = scheduled_payment.payer_identity_id
        scheduled_payment.payer_identity_id = (
            joiner_id if original_payer_id != joiner_id else member_id
        )
        with pytest.raises(ValueError, match="merry_go_round_recipient_obligation_unsettled"):
            _require_merry_go_round_recipient_obligation(
                session,
                cycle_id=UUID(approval.json()["cycle_id"]),
                recipient_identity_id=scheduled_recipient.identity_id,
            )
        scheduled_payment.payer_identity_id = original_payer_id
    payout = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{approval.json()['cycle_id']}/payout",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert payout.status_code == 200, payout.text
    assert payout.json()["state"] == "pending_approval"
    with Session(pg_engine) as session:
        payout_row = session.get(ContributionPayout, UUID(payout.json()["record_id"]))
        assert payout_row is not None and payout_row.amount_minor == 25_000
    invalid_branch_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{payout.json()['record_id']}/approve/branch_custodian",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert invalid_branch_approval.status_code == 403, invalid_branch_approval.text
    with Session(pg_engine) as session:
        branch_id = session.scalar(
            select(Organization.id).where(
                Organization.kind == "branch",
                Organization.parent_id == setup.foundation_id,
            )
        )
    assert branch_id is not None
    branch_admin, branch_admin_assignment_id = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=branch_id,
        kind="branch",
        email="mgr-branch-admin@example.com",
    )
    branch_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{payout.json()['record_id']}/approve/branch_custodian",
        headers={**branch_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert branch_approval.status_code == 200, branch_approval.text
    assert branch_approval.json()["state"] == "approved"
    invalid_owner_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{payout.json()['record_id']}/approve/owner_admin",
        headers={**branch_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert invalid_owner_approval.status_code == 403, invalid_owner_approval.text
    with Session(pg_engine) as session, session.begin():
        unavailable_recipient_wallet = session.get(FinanceWallet, executive_wallet_id)
        assert unavailable_recipient_wallet is not None
        unavailable_recipient_wallet.state = "closed"
    owner_approval_key = token_urlsafe(24)
    owner_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{payout.json()['record_id']}/approve/owner_admin",
        headers={**group_admin, "Idempotency-Key": owner_approval_key},
    )
    assert owner_approval.status_code == 200, owner_approval.text
    assert owner_approval.json()["state"] == "held_for_review"
    owner_approval_replay = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{payout.json()['record_id']}/approve/owner_admin",
        headers={**group_admin, "Idempotency-Key": owner_approval_key},
    )
    assert owner_approval_replay.status_code == 200, owner_approval_replay.text
    assert owner_approval_replay.json() == owner_approval.json()
    with Session(pg_engine) as session:
        held_payout = session.get(ContributionPayout, UUID(payout.json()["record_id"]))
        held_cycle = session.get(ContributionCycle, UUID(approval.json()["cycle_id"]))
        held_round = session.scalar(
            select(MerryGoRoundRound).where(
                MerryGoRoundRound.cycle_id == UUID(approval.json()["cycle_id"])
            )
        )
        assert held_payout is not None and held_payout.state == "held_for_review"
        assert held_payout.branch_approved_by is not None
        assert held_payout.owner_approved_by is not None
        assert held_payout.journal_batch_id is None
        assert held_cycle is not None and held_cycle.state == "release_pending"
        assert held_round is not None and held_round.state == "release_pending"
        hold_audit = session.scalar(
            select(AuditRecord).where(
                AuditRecord.action == "finance.contribution.payout_held_for_review",
                AuditRecord.resource_id == UUID(approval.json()["cycle_id"]),
            )
        )
        assert hold_audit is not None
        assert hold_audit.details["reason_code"] == "recipient_wallet_unavailable"
        hold_outbox = session.scalar(
            select(OutboxEvent).where(
                OutboxEvent.audit_record_id == hold_audit.id,
                OutboxEvent.event_type == hold_audit.action,
            )
        )
        assert hold_outbox is not None
        expected_reviewer_ids = set(
            session.scalars(
                select(AdminAssignment.user_id).where(
                    AdminAssignment.id.in_((group_admin_assignment_id, branch_admin_assignment_id))
                )
            )
        )
        hold_notifications = list(
            session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.audit_record_id == hold_audit.id,
                    NotificationInboxItem.notice_kind
                    == "finance.contribution.merry_go_round.payout_held",
                )
            )
        )
        assert {item.recipient_id for item in hold_notifications} == expected_reviewer_ids
    branch_capital = setup.client.get(
        share_capital_endpoint,
        params={"organization_id": str(setup.branch_id)},
        headers=branch_admin,
    )
    assert branch_capital.status_code == 200, branch_capital.text
    assert branch_capital.json() == {
        "organization_id": str(setup.branch_id),
        "organization_kind": "branch",
        "total_capital_minor": "50000",
        "contributor_count": 2,
        "owned_share_units": 0,
        "residual_minor": "50000",
    }
    owner_release_queue = setup.client.get(
        "/api/v1/admin/grow/contribution-releases",
        params={"organization_id": str(setup.group_id)},
        headers=group_admin,
    )
    assert owner_release_queue.status_code == 200, owner_release_queue.text
    assert any(
        item["release_id"] == payout.json()["record_id"] and item["state"] == "held_for_review"
        for item in owner_release_queue.json()["items"]
    )
    other_group_admin, _ = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="mgr-other-group-admin@example.com",
    )
    other_owner_release_queue = setup.client.get(
        "/api/v1/admin/grow/contribution-releases",
        params={"organization_id": str(setup.group_id)},
        headers=other_group_admin,
    )
    assert other_owner_release_queue.status_code == 200, other_owner_release_queue.text
    assert any(
        item["release_id"] == payout.json()["record_id"] and item["state"] == "held_for_review"
        for item in other_owner_release_queue.json()["items"]
    )
    other_owner_retry = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{payout.json()['record_id']}/approve/owner_admin",
        headers={
            **other_group_admin,
            "Idempotency-Key": token_urlsafe(24),
        },
    )
    assert other_owner_retry.status_code == 200, other_owner_retry.text
    assert other_owner_retry.json()["state"] == "held_for_review"
    branch_release_queue = setup.client.get(
        "/api/v1/admin/grow/contribution-releases",
        params={"organization_id": str(branch_id)},
        headers=branch_admin,
    )
    assert branch_release_queue.status_code == 200, branch_release_queue.text
    assert any(
        item["release_id"] == payout.json()["record_id"] and item["state"] == "held_for_review"
        for item in branch_release_queue.json()["items"]
    )
    other_branch_admin, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=branch_id,
        kind="branch",
        email="mgr-other-branch-admin@example.com",
    )
    other_branch_release_queue = setup.client.get(
        "/api/v1/admin/grow/contribution-releases",
        params={"organization_id": str(branch_id)},
        headers=other_branch_admin,
    )
    assert other_branch_release_queue.status_code == 200, other_branch_release_queue.text
    assert any(
        item["release_id"] == payout.json()["record_id"] and item["state"] == "held_for_review"
        for item in other_branch_release_queue.json()["items"]
    )
    other_branch_retry = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{payout.json()['record_id']}/approve/branch_custodian",
        headers={
            **other_branch_admin,
            "Idempotency-Key": token_urlsafe(24),
        },
    )
    assert other_branch_retry.status_code == 200, other_branch_retry.text
    assert other_branch_retry.json()["state"] == "held_for_review"
    with Session(pg_engine) as session, session.begin():
        restored_recipient_wallet = session.get(FinanceWallet, executive_wallet_id)
        assert restored_recipient_wallet is not None
        restored_recipient_wallet.state = "active"
    owner_approval_retry = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{payout.json()['record_id']}/approve/owner_admin",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert owner_approval_retry.status_code == 200, owner_approval_retry.text
    assert owner_approval_retry.json()["state"] == "posted"
    assert owner_approval_retry.json()["record_id"] == owner_approval.json()["record_id"]
    post_payout_reconciliation = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{approval.json()['cycle_id']}/reconcile",
        params={"organization_id": str(setup.group_id)},
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert post_payout_reconciliation.status_code == 200, post_payout_reconciliation.text
    assert post_payout_reconciliation.json()["status"] == "balanced"
    assert post_payout_reconciliation.json()["ledger_balance_minor"] == "0"
    with Session(pg_engine) as session:
        completed_cycle_notices = list(
            session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.notice_kind
                    == "finance.contribution.merry_go_round.cycle_completed",
                    NotificationInboxItem.resource_type == "contribution_cycle",
                    NotificationInboxItem.resource_id == UUID(approval.json()["cycle_id"]),
                )
            )
        )
        assert {notice.recipient_id for notice in completed_cycle_notices} == {
            member_id,
            joiner_id,
        }
        assert len(completed_cycle_notices) == 2
        completion_audit_ids = {notice.audit_record_id for notice in completed_cycle_notices}
        assert len(completion_audit_ids) == 1
        completion_audit = session.get(AuditRecord, next(iter(completion_audit_ids)))
        assert completion_audit is not None
        assert completion_audit.action == "finance.contribution.payout_posted"
        assert completion_audit.resource_id == UUID(approval.json()["cycle_id"])
    generic_invite = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{proposed.json()['program_id']}/participants/{joiner_membership_id}/invite",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert generic_invite.status_code == 409, generic_invite.text
    assert generic_invite.json()["error"]["code"] == "merry_go_round_roster_locked"
    generic_opt_out = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{approval.json()['cycle_id']}/opt-out",
        headers={
            "Authorization": f"Bearer {joiner_token}",
            "Idempotency-Key": token_urlsafe(24),
        },
    )
    assert generic_opt_out.status_code == 409, generic_opt_out.text
    assert generic_opt_out.json()["error"]["code"] == "merry_go_round_specialized_flow_required"
    bypass = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{proposed.json()['program_id']}/approve",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert bypass.status_code == 409, bypass.text
    assert bypass.json()["error"]["code"] == "merry_go_round_review_required"
    with Session(pg_engine) as session:
        completed_round = session.scalar(
            select(MerryGoRoundRound).where(
                MerryGoRoundRound.cycle_id == UUID(approval.json()["cycle_id"])
            )
        )
        payout_record = session.get(ContributionPayout, UUID(payout.json()["record_id"]))
        recipient_balance = session.get(FinanceWalletBalance, executive_wallet_id)
        payer_balance = session.get(FinanceWalletBalance, joiner_wallet_id)
        assert completed_round is not None and completed_round.state == "completed"
        assert payout_record is not None and payout_record.state == "posted"
        assert payout_record.beneficiary_identity_id == member_id
        assert payout_record.destination_wallet_id == executive_wallet_id
        assert recipient_balance is not None and recipient_balance.posted_minor == 25_000
        assert payer_balance is not None and payer_balance.posted_minor == 0
        executive_wallet = session.get(FinanceWallet, executive_wallet_id)
        assert executive_wallet is not None
        cycle_pot_account_id = session.scalar(
            select(MerryGoRoundObligationAllocation.cycle_pot_account_id)
            .where(MerryGoRoundObligationAllocation.cycle_id == UUID(approval.json()["cycle_id"]))
            .limit(1)
        )
        assert cycle_pot_account_id is not None
        pot_entries = list(
            session.scalars(
                select(FinanceJournalEntry).where(
                    FinanceJournalEntry.account_id == cycle_pot_account_id
                )
            )
        )
        assert (
            sum(
                entry.amount_minor if entry.direction == "credit" else -entry.amount_minor
                for entry in pot_entries
            )
            == 0
        )
        payout_entries = list(
            session.scalars(
                select(FinanceJournalEntry).where(
                    FinanceJournalEntry.journal_batch_id == payout_record.journal_batch_id
                )
            )
        )
        assert {
            (entry.account_id, entry.direction, entry.amount_minor) for entry in payout_entries
        } == {
            (cycle_pot_account_id, "debit", 25_000),
            (executive_wallet.ledger_account_id, "credit", 25_000),
        }

    second_cycle_id: UUID
    second_cycle_start: datetime
    with Session(pg_engine) as session, session.begin():
        program = session.get(ContributionProgram, UUID(proposed.json()["program_id"]))
        assert program is not None and program.state == "active"
        fund_personal_wallet(session, member_id)
        fund_personal_wallet(session, joiner_id)
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        assert prepare_recurring_cycles(session, protector=setup.crypto, now=now, limit=10) == 1
        second_cycle = session.scalar(
            select(ContributionCycle).where(
                ContributionCycle.program_id == program.id,
                ContributionCycle.cycle_number == 2,
            )
        )
        assert second_cycle is not None and second_cycle.starts_at is not None
        second_cycle_id = second_cycle.id
        second_cycle_start = second_cycle.starts_at
        second_round = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == second_cycle.id)
        )
        assert second_round is not None and second_round.round_number == 2
        next_recipient = session.get(MerryGoRoundRecipient, second_round.recipient_id)
        assert next_recipient is not None
        assert next_recipient.membership_id == joiner_membership_id

    scheduled_second_cycle = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{second_cycle_id}/schedule",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={},
    )
    assert scheduled_second_cycle.status_code == 200, scheduled_second_cycle.text
    with Session(pg_engine) as session:
        second_turn_notices = list(
            session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.notice_kind
                    == "finance.contribution.merry_go_round.turn_scheduled",
                    NotificationInboxItem.resource_type == "finance_contribution_cycle",
                    NotificationInboxItem.resource_id == second_cycle_id,
                )
            )
        )
        assert len(second_turn_notices) == 1
        assert second_turn_notices[0].recipient_id == joiner_id
        turn_schedule_audit = session.get(AuditRecord, second_turn_notices[0].audit_record_id)
        assert turn_schedule_audit is not None
        assert turn_schedule_audit.action == "finance.contribution.cycle_scheduled"
    with Session(pg_engine) as session, session.begin():
        assert (
            activate_scheduled_cycles(
                session,
                protector=setup.crypto,
                now=second_cycle_start,
                limit=10,
            )
            == 1
        )
        second_cycle_row = session.get(ContributionCycle, second_cycle_id)
        second_round = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == second_cycle_id)
        )
        assert second_cycle_row is not None and second_cycle_row.state == "active"
        assert second_round is not None and second_round.state == "collecting"
        next_recipient = session.get(MerryGoRoundRecipient, second_round.recipient_id)
        assert next_recipient is not None
        assert next_recipient.membership_id == joiner_membership_id

    second_cycle_payments = (
        (token, proposed.json()["participation_id"]),
        (joiner_token, join_request.json()["participation_id"]),
    )
    for participant_token, participation_id in second_cycle_payments:
        payment = setup.client.post(
            f"/api/v1/client/grow/contribution-cycles/{second_cycle_id}/payments",
            headers={
                "Authorization": f"Bearer {participant_token}",
                "Idempotency-Key": token_urlsafe(24),
            },
            json={"participation_id": participation_id, "amount_minor": "50000"},
        )
        assert payment.status_code == 201, payment.text

    second_reconciliation = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{second_cycle_id}/reconcile",
        params={"organization_id": str(setup.group_id)},
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert second_reconciliation.status_code == 200, second_reconciliation.text
    assert second_reconciliation.json()["status"] == "balanced"
    second_payout = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{second_cycle_id}/payout",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert second_payout.status_code == 200, second_payout.text
    second_branch_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{second_payout.json()['record_id']}/approve/branch_custodian",
        headers={**branch_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert second_branch_approval.status_code == 200, second_branch_approval.text
    second_owner_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{second_payout.json()['record_id']}/approve/owner_admin",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert second_owner_approval.status_code == 200, second_owner_approval.text
    assert second_owner_approval.json()["state"] == "posted"
    with Session(pg_engine) as session:
        second_round = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == second_cycle_id)
        )
        second_payout_row = session.get(ContributionPayout, UUID(second_payout.json()["record_id"]))
        program = session.get(ContributionProgram, UUID(proposed.json()["program_id"]))
        assert second_round is not None and second_round.state == "completed"
        assert second_payout_row is not None and second_payout_row.state == "posted"
        assert second_payout_row.destination_wallet_id == joiner_wallet_id
        assert program is not None and program.state == "paused"
        paused_program_version = program.version

    full_rotation_stop = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{proposed.json()['program_id']}/stop",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_program_version": paused_program_version},
    )
    assert full_rotation_stop.status_code == 200, full_rotation_stop.text
    assert full_rotation_stop.json()["state"] == "completed"
    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        assert prepare_recurring_cycles(session, protector=setup.crypto, now=now, limit=10) == 0

    client_history_url = (
        f"/api/v1/client/grow/merry-go-rounds/{proposed.json()['program_id']}/cycles"
    )
    client_history = setup.client.get(
        client_history_url,
        params={"limit": 1},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert client_history.status_code == 200, client_history.text
    assert client_history.json()["has_more"] is True
    assert client_history.json()["next_before_cycle_number"] == 2
    rejected_large_history_page = setup.client.get(
        client_history_url,
        params={"limit": 51},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert rejected_large_history_page.status_code == 422, rejected_large_history_page.text
    first_client_statement = client_history.json()["items"][0]
    assert first_client_statement["cycle"]["cycle_number"] == 2
    assert first_client_statement["cycle"]["round_state"] == "completed"
    assert first_client_statement["cycle"]["payout_state"] == "posted"
    assert first_client_statement["participant"]["membership_id"] == str(executive_membership_id)
    assert first_client_statement["participant"]["paid_minor"] == "50000"
    assert first_client_statement["participant"]["refunded_minor"] == "0"
    assert first_client_statement["participant"]["remaining_minor"] == "0"
    assert first_client_statement["participant"]["is_recipient"] is False
    second_client_history = setup.client.get(
        client_history_url,
        params={"limit": 1, "before_cycle_number": 2},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert second_client_history.status_code == 200, second_client_history.text
    assert second_client_history.json()["has_more"] is False
    assert second_client_history.json()["items"][0]["cycle"]["cycle_number"] == 1
    assert second_client_history.json()["items"][0]["participant"]["is_recipient"] is True
    joiner_history = setup.client.get(
        client_history_url,
        params={"limit": 2},
        headers={"Authorization": f"Bearer {joiner_token}"},
    )
    assert joiner_history.status_code == 200, joiner_history.text
    assert [row["participant"]["paid_minor"] for row in joiner_history.json()["items"]] == [
        "50000",
        "50000",
    ]
    assert [row["participant"]["is_recipient"] for row in joiner_history.json()["items"]] == [
        True,
        False,
    ]

    admin_history_url = f"/api/v1/admin/grow/merry-go-rounds/{proposed.json()['program_id']}/cycles"
    admin_history = setup.client.get(
        admin_history_url,
        params={"limit": 1},
        headers=group_admin,
    )
    assert admin_history.status_code == 200, admin_history.text
    assert admin_history.json()["has_more"] is True
    assert admin_history.json()["next_before_cycle_number"] == 2
    first_admin_statement = admin_history.json()["items"][0]
    assert first_admin_statement["cycle"]["cycle_number"] == 2
    assert len(first_admin_statement["participants"]) == 2
    assert {row["paid_minor"] for row in first_admin_statement["participants"]} == {"50000"}
    assert {row["remaining_minor"] for row in first_admin_statement["participants"]} == {"0"}
    denied_parent_history = setup.client.get(admin_history_url, headers=cbo_admin)
    assert denied_parent_history.status_code == 403, denied_parent_history.text

    refund_proposal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={"Authorization": f"Bearer {token}", "Idempotency-Key": token_urlsafe(24)},
        json={
            "scope_organization_id": str(setup.group_id),
            "program_type": "merry_go_round",
            "funding_mode": "rotation",
            "recurrence": "monthly",
            "title": "Ithaca Group cancelled round",
            "description": "A round used to verify payer refunds.",
            "target_minor": "50000",
            "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
    )
    assert refund_proposal.status_code == 201, refund_proposal.text
    refund_join_request = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{refund_proposal.json()['program_id']}/participation/request",
        headers={
            "Authorization": f"Bearer {joiner_token}",
            "Idempotency-Key": token_urlsafe(24),
        },
    )
    assert refund_join_request.status_code == 201, refund_join_request.text
    refund_round = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{refund_proposal.json()['program_id']}/approve",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={
            "expected_program_version": refund_proposal.json()["version"],
            "per_member_minor": "50000",
            "participant_membership_ids": [
                str(executive_membership_id),
                str(joiner_membership_id),
            ],
        },
    )
    assert refund_round.status_code == 200, refund_round.text
    partial_refund_payment = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{refund_round.json()['cycle_id']}/payments",
        headers={
            "Authorization": f"Bearer {token}",
            "Idempotency-Key": token_urlsafe(24),
        },
        json={
            "participation_id": refund_proposal.json()["participation_id"],
            "amount_minor": "10000",
        },
    )
    assert partial_refund_payment.status_code == 201, partial_refund_payment.text
    second_partial_refund_payment = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{refund_round.json()['cycle_id']}/payments",
        headers={
            "Authorization": f"Bearer {joiner_token}",
            "Idempotency-Key": token_urlsafe(24),
        },
        json={
            "participation_id": refund_join_request.json()["participation_id"],
            "amount_minor": "8000",
        },
    )
    assert second_partial_refund_payment.status_code == 201, second_partial_refund_payment.text
    refund_request = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{refund_round.json()['cycle_id']}/refunds",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert refund_request.status_code == 200, refund_request.text
    assert len(refund_request.json()) == 2
    refund_ids = [item["record_id"] for item in refund_request.json()]

    for refund_id in refund_ids:
        branch_refund = setup.client.post(
            f"/api/v1/admin/grow/contribution-refunds/{refund_id}/approve/branch_custodian",
            headers={**branch_admin, "Idempotency-Key": token_urlsafe(24)},
        )
        assert branch_refund.status_code == 200, branch_refund.text
        owner_refund = setup.client.post(
            f"/api/v1/admin/grow/contribution-refunds/{refund_id}/approve/owner_admin",
            headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        )
        assert owner_refund.status_code == 200, owner_refund.text
        assert owner_refund.json()["state"] == "posted"

    refund_client_history = setup.client.get(
        f"/api/v1/client/grow/merry-go-rounds/{refund_proposal.json()['program_id']}/cycles",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert refund_client_history.status_code == 200, refund_client_history.text
    executive_refund_statement = refund_client_history.json()["items"][0]["participant"]
    assert executive_refund_statement["paid_minor"] == "0"
    assert executive_refund_statement["refunded_minor"] == "10000"
    assert executive_refund_statement["remaining_minor"] == "50000"
    joiner_refund_history = setup.client.get(
        f"/api/v1/client/grow/merry-go-rounds/{refund_proposal.json()['program_id']}/cycles",
        headers={"Authorization": f"Bearer {joiner_token}"},
    )
    assert joiner_refund_history.status_code == 200, joiner_refund_history.text
    joiner_refund_statement = joiner_refund_history.json()["items"][0]["participant"]
    assert joiner_refund_statement["paid_minor"] == "0"
    assert joiner_refund_statement["refunded_minor"] == "8000"
    assert joiner_refund_statement["remaining_minor"] == "50000"
    with Session(pg_engine) as session:
        cancelled_round = session.scalar(
            select(MerryGoRoundRound).where(
                MerryGoRoundRound.cycle_id == UUID(refund_round.json()["cycle_id"])
            )
        )
        refund_records = [
            session.get(ContributionRefund, UUID(refund_id)) for refund_id in refund_ids
        ]
        refunded_payer_balance = session.get(FinanceWalletBalance, executive_wallet_id)
        refunded_joiner_balance = session.get(FinanceWalletBalance, joiner_wallet_id)
        assert cancelled_round is not None and cancelled_round.state == "cancelled"
        cancelled_recipient_id = cancelled_round.recipient_id
        assert all(record is not None and record.state == "posted" for record in refund_records)
        assert {
            (record.destination_wallet_id, record.amount_minor)
            for record in refund_records
            if record is not None
        } == {(executive_wallet_id, 10_000), (joiner_wallet_id, 8_000)}
        assert refunded_payer_balance is not None and refunded_payer_balance.posted_minor == 25_000
        assert (
            refunded_joiner_balance is not None and refunded_joiner_balance.posted_minor == 25_000
        )

    with Session(pg_engine) as session:
        refund_program = session.get(
            ContributionProgram, UUID(refund_proposal.json()["program_id"])
        )
        assert refund_program is not None
        refund_program_version = refund_program.version
    restart = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{refund_proposal.json()['program_id']}/restart",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_program_version": refund_program_version},
    )
    assert restart.status_code == 200, restart.text
    assert restart.json()["state"] == "active"
    not_paused_stop = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{refund_proposal.json()['program_id']}/stop",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={"expected_program_version": restart.json()["version"]},
    )
    assert not_paused_stop.status_code == 409, not_paused_stop.text
    assert not_paused_stop.json()["error"]["code"] == "merry_go_round_version_conflict"

    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        assert prepare_recurring_cycles(session, protector=setup.crypto, now=now, limit=10) == 1
        next_cycle = session.scalar(
            select(ContributionCycle).where(
                ContributionCycle.program_id == UUID(refund_proposal.json()["program_id"]),
                ContributionCycle.cycle_number == 2,
            )
        )
        assert next_cycle is not None and next_cycle.state == "enrolling"
        next_cycle_id = next_cycle.id
        next_cycle_starts_at = next_cycle.starts_at
        scheduled_round = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == next_cycle.id)
        )
        assert scheduled_round is not None and scheduled_round.state == "scheduled"
        retry_recipient = session.get(MerryGoRoundRecipient, scheduled_round.recipient_id)
        assert retry_recipient is not None
        assert retry_recipient.membership_id == executive_membership_id
        assert retry_recipient.id == cancelled_recipient_id and retry_recipient.rotation_number == 1
        assert prepare_recurring_cycles(session, protector=setup.crypto, now=now, limit=10) == 0

    schedule_next = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{next_cycle_id}/schedule",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={},
    )
    assert schedule_next.status_code == 200, schedule_next.text
    assert schedule_next.json()["state"] == "scheduled"
    assert next_cycle_starts_at is not None
    with Session(pg_engine) as session, session.begin():
        assert (
            activate_scheduled_cycles(
                session,
                protector=setup.crypto,
                now=next_cycle_starts_at,
                limit=10,
            )
            == 1
        )
        active_cycle = session.get(ContributionCycle, next_cycle_id)
        active_round = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == next_cycle_id)
        )
        assert active_cycle is not None and active_cycle.state == "active"
        assert active_round is not None and active_round.state == "collecting"
        assert (
            prepare_recurring_cycles(
                session, protector=setup.crypto, now=next_cycle_starts_at, limit=10
            )
            == 1
        )
        missed_cycle = session.scalars(
            select(ContributionCycle).where(
                ContributionCycle.program_id == active_cycle.program_id,
                ContributionCycle.cycle_number == 3,
            )
        ).one()
        missed_round = session.scalars(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == missed_cycle.id)
        ).one()
        missed_cycle_id = missed_cycle.id
        missed_due = missed_cycle.due_at
        missed_recipient_id = missed_round.recipient_id
        missed_program_id = missed_cycle.program_id

    schedule_missed = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{missed_cycle_id}/schedule",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={},
    )
    assert schedule_missed.status_code == 200, schedule_missed.text
    with Session(pg_engine) as session, session.begin():
        assert (
            activate_scheduled_cycles(session, protector=setup.crypto, now=missed_due, limit=10)
            == 1
        )
        missed = session.get(ContributionCycle, missed_cycle_id)
        program = session.get(ContributionProgram, missed_program_id)
        assert missed is not None and missed.state == "expired" and missed.collected_minor == 0
        assert program is not None and program.state == "paused"
        paused_version = program.version

    missed_restart_headers = {**group_admin, "Idempotency-Key": token_urlsafe(24)}
    restart_missed = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{missed_program_id}/restart",
        headers=missed_restart_headers,
        json={"expected_program_version": paused_version},
    )
    assert restart_missed.status_code == 200, restart_missed.text
    replay_missed = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{missed_program_id}/restart",
        headers=missed_restart_headers,
        json={"expected_program_version": paused_version},
    )
    assert replay_missed.status_code == 200, replay_missed.text
    assert replay_missed.json() == restart_missed.json()
    with Session(pg_engine) as session, session.begin():
        assert (
            prepare_recurring_cycles(session, protector=setup.crypto, now=missed_due, limit=10) == 1
        )
        retried_round = session.scalars(
            select(MerryGoRoundRound).where(
                MerryGoRoundRound.program_id == missed_program_id,
                MerryGoRoundRound.round_number == 4,
            )
        ).one()
        missed = session.get(ContributionCycle, missed_cycle_id)
        previous = session.get(ContributionCycle, next_cycle_id)
        retried_cycle = session.get(ContributionCycle, retried_round.cycle_id)
        assert retried_cycle is not None and retried_cycle.starts_at is not None
        retried_cycle_id, retried_start = retried_cycle.id, retried_cycle.starts_at
        assert retried_round.recipient_id == missed_recipient_id
        assert retried_round.state == "scheduled"
        assert missed is not None and missed.state == "expired"
        assert previous is not None and previous.state == "active"

    scheduled_retry = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{retried_cycle_id}/schedule",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={},
    )
    assert scheduled_retry.status_code == 200, scheduled_retry.text
    with Session(pg_engine) as session, session.begin():
        assert (
            activate_scheduled_cycles(session, protector=setup.crypto, now=retried_start, limit=10)
            == 1
        )
        recovered = session.get(ContributionCycle, retried_cycle_id)
        recovered_round = session.scalars(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == retried_cycle_id)
        ).one()
        missed = session.get(ContributionCycle, missed_cycle_id)
        previous = session.get(ContributionCycle, next_cycle_id)
        assert recovered is not None and recovered.state == "active"
        assert recovered_round.state == "collecting"
        assert missed is not None and missed.state == "expired"
        assert previous is not None and previous.state == "active"

        # A declined extension can expire a cycle whose actual collection window opened.
        previous.state = "expired"
        session.flush()
        materialize_group_penalty_assessments(
            session, now=missed_due + timedelta(seconds=1), limit=50
        )
        assessed_cycle_ids = set(
            session.scalars(
                select(ContributionCycleParticipation.cycle_id)
                .join(FinanceGroupPenaltyAssessment)
                .where(
                    ContributionCycleParticipation.cycle_id.in_((next_cycle_id, missed_cycle_id))
                )
            )
        )
        assert assessed_cycle_ids == {next_cycle_id}


@pytest.mark.postgres
@pytest.mark.parametrize(
    ("recipient_wallet_state", "assigned_minor", "expected_split"),
    (
        ("closed", 5_000, (2_500, 1_250, 1_250)),
        ("active", 5_000, (2_500, 1_250, 1_250)),
        ("active", 5_001, (2_501, 1_250, 1_250)),
        ("active", 5_002, (2_501, 1_250, 1_251)),
        ("active", 5_003, (2_501, 1_251, 1_251)),
    ),
)
def test_merry_go_round_durable_auto_payout_and_wallet_review(
    setup: Setup,
    pg_engine: Engine,
    recipient_wallet_state: str,
    assigned_minor: int,
    expected_split: tuple[int, int, int],
) -> None:
    from sqlalchemy.exc import IntegrityError

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionCycle,
        ContributionCycleParticipation,
        ContributionParticipation,
        ContributionPaymentAllocation,
        ContributionPayout,
        ContributionProgram,
        MerryGoRoundObligationAllocation,
    )
    from uvse_api.domains.finance.contribution_programs.service import (
        ensure_branch_escrow,
        post_contribution_payment,
    )
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.domains.finance.merry_go_round.models import (
        MerryGoRoundRecipient,
        MerryGoRoundRound,
    )
    from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
    from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    expected_payout = 2 * expected_split[2]
    group_owner, group_owner_assignment_id = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="mgr-hold-group-owner@example.com",
    )
    group_reviewer, group_reviewer_assignment_id = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="mgr-hold-group-reviewer@example.com",
    )
    branch_reviewer, branch_reviewer_assignment_id = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
        email="mgr-hold-branch-reviewer@example.com",
    )
    branch_replacement, branch_replacement_assignment_id = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
        email="mgr-hold-branch-replacement@example.com",
    )
    payer_id = uuid4()
    recipient_id = uuid4()
    payer_wallet_id: UUID
    recipient_wallet_id: UUID | None = None
    now = datetime.now(UTC) - timedelta(seconds=1)
    with Session(pg_engine) as session, session.begin():
        group_owner_assignment = session.get(AdminAssignment, group_owner_assignment_id)
        group_reviewer_assignment = session.get(AdminAssignment, group_reviewer_assignment_id)
        branch_reviewer_assignment = session.get(AdminAssignment, branch_reviewer_assignment_id)
        branch_replacement_assignment = session.get(
            AdminAssignment, branch_replacement_assignment_id
        )
        assert group_owner_assignment is not None and group_reviewer_assignment is not None
        assert branch_reviewer_assignment is not None and branch_replacement_assignment is not None
        group_owner_id = group_owner_assignment.user_id
        group_reviewer_id = group_reviewer_assignment.user_id
        branch_reviewer_id = branch_reviewer_assignment.user_id
        branch_replacement_id = branch_replacement_assignment.user_id
        payer = Identity(
            id=payer_id,
            email="mgr-hold-payer@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        recipient = Identity(
            id=recipient_id,
            email="mgr-hold-recipient@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add_all((payer, recipient))
        session.flush()
        payer_membership = Membership(
            user_id=payer_id,
            cbo_id=setup.cbo_id,
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        recipient_membership = Membership(
            user_id=recipient_id,
            cbo_id=setup.cbo_id,
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add_all((payer_membership, recipient_membership))
        session.flush()
        payer_wallet = ensure_personal_wallet(session, identity_id=payer_id)
        payer_wallet_id = payer_wallet.id
        recipient_wallet = ensure_personal_wallet(session, identity_id=recipient_id)
        recipient_wallet_id = recipient_wallet.id
        cash_account_id = ensure_account(
            session,
            code="finance:test:merry-go-round:unavailable-recipient",
            name="MGR unavailable-recipient test funding source",
            account_type="asset",
            normal_side="debit",
        )
        funding_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.wallet_funded",
            resource_type="finance_wallet",
            resource_id=payer_wallet.id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "test_fixture"},
        )
        post_journal(
            session,
            source_type="test.merry_go_round.funding",
            source_id=uuid4(),
            audit_record_id=funding_audit.id,
            lines=(
                JournalLine(cash_account_id, "debit", 2 * assigned_minor),
                JournalLine(payer_wallet.ledger_account_id, "credit", assigned_minor),
                JournalLine(recipient_wallet.ledger_account_id, "credit", assigned_minor),
            ),
        )
        escrow = ensure_branch_escrow(
            session,
            authority=SqlOrganizationAuthority(session),
            branch_organization_id=setup.branch_id,
        )
        program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=setup.group_id,
            scope_organization_id=setup.group_id,
            initiator_identity_id=payer_id,
            program_type="merry_go_round",
            funding_mode="rotation",
            title="Unavailable recipient wallet rotation",
            beneficiary_type="member",
            beneficiary_identity_id=recipient_id,
            recurrence="monthly",
            proposed_target_minor=2 * assigned_minor,
            proposed_due_at=now + timedelta(days=14),
            state="proposed",
            version=1,
            approved_by=group_owner_id,
            approved_at=now,
        )
        session.add(program)
        session.flush()
        cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=1,
            program_version=program.version,
            target_minor=2 * assigned_minor,
            collected_minor=0,
            state="active",
            escrow_account_id=escrow.id,
            starts_at=now,
            due_at=now + timedelta(days=14),
        )
        participation = ContributionParticipation(
            program_id=program.id,
            target_type="member",
            identity_id=payer_id,
            state="approved",
            assigned_minor=assigned_minor,
            approved_by=group_owner_id,
            approved_at=now,
        )
        recipient_participation = ContributionParticipation(
            program_id=program.id,
            target_type="member",
            identity_id=recipient_id,
            state="approved",
            assigned_minor=assigned_minor,
            approved_by=group_owner_id,
            approved_at=now,
        )
        recipient_row = MerryGoRoundRecipient(
            program_id=program.id,
            position=1,
            membership_id=recipient_membership.id,
            identity_id=recipient_id,
            approved_by=group_owner_id,
            approved_at=now,
        )
        payer_row = MerryGoRoundRecipient(
            program_id=program.id,
            position=2,
            membership_id=payer_membership.id,
            identity_id=payer_id,
            approved_by=group_owner_id,
            approved_at=now,
        )
        session.add_all((cycle, participation, recipient_participation, recipient_row, payer_row))
        session.flush()
        program.state = "active"
        session.flush()
        snapshots = [
            ContributionCycleParticipation(
                cycle_id=cycle.id,
                participation_id=participation.id,
                assigned_minor=assigned_minor,
                state="enrolled",
            ),
            ContributionCycleParticipation(
                cycle_id=cycle.id,
                participation_id=recipient_participation.id,
                assigned_minor=assigned_minor,
                state="enrolled",
            ),
        ]
        round_row = MerryGoRoundRound(
            program_id=program.id,
            cycle_id=cycle.id,
            round_number=1,
            recipient_id=recipient_row.id,
            state="collecting",
        )
        session.add_all((*snapshots, round_row))
        session.flush()
        payment = post_contribution_payment(
            session,
            payer_identity_id=payer_id,
            source_wallet_id=payer_wallet.id,
            participation_id=participation.id,
            cycle_id=cycle.id,
            amount_minor=assigned_minor,
            idempotency_key=uuid4(),
            request_id=uuid4(),
            authority=SqlOrganizationAuthority(session),
        )
        recipient_payment = post_contribution_payment(
            session,
            payer_identity_id=recipient_id,
            source_wallet_id=recipient_wallet.id,
            participation_id=recipient_participation.id,
            cycle_id=cycle.id,
            amount_minor=assigned_minor,
            idempotency_key=uuid4(),
            request_id=uuid4(),
            authority=SqlOrganizationAuthority(session),
        )
        allocations = list(
            session.scalars(
                select(MerryGoRoundObligationAllocation).where(
                    MerryGoRoundObligationAllocation.cycle_id == cycle.id
                )
            )
        )
        assert len(allocations) == 2
        assert {
            (row.share_capital_minor, row.cbo_savings_minor, row.cycle_pot_minor)
            for row in allocations
        } == {expected_split}
        for allocation in allocations:
            audit = session.get(AuditRecord, allocation.audit_record_id)
            assert audit is not None
            assert audit.details["rounding_policy"] == "largest_remainder_pot_tiebreak_v1"
        recipient_wallet.state = recipient_wallet_state
        cycle_id = cycle.id
        payment_id = payment.id
        recipient_payment_id = recipient_payment.id

    if recipient_wallet_state == "active":
        from concurrent.futures import ThreadPoolExecutor

        from uvse_api.api.journeys.finance_merry_go_round_payout_worker import (
            dispatch_merry_go_round_payout_jobs,
        )
        from uvse_api.domains.finance.contribution_programs.service import (
            auto_post_merry_go_round_payout,
        )
        from uvse_api.infrastructure.jobs.models import DurableJob

        with Session(pg_engine) as session, session.begin():
            payment_job = session.scalar(
                select(DurableJob).where(
                    DurableJob.job_type == "finance.merry_go_round.payout",
                    DurableJob.subject_id == cycle_id,
                )
            )
            assert payment_job is not None and payment_job.status == "pending"
            session.delete(payment_job)

        with Session(pg_engine) as session, session.begin():
            with pytest.raises(ValueError, match="merry_go_round_recipient_obligation_unsettled"):
                with session.begin_nested():
                    recipient_payment_row = session.scalar(
                        select(ContributionPaymentAllocation)
                        .where(
                            ContributionPaymentAllocation.cycle_id == cycle_id,
                            ContributionPaymentAllocation.payer_identity_id == recipient_id,
                        )
                        .with_for_update()
                    )
                    assert recipient_payment_row is not None
                    recipient_payment_row.payer_identity_id = payer_id
                    session.flush()
                    auto_post_merry_go_round_payout(
                        session,
                        cycle_id=cycle_id,
                        request_id=uuid4(),
                        authority=SqlOrganizationAuthority(session),
                        recipient_is_active=lambda *_args: True,
                    )

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = tuple(
                future.result()
                for future in (
                    pool.submit(
                        dispatch_merry_go_round_payout_jobs,
                        pg_engine,
                        setup.crypto,
                        worker_id="test.merry-go-round-a",
                    ),
                    pool.submit(
                        dispatch_merry_go_round_payout_jobs,
                        pg_engine,
                        setup.crypto,
                        worker_id="test.merry-go-round-b",
                    ),
                )
            )
        assert sorted(results) == [0, 1]
        with Session(pg_engine) as session:
            payout = session.scalar(
                select(ContributionPayout).where(ContributionPayout.cycle_id == cycle_id)
            )
            cycle = session.get(ContributionCycle, cycle_id)
            round_row = session.scalar(
                select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == cycle_id)
            )
            job = session.scalar(
                select(DurableJob).where(
                    DurableJob.job_type == "finance.merry_go_round.payout",
                    DurableJob.subject_id == cycle_id,
                )
            )
            assert payout is not None and payout.state == "posted"
            assert payout.amount_minor == expected_payout
            assert payout.branch_approved_by is None and payout.owner_approved_by is None
            assert payout.journal_batch_id is not None
            assert cycle is not None and cycle.state == "completed"
            assert round_row is not None and round_row.state == "completed"
            assert job is not None and job.status == "completed"
            recipient_balance = session.get(FinanceWalletBalance, recipient_wallet_id)
            assert (
                recipient_balance is not None and recipient_balance.posted_minor == expected_payout
            )
        from conftest import downgrade_migration_step, migration_config, migration_head
        from sqlalchemy.exc import DBAPIError

        from alembic import command

        with (
            pytest.raises(
                RuntimeError, match="Group penalty policy decisions and sealed rotations"
            ),
            pg_engine.begin() as connection,
        ):
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0102_mgr_rotation_enrollment")
        with pg_engine.connect() as connection:
            assert connection.scalar(text("SELECT version_num FROM alembic_version")) == (
                migration_head()
            )
        if assigned_minor % 4:
            with (
                pytest.raises(DBAPIError, match="cannot downgrade posted MGR rounded allocations"),
                pg_engine.begin() as connection,
            ):
                downgrade_migration_step(connection, "0103_mgr_cent_rounding")
        else:
            with pg_engine.connect() as connection:
                with connection.begin() as transaction:
                    downgrade_migration_step(connection, "0103_mgr_cent_rounding")
                    transaction.rollback()
        assert (
            dispatch_merry_go_round_payout_jobs(
                pg_engine, setup.crypto, worker_id="test.merry-go-round-replay"
            )
            == 0
        )
        return

    from uvse_api.api.journeys.finance_merry_go_round_payout_worker import (
        dispatch_merry_go_round_payout_jobs,
    )
    from uvse_api.infrastructure.jobs.models import DurableJob

    assert (
        dispatch_merry_go_round_payout_jobs(
            pg_engine, setup.crypto, worker_id="test.merry-go-round-closed-wallet"
        )
        == 1
    )
    with Session(pg_engine) as session:
        held_by_worker = session.scalar(
            select(ContributionPayout).where(ContributionPayout.cycle_id == cycle_id)
        )
        closed_wallet_job = session.scalar(
            select(DurableJob).where(
                DurableJob.job_type == "finance.merry_go_round.payout",
                DurableJob.subject_id == cycle_id,
            )
        )
        assert held_by_worker is not None and held_by_worker.state == "held_for_review"
        assert held_by_worker.destination_wallet_id is None
        assert closed_wallet_job is not None and closed_wallet_job.status == "completed"

    payout_response = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{cycle_id}/payout",
        headers={**group_owner, "Idempotency-Key": token_urlsafe(24)},
    )
    assert payout_response.status_code == 200, payout_response.text
    assert payout_response.json()["state"] == "held_for_review"

    with Session(pg_engine) as session:
        payout = session.scalar(
            select(ContributionPayout).where(ContributionPayout.cycle_id == cycle_id)
        )
        cycle = session.get(ContributionCycle, cycle_id)
        round_row = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == cycle_id)
        )
        assert payout is not None and payout.state == "held_for_review"
        assert payout.amount_minor == expected_payout
        assert payout.destination_wallet_id is None
        assert payout.branch_approved_by is None and payout.owner_approved_by is None
        assert payout.journal_batch_id is None
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                payout.state = "pending_approval"
                session.flush()
        assert cycle is not None and cycle.state == "release_pending"
        assert cycle.collected_minor == 2 * assigned_minor
        assert round_row is not None and round_row.state == "release_pending"
        assert session.get(ContributionPaymentAllocation, payment_id) is not None
        assert session.get(ContributionPaymentAllocation, recipient_payment_id) is not None
        hold_audit = session.scalar(
            select(AuditRecord).where(
                AuditRecord.action == "finance.contribution.payout_held_for_review",
                AuditRecord.resource_id == cycle_id,
            )
        )
        assert hold_audit is not None
        assert hold_audit.details["reason_code"] == "recipient_wallet_unavailable"
        assert (
            session.scalar(
                select(OutboxEvent.id).where(
                    OutboxEvent.audit_record_id == hold_audit.id,
                    OutboxEvent.event_type == hold_audit.action,
                )
            )
            is not None
        )
        review_notices = list(
            session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.audit_record_id == hold_audit.id,
                    NotificationInboxItem.notice_kind
                    == "finance.contribution.merry_go_round.payout_held",
                )
            )
        )
        assert {item.recipient_id for item in review_notices} == {
            group_owner_id,
            group_reviewer_id,
            branch_reviewer_id,
            branch_replacement_id,
        }
        review_emails = list(
            session.scalars(
                select(EmailDelivery).where(
                    EmailDelivery.resource_type == "contribution_cycle",
                    EmailDelivery.resource_id == cycle_id,
                    EmailDelivery.template == "notification",
                    EmailDelivery.audience == "admin",
                )
            )
        )
        assert len(review_emails) == 4
        payer_balance = session.get(FinanceWalletBalance, payer_wallet_id)
        assert payer_balance is not None and payer_balance.posted_minor == 0

    owner_queue = setup.client.get(
        "/api/v1/admin/grow/contribution-releases",
        params={"organization_id": str(setup.group_id)},
        headers=group_reviewer,
    )
    assert owner_queue.status_code == 200, owner_queue.text
    assert any(
        item["release_id"] == payout_response.json()["record_id"]
        and item["state"] == "held_for_review"
        for item in owner_queue.json()["items"]
    )
    branch_queue = setup.client.get(
        "/api/v1/admin/grow/contribution-releases",
        params={"organization_id": str(setup.branch_id)},
        headers=branch_reviewer,
    )
    assert branch_queue.status_code == 200, branch_queue.text
    assert any(
        item["release_id"] == payout_response.json()["record_id"]
        and item["state"] == "held_for_review"
        for item in branch_queue.json()["items"]
    )

    owner_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{payout_response.json()['record_id']}/approve/owner_admin",
        headers={**group_reviewer, "Idempotency-Key": token_urlsafe(24)},
    )
    assert owner_approval.status_code == 200, owner_approval.text
    assert owner_approval.json()["state"] == "held_for_review"
    branch_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{payout_response.json()['record_id']}/approve/branch_custodian",
        headers={**branch_reviewer, "Idempotency-Key": token_urlsafe(24)},
    )
    assert branch_approval.status_code == 200, branch_approval.text
    assert branch_approval.json()["state"] == "held_for_review"
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(NotificationInboxItem)
                .where(
                    NotificationInboxItem.notice_kind
                    == "finance.contribution.merry_go_round.payout_held",
                    NotificationInboxItem.resource_id == cycle_id,
                )
            )
            == 4
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(EmailDelivery)
                .where(
                    EmailDelivery.resource_type == "contribution_cycle",
                    EmailDelivery.resource_id == cycle_id,
                    EmailDelivery.template == "notification",
                    EmailDelivery.audience == "admin",
                )
            )
            == 4
        )

    with Session(pg_engine) as session, session.begin():
        recipient_wallet = ensure_personal_wallet(session, identity_id=recipient_id)
        recipient_wallet_id = recipient_wallet.id
        recipient_wallet.state = "active"

    retry = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{payout_response.json()['record_id']}/approve/branch_custodian",
        headers={**branch_replacement, "Idempotency-Key": token_urlsafe(24)},
    )
    assert retry.status_code == 200, retry.text
    assert retry.json()["state"] == "posted"
    with Session(pg_engine) as session:
        payout = session.scalar(
            select(ContributionPayout).where(ContributionPayout.cycle_id == cycle_id)
        )
        cycle = session.get(ContributionCycle, cycle_id)
        round_row = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == cycle_id)
        )
        assert payout is not None and payout.state == "posted"
        assert payout.destination_wallet_id == recipient_wallet_id
        assert payout.journal_batch_id is not None
        assert cycle is not None and cycle.state == "completed"
        assert round_row is not None and round_row.state == "completed"
        assert recipient_wallet_id is not None
        recipient_balance = session.get(FinanceWalletBalance, recipient_wallet_id)
        assert recipient_balance is not None and recipient_balance.posted_minor == expected_payout


@pytest.mark.postgres
def test_child_organization_must_accept_program_invitation_before_members_join(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
    from uvse_api.domains.finance.contribution_programs.models import ContributionProgram

    member_id = uuid4()
    member_token = token_urlsafe(32)
    now = datetime.now(UTC) - timedelta(seconds=1)
    with Session(pg_engine) as session, session.begin():
        owner = session.scalar(select(Identity).where(Identity.email == "admin@example.com"))
        assert owner is not None
        program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=setup.cbo_id,
            scope_organization_id=setup.cbo_id,
            initiator_identity_id=owner.id,
            program_type="organization_goal",
            funding_mode="fixed_total",
            title="Ithaca community project",
            beneficiary_type="organization",
            beneficiary_organization_id=setup.cbo_id,
            proposed_target_minor=10_000,
            proposed_due_at=now + timedelta(days=20),
            state="active",
            version=1,
        )
        session.add(program)
        member = Identity(
            id=member_id,
            email="invited-child-group-member@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(member)
        session.flush()
        session.add(
            Membership(
                id=UUID(int=1),
                user_id=member.id,
                cbo_id=setup.cbo_id,
                group_id=None,
                group_parent_id=None,
                state="active",
                starts_at=now,
            )
        )
        membership = Membership(
            user_id=member.id,
            cbo_id=setup.cbo_id,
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
                security_version=1,
                membership_id=membership.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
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
        program_id = program.id

    member_headers = {
        "Authorization": f"Bearer {member_token}",
        "Idempotency-Key": token_urlsafe(24),
    }
    denied_join = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{program_id}/participation/request",
        headers=member_headers,
    )
    assert denied_join.status_code == 404
    assert denied_join.json()["error"]["code"] == "contribution_program_unavailable"

    cbo_admin, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
        email="contribution-owner-admin@example.com",
    )
    group_leader, _ = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="contribution-target-leader@example.com",
    )
    invite_key = token_urlsafe(24)
    invite = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{program_id}/organizations/{setup.group_id}/invite",
        headers={**cbo_admin, "Idempotency-Key": invite_key},
    )
    assert invite.status_code == 201, invite.text
    assert invite.json()["state"] == "invited"
    invited_org_id = invite.json()["participation_id"]
    invite_replay = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{program_id}/organizations/{setup.group_id}/invite",
        headers={**cbo_admin, "Idempotency-Key": invite_key},
    )
    assert invite_replay.status_code == 201
    assert invite_replay.json() == invite.json()
    invitations = setup.client.get(
        "/api/v1/admin/grow/contribution-organization-invitations",
        headers=group_leader,
        params={"organization_id": str(setup.group_id)},
    )
    assert invitations.status_code == 200, invitations.text
    assert [item["participation_id"] for item in invitations.json()["items"]] == [invited_org_id]

    declined = setup.client.post(
        f"/api/v1/admin/grow/contribution-organization-invitations/{invited_org_id}/respond",
        headers={**group_leader, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "decline"},
    )
    assert declined.status_code == 200, declined.text
    assert declined.json()["state"] == "declined"
    resent = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{program_id}/organizations/{setup.group_id}/invite",
        headers={**cbo_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert resent.status_code == 201, resent.text
    assert resent.json()["participation_id"] == invited_org_id
    assert resent.json()["state"] == "invited"

    accepted = setup.client.post(
        f"/api/v1/admin/grow/contribution-organization-invitations/{invited_org_id}/respond",
        headers={**group_leader, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "accept"},
    )
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["state"] == "accepted"

    accepted_join = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{program_id}/participation/request",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert accepted_join.status_code == 201, accepted_join.text
    assert accepted_join.json()["state"] == "requested"
    with Session(pg_engine) as session:
        group_leader_id = session.scalar(
            select(Identity.id).where(Identity.email == "contribution-target-leader@example.com")
        )
        owner_admin_id = session.scalar(
            select(Identity.id).where(Identity.email == "contribution-owner-admin@example.com")
        )
        assert group_leader_id is not None and owner_admin_id is not None
        target_notice = session.scalar(
            select(NotificationInboxItem).where(
                NotificationInboxItem.recipient_id == group_leader_id,
                NotificationInboxItem.resource_id == UUID(invited_org_id),
                NotificationInboxItem.notice_kind == "finance.contribution.organization_invited",
            )
        )
        owner_notice = session.scalar(
            select(NotificationInboxItem).where(
                NotificationInboxItem.recipient_id == owner_admin_id,
                NotificationInboxItem.resource_id == UUID(invited_org_id),
                NotificationInboxItem.notice_kind
                == "finance.contribution.organization_invitation_accepted",
            )
        )
        declined_notice = session.scalar(
            select(NotificationInboxItem).where(
                NotificationInboxItem.recipient_id == owner_admin_id,
                NotificationInboxItem.resource_id == UUID(invited_org_id),
                NotificationInboxItem.notice_kind
                == "finance.contribution.organization_invitation_declined",
            )
        )
        invite_audit = session.scalar(
            select(AuditRecord).where(
                AuditRecord.action == "finance.contribution.organization_invited",
                AuditRecord.resource_id == UUID(invited_org_id),
            )
        )
        assert target_notice is not None
        assert owner_notice is not None
        assert declined_notice is not None
        assert invite_audit is not None
        assert invite_audit.scope_id == setup.group_id
        assert (
            session.scalar(
                select(EmailDelivery.id).where(
                    EmailDelivery.resource_id == UUID(invited_org_id),
                    EmailDelivery.template == "notification",
                    EmailDelivery.state == "queued",
                )
            )
            is not None
        )


def test_contribution_statements_and_payment_history_are_paginated_and_scope_bound(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionCycle,
        ContributionCycleParticipation,
        ContributionParticipation,
        ContributionProgram,
    )
    from uvse_api.domains.finance.contribution_programs.service import (
        WalletCollectionPayment,
        ensure_collective_goal_escrow,
        post_contribution_payment,
    )
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.domains.finance.policies.debit_limits import authorize_wallet_debit
    from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    member_id = uuid4()
    member_token = token_urlsafe(32)
    other_member_id = uuid4()
    other_member_token = token_urlsafe(32)
    now = datetime.now(UTC) - timedelta(seconds=1)

    def add_member(session: Session, identity_id: UUID, token: str, email: str) -> Membership:
        identity = Identity(
            id=identity_id,
            email=email,
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(identity)
        session.flush()
        membership = Membership(
            user_id=identity.id,
            cbo_id=setup.cbo_id,
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        session.add(
            IdentitySession(
                user_id=identity.id,
                token_digest=hashlib.sha256(token.encode()).hexdigest(),
                audience="client",
                purpose="business",
                security_version=1,
                membership_id=membership.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        legal = get_legal_policy(session)
        legal.record_consents(
            identity.id,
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
        return membership

    with Session(pg_engine) as session, session.begin():
        member_membership = add_member(
            session, member_id, member_token, "statement-member@example.test"
        )
        other_member_membership = add_member(
            session, other_member_id, other_member_token, "other-statement-member@example.test"
        )
        authority = SqlOrganizationAuthority(session)
        wallet = ensure_personal_wallet(session, identity_id=member_id)
        program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=setup.group_id,
            scope_organization_id=setup.group_id,
            initiator_identity_id=member_id,
            program_type="organization_goal",
            funding_mode="fixed_total",
            title="Group school fees",
            beneficiary_type="organization",
            beneficiary_organization_id=setup.group_id,
            state="proposed",
            version=1,
        )
        session.add(program)
        session.flush()
        escrow = ensure_collective_goal_escrow(session, authority=authority, program=program)
        program.state = "active"
        session.flush()
        participation = ContributionParticipation(
            id=UUID(int=4001),
            program_id=program.id,
            target_type="member",
            identity_id=member_id,
            state="approved",
            assigned_minor=500,
        )
        other_participation = ContributionParticipation(
            id=UUID(int=4002),
            program_id=program.id,
            target_type="member",
            identity_id=other_member_id,
            state="approved",
            assigned_minor=500,
        )
        session.add_all((participation, other_participation))
        session.flush()
        cycles = [
            ContributionCycle(
                program_id=program.id,
                cycle_number=cycle_number,
                program_version=program.version,
                target_minor=500,
                state="active",
                escrow_account_id=escrow.id,
                due_at=now + timedelta(days=cycle_number),
            )
            for cycle_number in (1, 2, 3)
        ]
        session.add_all(cycles)
        session.flush()
        session.add_all(
            row
            for cycle in cycles
            for row in (
                ContributionCycleParticipation(
                    cycle_id=cycle.id,
                    participation_id=participation.id,
                    assigned_minor=500,
                ),
                ContributionCycleParticipation(
                    cycle_id=cycle.id,
                    participation_id=other_participation.id,
                    assigned_minor=500,
                ),
            )
        )
        cash_account = ensure_account(
            session,
            code="finance:test:contribution:statement-cash",
            name="Contribution statement test cash",
            account_type="asset",
            normal_side="debit",
        )
        seed_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.fund_wallet",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="finance.test.contribution.statement.fund",
            source_id=uuid4(),
            audit_record_id=seed_audit.id,
            lines=(
                JournalLine(cash_account, "debit", 800),
                JournalLine(wallet.ledger_account_id, "credit", 800),
            ),
        )

        def admit_payment(
            payment: WalletCollectionPayment, amount: int
        ) -> tuple[UUID | None, datetime]:
            clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
            policy = authorize_wallet_debit(
                session,
                source=payment.wallet,
                total_debit_minor=amount,
                environment="test",
                admitted_at=clock,
            )
            return policy, clock

        post_contribution_payment(
            session,
            payer_identity_id=member_id,
            source_wallet_id=wallet.id,
            participation_id=participation.id,
            cycle_id=cycles[0].id,
            amount_minor=500,
            idempotency_key=uuid4(),
            request_id=uuid4(),
            authority=authority,
            admit_collective_goal=admit_payment,
        )
        post_contribution_payment(
            session,
            payer_identity_id=member_id,
            source_wallet_id=wallet.id,
            participation_id=participation.id,
            cycle_id=cycles[1].id,
            amount_minor=300,
            idempotency_key=uuid4(),
            request_id=uuid4(),
            authority=authority,
            admit_collective_goal=admit_payment,
        )
        refund_cycle_id = cycles[1].id
        cycles[0].state = "completed"
        cycles[0].due_at = now - timedelta(days=2)
        cycles[1].state = "expired"
        cycles[1].due_at = now - timedelta(days=1)
        cycles[2].due_at = now + timedelta(days=3)
        program_id = program.id
        membership_id = member_membership.id
        other_membership_id = other_member_membership.id

    client_headers = {"Authorization": f"Bearer {member_token}"}
    client_path = f"/api/v1/client/grow/contribution-programs/{program_id}/cycles"
    first = setup.client.get(client_path, params={"limit": 1}, headers=client_headers)
    assert first.status_code == 200, first.text
    assert first.json()["has_more"] is True
    assert first.json()["next_before_cycle_number"] == 3
    assert first.json()["items"][0]["cycle"]["cycle_number"] == 3
    assert first.json()["items"][0]["participant"] == {
        "membership_id": str(membership_id),
        "cycle_participation_state": "enrolled",
        "assigned_minor": "500",
        "paid_minor": "0",
        "refunded_minor": "0",
        "remaining_minor": "500",
        "is_overdue": False,
    }
    second = setup.client.get(
        client_path,
        params={"limit": 1, "before_cycle_number": first.json()["next_before_cycle_number"]},
        headers=client_headers,
    )
    assert second.status_code == 200, second.text
    assert second.json()["items"][0]["cycle"]["cycle_number"] == 2
    assert second.json()["items"][0]["participant"]["paid_minor"] == "300"
    assert second.json()["items"][0]["participant"]["refunded_minor"] == "0"
    assert second.json()["items"][0]["participant"]["remaining_minor"] == "200"
    assert second.json()["items"][0]["participant"]["is_overdue"] is True
    third = setup.client.get(
        client_path,
        params={"limit": 1, "before_cycle_number": second.json()["next_before_cycle_number"]},
        headers=client_headers,
    )
    assert third.status_code == 200, third.text
    assert third.json()["items"][0]["cycle"]["cycle_number"] == 1
    assert third.json()["items"][0]["participant"]["remaining_minor"] == "0"
    assert third.json()["has_more"] is False
    assert (
        setup.client.get(client_path, params={"limit": 51}, headers=client_headers).status_code
        == 422
    )
    assert (
        setup.client.get(
            client_path, params={"before_cycle_number": 0}, headers=client_headers
        ).status_code
        == 422
    )

    admin_headers, _ = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="statement-group-leader@example.test",
    )
    branch_headers, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
        email="statement-branch-custodian@example.test",
    )
    refund_request = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{refund_cycle_id}/refunds",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert refund_request.status_code == 200, refund_request.text
    [refund] = refund_request.json()
    refund_path = f"/api/v1/admin/grow/contribution-refunds/{refund['record_id']}/approve"
    owner_approval = setup.client.post(
        f"{refund_path}/owner_admin",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert owner_approval.status_code == 200, owner_approval.text
    posted = setup.client.post(
        f"{refund_path}/branch_custodian",
        headers={**branch_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert posted.status_code == 200 and posted.json()["state"] == "posted", posted.text

    client_payments_path = f"/api/v1/client/grow/contribution-programs/{program_id}/payments"
    client_payments = setup.client.get(
        client_payments_path, params={"limit": 1}, headers=client_headers
    )
    assert client_payments.status_code == 200, client_payments.text
    assert client_payments.json()["has_more"] is True
    assert len(client_payments.json()["items"]) == 1
    first_payment = client_payments.json()["items"][0]
    assert "payer_identity_id" not in first_payment
    assert first_payment["cycle_number"] in (1, 2)
    assert first_payment["net_paid_minor"] == str(
        int(first_payment["amount_minor"]) - int(first_payment["refunded_minor"])
    )
    client_payments_next = setup.client.get(
        client_payments_path,
        params={
            "limit": 1,
            "before_payment_id": client_payments.json()["next_before_payment_id"],
        },
        headers=client_headers,
    )
    assert client_payments_next.status_code == 200, client_payments_next.text
    assert client_payments_next.json()["has_more"] is False
    assert len(client_payments_next.json()["items"]) == 1
    assert {
        (row["amount_minor"], row["refunded_minor"], row["net_paid_minor"])
        for row in [first_payment, *client_payments_next.json()["items"]]
    } == {("500", "0", "500"), ("300", "300", "0")}

    admin_path = f"/api/v1/admin/grow/contribution-programs/{program_id}/cycles"
    admin_history = setup.client.get(
        admin_path, params={"limit": 2, "participant_limit": 1}, headers=admin_headers
    )
    assert admin_history.status_code == 200, admin_history.text
    assert [item["cycle"]["cycle_number"] for item in admin_history.json()["items"]] == [3, 2]
    assert admin_history.json()["items"][1]["participants"][0]["membership_id"] == str(
        membership_id
    )
    assert admin_history.json()["items"][1]["participants"][0]["is_overdue"] is False
    assert admin_history.json()["items"][1]["participants_has_more"] is True
    next_participant_id = admin_history.json()["items"][1]["next_before_participation_id"]
    assert next_participant_id == str(UUID(int=4001))
    admin_participants_path = f"{admin_path}/2/participants"
    admin_participants = setup.client.get(
        admin_participants_path,
        params={"limit": 1, "before_participation_id": next_participant_id},
        headers=admin_headers,
    )
    assert admin_participants.status_code == 200, admin_participants.text
    assert admin_participants.json()["cycle_number"] == 2
    assert admin_participants.json()["items"][0]["membership_id"] == str(other_membership_id)
    assert admin_participants.json()["items"][0]["paid_minor"] == "0"
    assert admin_participants.json()["has_more"] is False
    assert (
        setup.client.get(
            admin_participants_path, params={"limit": 51}, headers=admin_headers
        ).status_code
        == 422
    )
    admin_payments_path = f"/api/v1/admin/grow/contribution-programs/{program_id}/payments"
    admin_payments = setup.client.get(
        admin_payments_path, params={"limit": 1}, headers=admin_headers
    )
    assert admin_payments.status_code == 200, admin_payments.text
    assert admin_payments.json()["has_more"] is True
    assert admin_payments.json()["items"][0]["membership_id"] == str(membership_id)
    assert "payer_identity_id" not in admin_payments.json()["items"][0]
    admin_payments_next = setup.client.get(
        admin_payments_path,
        params={
            "limit": 1,
            "before_payment_id": admin_payments.json()["next_before_payment_id"],
        },
        headers=admin_headers,
    )
    assert admin_payments_next.status_code == 200, admin_payments_next.text
    assert admin_payments_next.json()["has_more"] is False
    assert len(admin_payments_next.json()["items"]) == 1
    assert (
        setup.client.get(
            admin_payments_path, params={"limit": 51}, headers=admin_headers
        ).status_code
        == 422
    )
    other_member_headers = {"Authorization": f"Bearer {other_member_token}"}
    other_member_history = setup.client.get(client_path, headers=other_member_headers)
    assert other_member_history.status_code == 200, other_member_history.text
    assert all(
        item["participant"]["membership_id"] == str(other_membership_id)
        for item in other_member_history.json()["items"]
    )
    assert all(
        item["participant"]["membership_id"] != str(membership_id)
        for item in other_member_history.json()["items"]
    )
    other_member_payments = setup.client.get(client_payments_path, headers=other_member_headers)
    assert other_member_payments.status_code == 200, other_member_payments.text
    assert other_member_payments.json()["items"] == []
    assert (
        setup.client.get(
            client_payments_path,
            params={"before_payment_id": first_payment["payment_id"]},
            headers=other_member_headers,
        ).status_code
        == 404
    )
    cbo_admin_headers, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
        email="statement-parent-admin@example.test",
    )
    assert setup.client.get(admin_path, headers=cbo_admin_headers).status_code == 403
    assert setup.client.get(admin_participants_path, headers=cbo_admin_headers).status_code == 403
    assert setup.client.get(admin_payments_path, headers=cbo_admin_headers).status_code == 403


def _seed_contribution_client_member(
    setup: Setup, pg_engine: Engine, *, email: str, group_id: UUID | None = None
) -> tuple[dict[str, str], UUID, UUID]:
    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy

    token = token_urlsafe(32)
    now = datetime.now(UTC) - timedelta(seconds=1)
    with Session(pg_engine) as session, session.begin():
        member = Identity(
            email=email,
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(member)
        session.flush()
        membership = Membership(
            user_id=member.id,
            cbo_id=setup.cbo_id,
            group_id=group_id,
            group_parent_id=setup.cbo_id if group_id is not None else None,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        session.add(
            IdentitySession(
                user_id=member.id,
                token_digest=hashlib.sha256(token.encode()).hexdigest(),
                audience="client",
                purpose="business",
                security_version=1,
                membership_id=membership.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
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
        member_id, membership_id = member.id, membership.id
    return {"Authorization": f"Bearer {token}"}, member_id, membership_id


def _fund_synthetic_personal_wallet(
    session: Session, *, identity_id: UUID, amount_minor: int
) -> UUID:
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.domains.finance.wallets.service import ensure_personal_wallet

    cash_account_id = ensure_account(
        session,
        code="finance:test:contribution-closeout:cash",
        name="Contribution closeout test cash",
        account_type="asset",
        normal_side="debit",
    )
    wallet = ensure_personal_wallet(session, identity_id=identity_id)
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.test.wallet_funded",
        resource_type="finance_wallet",
        resource_id=wallet.id,
        request_id=uuid4(),
        outcome="success",
        details={"purpose": "test_fixture"},
    )
    post_journal(
        session,
        source_type="test.contribution_closeout.funding",
        source_id=uuid4(),
        audit_record_id=audit.id,
        lines=(
            JournalLine(cash_account_id, "debit", amount_minor),
            JournalLine(wallet.ledger_account_id, "credit", amount_minor),
        ),
    )
    return wallet.id


@pytest.mark.postgres
def test_member_direct_share_purchase_posts_full_approved_capital_allocation(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hmac

    from uvse_api.api.journeys import finance_requests
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
    from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
    from uvse_api.domains.iam.credentials.passwords import hash_password
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    headers, member_id, _membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="direct-share-capital-member@example.test"
    )
    token = headers["Authorization"].removeprefix("Bearer ")
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        identity_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.user_id == member_id,
                IdentitySession.token_digest == hashlib.sha256(token.encode()).hexdigest(),
            )
        )
        assert identity_session is not None
        factor = MfaFactor(
            user_id=member_id,
            enrollment_session_id=identity_session.id,
            state="verified",
            sealed_secret="test-encrypted-secret",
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
                user_id=member_id,
                factor_id=factor.id,
                factor_revision=1,
                security_version=1,
                audience="client",
                method="totp",
                verified_at=now,
            )
        )
        pin_digest = hmac.new(
            b"p" * 64,
            b"uvse.wallet-pin.v1\0" + member_id.bytes + b"\0" + b"123456",
            hashlib.sha256,
        ).hexdigest()
        session.add(
            WalletPin(
                user_id=member_id,
                password_hash=hash_password(pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet = ensure_personal_wallet(session, identity_id=member_id)
        cash_account = ensure_account(
            session,
            code="finance:test:contribution-closeout:cash",
            name="Contribution closeout test cash",
            account_type="asset",
            normal_side="debit",
        )
        existing_share_account = ensure_account(
            session,
            code=f"finance:mgr:share:{setup.branch_id}:{member_id}",
            name="MGR member attributed Branch share capital",
            account_type="liability",
            normal_side="credit",
        )
        prior_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.mgr_share_capital_seeded",
            resource_type="finance_account",
            resource_id=existing_share_account,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "existing_member_capital"},
        )
        post_journal(
            session,
            source_type="test.finance.mgr_share_capital_seed",
            source_id=uuid4(),
            audit_record_id=prior_audit.id,
            lines=(
                JournalLine(cash_account, "debit", 25_000),
                JournalLine(existing_share_account, "credit", 25_000),
            ),
        )
        wallet_id = wallet.id
    with Session(pg_engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=member_id, amount_minor=100_000)

    test_settings = application.get_settings()
    for environment in ("production", "staging"):
        hosted_settings = test_settings.model_copy(
            update={"environment": environment, "database_url": "postgresql+psycopg://db/uvse"},
        )
        with monkeypatch.context() as hosted:
            hosted.setattr(application, "get_settings", lambda: hosted_settings)
            blocked = setup.client.post(
                "/api/v1/client/finance/share-capital/purchases",
                headers={**headers, "Idempotency-Key": token_urlsafe(24)},
                json={"units": 1, "wallet_pin": "123456"},
            )
        assert blocked.status_code == 503, blocked.text
        assert blocked.json()["error"]["code"] == "finance_share_capital_sandbox_unavailable"

    key = token_urlsafe(24)
    response = setup.client.post(
        "/api/v1/client/finance/share-capital/purchases",
        headers={**headers, "Idempotency-Key": key},
        json={"units": 1, "wallet_pin": "123456"},
    )
    assert response.status_code == 201, response.text
    assert response.json()["branch_organization_id"] == str(setup.branch_id)
    assert response.json()["purchased_units"] == 1
    assert response.json()["unit_price_minor"] == "50000"
    assert response.json()["amount_minor"] == "50000"
    assert response.json()["total_capital_minor"] == "75000"
    assert response.json()["owned_share_units"] == 1
    assert response.json()["residual_minor"] == "25000"

    replay = setup.client.post(
        "/api/v1/client/finance/share-capital/purchases",
        headers={**headers, "Idempotency-Key": key},
        json={"units": 1, "wallet_pin": "123456"},
    )
    assert replay.status_code == 201, replay.text
    assert replay.json() == response.json()
    from uvse_api.domains.finance.policies.models import FinanceEligibilityPolicy

    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        administrator = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert administrator is not None
        policy_id = uuid4()
        created_audit = append_audit(
            session,
            actor_type="user",
            actor_id=administrator.id,
            action="finance.eligibility_policy.draft.created",
            resource_type="finance_eligibility_policy",
            resource_id=policy_id,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "eligibility_requirements"},
        )
        published_audit = append_audit(
            session,
            actor_type="user",
            actor_id=administrator.id,
            action="finance.eligibility_policy.published",
            resource_type="finance_eligibility_policy",
            resource_id=policy_id,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "eligibility_requirements"},
        )
        effective_at = now - timedelta(days=1)
        session.add(
            FinanceEligibilityPolicy(
                id=policy_id,
                branch_organization_id=setup.branch_id,
                branch_organization_kind="branch",
                version=1,
                state="published",
                kyc_required=True,
                activation_fee_required=False,
                grace_period_seconds=0,
                notice_effective_at=effective_at,
                created_by=administrator.id,
                created_audit_record_id=created_audit.id,
                published_audit_record_id=published_audit.id,
                published_at=effective_at,
                effective_at=effective_at,
            )
        )
    restricted_purchase = setup.client.post(
        "/api/v1/client/finance/share-capital/purchases",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"units": 1, "wallet_pin": "123456"},
    )
    assert restricted_purchase.status_code == 403, restricted_purchase.text
    assert restricted_purchase.json()["error"]["code"] == "finance_member_restricted"
    restricted_replay = setup.client.post(
        "/api/v1/client/finance/share-capital/purchases",
        headers={**headers, "Idempotency-Key": key},
        json={"units": 1, "wallet_pin": "123456"},
    )
    assert restricted_replay.status_code == 201, restricted_replay.text
    assert restricted_replay.json() == response.json()
    status = setup.client.get("/api/v1/client/finance/share-capital", headers=headers)
    assert status.status_code == 200, status.text
    assert status.json()["total_capital_minor"] == "75000"
    assert status.json()["owned_share_units"] == 1
    assert status.json()["residual_minor"] == "25000"

    with Session(pg_engine) as session:
        wallet_balance = session.get(FinanceWalletBalance, wallet_id)
        assert wallet_balance is not None and wallet_balance.posted_minor == 50_000
        assert session.scalar(text("SELECT count(*) FROM uvse_finance_share_capital_purchase")) == 1
        purchase = session.execute(
            text(
                "SELECT amount_minor, units, journal_batch_id, created_audit_id "
                "FROM uvse_finance_share_capital_purchase"
            )
        ).one()
        assert (purchase.amount_minor, purchase.units) == (50_000, 1)
        entries = session.execute(
            text(
                "SELECT account.code, entry.direction, entry.amount_minor "
                "FROM uvse_finance_journal_entry entry "
                "JOIN uvse_finance_account account ON account.id = entry.account_id "
                "WHERE entry.journal_batch_id = :batch_id"
            ),
            {"batch_id": purchase.journal_batch_id},
        ).all()
        wallet_code = session.scalar(
            text(
                "SELECT account.code FROM uvse_finance_wallet wallet "
                "JOIN uvse_finance_account account ON account.id = wallet.ledger_account_id "
                "WHERE wallet.id = :wallet_id"
            ),
            {"wallet_id": wallet_id},
        )
        assert wallet_code is not None
        assert {(row.code, row.direction, row.amount_minor) for row in entries} == {
            ("finance:mgr:share:" + str(setup.branch_id) + ":" + str(member_id), "credit", 50_000),
            (wallet_code, "debit", 50_000),
        }
        assert (
            session.scalar(
                text("SELECT action FROM uvse_audit_record WHERE id = :audit_id"),
                {"audit_id": purchase.created_audit_id},
            )
            == "finance.share_capital.direct_purchase_posted"
        )

    with pytest.raises(DBAPIError, match="Share capital purchase history must be retained"):
        with pg_engine.begin() as connection:
            connection.execute(
                text(
                    "UPDATE uvse_finance_share_capital_purchase "
                    "SET amount_minor = 1 WHERE id = :purchase_id"
                ),
                {"purchase_id": response.json()["purchase_id"]},
            )
    from conftest import migration_config, migration_head

    from alembic import command

    with pytest.raises(DBAPIError, match="Share capital purchase history must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0083_grow_terms_acceptance")
    with pg_engine.connect() as connection:
        assert (
            connection.scalar(text("SELECT version_num FROM alembic_version")) == migration_head()
        )


@pytest.mark.postgres
@pytest.mark.parametrize("publish_limit", [False, True], ids=["balance", "shared-limit"])
def test_concurrent_share_capital_purchases_respect_wallet_admission(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, publish_limit: bool
) -> None:
    import hmac
    from concurrent.futures import ThreadPoolExecutor

    from uvse_api.api.journeys import finance_requests
    from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
    from uvse_api.domains.finance.policies.models import FinanceDebitLimitPolicy
    from uvse_api.domains.finance.share_capital.models import FinanceShareCapitalPurchase
    from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
    from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
    from uvse_api.domains.iam.credentials.passwords import hash_password
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
    from uvse_api.domains.iam.wallet_pin.models import WalletPin
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    headers, member_id, _membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="concurrent-share-capital-member@example.test"
    )
    token = headers["Authorization"].removeprefix("Bearer ")
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        identity_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.user_id == member_id,
                IdentitySession.token_digest == hashlib.sha256(token.encode()).hexdigest(),
            )
        )
        assert identity_session is not None
        factor = MfaFactor(
            user_id=member_id,
            enrollment_session_id=identity_session.id,
            state="verified",
            sealed_secret="test-encrypted-secret",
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
                user_id=member_id,
                factor_id=factor.id,
                factor_revision=1,
                security_version=1,
                audience="client",
                method="totp",
                verified_at=now,
            )
        )
        pin_digest = hmac.new(
            b"p" * 64,
            b"uvse.wallet-pin.v1\0" + member_id.bytes + b"\0" + b"123456",
            hashlib.sha256,
        ).hexdigest()
        session.add(
            WalletPin(
                user_id=member_id,
                password_hash=hash_password(pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet = ensure_personal_wallet(session, identity_id=member_id)
        wallet_id = wallet.id
    initial_minor = 100_000 if publish_limit else 50_000
    policy_id: UUID | None = None
    with Session(pg_engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=member_id, amount_minor=initial_minor)
        if publish_limit:
            audit_id = session.execute(
                select(AuditRecord.id).where(
                    AuditRecord.action == "finance.test.wallet_funded",
                    AuditRecord.resource_id == wallet_id,
                )
            ).scalar_one()
            policy = FinanceDebitLimitPolicy(
                version=1,
                time_zone="Africa/Nairobi",
                member_transaction_minor=50_000,
                member_daily_minor=50_001,
                member_monthly_minor=100_000,
                organization_transaction_minor=100_000,
                organization_daily_minor=100_000,
                organization_monthly_minor=100_000,
                created_audit_id=audit_id,
            )
            session.add(policy)
            session.flush()
            policy.published_at = session.execute(select(func.clock_timestamp())).scalar_one()
            policy.published_audit_id = audit_id
            policy_id = policy.id

    def purchase(key: str, units: int = 1):
        return setup.client.post(
            "/api/v1/client/finance/share-capital/purchases",
            headers={**headers, "Idempotency-Key": key},
            json={"units": units, "wallet_pin": "123456"},
        )

    if publish_limit:
        sandbox_settings = application.get_settings().model_copy(
            update={
                "environment": "staging",
                "database_url": "postgresql+psycopg://postgres:5432/uvse_finance_sandbox",
            }
        )
        monkeypatch.setattr(application, "get_settings", lambda: sandbox_settings)
        above_transaction = purchase(token_urlsafe(24), units=2)
        assert above_transaction.status_code == 409, above_transaction.text
        assert (
            above_transaction.json()["error"]["code"] == "finance_debit_transaction_limit_exceeded"
        )

    keys = token_urlsafe(24), token_urlsafe(24)
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(purchase, keys))
    expected_denial = 409 if publish_limit else 422
    assert sorted(response.status_code for response in responses) == [201, expected_denial]
    denied = next(response for response in responses if response.status_code == expected_denial)
    assert denied.json()["error"]["code"] == (
        "finance_debit_daily_limit_exceeded"
        if publish_limit
        else "finance_insufficient_available_funds"
    )
    if publish_limit:
        success_index = next(
            index for index, response in enumerate(responses) if response.is_success
        )
        replay = purchase(keys[success_index])
        assert replay.status_code == 201, replay.text
        assert replay.json() == responses[success_index].json()

        inside_limit = setup.client.post(
            "/api/v1/client/finance/personal-savings/funding",
            headers={**headers, "Idempotency-Key": token_urlsafe(24)},
            json={"amount_minor": 1, "wallet_pin": "123456"},
        )
        assert inside_limit.status_code == 201, inside_limit.text
        above_limit = setup.client.post(
            "/api/v1/client/finance/personal-savings/funding",
            headers={**headers, "Idempotency-Key": token_urlsafe(24)},
            json={"amount_minor": 1, "wallet_pin": "123456"},
        )
        assert above_limit.status_code == 409, above_limit.text
        assert above_limit.json()["error"]["code"] == "finance_debit_daily_limit_exceeded"
    with Session(pg_engine) as session:
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and (balance.posted_minor, balance.held_minor) == (
            initial_minor - 50_000 - int(publish_limit),
            0,
        )
        posted = session.execute(select(FinanceShareCapitalPurchase)).scalar_one()
        journal = session.get(FinanceJournalBatch, posted.journal_batch_id)
        assert journal is not None and journal.posted_at == posted.created_at
        audit = session.get(AuditRecord, posted.created_audit_id)
        assert audit is not None and audit.details["source_wallet_id"] == str(wallet_id)
        assert audit.details.get("debit_limit_policy_id") == (str(policy_id) if policy_id else None)
        event = session.execute(
            select(OutboxEvent).where(OutboxEvent.event_type == audit.action)
        ).scalar_one()
        assert (event.audit_record_id, event.resource_id) == (audit.id, posted.id)


@pytest.mark.postgres
def test_share_capital_aggregate_reports_exact_scopes_without_double_counting(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.finance.share_capital.service import purchase_share_capital
    from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    group_headers, group_member_id, group_membership_id = _seed_contribution_client_member(
        setup,
        pg_engine,
        email="share-capital-aggregate-group@example.test",
        group_id=setup.group_id,
    )
    cbo_headers, cbo_member_id, cbo_membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="share-capital-aggregate-cbo@example.test"
    )
    del group_headers, cbo_headers

    with Session(pg_engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=group_member_id, amount_minor=100_000)
        _fund_synthetic_personal_wallet(session, identity_id=cbo_member_id, amount_minor=100_000)

    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        authority = SqlOrganizationAuthority(session)
        purchases = (
            (group_member_id, group_membership_id),
            (cbo_member_id, cbo_membership_id),
        )
        for member_id, membership_id in purchases:
            membership = authority.membership(membership_id, member_id, now=now, lock=True)
            assert membership is not None
            wallet = ensure_personal_wallet(session, identity_id=member_id)
            purchase_share_capital(
                session,
                membership=membership,
                branch_organization_id=setup.branch_id,
                source_wallet_id=wallet.id,
                units=1,
                environment="test",
                actor_identity_id=member_id,
                request_id=uuid4(),
            )

    group_admin, _ = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="share-capital-aggregate-group-admin@example.test",
    )
    cbo_admin, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
        email="share-capital-aggregate-cbo-admin@example.test",
    )
    branch_admin, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
        email="share-capital-aggregate-branch-admin@example.test",
    )

    endpoint = "/api/v1/admin/finance/share-capital"
    group_report = setup.client.get(
        endpoint, params={"organization_id": str(setup.group_id)}, headers=group_admin
    )
    assert group_report.status_code == 200, group_report.text
    assert group_report.json() == {
        "organization_id": str(setup.group_id),
        "organization_kind": "group",
        "total_capital_minor": "50000",
        "contributor_count": 1,
    }

    cbo_report = setup.client.get(
        endpoint, params={"organization_id": str(setup.cbo_id)}, headers=cbo_admin
    )
    assert cbo_report.status_code == 200, cbo_report.text
    assert cbo_report.json() == {
        "organization_id": str(setup.cbo_id),
        "organization_kind": "cbo",
        "total_capital_minor": "100000",
        "contributor_count": 2,
    }

    branch_report = setup.client.get(
        endpoint, params={"organization_id": str(setup.branch_id)}, headers=branch_admin
    )
    assert branch_report.status_code == 200, branch_report.text
    assert branch_report.json() == {
        "organization_id": str(setup.branch_id),
        "organization_kind": "branch",
        "total_capital_minor": "100000",
        "contributor_count": 2,
        "owned_share_units": 2,
        "residual_minor": "0",
    }

    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal

    unmatched_member_id = uuid4()
    with Session(pg_engine) as session, session.begin():
        unmatched_share_account = ensure_account(
            session,
            code=f"finance:mgr:share:{setup.branch_id}:{unmatched_member_id}",
            name="Synthetic unreconciled share capital",
            account_type="liability",
            normal_side="credit",
        )
        cash_account = ensure_account(
            session,
            code="finance:test:contribution-closeout:cash",
            name="Contribution closeout test cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.unmatched_share_capital",
            resource_type="finance_account",
            resource_id=unmatched_share_account,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "test_fixture"},
        )
        post_journal(
            session,
            source_type="test.finance.unmatched_share_capital",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(cash_account, "debit", 1_000),
                JournalLine(unmatched_share_account, "credit", 1_000),
            ),
        )
    unreconciled_branch = setup.client.get(
        endpoint, params={"organization_id": str(setup.branch_id)}, headers=branch_admin
    )
    assert unreconciled_branch.status_code == 503, unreconciled_branch.text
    assert unreconciled_branch.json()["error"]["code"] == (
        "finance_share_capital_reconciliation_required"
    )

    assert (
        setup.client.get(
            endpoint, params={"organization_id": str(setup.group_id)}, headers=branch_admin
        ).status_code
        == 403
    )
    assert (
        setup.client.get(
            endpoint, params={"organization_id": str(setup.branch_id)}, headers=cbo_admin
        ).status_code
        == 403
    )
    assert (
        setup.client.get(
            endpoint, params={"organization_id": str(setup.cbo_id)}, headers=group_admin
        ).status_code
        == 403
    )


@pytest.mark.postgres
def test_member_share_capital_history_preserves_positions_after_branch_change(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.finance.share_capital.service import purchase_share_capital
    from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    member_headers, member_id, old_membership_id = _seed_contribution_client_member(
        setup,
        pg_engine,
        email="share-capital-history-member@example.test",
        group_id=setup.group_id,
    )
    token = member_headers["Authorization"].removeprefix("Bearer ")
    with Session(pg_engine) as session, session.begin():
        moved_branch = Organization(
            kind="branch",
            name="Historical holdings destination Branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
        )
        session.add(moved_branch)
        session.flush()
        moved_cbo = Organization(
            kind="cbo",
            name="Historical holdings destination CBO",
            parent_id=moved_branch.id,
            parent_kind="branch",
        )
        session.add(moved_cbo)
        session.flush()
        moved_membership = Membership(
            user_id=member_id,
            cbo_id=moved_cbo.id,
            cbo_kind="cbo",
            group_id=None,
            group_parent_id=None,
            state="active",
            starts_at=datetime.now(UTC) - timedelta(seconds=1),
        )
        session.add(moved_membership)
        session.flush()
        identity_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.user_id == member_id,
                IdentitySession.token_digest == hashlib.sha256(token.encode()).hexdigest(),
            )
        )
        assert identity_session is not None
        identity_session.membership_id = moved_membership.id
        old_branch_id, moved_branch_id, moved_membership_id = (
            setup.branch_id,
            moved_branch.id,
            moved_membership.id,
        )

    with Session(pg_engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=member_id, amount_minor=150_000)

    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        authority = SqlOrganizationAuthority(session)
        old_membership = authority.membership(old_membership_id, member_id, now=now, lock=True)
        moved_membership = authority.membership(moved_membership_id, member_id, now=now, lock=True)
        assert old_membership is not None and moved_membership is not None
        wallet = ensure_personal_wallet(session, identity_id=member_id)
        purchase_share_capital(
            session,
            membership=old_membership,
            branch_organization_id=old_branch_id,
            source_wallet_id=wallet.id,
            units=1,
            environment="test",
            actor_identity_id=member_id,
            request_id=uuid4(),
        )
        purchase_share_capital(
            session,
            membership=moved_membership,
            branch_organization_id=moved_branch_id,
            source_wallet_id=wallet.id,
            units=2,
            environment="test",
            actor_identity_id=member_id,
            request_id=uuid4(),
        )
        former_membership = session.get(Membership, old_membership_id)
        assert former_membership is not None
        former_membership.state = "revoked"
        former_membership.revoked_at = now
        exited_membership = session.get(Membership, moved_membership_id)
        assert exited_membership is not None
        exited_membership.state = "revoked"
        exited_membership.revoked_at = now

    current = setup.client.get("/api/v1/client/finance/share-capital", headers=member_headers)
    assert current.status_code == 403, current.text
    history = setup.client.get(
        "/api/v1/client/finance/share-capital/history", headers=member_headers
    )
    assert history.status_code == 200, history.text
    expected_items = [
        {
            "branch_organization_id": str(old_branch_id),
            "unit_price_minor": "50000",
            "total_capital_minor": "50000",
            "owned_share_units": 1,
            "residual_minor": "0",
        },
        {
            "branch_organization_id": str(moved_branch_id),
            "unit_price_minor": "50000",
            "total_capital_minor": "100000",
            "owned_share_units": 2,
            "residual_minor": "0",
        },
    ]
    expected_items.sort(key=lambda item: item["branch_organization_id"])
    assert history.json() == {"items": expected_items}
    other_member_headers, _other_member_id, _other_membership_id = _seed_contribution_client_member(
        setup,
        pg_engine,
        email="share-capital-history-other-member@example.test",
        group_id=setup.group_id,
    )
    other_member_history = setup.client.get(
        "/api/v1/client/finance/share-capital/history", headers=other_member_headers
    )
    assert other_member_history.status_code == 200, other_member_history.text
    assert other_member_history.json() == {"items": []}

    inventory = setup.client.get("/api/v1/client/finance/exit-inventory", headers=member_headers)
    assert inventory.status_code == 200, inventory.text
    inventory_body = inventory.json()
    assert sorted(
        item["branch_organization_id"] for item in inventory_body["share_capital_history"]
    ) == sorted([str(old_branch_id), str(moved_branch_id)])
    assert inventory_body["coverage"]["inventory_only"] is True
    assert any(
        "successor claims" in item for item in inventory_body["coverage"]["not_assessed_sources"]
    )


@pytest.mark.postgres
def test_finance_exit_inventory_is_self_scoped_and_does_not_create_wallet(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.finance.wallets.models import FinanceWallet

    member_headers, member_id, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="revoked-exit-inventory-member@example.test"
    )
    _other_headers, other_member_id, _other_membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="exit-inventory-other-member@example.test"
    )
    with Session(pg_engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=other_member_id, amount_minor=77_777)
        revoked_at = session.scalar(select(func.clock_timestamp()))
        assert revoked_at is not None
        membership = session.get(Membership, membership_id)
        assert membership is not None
        membership.state = "revoked"
        membership.revoked_at = revoked_at
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceWallet)
                .where(FinanceWallet.identity_id == member_id)
            )
            == 0
        )

    inventory = setup.client.get("/api/v1/client/finance/exit-inventory", headers=member_headers)
    assert inventory.status_code == 200, inventory.text
    body = inventory.json()
    assert body["personal_wallet"] is None
    assert body["personal_savings"] == {"state": "not_opened", "principal_minor": "0"}
    assert body["share_capital_history"] == []
    assert "77777" not in inventory.text
    assert str(other_member_id) not in inventory.text

    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceWallet)
                .where(FinanceWallet.identity_id == member_id)
            )
            == 0
        )


def _publish_synthetic_goal_debit_limits(
    session: Session,
    *,
    transaction_minor: int = 100_000,
    daily_minor: int = 200_000,
    monthly_minor: int = 500_000,
) -> UUID:
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.finance.policies.models import FinanceDebitLimitPolicy

    now = session.execute(select(func.clock_timestamp())).scalar_one()
    version = session.scalar(select(func.max(FinanceDebitLimitPolicy.version))) or 0
    audit = append_audit(
        session,
        actor_type="system",
        action="test.finance.personal_goal.debit_policy_published",
        resource_type="finance_debit_limit_policy",
        request_id=uuid4(),
        outcome="success",
    )
    policy = FinanceDebitLimitPolicy(
        version=version + 1,
        time_zone="Africa/Nairobi",
        member_transaction_minor=transaction_minor,
        member_daily_minor=daily_minor,
        member_monthly_minor=monthly_minor,
        organization_transaction_minor=transaction_minor,
        organization_daily_minor=daily_minor,
        organization_monthly_minor=monthly_minor,
        created_audit_id=audit.id,
        published_audit_id=audit.id,
        created_at=now,
        published_at=now,
    )
    session.add(policy)
    session.flush()
    return policy.id


def _prepare_synthetic_goal_payment(
    engine: Engine, headers: dict[str, str], member_id: UUID
) -> None:
    import hmac

    from test_finance_lending_api import _add_recent_totp_proof

    from uvse_api.domains.finance.policies.debit_limits import active_debit_limit_policy
    from uvse_api.domains.iam.credentials.passwords import hash_password
    from uvse_api.domains.iam.mfa.models import MfaSessionProof
    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    with Session(engine) as session, session.begin():
        token_digest = hashlib.sha256(
            headers["Authorization"].partition(" ")[2].encode()
        ).hexdigest()
        login = session.scalars(
            select(IdentitySession).where(
                IdentitySession.token_digest == token_digest, IdentitySession.user_id == member_id
            )
        ).one()
        has_proof = session.get(MfaSessionProof, login.id) is not None
        if session.get(WalletPin, member_id) is None:
            pin = hmac.new(
                b"p" * 64,
                b"uvse.wallet-pin.v1\0" + member_id.bytes + b"\0" + b"123456",
                hashlib.sha256,
            ).hexdigest()
            session.add(
                WalletPin(
                    user_id=member_id,
                    password_hash=hash_password(pin),
                    pepper_version="v1",
                    revision=1,
                    failed_attempts=0,
                )
            )
        if active_debit_limit_policy(session) is None:
            _publish_synthetic_goal_debit_limits(session)
    if not has_proof:
        _add_recent_totp_proof(engine, headers)


def _create_active_personal_goal(
    setup: Setup,
    *,
    member_headers: dict[str, str],
    admin_headers: dict[str, str],
    title: str,
    target_minor: int,
) -> tuple[UUID, UUID, UUID]:
    proposed = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "scope_organization_id": str(setup.cbo_id),
            "program_type": "personal_goal",
            "title": title,
            "target_minor": str(target_minor),
            "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
    )
    assert proposed.status_code == 201, proposed.text
    approved = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{proposed.json()['program_id']}/approve",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["state"] == "active"
    assert approved.json()["cycle_id"] is not None
    return (
        UUID(approved.json()["program_id"]),
        UUID(approved.json()["cycle_id"]),
        UUID(proposed.json()["participation_id"]),
    )


@pytest.mark.postgres
def test_organization_goal_proposals_require_current_exact_executive_appointment(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.finance.contribution_programs.models import ContributionProgram
    from uvse_api.domains.organizations.models import ExecutiveAppointment

    cbo_member_headers, cbo_member_id, cbo_membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="cbo-executive-proposal@example.com"
    )
    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        platform_admin = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert platform_admin is not None
        session.add(
            ExecutiveAppointment(
                membership_id=cbo_membership_id,
                member_user_id=cbo_member_id,
                organization_id=setup.cbo_id,
                organization_kind="cbo",
                office="chairperson",
                appointed_by=platform_admin.id,
                state="revoked",
                appointed_at=now - timedelta(seconds=1),
                revoked_at=now,
            )
        )

    cbo_goal_payload = {
        "scope_organization_id": str(setup.cbo_id),
        "program_type": "organization_goal",
        "title": "CBO clinic equipment",
        "target_minor": "25000",
        "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
    }
    revoked_cbo_denial = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**cbo_member_headers, "Idempotency-Key": token_urlsafe(24)},
        json=cbo_goal_payload,
    )
    assert revoked_cbo_denial.status_code == 403, revoked_cbo_denial.text
    assert revoked_cbo_denial.json()["error"]["code"] == (
        "contribution_executive_appointment_required"
    )

    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        platform_admin = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert platform_admin is not None
        session.add(
            ExecutiveAppointment(
                membership_id=cbo_membership_id,
                member_user_id=cbo_member_id,
                organization_id=setup.cbo_id,
                organization_kind="cbo",
                office="chairperson",
                appointed_by=platform_admin.id,
                state="active",
                appointed_at=now,
            )
        )
    cbo_goal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**cbo_member_headers, "Idempotency-Key": token_urlsafe(24)},
        json=cbo_goal_payload,
    )
    assert cbo_goal.status_code == 201, cbo_goal.text
    assert cbo_goal.json()["program_type"] == "organization_goal"
    assert cbo_goal.json()["state"] == "proposed"

    group_member_headers, group_member_id, group_membership_id = _seed_contribution_client_member(
        setup,
        pg_engine,
        email="group-executive-proposal@example.com",
        group_id=setup.group_id,
    )
    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        platform_admin = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert platform_admin is not None
        session.add(
            ExecutiveAppointment(
                membership_id=group_membership_id,
                member_user_id=group_member_id,
                organization_id=setup.group_id,
                organization_kind="group",
                office="treasurer",
                appointed_by=platform_admin.id,
                state="active",
                appointed_at=now,
            )
        )

    group_goal_payload = {
        **cbo_goal_payload,
        "scope_organization_id": str(setup.group_id),
        "title": "Group water tank",
    }
    wrong_scope_denial = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**group_member_headers, "Idempotency-Key": token_urlsafe(24)},
        json=cbo_goal_payload,
    )
    assert wrong_scope_denial.status_code == 403, wrong_scope_denial.text
    assert wrong_scope_denial.json()["error"]["code"] == (
        "contribution_executive_appointment_required"
    )
    group_goal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**group_member_headers, "Idempotency-Key": token_urlsafe(24)},
        json=group_goal_payload,
    )
    assert group_goal.status_code == 201, group_goal.text
    assert group_goal.json()["program_type"] == "organization_goal"
    assert group_goal.json()["state"] == "proposed"

    with Session(pg_engine) as session:
        persisted_cbo_goal = session.get(ContributionProgram, UUID(cbo_goal.json()["program_id"]))
        persisted_group_goal = session.get(
            ContributionProgram, UUID(group_goal.json()["program_id"])
        )
        assert persisted_cbo_goal is not None and persisted_group_goal is not None
        assert (
            persisted_cbo_goal.owner_type == "organization"
            and persisted_cbo_goal.owner_organization_id == setup.cbo_id
            and persisted_cbo_goal.beneficiary_organization_id == setup.cbo_id
        )
        assert (
            persisted_group_goal.owner_type == "organization"
            and persisted_group_goal.owner_organization_id == setup.group_id
            and persisted_group_goal.beneficiary_organization_id == setup.group_id
        )


def _withdraw_three_times_from_separate_goal(
    setup: Setup,
    pg_engine: Engine,
    *,
    member_headers: dict[str, str],
    admin_headers: dict[str, str],
    member_id: UUID,
) -> int:
    from uvse_api.domains.finance.contribution_programs.service import (
        request_personal_goal_withdrawal,
    )
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    _, other_cycle_id, other_participation_id = _create_active_personal_goal(
        setup,
        member_headers=member_headers,
        admin_headers=admin_headers,
        title="Separate goal for annual allowance",
        target_minor=20_000,
    )
    other_payment = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{other_cycle_id}/payments",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "participation_id": str(other_participation_id),
            "amount_minor": "1000",
            "wallet_pin": "123456",
        },
    )
    assert other_payment.status_code == 201, other_payment.text
    with Session(pg_engine) as session, session.begin():
        for _ in range(3):
            request_personal_goal_withdrawal(
                session,
                member_identity_id=member_id,
                cycle_id=other_cycle_id,
                amount_minor=100,
                idempotency_key=uuid4(),
                request_id=uuid4(),
                now=datetime.now(UTC),
                timezone_name="Africa/Nairobi",
                authority=SqlOrganizationAuthority(session),
            )
    return 1_000 - 3 * 100


@pytest.mark.postgres
@pytest.mark.parametrize(
    "limit_reached_at",
    ["never", "request", "direct_refund", "decision", "posting", "calendar_unconfigured"],
)
def test_funded_under_target_closeout_refunds_the_exact_source_wallet(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, limit_reached_at: str
) -> None:
    from uvse_api.api.journeys import finance_contribution_programs as contribution_routes
    from uvse_api.api.journeys import finance_requests
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionCloseoutRequest,
        ContributionCycle,
        ContributionPaymentAllocation,
        ContributionProgram,
        ContributionRefund,
    )
    from uvse_api.domains.finance.ledger.models import FinanceJournalEntry
    from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance

    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    monkeypatch.setattr(
        contribution_routes,
        "get_settings",
        lambda: Settings(
            environment="test",
            finance_calendar_timezone=None
            if limit_reached_at == "calendar_unconfigured"
            else "Africa/Nairobi",
        ),
    )

    member_headers, member_id, _membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="under-target-closeout-member@example.com"
    )
    admin_headers, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
        email="closeout-refund-admin@example.com",
    )
    branch_headers, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
        email="closeout-refund-branch@example.com",
    )
    program_id, cycle_id, participation_id = _create_active_personal_goal(
        setup,
        member_headers=member_headers,
        admin_headers=admin_headers,
        title="Under target school supplies",
        target_minor=20_000,
    )
    funded_minor = 10_000
    with Session(pg_engine) as session, session.begin():
        source_wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=member_id, amount_minor=funded_minor
        )

    _prepare_synthetic_goal_payment(pg_engine, member_headers, member_id)
    payment = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{cycle_id}/payments",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "participation_id": str(participation_id),
            "amount_minor": "6000",
            "wallet_pin": "123456",
        },
    )
    assert payment.status_code == 201, payment.text
    assert payment.json()["collected_minor"] == "6000"
    with Session(pg_engine) as session:
        cycle_version = session.scalar(
            select(ContributionCycle.version).where(ContributionCycle.id == cycle_id)
        )
        allocation = session.scalar(
            select(ContributionPaymentAllocation).where(
                ContributionPaymentAllocation.cycle_id == cycle_id
            )
        )
        assert allocation is not None
        assert allocation.payer_identity_id == member_id
        assert allocation.source_wallet_id == source_wallet_id
        assert allocation.amount_minor == 6_000
    assert cycle_version is not None

    def assert_funds_retained(expected_cycle_state: str, balance_minor: int) -> None:
        with Session(pg_engine) as session:
            cycle = session.get(ContributionCycle, cycle_id)
            wallet_balance = session.get(FinanceWalletBalance, source_wallet_id)
            assert cycle is not None and cycle.state == expected_cycle_state
            assert cycle.collected_minor == 6_000
            assert wallet_balance is not None and wallet_balance.posted_minor == balance_minor

    blocked_balance = funded_minor - 6_000
    if limit_reached_at in {"request", "direct_refund"}:
        blocked_balance = (
            funded_minor
            - 6_000
            - _withdraw_three_times_from_separate_goal(
                setup,
                pg_engine,
                member_headers=member_headers,
                admin_headers=admin_headers,
                member_id=member_id,
            )
        )
        if limit_reached_at == "direct_refund":
            direct_refund = setup.client.post(
                f"/api/v1/admin/grow/contribution-cycles/{cycle_id}/refunds",
                headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
            )
            assert direct_refund.status_code == 409, direct_refund.text
            assert (
                direct_refund.json()["error"]["code"] == "finance_goal_closeout_exception_required"
            )
            assert_funds_retained("active", blocked_balance)
            return

    closeout = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{cycle_id}/closeout",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "request_type": "end",
            "expected_cycle_version": cycle_version,
            "reason": "The member is ending this underfunded goal.",
        },
    )
    if limit_reached_at == "calendar_unconfigured":
        assert closeout.status_code == 503, closeout.text
        assert closeout.json()["error"]["code"] == "finance_goal_withdrawal_timezone_unconfigured"
        assert_funds_retained("active", blocked_balance)
        return
    if limit_reached_at == "request":
        assert closeout.status_code == 409, closeout.text
        assert closeout.json()["error"]["code"] == "finance_goal_closeout_exception_required"
        assert "This closeout requires exceptional approval." in closeout.json()["error"]["message"]
        assert_funds_retained("active", blocked_balance)
        return
    assert closeout.status_code == 201, closeout.text
    assert closeout.json()["cycle_state"] == "end_requested"
    if limit_reached_at == "decision":
        blocked_balance = (
            funded_minor
            - 6_000
            - _withdraw_three_times_from_separate_goal(
                setup,
                pg_engine,
                member_headers=member_headers,
                admin_headers=admin_headers,
                member_id=member_id,
            )
        )
    decision = setup.client.post(
        f"/api/v1/admin/grow/contribution-closeouts/{closeout.json()['closeout_id']}/decision",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "approve", "expected_cycle_version": closeout.json()["cycle_version"]},
    )
    if limit_reached_at == "decision":
        assert decision.status_code == 409, decision.text
        assert decision.json()["error"]["code"] == "finance_goal_closeout_exception_required"
        assert_funds_retained("end_requested", blocked_balance)
        with Session(pg_engine) as session:
            stored = session.get(ContributionCloseoutRequest, UUID(closeout.json()["closeout_id"]))
            assert stored is not None and stored.state == "pending"
        declined = setup.client.post(
            f"/api/v1/admin/grow/contribution-closeouts/{closeout.json()['closeout_id']}/decision",
            headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
            json={
                "decision": "decline",
                "expected_cycle_version": closeout.json()["cycle_version"],
            },
        )
        assert declined.status_code == 200, declined.text
        assert declined.json()["state"] == "declined"
        return
    assert decision.status_code == 200, decision.text
    assert decision.json()["resolution_type"] == "refund"
    assert decision.json()["cycle_state"] == "refund_pending"

    with Session(pg_engine) as session:
        refund = session.scalar(
            select(ContributionRefund).where(
                ContributionRefund.payment_allocation_id == allocation.id
            )
        )
        assert refund is not None
        assert refund.destination_wallet_id == source_wallet_id
        assert refund.amount_minor == allocation.amount_minor == 6_000
        refund_id = refund.id

    branch_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-refunds/{refund_id}/approve/branch_custodian",
        headers={**branch_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert branch_approval.status_code == 200, branch_approval.text
    assert branch_approval.json()["state"] == "approved"
    with Session(pg_engine) as session:
        pending_program = session.get(ContributionProgram, program_id)
        pending_cycle = session.get(ContributionCycle, cycle_id)
        pending_refund = session.get(ContributionRefund, refund_id)
        assert pending_program is not None and pending_program.state == "active"
        assert pending_cycle is not None and pending_cycle.state == "refund_pending"
        assert pending_refund is not None and pending_refund.journal_batch_id is None

    if limit_reached_at == "posting":
        blocked_balance = (
            funded_minor
            - 6_000
            - _withdraw_three_times_from_separate_goal(
                setup,
                pg_engine,
                member_headers=member_headers,
                admin_headers=admin_headers,
                member_id=member_id,
            )
        )
    owner_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-refunds/{refund_id}/approve/owner_admin",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    if limit_reached_at == "posting":
        assert owner_approval.status_code == 409, owner_approval.text
        assert owner_approval.json()["error"]["code"] == "finance_goal_closeout_exception_required"
        assert_funds_retained("refund_pending", blocked_balance)
        with Session(pg_engine) as session:
            stored_refund = session.get(ContributionRefund, refund_id)
            assert stored_refund is not None and stored_refund.owner_approved_by is None
            assert stored_refund.journal_batch_id is None
        return
    assert owner_approval.status_code == 200, owner_approval.text
    assert owner_approval.json()["state"] == "posted"
    client_programs = setup.client.get(
        "/api/v1/client/grow/contribution-programs", headers=member_headers
    )
    assert client_programs.status_code == 200, client_programs.text
    closed_program = next(
        row for row in client_programs.json()["items"] if row["program_id"] == str(program_id)
    )
    assert closed_program["state"] == "cancelled"
    assert closed_program["cycle_state"] == "cancelled"

    with Session(pg_engine) as session:
        final_program = session.get(ContributionProgram, program_id)
        final_cycle = session.get(ContributionCycle, cycle_id)
        final_refund = session.get(ContributionRefund, refund_id)
        wallet = session.get(FinanceWallet, source_wallet_id)
        wallet_balance = session.get(FinanceWalletBalance, source_wallet_id)
        assert final_program is not None and final_program.state == "cancelled"
        assert final_cycle is not None and final_cycle.state == "cancelled"
        assert final_refund is not None and final_refund.state == "posted"
        assert final_refund.destination_wallet_id == source_wallet_id
        assert final_refund.amount_minor == 6_000
        assert final_refund.journal_batch_id is not None
        assert wallet is not None and wallet.identity_id == member_id
        assert wallet_balance is not None and wallet_balance.posted_minor == funded_minor
        refund_entries = list(
            session.scalars(
                select(FinanceJournalEntry).where(
                    FinanceJournalEntry.journal_batch_id == final_refund.journal_batch_id
                )
            )
        )
        assert len(refund_entries) == 2
        assert any(
            row.account_id == wallet.ledger_account_id
            and row.direction == "credit"
            and row.amount_minor == 6_000
            for row in refund_entries
        )


@pytest.mark.postgres
def test_target_met_completion_closeout_posts_after_distinct_release_approvals(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from uvse_api.api.journeys import finance_requests
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionCycle,
        ContributionGoalWithdrawal,
        ContributionGoalWithdrawalQuota,
        ContributionPayout,
        ContributionProgram,
    )
    from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
    from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance

    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    member_headers, member_id, _membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="target-met-closeout-member@example.com"
    )
    admin_headers, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
        email="closeout-completion-admin@example.com",
    )
    branch_headers, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
        email="closeout-completion-branch@example.com",
    )
    target_minor = 15_000
    program_id, cycle_id, participation_id = _create_active_personal_goal(
        setup,
        member_headers=member_headers,
        admin_headers=admin_headers,
        title="Target met school fees",
        target_minor=target_minor,
    )
    with Session(pg_engine) as session, session.begin():
        source_wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=member_id, amount_minor=target_minor + 1_000
        )

    _prepare_synthetic_goal_payment(pg_engine, member_headers, member_id)
    retained_minor = 1_000 - _withdraw_three_times_from_separate_goal(
        setup,
        pg_engine,
        member_headers=member_headers,
        admin_headers=admin_headers,
        member_id=member_id,
    )

    payment = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{cycle_id}/payments",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "participation_id": str(participation_id),
            "amount_minor": str(target_minor),
            "wallet_pin": "123456",
        },
    )
    assert payment.status_code == 201, payment.text
    assert payment.json()["collected_minor"] == str(target_minor)
    unapproved_payout = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{cycle_id}/payout",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert unapproved_payout.status_code == 409, unapproved_payout.text
    assert unapproved_payout.json()["error"]["code"] == "personal_goal_completion_approval_required"
    with Session(pg_engine) as session:
        cycle_version = session.scalar(
            select(ContributionCycle.version).where(ContributionCycle.id == cycle_id)
        )
    assert cycle_version is not None

    closeout = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{cycle_id}/closeout",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "request_type": "completion",
            "expected_cycle_version": cycle_version,
            "reason": "The savings target has been met.",
        },
    )
    assert closeout.status_code == 201, closeout.text
    assert closeout.json()["cycle_state"] == "completion_requested"
    decision = setup.client.post(
        f"/api/v1/admin/grow/contribution-closeouts/{closeout.json()['closeout_id']}/decision",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "approve", "expected_cycle_version": closeout.json()["cycle_version"]},
    )
    assert decision.status_code == 200, decision.text
    assert decision.json()["resolution_type"] == "payout"
    assert decision.json()["cycle_state"] == "release_pending"
    payout_id = UUID(decision.json()["resolution_id"])

    branch_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{payout_id}/approve/branch_custodian",
        headers={**branch_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert branch_approval.status_code == 200, branch_approval.text
    assert branch_approval.json()["state"] == "approved"
    with Session(pg_engine) as session:
        pending_payout = session.get(ContributionPayout, payout_id)
        pending_program = session.get(ContributionProgram, program_id)
        pending_cycle = session.get(ContributionCycle, cycle_id)
        assert pending_payout is not None and pending_payout.state == "approved"
        assert pending_payout.branch_approved_by is not None
        assert pending_payout.owner_approved_by is None
        assert pending_payout.journal_batch_id is None
        assert pending_program is not None and pending_program.state == "active"
        assert pending_cycle is not None and pending_cycle.state == "release_pending"
        branch_approver_id = pending_payout.branch_approved_by

    owner_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-payouts/{payout_id}/approve/owner_admin",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert owner_approval.status_code == 200, owner_approval.text
    assert owner_approval.json()["state"] == "posted"
    with Session(pg_engine) as session:
        final_payout = session.get(ContributionPayout, payout_id)
        final_program = session.get(ContributionProgram, program_id)
        final_cycle = session.get(ContributionCycle, cycle_id)
        wallet = session.get(FinanceWallet, source_wallet_id)
        wallet_balance = session.get(FinanceWalletBalance, source_wallet_id)
        assert final_payout is not None and final_payout.state == "posted"
        assert final_payout.branch_approved_by == branch_approver_id
        assert final_payout.owner_approved_by is not None
        assert final_payout.owner_approved_by != final_payout.branch_approved_by
        assert final_payout.amount_minor == target_minor
        assert final_payout.destination_wallet_id == source_wallet_id
        assert final_payout.journal_batch_id is not None
        assert final_program is not None and final_program.state == "completed"
        assert final_cycle is not None and final_cycle.state == "completed"
        assert wallet is not None and wallet.identity_id == member_id
        assert (
            wallet_balance is not None
            and wallet_balance.posted_minor == target_minor + retained_minor
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionGoalWithdrawal)
                .where(ContributionGoalWithdrawal.member_identity_id == member_id)
            )
            == 3
        )
        assert (
            session.scalar(
                select(ContributionGoalWithdrawalQuota.withdrawal_count).where(
                    ContributionGoalWithdrawalQuota.member_identity_id == member_id
                )
            )
            == 3
        )
        journal = session.get(FinanceJournalBatch, final_payout.journal_batch_id)
        assert journal is not None
        assert journal.source_type == "finance.contribution.payout"
        assert journal.source_id == payout_id
        entries = list(
            session.scalars(
                select(FinanceJournalEntry).where(
                    FinanceJournalEntry.journal_batch_id == journal.id
                )
            )
        )
        assert len(entries) == 2
        assert any(
            row.account_id == wallet.ledger_account_id
            and row.direction == "credit"
            and row.amount_minor == target_minor
            for row in entries
        )
        assert any(row.direction == "debit" and row.amount_minor == target_minor for row in entries)

    client_programs = setup.client.get(
        "/api/v1/client/grow/contribution-programs", headers=member_headers
    )
    assert client_programs.status_code == 200, client_programs.text
    completed_program = next(
        row for row in client_programs.json()["items"] if row["program_id"] == str(program_id)
    )
    assert completed_program["state"] == "completed"
    assert completed_program["cycle_state"] == "completed"


def test_branch_admin_can_publish_notified_finance_eligibility_policy(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.finance.policies.models import FinanceEligibilityMemberSnapshot
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof

    headers, assignment_id = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    assert assignment_id is not None
    token = headers["Authorization"].split(" ", 1)[1]
    member_id = uuid4()
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        admin_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest == hashlib.sha256(token.encode()).hexdigest()
            )
        )
        assert admin_session is not None
        factor = MfaFactor(
            user_id=admin_session.user_id,
            enrollment_session_id=admin_session.id,
            state="verified",
            sealed_secret="test-encrypted-secret",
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
                session_id=admin_session.id,
                user_id=admin_session.user_id,
                factor_id=factor.id,
                factor_revision=1,
                security_version=1,
                audience="admin",
                method="totp",
                verified_at=now,
            )
        )
        member = Identity(
            id=member_id,
            email=f"finance-eligibility-{member_id.hex}@example.test",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(member)
        session.flush()
        session.add(
            Membership(
                user_id=member_id,
                cbo_id=setup.cbo_id,
                cbo_kind="cbo",
                group_id=setup.group_id,
                group_parent_id=setup.cbo_id,
                state="active",
                starts_at=now,
            )
        )

    denied = setup.client.get(
        f"/api/v1/admin/finance/branches/{setup.branch_id}/eligibility-policies",
        headers=setup.admin_headers,
    )
    assert denied.status_code == 403, denied.text

    missing_notice = setup.client.post(
        f"/api/v1/admin/finance/branches/{setup.branch_id}/eligibility-policies/drafts",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "expected_version": 0,
            "kyc_required": True,
            "activation_fee_required": False,
            "grace_period_seconds": 86_400,
            "notice_effective_at": None,
        },
    )
    assert missing_notice.status_code == 422
    assert missing_notice.json()["error"]["code"] == "finance_eligibility_notice_required"

    notice_effective_at = datetime.now(UTC) + timedelta(days=2)
    create_headers = {**headers, "Idempotency-Key": token_urlsafe(24)}
    created = setup.client.post(
        f"/api/v1/admin/finance/branches/{setup.branch_id}/eligibility-policies/drafts",
        headers=create_headers,
        json={
            "expected_version": 0,
            "kyc_required": True,
            "activation_fee_required": False,
            "grace_period_seconds": 86_400,
            "notice_effective_at": notice_effective_at.isoformat(),
        },
    )
    assert created.status_code == 201, created.text
    policy = created.json()
    assert policy["state"] == "draft"
    assert policy["kyc_required"] is True
    assert policy["activation_fee_required"] is False

    publish_headers = {**headers, "Idempotency-Key": token_urlsafe(24)}
    published = setup.client.post(
        f"/api/v1/admin/finance/branches/{setup.branch_id}/eligibility-policies/"
        f"{policy['policy_id']}/publish",
        headers=publish_headers,
        json={"expected_version": 1},
    )
    assert published.status_code == 200, published.text
    result = published.json()
    assert result["state"] == "published"
    assert datetime.fromisoformat(result["effective_at"].replace("Z", "+00:00")) == (
        notice_effective_at + timedelta(seconds=86_400)
    )
    replay = setup.client.post(
        f"/api/v1/admin/finance/branches/{setup.branch_id}/eligibility-policies/"
        f"{policy['policy_id']}/publish",
        headers=publish_headers,
        json={"expected_version": 1},
    )
    assert replay.status_code == 200 and replay.json() == result

    history = setup.client.get(
        f"/api/v1/admin/finance/branches/{setup.branch_id}/eligibility-policies",
        headers=headers,
    )
    assert history.status_code == 200, history.text
    assert [row["policy_id"] for row in history.json()["items"]] == [policy["policy_id"]]
    with Session(pg_engine) as session:
        notices = list(
            session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.recipient_id == member_id,
                    NotificationInboxItem.notice_kind == "finance.policy.changed",
                    NotificationInboxItem.resource_id == UUID(policy["policy_id"]),
                )
            )
        )
        assert len(notices) == 1
        assert notices[0].organization_id == setup.branch_id
        snapshot = session.scalar(
            select(FinanceEligibilityMemberSnapshot).where(
                FinanceEligibilityMemberSnapshot.policy_id == UUID(policy["policy_id"]),
                FinanceEligibilityMemberSnapshot.member_user_id == member_id,
            )
        )
        assert snapshot is not None
        assert snapshot.branch_organization_id == setup.branch_id
        assert snapshot.kyc_required is True
        assert snapshot.activation_fee_required is False
        assert snapshot.grace_period_seconds == 86_400
        assert snapshot.notice_effective_at == notice_effective_at
        assert snapshot.effective_at == datetime.fromisoformat(
            result["effective_at"].replace("Z", "+00:00")
        )
        assert snapshot.notification_inbox_item_id == notices[0].id
        snapshot_id = snapshot.id
    with pytest.raises(
        DBAPIError, match="Finance eligibility member requirement snapshots are immutable"
    ):
        with Session(pg_engine) as session, session.begin():
            session.execute(
                update(FinanceEligibilityMemberSnapshot)
                .where(FinanceEligibilityMemberSnapshot.id == snapshot_id)
                .values(grace_period_seconds=0)
            )


def test_eligibility_policy_writes_require_selected_branch_and_recent_mfa(
    setup: Setup, pg_engine: Engine
) -> None:
    branch_headers, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    with Session(pg_engine) as session, session.begin():
        other_branch = Organization(
            kind="branch",
            name="Other eligibility branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
        )
        session.add(other_branch)
        session.flush()
        other_branch_id = other_branch.id

    wrong_scope = setup.client.get(
        f"/api/v1/admin/finance/branches/{other_branch_id}/eligibility-policies",
        headers=branch_headers,
    )
    assert wrong_scope.status_code == 403, wrong_scope.text

    no_step_up = setup.client.post(
        f"/api/v1/admin/finance/branches/{setup.branch_id}/eligibility-policies/drafts",
        headers={**branch_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "expected_version": 0,
            "kyc_required": False,
            "activation_fee_required": False,
            "grace_period_seconds": 0,
            "notice_effective_at": None,
        },
    )
    assert no_step_up.status_code == 403, no_step_up.text
    assert no_step_up.json()["error"]["code"] == "mfa_recent_proof_required"


@pytest.mark.postgres
def test_activation_fee_installments_hold_and_allocate_exactly_300_300(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hmac
    from concurrent.futures import ThreadPoolExecutor

    from uvse_api.api.journeys import finance_requests
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
    from uvse_api.domains.finance.activation.models import (
        ACTIVATION_FEE_MINOR,
        FinanceActivationFee,
        FinanceActivationFeePayment,
    )
    from uvse_api.domains.finance.contributions.models import (
        ContributionObligation,
        ContributionPayment,
    )
    from uvse_api.domains.finance.holds.models import FinanceHold
    from uvse_api.domains.finance.ledger.models import (
        FinanceAccount,
        FinanceJournalBatch,
        FinanceJournalEntry,
    )
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.domains.finance.policies.models import (
        FinanceEligibilityMemberSnapshot,
        FinanceEligibilityPolicy,
    )
    from uvse_api.domains.finance.requests.models import FinanceRequest
    from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
    from uvse_api.domains.finance.wallets.service import (
        ensure_organization_wallet,
        ensure_personal_wallet,
    )
    from uvse_api.domains.iam.contracts import Audience
    from uvse_api.domains.iam.credentials.passwords import hash_password
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
    from uvse_api.domains.iam.profiles.models import Profile
    from uvse_api.domains.iam.wallet_pin.models import WalletPin
    from uvse_api.domains.notifications.contracts import NotificationEvent
    from uvse_api.domains.notifications.inbox.service import NotificationInboxService
    from uvse_api.domains.organizations.models import Organization
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    member_token = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        member = Identity(
            email="activation-fee-member@example.com",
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
            starts_at=now - timedelta(days=2),
        )
        session.add(membership)
        session.flush()
        session.add(
            Profile(
                user_id=member.id,
                first_name="Restricted",
                middle_name=None,
                last_name="Member",
                phone="+254700000061",
                revision=1,
            )
        )
        member_session = IdentitySession(
            user_id=member.id,
            token_digest=hashlib.sha256(member_token.encode()).hexdigest(),
            audience="client",
            purpose="business",
            membership_id=membership.id,
            security_version=1,
            created_at=now,
            expires_at=now + timedelta(hours=1),
        )
        session.add(member_session)
        session.flush()
        factor = MfaFactor(
            user_id=member.id,
            enrollment_session_id=member_session.id,
            state="verified",
            sealed_secret="test-encrypted-secret",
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
                session_id=member_session.id,
                user_id=member.id,
                factor_id=factor.id,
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
        wallet = ensure_personal_wallet(session, identity_id=member.id)
        group_scope = SqlOrganizationAuthority(session).scope(setup.group_id, lock=True)
        assert group_scope is not None
        group_wallet = ensure_organization_wallet(session, scope=group_scope)
        cash_account = ensure_account(
            session,
            code="finance:test:activation-fee-cash",
            name="Activation fee test cash",
            account_type="asset",
            normal_side="debit",
        )
        funding_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.wallet_funded",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "test_fixture"},
        )
        post_journal(
            session,
            source_type="test.finance.activation_fee.wallet_funding",
            source_id=uuid4(),
            audit_record_id=funding_audit.id,
            lines=(
                JournalLine(cash_account, "debit", 100_000),
                JournalLine(wallet.ledger_account_id, "credit", 100_000),
            ),
        )
        administrator = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert administrator is not None
        policy_id = uuid4()
        created_audit = append_audit(
            session,
            actor_type="user",
            actor_id=administrator.id,
            action="finance.eligibility_policy.draft.created",
            resource_type="finance_eligibility_policy",
            resource_id=policy_id,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "eligibility_requirements"},
        )
        published_at = now - timedelta(days=3)
        notice_at = now - timedelta(days=2)
        published_audit = append_audit(
            session,
            actor_type="user",
            actor_id=administrator.id,
            action="finance.eligibility_policy.published",
            resource_type="finance_eligibility_policy",
            resource_id=policy_id,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "eligibility_requirements"},
        )
        session.add(
            FinanceEligibilityPolicy(
                id=policy_id,
                branch_organization_id=setup.branch_id,
                branch_organization_kind="branch",
                version=1,
                state="published",
                kyc_required=True,
                activation_fee_required=True,
                grace_period_seconds=86_400,
                notice_effective_at=notice_at,
                created_by=administrator.id,
                created_audit_record_id=created_audit.id,
                published_audit_record_id=published_audit.id,
                created_at=published_at,
                published_at=published_at,
                effective_at=now - timedelta(days=1),
            )
        )
        notice_id = NotificationInboxService(session).enqueue(
            NotificationEvent(
                event_id=published_audit.id,
                recipient_id=member.id,
                audience=Audience.CLIENT,
                notice_kind="finance.policy.changed",
                resource_type="finance_eligibility_policy",
                resource_id=policy_id,
                organization_id=setup.branch_id,
            ),
            audit_record_id=published_audit.id,
        )
        session.add(
            FinanceEligibilityMemberSnapshot(
                policy_id=policy_id,
                branch_organization_id=setup.branch_id,
                membership_id=membership.id,
                member_user_id=member.id,
                cbo_organization_id=setup.cbo_id,
                kyc_required=True,
                activation_fee_required=True,
                grace_period_seconds=86_400,
                notice_effective_at=notice_at,
                effective_at=now - timedelta(days=1),
                notified_at=published_at,
                notification_inbox_item_id=notice_id,
            )
        )
        old_obligation_id = uuid4()
        old_obligation_audit = AuditRecord(
            id=uuid4(),
            actor_type="user",
            actor_id=administrator.id,
            action="finance.contribution.obligation.created",
            resource_type="finance_contribution_obligation",
            resource_id=old_obligation_id,
            scope_id=setup.group_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "pre_existing_test_commitment"},
            occurred_at=now - timedelta(days=2),
        )
        session.add(old_obligation_audit)
        session.flush()
        session.add(
            ContributionObligation(
                id=old_obligation_id,
                organization_id=setup.group_id,
                organization_kind="group",
                created_by=administrator.id,
                title="Pre-existing obligation",
                target_minor=5_000,
                state="open",
                enrollment_required=False,
                version=1,
                created_audit_id=old_obligation_audit.id,
                created_at=now - timedelta(days=2),
            )
        )
        new_obligation_id = uuid4()
        new_obligation_audit = append_audit(
            session,
            actor_type="user",
            actor_id=administrator.id,
            action="finance.contribution.obligation.created",
            resource_type="finance_contribution_obligation",
            resource_id=new_obligation_id,
            scope_id=setup.group_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "post_restriction_test_commitment"},
        )
        session.add(
            ContributionObligation(
                id=new_obligation_id,
                organization_id=setup.group_id,
                organization_kind="group",
                created_by=administrator.id,
                title="New obligation",
                target_minor=5_000,
                state="open",
                enrollment_required=False,
                version=1,
                created_audit_id=new_obligation_audit.id,
                created_at=now,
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
        member_id, membership_id, wallet_id = member.id, membership.id, wallet.id
        group_wallet_id = group_wallet.id

    headers = {"Authorization": f"Bearer {member_token}"}

    before = setup.client.get("/api/v1/client/finance/activation-fee", headers=headers)
    assert before.status_code == 200, before.text
    assert before.json()["required"] is True
    assert before.json()["payment_available"] is True
    assert before.json()["funded_minor"] == "0"
    assert before.json()["remaining_minor"] == str(ACTIVATION_FEE_MINOR)
    eligibility_before = setup.client.get("/api/v1/client/finance/eligibility", headers=headers)
    assert eligibility_before.status_code == 200, eligibility_before.text
    assert eligibility_before.json()["restricted"] is True
    assert eligibility_before.json()["blockers"] == ["kyc", "activation_fee"]
    assert eligibility_before.json()["next_steps"] == ["complete_kyc", "pay_activation_fee"]

    proposed_goal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "scope_organization_id": str(setup.group_id),
            "program_type": "personal_goal",
            "funding_mode": "matched_per_participant",
            "title": "Restricted member goal",
            "target_minor": "25000",
            "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
    )
    assert proposed_goal.status_code == 201, proposed_goal.text
    group_admin, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    blocked_goal_approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{proposed_goal.json()['program_id']}/approve",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
    )
    assert blocked_goal_approval.status_code == 403, blocked_goal_approval.text
    assert blocked_goal_approval.json()["error"]["code"] == "finance_member_restricted"
    assert blocked_goal_approval.json()["error"]["blockers"] == ["kyc", "activation_fee"]

    def quote_transfer(amount_minor: str) -> str:
        quote = setup.client.post(
            "/api/v1/client/finance/quotes",
            headers={**headers, "Idempotency-Key": token_urlsafe(24)},
            json={
                "operation": "internal_transfer",
                "source_wallet_id": str(wallet_id),
                "destination_wallet_id": str(group_wallet_id),
                "amount_minor": amount_minor,
            },
        )
        assert quote.status_code == 201, quote.text
        return quote.json()["quote_id"]

    blocked_quote_id = quote_transfer("1000")
    blocked_transfer = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"quote_id": blocked_quote_id, "wallet_pin": "123456"},
    )
    assert blocked_transfer.status_code == 403, blocked_transfer.text
    assert blocked_transfer.json()["error"]["code"] == "finance_member_restricted"
    assert blocked_transfer.json()["error"]["blockers"] == ["kyc", "activation_fee"]

    existing_obligation_quote_id = quote_transfer("1000")
    existing_obligation_payment = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "quote_id": existing_obligation_quote_id,
            "contribution_obligation_id": str(old_obligation_id),
            "wallet_pin": "123456",
        },
    )
    assert existing_obligation_payment.status_code == 201, existing_obligation_payment.text
    assert existing_obligation_payment.json()["state"] == "posted"

    new_obligation_quote_id = quote_transfer("1000")
    new_obligation_payment = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "quote_id": new_obligation_quote_id,
            "contribution_obligation_id": str(new_obligation_id),
            "wallet_pin": "123456",
        },
    )
    assert new_obligation_payment.status_code == 403, new_obligation_payment.text
    assert new_obligation_payment.json()["error"]["code"] == "finance_member_restricted"
    assert new_obligation_payment.json()["error"]["blockers"] == ["kyc", "activation_fee"]

    recoveries_route = "/api/v1/client/finance/activation-fee/recoveries"
    history = setup.client.get(recoveries_route, headers=headers)
    assert history.status_code == 200, history.text
    assert history.json() == {"items": [], "next_before": None}
    assert history.headers["cache-control"] == "no-store"
    assert setup.client.get(recoveries_route, headers=setup.admin_headers).status_code == 401
    invalid_history = setup.client.get(
        recoveries_route, headers=headers, params={"before": str(uuid4())}
    )
    assert invalid_history.status_code == 422
    assert (
        invalid_history.json()["error"]["code"] == "finance_activation_fee_recovery_cursor_invalid"
    )

    first_key = token_urlsafe(24)
    first_headers = {**headers, "Idempotency-Key": first_key}
    first_body = {
        "amount_minor": "25000",
        "wallet_pin": "123456",
        "review": {"membership_id": str(membership_id), "expected_version": None},
    }
    wrong_scope = setup.client.post(
        "/api/v1/client/finance/activation-fee/payments",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            **first_body,
            "review": {"membership_id": str(setup.group_id), "expected_version": None},
        },
    )
    assert wrong_scope.status_code == 409, wrong_scope.text
    assert wrong_scope.json()["error"]["code"] == "finance_activation_fee_review_stale"
    other_headers = {**headers, "Idempotency-Key": token_urlsafe(24)}
    with ThreadPoolExecutor(max_workers=2) as executor:
        opening_reviews = tuple(
            executor.map(
                lambda request_headers: setup.client.post(
                    "/api/v1/client/finance/activation-fee/payments",
                    headers=request_headers,
                    json=first_body,
                ),
                (first_headers, other_headers),
            )
        )
    first, stale_review = sorted(opening_reviews, key=lambda response: response.status_code)
    assert first.status_code == 201, first.text
    assert stale_review.status_code == 409, stale_review.text
    assert stale_review.json()["error"]["code"] == "finance_activation_fee_review_stale"
    if opening_reviews[1] is first:
        first_headers = other_headers
    assert first.json()["funded_minor"] == "25000"
    assert first.json()["remaining_minor"] == "35000"
    assert first.json()["satisfied"] is False
    replay = setup.client.post(
        "/api/v1/client/finance/activation-fee/payments",
        headers=first_headers,
        json=first_body,
    )
    assert replay.status_code == 201, replay.text
    assert replay.json() == first.json()

    def concurrent_installment(key: str):
        return setup.client.post(
            "/api/v1/client/finance/activation-fee/payments",
            headers={**headers, "Idempotency-Key": key},
            json={"amount_minor": "20000", "wallet_pin": "123456"},
        )

    concurrent_keys = (token_urlsafe(24), token_urlsafe(24))
    with ThreadPoolExecutor(max_workers=2) as pool:
        concurrent = list(pool.map(concurrent_installment, concurrent_keys))
    assert sorted(response.status_code for response in concurrent) == [201, 422]
    rejected_concurrent = next(response for response in concurrent if response.status_code == 422)
    assert rejected_concurrent.json()["error"]["code"] == "finance_activation_fee_overpayment"

    overpayment = setup.client.post(
        "/api/v1/client/finance/activation-fee/payments",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"amount_minor": "15001", "wallet_pin": "123456"},
    )
    assert overpayment.status_code == 422, overpayment.text
    assert overpayment.json()["error"]["code"] == "finance_activation_fee_overpayment"

    final_key = token_urlsafe(24)
    final_body = {"amount_minor": "15000", "wallet_pin": "123456"}
    final = setup.client.post(
        "/api/v1/client/finance/activation-fee/payments",
        headers={**headers, "Idempotency-Key": final_key},
        json=final_body,
    )
    assert final.status_code == 201, final.text
    assert final.json()["funded_minor"] == str(ACTIVATION_FEE_MINOR)
    assert final.json()["remaining_minor"] == "0"
    assert final.json()["satisfied"] is True
    final_replay = setup.client.post(
        "/api/v1/client/finance/activation-fee/payments",
        headers={**headers, "Idempotency-Key": final_key},
        json=final_body,
    )
    assert final_replay.status_code == 201
    assert final_replay.json() == final.json()

    after = setup.client.get("/api/v1/client/finance/activation-fee", headers=headers)
    assert after.status_code == 200, after.text
    assert after.json()["satisfied"] is True
    assert after.json()["funded_minor"] == "60000"
    eligibility_after = setup.client.get("/api/v1/client/finance/eligibility", headers=headers)
    assert eligibility_after.status_code == 200, eligibility_after.text
    assert eligibility_after.json()["restricted"] is True
    assert eligibility_after.json()["blockers"] == ["kyc"]
    assert eligibility_after.json()["next_steps"] == ["complete_kyc"]

    with Session(pg_engine) as session:
        fee = session.scalar(
            select(FinanceActivationFee).where(FinanceActivationFee.membership_id == membership_id)
        )
        assert fee is not None and fee.funded_minor == ACTIVATION_FEE_MINOR
        assert fee.member_user_id == member_id and fee.branch_organization_id == setup.branch_id
        assert fee.eligibility_policy_id == policy_id
        assert fee.allocation_journal_batch_id is not None
        assert session.scalar(select(func.count()).select_from(FinanceActivationFeePayment)) == 3
        assert session.scalar(select(func.sum(FinanceActivationFeePayment.amount_minor))) == (
            ACTIVATION_FEE_MINOR
        )
        wallet = session.get(FinanceWallet, wallet_id)
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert wallet is not None and balance is not None
        assert balance.posted_minor == 39_000
        assert session.scalar(select(func.count()).select_from(FinanceRequest)) == 1
        assert (
            session.scalar(
                select(func.count()).select_from(FinanceHold).where(FinanceHold.state == "active")
            )
            == 0
        )
        assert session.scalar(select(func.count()).select_from(ContributionPayment)) == 1
        allocation = session.get(FinanceJournalBatch, fee.allocation_journal_batch_id)
        assert allocation is not None
        allocation_entries = list(
            session.scalars(
                select(FinanceJournalEntry).where(
                    FinanceJournalEntry.journal_batch_id == allocation.id
                )
            )
        )
        assert len(allocation_entries) == 3
        accounts = {
            row.id: row.code
            for row in session.scalars(
                select(FinanceAccount).where(
                    FinanceAccount.id.in_([line.account_id for line in allocation_entries])
                )
            )
        }
        assert {
            accounts[line.account_id]: (line.direction, line.amount_minor)
            for line in allocation_entries
        } == {
            "finance.system.activation_fee.held": ("debit", 60_000),
            "finance.system.mission_support": ("credit", 30_000),
            "finance.system.registration": ("credit", 30_000),
        }
        fee_id = fee.id
        payment_id = UUID(first.json()["payment_id"])

    with pytest.raises(DBAPIError, match="Finance activation fee history must be retained"):
        with Session(pg_engine) as session, session.begin():
            session.execute(
                update(FinanceActivationFeePayment)
                .where(FinanceActivationFeePayment.id == payment_id)
                .values(amount_minor=1)
            )

    from conftest import migration_config

    from alembic import command

    with pytest.raises(DBAPIError, match="Activation fee financial history must be retained"):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0066_fin_elig_snapshot")

    with Session(pg_engine) as session, session.begin():
        record_sandbox_withdrawal_destination(
            session, setup.crypto, wallet_id=wallet_id, phone="+254712345678"
        )

    withdrawal_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "withdrawal",
            "source_wallet_id": str(wallet_id),
            "amount_minor": "100",
            "recipient_phone": "+254712345678",
        },
    )
    assert withdrawal_quote.status_code == 201, withdrawal_quote.text
    blocked_withdrawal = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"quote_id": withdrawal_quote.json()["quote_id"], "wallet_pin": "123456"},
    )
    assert blocked_withdrawal.status_code == 403, blocked_withdrawal.text
    assert blocked_withdrawal.json()["error"]["code"] == "finance_member_restricted"
    assert blocked_withdrawal.json()["error"]["blockers"] == ["kyc"]

    duplicate_payment = setup.client.post(
        "/api/v1/client/finance/activation-fee/payments",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"amount_minor": "1", "wallet_pin": "123456"},
    )
    assert duplicate_payment.status_code == 409
    assert duplicate_payment.json()["error"]["code"] == "finance_activation_fee_already_satisfied"
    with Session(pg_engine) as session:
        stored_fee = session.get(FinanceActivationFee, fee_id)
        assert stored_fee is not None and stored_fee.funded_minor == ACTIVATION_FEE_MINOR
        assert session.scalar(select(func.count()).select_from(FinanceActivationFeePayment)) == 3

    # Eligibility restrictions block outgoing movement, but must not freeze
    # the member's wallet against incoming member-to-member transfers.
    sender_token = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        sender_now = session.scalar(select(func.clock_timestamp()))
        assert sender_now is not None
        sender_branch = Organization(
            kind="branch",
            name="Unrestricted finance sender branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
        )
        session.add(sender_branch)
        session.flush()
        sender_cbo = Organization(
            kind="cbo",
            name="Unrestricted finance sender CBO",
            parent_id=sender_branch.id,
            parent_kind="branch",
        )
        sender = Identity(
            email="unrestricted-sender-to-restricted-recipient@example.com",
            status="active",
            security_version=1,
            activated_at=sender_now,
        )
        session.add_all((sender_cbo, sender))
        session.flush()
        sender_membership = Membership(
            user_id=sender.id,
            cbo_id=sender_cbo.id,
            cbo_kind="cbo",
            group_id=None,
            group_parent_id=None,
            state="active",
            starts_at=sender_now,
        )
        session.add(sender_membership)
        session.flush()
        sender_session = IdentitySession(
            user_id=sender.id,
            token_digest=hashlib.sha256(sender_token.encode()).hexdigest(),
            audience="client",
            purpose="business",
            membership_id=sender_membership.id,
            security_version=1,
            created_at=sender_now,
            expires_at=sender_now + timedelta(hours=1),
        )
        session.add(sender_session)
        session.flush()
        legal = get_legal_policy(session)
        legal.record_consents(
            sender.id,
            tuple(
                AcceptedLegalReference(
                    doc.id, doc.document_type, doc.version, doc.content_hash, True
                )
                for doc in legal.current_documents()
            ),
            uuid4(),
        )
        sender_factor = MfaFactor(
            user_id=sender.id,
            enrollment_session_id=sender_session.id,
            state="verified",
            sealed_secret="test-encrypted-secret",
            created_at=sender_now - timedelta(days=1),
            expires_at=sender_now + timedelta(days=1),
            verified_at=sender_now,
            last_counter=1,
            revision=1,
        )
        session.add(sender_factor)
        session.flush()
        session.add(
            MfaSessionProof(
                session_id=sender_session.id,
                user_id=sender.id,
                factor_id=sender_factor.id,
                factor_revision=1,
                security_version=1,
                audience="client",
                method="totp",
                verified_at=sender_now,
            )
        )
        sender_pin_digest = hmac.new(
            b"p" * 64,
            b"uvse.wallet-pin.v1\0" + sender.id.bytes + b"\0" + b"123456",
            hashlib.sha256,
        ).hexdigest()
        session.add(
            WalletPin(
                user_id=sender.id,
                password_hash=hash_password(sender_pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        sender_wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=sender.id, amount_minor=5_000
        )

    sender_headers = {"Authorization": f"Bearer {sender_token}"}

    incoming_quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**sender_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(sender_wallet_id),
            "destination_member_id": str(member_id),
            "amount_minor": "1000",
        },
    )
    assert incoming_quote.status_code == 201, incoming_quote.text
    incoming_key = token_urlsafe(24)
    incoming_body = {"quote_id": incoming_quote.json()["quote_id"], "wallet_pin": "123456"}
    incoming = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**sender_headers, "Idempotency-Key": incoming_key},
        json=incoming_body,
    )
    assert incoming.status_code == 201, incoming.text
    assert incoming.json()["state"] == "posted"
    incoming_replay = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**sender_headers, "Idempotency-Key": incoming_key},
        json=incoming_body,
    )
    assert incoming_replay.status_code == 201
    assert incoming_replay.json() == incoming.json()
    assert (
        setup.client.get("/api/v1/client/finance/eligibility", headers=headers).json()["restricted"]
        is True
    )
    with Session(pg_engine) as session:
        recipient_balance = session.get(FinanceWalletBalance, wallet_id)
        sender_balance = session.get(FinanceWalletBalance, sender_wallet_id)
        assert recipient_balance is not None and recipient_balance.posted_minor == 40_000
        assert sender_balance is not None and sender_balance.posted_minor == 4_000


@pytest.mark.postgres
def test_activation_fee_optional_requirement_is_off_without_branch_policy(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.finance.activation.models import FinanceActivationFee

    member_headers, _member_id, _membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="activation-fee-default-off@example.com"
    )
    response = setup.client.get("/api/v1/client/finance/activation-fee", headers=member_headers)
    assert response.status_code == 200, response.text
    assert response.json()["required"] is False
    assert response.json()["payment_available"] is False
    assert response.json()["funded_minor"] == "0"
    assert response.json()["satisfied"] is False
    eligibility = setup.client.get("/api/v1/client/finance/eligibility", headers=member_headers)
    assert eligibility.status_code == 200, eligibility.text
    assert eligibility.json()["restricted"] is False
    assert eligibility.json()["blockers"] == []
    assert eligibility.json()["next_steps"] == []
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceActivationFee)) == 0


@pytest.mark.postgres
def test_restricted_member_cannot_accept_or_be_assigned_new_contribution_commitment(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionParticipation,
    )
    from uvse_api.domains.finance.contributions.models import ContributionSubscription
    from uvse_api.domains.finance.policies.models import FinanceEligibilityPolicy

    initiator_headers, _initiator_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="finance-eligibility-grow-owner@example.com"
    )
    restricted_headers, restricted_id, restricted_membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="finance-eligibility-grow-invitee@example.com"
    )
    replay_headers, _replay_member_id, replay_membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="finance-eligibility-grow-replay@example.com"
    )
    admin_headers, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
        email="finance-eligibility-grow-admin@example.com",
    )
    proposal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**initiator_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "scope_organization_id": str(setup.cbo_id),
            "program_type": "personal_goal",
            "funding_mode": "matched_per_participant",
            "title": "Contribution commitment gate",
            "target_minor": "25000",
            "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
    )
    assert proposal.status_code == 201, proposal.text
    program_id = proposal.json()["program_id"]
    approved = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{program_id}/approve",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert approved.status_code == 200, approved.text
    invitation = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{program_id}"
        f"/participants/{restricted_membership_id}/invite",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert invitation.status_code == 201, invitation.text
    replay_invitation = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{program_id}"
        f"/participants/{replay_membership_id}/invite",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert replay_invitation.status_code == 201, replay_invitation.text
    accepted_before_restriction_key = token_urlsafe(24)
    accepted_before_restriction = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{program_id}/participation/respond",
        headers={**replay_headers, "Idempotency-Key": accepted_before_restriction_key},
        json={"decision": "accept"},
    )
    assert accepted_before_restriction.status_code == 200, accepted_before_restriction.text
    accepted_assignment_key = token_urlsafe(24)
    accepted_assignment_body = {
        "assigned_minor": "5000",
        "expected_program_version": approved.json()["version"],
    }
    accepted_assignment = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{program_id}"
        f"/participants/{replay_membership_id}/approve",
        headers={**admin_headers, "Idempotency-Key": accepted_assignment_key},
        json=accepted_assignment_body,
    )
    assert accepted_assignment.status_code == 200, accepted_assignment.text

    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        administrator = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert administrator is not None
        policy_id = uuid4()
        created_audit = append_audit(
            session,
            actor_type="user",
            actor_id=administrator.id,
            action="finance.eligibility_policy.draft.created",
            resource_type="finance_eligibility_policy",
            resource_id=policy_id,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "eligibility_requirements"},
        )
        published_audit = append_audit(
            session,
            actor_type="user",
            actor_id=administrator.id,
            action="finance.eligibility_policy.published",
            resource_type="finance_eligibility_policy",
            resource_id=policy_id,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "eligibility_requirements"},
        )
        published_at = now - timedelta(days=3)
        notice_at = now - timedelta(days=2)
        session.add(
            FinanceEligibilityPolicy(
                id=policy_id,
                branch_organization_id=setup.branch_id,
                branch_organization_kind="branch",
                version=1,
                state="published",
                kyc_required=True,
                activation_fee_required=False,
                grace_period_seconds=86_400,
                notice_effective_at=notice_at,
                created_by=administrator.id,
                created_audit_record_id=created_audit.id,
                published_audit_record_id=published_audit.id,
                created_at=published_at,
                published_at=published_at,
                effective_at=now - timedelta(days=1),
            )
        )

    replayed_acceptance = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{program_id}/participation/respond",
        headers={**replay_headers, "Idempotency-Key": accepted_before_restriction_key},
        json={"decision": "accept"},
    )
    assert replayed_acceptance.status_code == 200, replayed_acceptance.text
    assert replayed_acceptance.json() == accepted_before_restriction.json()
    replayed_assignment = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{program_id}"
        f"/participants/{replay_membership_id}/approve",
        headers={**admin_headers, "Idempotency-Key": accepted_assignment_key},
        json=accepted_assignment_body,
    )
    assert replayed_assignment.status_code == 200, replayed_assignment.text
    assert replayed_assignment.json() == accepted_assignment.json()

    accept = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{program_id}/participation/respond",
        headers={**restricted_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "accept"},
    )
    assert accept.status_code == 403, accept.text
    assert accept.json()["error"]["code"] == "finance_member_restricted"
    assert accept.json()["error"]["blockers"] == ["kyc"]

    decline = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{program_id}/participation/respond",
        headers={**restricted_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"decision": "decline"},
    )
    assert decline.status_code == 200, decline.text
    request = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{program_id}/participation/request",
        headers={**restricted_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert request.status_code == 201, request.text
    assert request.json()["state"] == "requested"
    legacy_obligation = setup.client.post(
        "/api/v1/admin/finance/contributions/obligations",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "organization_id": str(setup.cbo_id),
            "title": "Restricted member legacy contribution",
            "target_minor": "5000",
            "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
    )
    assert legacy_obligation.status_code == 201, legacy_obligation.text
    legacy_join = setup.client.post(
        f"/api/v1/client/finance/contributions/{legacy_obligation.json()['obligation_id']}/join",
        headers={**restricted_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert legacy_join.status_code == 201, legacy_join.text
    legacy_assignment = setup.client.post(
        f"/api/v1/admin/finance/contribution-subscriptions/"
        f"{legacy_join.json()['subscription_id']}/decision",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={"action": "approve", "assigned_amount_minor": "5000"},
    )
    assert legacy_assignment.status_code == 403, legacy_assignment.text
    assert legacy_assignment.json()["error"]["code"] == "finance_member_restricted"
    assert legacy_assignment.json()["error"]["blockers"] == ["kyc"]
    assignment = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{program_id}"
        f"/participants/{restricted_membership_id}/approve",
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "assigned_minor": "5000",
            "expected_program_version": accepted_assignment.json()["program_version"],
        },
    )
    assert assignment.status_code == 403, assignment.text
    assert assignment.json()["error"]["code"] == "finance_member_restricted"
    assert assignment.json()["error"]["blockers"] == ["kyc"]
    with Session(pg_engine) as session:
        participation = session.scalar(
            select(ContributionParticipation).where(
                ContributionParticipation.program_id == UUID(program_id),
                ContributionParticipation.identity_id == restricted_id,
            )
        )
        assert participation is not None and participation.state == "requested"
        assert participation.assigned_minor is None
        subscription = session.get(
            ContributionSubscription, UUID(legacy_join.json()["subscription_id"])
        )
        assert subscription is not None and subscription.state == "requested"
        assert subscription.assigned_amount_minor is None


@pytest.mark.postgres
def test_restricted_member_cannot_be_added_to_new_merry_go_round_cycle(
    setup: Setup, pg_engine: Engine
) -> None:
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionCycle,
        ContributionProgram,
    )
    from uvse_api.domains.finance.policies.models import FinanceEligibilityPolicy
    from uvse_api.domains.organizations.models import ExecutiveAppointment

    executive_headers, executive_id, executive_membership_id = _seed_contribution_client_member(
        setup,
        pg_engine,
        email="finance-eligibility-mgr-executive@example.com",
        group_id=setup.group_id,
    )
    participant_headers, _participant_id, participant_membership_id = (
        _seed_contribution_client_member(
            setup,
            pg_engine,
            email="finance-eligibility-mgr-participant@example.com",
            group_id=setup.group_id,
        )
    )
    group_admin, _ = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="finance-eligibility-mgr-admin@example.com",
    )
    with Session(pg_engine) as session, session.begin():
        administrator = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert administrator is not None
        session.add(
            ExecutiveAppointment(
                membership_id=executive_membership_id,
                member_user_id=executive_id,
                organization_id=setup.group_id,
                organization_kind="group",
                office="chairperson",
                appointed_by=administrator.id,
                state="active",
            )
        )

    proposal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**executive_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "scope_organization_id": str(setup.group_id),
            "program_type": "merry_go_round",
            "funding_mode": "rotation",
            "recurrence": "monthly",
            "title": "Restricted member MGR gate",
            "target_minor": "50000",
            "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
    )
    assert proposal.status_code == 201, proposal.text
    program_id = UUID(proposal.json()["program_id"])
    join_request = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{program_id}/participation/request",
        headers={**participant_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert join_request.status_code == 201, join_request.text

    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        administrator = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert administrator is not None
        policy_id = uuid4()
        created_audit = append_audit(
            session,
            actor_type="user",
            actor_id=administrator.id,
            action="finance.eligibility_policy.draft.created",
            resource_type="finance_eligibility_policy",
            resource_id=policy_id,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "eligibility_requirements"},
        )
        published_audit = append_audit(
            session,
            actor_type="user",
            actor_id=administrator.id,
            action="finance.eligibility_policy.published",
            resource_type="finance_eligibility_policy",
            resource_id=policy_id,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "eligibility_requirements"},
        )
        published_at = now - timedelta(days=3)
        notice_at = now - timedelta(days=2)
        session.add(
            FinanceEligibilityPolicy(
                id=policy_id,
                branch_organization_id=setup.branch_id,
                branch_organization_kind="branch",
                version=1,
                state="published",
                kyc_required=True,
                activation_fee_required=False,
                grace_period_seconds=86_400,
                notice_effective_at=notice_at,
                created_by=administrator.id,
                created_audit_record_id=created_audit.id,
                published_audit_record_id=published_audit.id,
                created_at=published_at,
                published_at=published_at,
                effective_at=now - timedelta(days=1),
            )
        )

    approval = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{program_id}/approve",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={
            "expected_program_version": proposal.json()["version"],
            "per_member_minor": "50000",
            "participant_membership_ids": [
                str(executive_membership_id),
                str(participant_membership_id),
            ],
        },
    )
    assert approval.status_code == 403, approval.text
    assert approval.json()["error"]["code"] == "finance_member_restricted"
    assert approval.json()["error"]["blockers"] == ["kyc"]
    with Session(pg_engine) as session:
        program = session.get(ContributionProgram, program_id)
        assert program is not None and program.state == "proposed"
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionCycle)
                .where(ContributionCycle.program_id == program_id)
            )
            == 0
        )


@pytest.mark.postgres
def test_merry_go_round_approval_persists_server_permutation_and_replays_it(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from uvse_api.api.journeys import finance_merry_go_round
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionCycle,
        ContributionProgram,
    )
    from uvse_api.domains.finance.merry_go_round.models import (
        MerryGoRoundRecipient,
        MerryGoRoundRound,
    )
    from uvse_api.domains.organizations.models import ExecutiveAppointment

    executive_headers, executive_id, executive_membership_id = _seed_contribution_client_member(
        setup,
        pg_engine,
        email="finance-mgr-permutation-executive@example.com",
        group_id=setup.group_id,
    )
    participant_headers, _participant_id, participant_membership_id = (
        _seed_contribution_client_member(
            setup,
            pg_engine,
            email="finance-mgr-permutation-participant@example.com",
            group_id=setup.group_id,
        )
    )
    group_admin, _ = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="finance-mgr-permutation-admin@example.com",
    )
    with Session(pg_engine) as session, session.begin():
        administrator = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert administrator is not None
        session.add(
            ExecutiveAppointment(
                membership_id=executive_membership_id,
                member_user_id=executive_id,
                organization_id=setup.group_id,
                organization_kind="group",
                office="chairperson",
                appointed_by=administrator.id,
                state="active",
            )
        )

    proposal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**executive_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "scope_organization_id": str(setup.group_id),
            "program_type": "merry_go_round",
            "funding_mode": "rotation",
            "recurrence": "monthly",
            "title": "Audited random MGR order",
            "target_minor": "50000",
            "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
    )
    assert proposal.status_code == 201, proposal.text
    join_request = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{proposal.json()['program_id']}"
        "/participation/request",
        headers={**participant_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert join_request.status_code == 201, join_request.text

    calls: list[list[UUID]] = []

    def deterministic_order(membership_ids: list[UUID]) -> list[UUID]:
        sorted_membership_ids = sorted(membership_ids, key=str)
        calls.append(list(sorted_membership_ids))
        return list(reversed(sorted_membership_ids))

    monkeypatch.setattr(
        finance_merry_go_round, "generate_merry_go_round_order", deterministic_order
    )
    input_membership_ids = [executive_membership_id, participant_membership_id]
    sorted_membership_ids = sorted(input_membership_ids, key=str)
    expected_order = list(reversed(sorted_membership_ids))
    idempotency_key = token_urlsafe(24)
    approval_body = {
        "expected_program_version": proposal.json()["version"],
        "per_member_minor": "50002",
        "participant_membership_ids": [str(value) for value in input_membership_ids],
    }
    approval_url = f"/api/v1/admin/grow/merry-go-rounds/{proposal.json()['program_id']}/approve"
    approval_headers = {**group_admin, "Idempotency-Key": idempotency_key}
    invalid_amount = setup.client.post(
        approval_url,
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={**approval_body, "per_member_minor": "2"},
    )
    assert invalid_amount.status_code == 422, invalid_amount.text
    assert invalid_amount.json()["error"]["code"] == "merry_go_round_amount_below_minimum"
    approval = setup.client.post(approval_url, headers=approval_headers, json=approval_body)
    assert approval.status_code == 200, approval.text
    assert approval.json()["participant_membership_ids"] == [str(value) for value in expected_order]
    assert approval.json()["recipient_membership_id"] == str(expected_order[0])
    assert calls == [sorted_membership_ids]

    with Session(pg_engine) as session:
        program_id = UUID(proposal.json()["program_id"])
        recipients = list(
            session.scalars(
                select(MerryGoRoundRecipient)
                .where(MerryGoRoundRecipient.program_id == program_id)
                .order_by(MerryGoRoundRecipient.position)
            )
        )
        cycle = session.get(ContributionCycle, UUID(approval.json()["cycle_id"]))
        round_row = session.get(MerryGoRoundRound, UUID(approval.json()["round_id"]))
        audit = session.scalar(
            select(AuditRecord).where(
                AuditRecord.action == "finance.contribution.merry_go_round_approved",
                AuditRecord.resource_id == UUID(approval.json()["round_id"]),
            )
        )
        assert cycle is not None and round_row is not None and audit is not None
        assert cycle.target_minor == 100_004
        assert [row.membership_id for row in recipients] == expected_order
        assert recipients[0].id == round_row.recipient_id
        assert audit.details["ordering_algorithm"] == "secrets_system_random_shuffle_v1"
        assert audit.details["rotation_number"] == 1
        input_digest = audit.details["input_membership_set_sha256"]
        ordered_digest = audit.details["ordered_membership_sequence_sha256"]
        assert isinstance(input_digest, str) and input_digest.startswith("sha256:")
        assert isinstance(ordered_digest, str) and ordered_digest.startswith("sha256:")
        assert {row.membership_id for row in recipients} == set(input_membership_ids)

    with pytest.raises(DBAPIError, match="Merry-go-round recipient order is immutable"):
        with Session(pg_engine) as session, session.begin():
            session.execute(
                update(MerryGoRoundRecipient)
                .where(
                    MerryGoRoundRecipient.program_id == UUID(proposal.json()["program_id"]),
                    MerryGoRoundRecipient.position == 1,
                )
                .values(position=2)
            )

    first_recipient = recipients[0]
    with pytest.raises(DBAPIError, match="Merry-go-round recipient order is immutable"):
        with Session(pg_engine) as session, session.begin():
            session.add(
                MerryGoRoundRecipient(
                    program_id=UUID(proposal.json()["program_id"]),
                    position=3,
                    membership_id=first_recipient.membership_id,
                    identity_id=first_recipient.identity_id,
                    approved_by=first_recipient.approved_by,
                    approved_at=datetime.now(UTC),
                )
            )
            session.flush()

    from conftest import downgrade_migration_step, migration_config

    from alembic import command

    with pytest.raises(
        RuntimeError,
        match="MGR installment admission history prevents downgrade",
    ):
        with pg_engine.begin() as connection:
            config = migration_config()
            config.attributes["connection"] = connection
            command.downgrade(config, "0067_fin_activation_fee")
    with (
        pytest.raises(
            RuntimeError,
            match="Merry-go-round recipient order protection cannot be safely downgraded",
        ),
        pg_engine.begin() as connection,
    ):
        downgrade_migration_step(connection, "0068_mgr_order_immutability")

    replay = setup.client.post(approval_url, headers=approval_headers, json=approval_body)
    assert replay.status_code == 200, replay.text
    assert replay.json() == approval.json()
    assert calls == [sorted_membership_ids]
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(MerryGoRoundRecipient)
                .where(MerryGoRoundRecipient.program_id == UUID(proposal.json()["program_id"]))
            )
            == 2
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionCycle)
                .where(ContributionCycle.program_id == UUID(proposal.json()["program_id"]))
            )
            == 1
        )

    second_proposal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**executive_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "scope_organization_id": str(setup.group_id),
            "program_type": "merry_go_round",
            "funding_mode": "rotation",
            "recurrence": "monthly",
            "title": "Overlapping MGR rotation",
            "target_minor": "50000",
            "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
    )
    assert second_proposal.status_code == 201, second_proposal.text
    second_join_request = setup.client.post(
        f"/api/v1/client/grow/contribution-programs/{second_proposal.json()['program_id']}"
        "/participation/request",
        headers={**participant_headers, "Idempotency-Key": token_urlsafe(24)},
    )
    assert second_join_request.status_code == 201, second_join_request.text
    overlapping_approval_body = {
        "expected_program_version": second_proposal.json()["version"],
        "per_member_minor": "50000",
        "participant_membership_ids": [str(value) for value in input_membership_ids],
    }
    overlapping_approval = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{second_proposal.json()['program_id']}/approve",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json=overlapping_approval_body,
    )
    assert overlapping_approval.status_code == 409, overlapping_approval.text
    assert overlapping_approval.json()["error"]["code"] == (
        "merry_go_round_active_rotation_conflict"
    )
    assert calls == [sorted_membership_ids]
    with Session(pg_engine) as session:
        overlapping_program_id = UUID(second_proposal.json()["program_id"])
        overlapping_program = session.get(ContributionProgram, overlapping_program_id)
        assert overlapping_program is not None and overlapping_program.state == "proposed"
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionCycle)
                .where(ContributionCycle.program_id == overlapping_program_id)
            )
            == 0
        )


@pytest.mark.postgres
@pytest.mark.parametrize("roster_size", [2, 12])
def test_merry_go_round_generates_audited_order_for_each_full_rotation(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, roster_size: int
) -> None:
    from uvse_api.api.journeys import finance_contribution_recurrence, finance_merry_go_round
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.finance.contribution_programs.models import ContributionCycle
    from uvse_api.domains.finance.merry_go_round.models import (
        MerryGoRoundRecipient,
        MerryGoRoundRound,
    )
    from uvse_api.domains.finance.merry_go_round.order import membership_order_digest
    from uvse_api.domains.organizations.models import ExecutiveAppointment

    executive_headers, executive_id, executive_membership_id = _seed_contribution_client_member(
        setup,
        pg_engine,
        email="finance-mgr-new-rotation-executive@example.com",
        group_id=setup.group_id,
    )
    participant_memberships = [
        _seed_contribution_client_member(
            setup,
            pg_engine,
            email=f"finance-mgr-new-rotation-participant-{number}@example.com",
            group_id=setup.group_id,
        )
        for number in range(roster_size - 1)
    ]
    membership_ids = [executive_membership_id, *(row[2] for row in participant_memberships)]
    group_admin, _ = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="finance-mgr-new-rotation-admin@example.com",
    )
    with Session(pg_engine) as session, session.begin():
        administrator = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert administrator is not None
        session.add(
            ExecutiveAppointment(
                membership_id=executive_membership_id,
                member_user_id=executive_id,
                organization_id=setup.group_id,
                organization_kind="group",
                office="chairperson",
                appointed_by=administrator.id,
                state="active",
            )
        )

    proposal = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers={**executive_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "scope_organization_id": str(setup.group_id),
            "program_type": "merry_go_round",
            "funding_mode": "rotation",
            "recurrence": "monthly",
            "title": "Audited next MGR sequence",
            "target_minor": "50000",
            "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
    )
    assert proposal.status_code == 201, proposal.text
    for participant_headers, _, _ in participant_memberships:
        participation = setup.client.post(
            f"/api/v1/client/grow/contribution-programs/{proposal.json()['program_id']}"
            "/participation/request",
            headers={**participant_headers, "Idempotency-Key": token_urlsafe(24)},
        )
        assert participation.status_code == 201, participation.text

    sorted_memberships = sorted(membership_ids, key=str)
    initial_order = list(reversed(sorted_memberships))
    monkeypatch.setattr(
        finance_merry_go_round,
        "generate_merry_go_round_order",
        lambda ids: list(initial_order),
    )
    approval = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{proposal.json()['program_id']}/approve",
        headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
        json={
            "expected_program_version": proposal.json()["version"],
            "per_member_minor": "50000",
            "participant_membership_ids": [str(membership_id) for membership_id in membership_ids],
        },
    )
    assert approval.status_code == 200, approval.text

    program_id = UUID(proposal.json()["program_id"])
    if roster_size == 12:
        _settle_twelve_member_merry_go_round_turn(
            pg_engine, setup, program_id, UUID(approval.json()["cycle_id"])
        )

    next_order_calls: list[list[UUID]] = []

    def next_order(membership_ids: list[UUID]) -> list[UUID]:
        ordered = sorted(membership_ids, key=str)
        next_order_calls.append(ordered)
        return ordered

    monkeypatch.setattr(
        finance_contribution_recurrence,
        "generate_merry_go_round_order",
        next_order,
        raising=False,
    )
    with Session(pg_engine) as session, session.begin():
        # Drive the scheduler across a whole roster using synthetic completed turns.
        for position, expected_membership in enumerate(initial_order, start=1):
            cycle, round_row, recipient = session.execute(
                select(ContributionCycle, MerryGoRoundRound, MerryGoRoundRecipient)
                .join(MerryGoRoundRound, MerryGoRoundRound.cycle_id == ContributionCycle.id)
                .join(
                    MerryGoRoundRecipient,
                    MerryGoRoundRecipient.id == MerryGoRoundRound.recipient_id,
                )
                .where(
                    ContributionCycle.program_id == program_id,
                    ContributionCycle.cycle_number == position,
                )
            ).one()
            assert recipient.rotation_number == 1
            assert recipient.position == position
            assert recipient.membership_id == expected_membership
            cycle.state = "completed"
            round_row.state = "completed"
            if position < roster_size:
                now = session.execute(select(func.clock_timestamp())).scalar_one()
                assert (
                    finance_contribution_recurrence.prepare_recurring_cycles(
                        session, protector=setup.crypto, now=now, limit=10
                    )
                    == 1
                )
        assert next_order_calls == []

        last_recipient = session.scalars(
            select(MerryGoRoundRecipient).where(
                MerryGoRoundRecipient.program_id == program_id,
                MerryGoRoundRecipient.rotation_number == 1,
                MerryGoRoundRecipient.position == roster_size,
            )
        ).one()

        now = session.execute(select(func.clock_timestamp())).scalar_one()
        with pytest.raises(RuntimeError, match="merry_go_round_rotation_sequence_incomplete"):
            with session.begin_nested():
                session.add(
                    MerryGoRoundRecipient(
                        program_id=program_id,
                        rotation_number=2,
                        position=1,
                        membership_id=last_recipient.membership_id,
                        identity_id=last_recipient.identity_id,
                        approved_by=last_recipient.approved_by,
                        approved_at=now,
                    )
                )
                session.flush()
                finance_contribution_recurrence.prepare_recurring_cycles(
                    session, protector=setup.crypto, now=now, limit=10
                )
        assert (
            finance_contribution_recurrence.prepare_recurring_cycles(
                session, protector=setup.crypto, now=now, limit=10
            )
            == 1
        )
        next_cycle = session.scalar(
            select(ContributionCycle).where(
                ContributionCycle.program_id == program_id,
                ContributionCycle.cycle_number == roster_size + 1,
            )
        )
        assert next_cycle is not None
        next_round = session.scalar(
            select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == next_cycle.id)
        )
        assert next_round is not None
        next_recipient = session.get(MerryGoRoundRecipient, next_round.recipient_id)
        assert next_recipient is not None
        assert next_recipient.rotation_number == 2
        assert next_recipient.position == 1
        assert next_recipient.membership_id == sorted_memberships[0]
        assert next_order_calls == [sorted_memberships]
        sequence_rows = list(
            session.scalars(
                select(MerryGoRoundRecipient)
                .where(
                    MerryGoRoundRecipient.program_id == program_id,
                    MerryGoRoundRecipient.rotation_number == 2,
                )
                .order_by(MerryGoRoundRecipient.position)
            )
        )
        assert [row.membership_id for row in sequence_rows] == next_order_calls[0]
        assert (
            finance_contribution_recurrence.prepare_recurring_cycles(
                session, protector=setup.crypto, now=now, limit=10
            )
            == 0
        )
        assert next_order_calls == [sorted_memberships]
        sequence_audit = session.scalar(
            select(AuditRecord).where(
                AuditRecord.action == "finance.contribution.merry_go_round_sequence_generated",
                AuditRecord.resource_id == program_id,
            )
        )
        assert sequence_audit is not None
        assert sequence_audit.details["rotation_number"] == 2
        assert sequence_audit.details["ordering_algorithm"] == ("secrets_system_random_shuffle_v1")
        assert sequence_audit.details["input_membership_set_sha256"] == membership_order_digest(
            next_order_calls[0]
        )
        assert sequence_audit.details["ordered_membership_sequence_sha256"] == (
            membership_order_digest(next_order_calls[0])
        )
        next_round_id = next_round.id
        different_recipient_id = sequence_rows[1].id
        late_insert_values = (
            program_id,
            sequence_rows[0].membership_id,
            sequence_rows[0].identity_id,
            sequence_rows[0].approved_by,
        )

    with pytest.raises(DBAPIError, match="Merry-go-round recipient order is immutable"):
        with Session(pg_engine) as session, session.begin():
            session.add(
                MerryGoRoundRecipient(
                    program_id=late_insert_values[0],
                    rotation_number=3,
                    position=1,
                    membership_id=late_insert_values[1],
                    identity_id=late_insert_values[2],
                    approved_by=late_insert_values[3],
                    approved_at=datetime.now(UTC),
                )
            )
            session.flush()

    with pytest.raises(DBAPIError, match="Merry-go-round round recipient is immutable"):
        with Session(pg_engine) as session, session.begin():
            session.execute(
                update(MerryGoRoundRound)
                .where(MerryGoRoundRound.id == next_round_id)
                .values(recipient_id=different_recipient_id)
            )

    client_history = setup.client.get(
        f"/api/v1/client/grow/merry-go-rounds/{program_id}/cycles?limit=20",
        headers=executive_headers,
    )
    assert client_history.status_code == 200, client_history.text
    client_positions = {
        item["cycle"]["cycle_number"]: item["participant"]["position"]
        for item in client_history.json()["items"]
    }
    assert client_positions[1] == initial_order.index(executive_membership_id) + 1
    assert client_positions[2] == initial_order.index(executive_membership_id) + 1
    assert len(client_positions) == roster_size + 1
    assert (
        client_positions[roster_size + 1] == next_order_calls[0].index(executive_membership_id) + 1
    )

    admin_history = setup.client.get(
        f"/api/v1/admin/grow/merry-go-rounds/{program_id}/cycles?limit=20",
        headers=group_admin,
    )
    assert admin_history.status_code == 200, admin_history.text
    admin_positions = {
        item["cycle"]["cycle_number"]: {
            row["membership_id"]: row["position"] for row in item["participants"]
        }
        for item in admin_history.json()["items"]
    }
    assert (
        admin_positions[1][str(executive_membership_id)]
        == initial_order.index(executive_membership_id) + 1
    )
    assert (
        admin_positions[roster_size + 1][str(executive_membership_id)]
        == next_order_calls[0].index(executive_membership_id) + 1
    )


def _settle_twelve_member_merry_go_round_turn(
    pg_engine: Engine, setup: Setup, program_id: UUID, cycle_id: UUID
) -> None:
    from uvse_api.api.journeys.finance_merry_go_round_payout_worker import (
        dispatch_merry_go_round_payout_jobs,
    )
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionParticipation,
        ContributionPayout,
        MerryGoRoundObligationAllocation,
    )
    from uvse_api.domains.finance.contribution_programs.service import post_contribution_payment
    from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    with Session(pg_engine) as session, session.begin():
        participants = list(
            session.scalars(
                select(ContributionParticipation)
                .where(ContributionParticipation.program_id == program_id)
                .order_by(ContributionParticipation.id)
            )
        )
        assert len(participants) == 12
        for position, participant in enumerate(participants):
            assert participant.identity_id is not None
            wallet_id = _fund_synthetic_personal_wallet(
                session, identity_id=participant.identity_id, amount_minor=50_000
            )
            amounts = (12_500, 37_500) if position == 0 else (50_000,)
            for amount in amounts:
                post_contribution_payment(
                    session,
                    payer_identity_id=participant.identity_id,
                    source_wallet_id=wallet_id,
                    participation_id=participant.id,
                    cycle_id=cycle_id,
                    amount_minor=amount,
                    idempotency_key=uuid4(),
                    request_id=uuid4(),
                    authority=SqlOrganizationAuthority(session),
                )
                if amount == 12_500:
                    assert (
                        session.scalar(
                            select(MerryGoRoundObligationAllocation.id).where(
                                MerryGoRoundObligationAllocation.cycle_id == cycle_id
                            )
                        )
                        is None
                    )

    assert (
        dispatch_merry_go_round_payout_jobs(
            pg_engine, setup.crypto, worker_id="test.mgr.twelve-member-payout"
        )
        == 1
    )
    assert (
        dispatch_merry_go_round_payout_jobs(
            pg_engine, setup.crypto, worker_id="test.mgr.twelve-member-replay"
        )
        == 0
    )
    with Session(pg_engine) as session:
        allocations = list(
            session.scalars(
                select(MerryGoRoundObligationAllocation).where(
                    MerryGoRoundObligationAllocation.cycle_id == cycle_id
                )
            )
        )
        assert len(allocations) == 12
        assert len({row.cycle_pot_account_id for row in allocations}) == 1
        assert sum(row.share_capital_minor for row in allocations) == 300_000
        assert sum(row.cbo_savings_minor for row in allocations) == 150_000
        assert sum(row.cycle_pot_minor for row in allocations) == 150_000
        payout = session.scalars(
            select(ContributionPayout).where(ContributionPayout.cycle_id == cycle_id)
        ).one()
        assert payout.state == "posted" and payout.amount_minor == 150_000
        assert payout.destination_wallet_id is not None
        balance = session.get(FinanceWalletBalance, payout.destination_wallet_id)
        assert balance is not None and balance.posted_minor == 150_000


def test_merry_go_round_order_uses_system_random_and_ignores_input_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from uvse_api.api.journeys import finance_merry_go_round

    calls = 0

    class ReverseSystemRandom:
        def shuffle(self, values: list[UUID]) -> None:
            nonlocal calls
            calls += 1
            values.reverse()

    monkeypatch.setattr(finance_merry_go_round, "SystemRandom", ReverseSystemRandom)
    membership_ids = [uuid4(), uuid4(), uuid4()]
    original_membership_ids = list(membership_ids)
    expected = list(reversed(sorted(membership_ids, key=str)))

    assert finance_merry_go_round.generate_merry_go_round_order(membership_ids) == expected
    assert membership_ids == original_membership_ids
    assert calls == 1


@pytest.mark.postgres
def test_concurrent_merry_go_round_approvals_cannot_overlap_members(
    setup: Setup, pg_engine: Engine
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionCycle,
        ContributionProgram,
    )
    from uvse_api.domains.organizations.models import ExecutiveAppointment

    executive_headers, executive_id, executive_membership_id = _seed_contribution_client_member(
        setup,
        pg_engine,
        email="finance-mgr-race-executive@example.com",
        group_id=setup.group_id,
    )
    participant_headers, _participant_id, participant_membership_id = (
        _seed_contribution_client_member(
            setup,
            pg_engine,
            email="finance-mgr-race-participant@example.com",
            group_id=setup.group_id,
        )
    )
    group_admin, _ = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="finance-mgr-race-admin@example.com",
    )
    with Session(pg_engine) as session, session.begin():
        administrator = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert administrator is not None
        session.add(
            ExecutiveAppointment(
                membership_id=executive_membership_id,
                member_user_id=executive_id,
                organization_id=setup.group_id,
                organization_kind="group",
                office="chairperson",
                appointed_by=administrator.id,
                state="active",
            )
        )

    proposals = []
    for title in ("Concurrent MGR proposal one", "Concurrent MGR proposal two"):
        proposal = setup.client.post(
            "/api/v1/client/grow/contribution-programs",
            headers={**executive_headers, "Idempotency-Key": token_urlsafe(24)},
            json={
                "scope_organization_id": str(setup.group_id),
                "program_type": "merry_go_round",
                "funding_mode": "rotation",
                "recurrence": "monthly",
                "title": title,
                "target_minor": "50000",
                "due_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
            },
        )
        assert proposal.status_code == 201, proposal.text
        proposals.append(proposal.json())
        join = setup.client.post(
            f"/api/v1/client/grow/contribution-programs/{proposal.json()['program_id']}"
            "/participation/request",
            headers={**participant_headers, "Idempotency-Key": token_urlsafe(24)},
        )
        assert join.status_code == 201, join.text

    membership_ids = [executive_membership_id, participant_membership_id]

    def approve(proposal: dict[str, object]):
        proposal_id = str(proposal["program_id"])
        return setup.client.post(
            f"/api/v1/admin/grow/merry-go-rounds/{proposal_id}/approve",
            headers={**group_admin, "Idempotency-Key": token_urlsafe(24)},
            json={
                "expected_program_version": proposal["version"],
                "per_member_minor": "50000",
                "participant_membership_ids": [str(value) for value in membership_ids],
            },
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(approve, proposals))

    assert sorted(response.status_code for response in responses) == [200, 409]
    rejected = next(response for response in responses if response.status_code == 409)
    assert rejected.json()["error"]["code"] == "merry_go_round_active_rotation_conflict"
    approved = next(response for response in responses if response.status_code == 200)
    approved_program_id = UUID(approved.json()["program_id"])
    proposed_program_ids = {UUID(str(proposal["program_id"])) for proposal in proposals}
    with Session(pg_engine) as session:
        active_program_ids = set(
            session.scalars(
                select(ContributionProgram.id).where(
                    ContributionProgram.id.in_(proposed_program_ids),
                    ContributionProgram.state == "active",
                )
            )
        )
        assert active_program_ids == {approved_program_id}
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionCycle)
                .where(ContributionCycle.program_id.in_(proposed_program_ids))
            )
            == 1
        )


@pytest.mark.postgres
def test_personal_goal_withdrawal_http_fails_closed_without_timezone_then_posts_once(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from uvse_api.api.journeys import finance_contribution_programs, finance_requests
    from uvse_api.domains.finance.contribution_programs.models import (
        ContributionCycle,
        ContributionGoalWithdrawal,
        ContributionGoalWithdrawalQuota,
    )
    from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
    from uvse_api.domains.iam.mfa.models import MfaSessionProof
    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    member_headers, member_id, _membership_id = _seed_contribution_client_member(
        setup, pg_engine, email=f"goal-withdrawal-http-{uuid4()}@example.com"
    )
    admin_headers, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
        email=f"goal-withdrawal-admin-{uuid4()}@example.com",
    )
    _program_id, cycle_id, participation_id = _create_active_personal_goal(
        setup,
        member_headers=member_headers,
        admin_headers=admin_headers,
        title="Goal withdrawal HTTP",
        target_minor=20_000,
    )
    with Session(pg_engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=member_id, amount_minor=10_000)

    _prepare_synthetic_goal_payment(pg_engine, member_headers, member_id)
    payment = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{cycle_id}/payments",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "participation_id": str(participation_id),
            "amount_minor": "6000",
            "wallet_pin": "123456",
        },
    )
    assert payment.status_code == 201, payment.text

    with Session(pg_engine) as session, session.begin():
        proof = session.scalars(
            select(MfaSessionProof).where(MfaSessionProof.user_id == member_id)
        ).one()
        proof.verified_at -= timedelta(seconds=301)

    withdrawal_headers = {**member_headers, "Idempotency-Key": token_urlsafe(24)}
    withdrawal_url = f"/api/v1/client/grow/contribution-cycles/{cycle_id}/withdrawals"
    missing_pin = setup.client.post(
        withdrawal_url, headers=withdrawal_headers, json={"amount_minor": "2000"}
    )
    assert missing_pin.status_code == 422, missing_pin.text
    body = {"amount_minor": "2000", "wallet_pin": "123456"}
    denied = setup.client.post(withdrawal_url, headers=withdrawal_headers, json=body)
    assert denied.status_code == 403, denied.text
    assert denied.json()["error"]["code"] == "mfa_recent_proof_required"
    wrong_audience = setup.client.post(
        withdrawal_url,
        headers={**admin_headers, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert wrong_audience.status_code in {401, 403}

    with Session(pg_engine) as session, session.begin():
        proof = session.scalars(
            select(MfaSessionProof).where(MfaSessionProof.user_id == member_id)
        ).one()
        proof.verified_at = session.execute(select(func.clock_timestamp())).scalar_one()
    invalid_pin = setup.client.post(
        withdrawal_url, headers=withdrawal_headers, json={**body, "wallet_pin": "654321"}
    )
    assert invalid_pin.status_code == 422, invalid_pin.text
    assert invalid_pin.json()["error"]["code"] == "wallet_pin_invalid"
    with Session(pg_engine) as session:
        pin = session.get(WalletPin, member_id)
        assert pin is not None and pin.failed_attempts == 1

    unconfigured = setup.client.post(withdrawal_url, headers=withdrawal_headers, json=body)
    assert unconfigured.status_code == 503, unconfigured.text
    assert unconfigured.json()["error"]["code"] == "finance_goal_withdrawal_timezone_unconfigured"
    unavailable = setup.client.get(withdrawal_url, headers=member_headers)
    assert unavailable.status_code == 503, unavailable.text
    assert unavailable.json()["error"]["code"] == "finance_goal_withdrawal_timezone_unconfigured"

    monkeypatch.setattr(
        finance_contribution_programs,
        "get_settings",
        lambda: Settings(environment="test", finance_calendar_timezone="Africa/Nairobi"),
    )
    availability = setup.client.get(withdrawal_url, headers=member_headers)
    assert availability.status_code == 200, availability.text
    assert availability.json()["balance_minor"] == "6000"
    assert availability.json()["remaining_ordinary_withdrawals"] == 3
    assert setup.client.get(withdrawal_url, headers=admin_headers).status_code in {401, 403}
    other_headers, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email=f"other-goal-member-{uuid4()}@example.com"
    )
    assert setup.client.get(withdrawal_url, headers=other_headers).status_code == 404

    posted = setup.client.post(withdrawal_url, headers=withdrawal_headers, json=body)
    assert posted.status_code == 201, posted.text
    assert posted.json()["amount_minor"] == "2000"
    assert posted.json()["balance_minor"] == "4000"
    replay = setup.client.post(withdrawal_url, headers=withdrawal_headers, json=body)
    assert replay.status_code == 201, replay.text
    assert replay.json() == posted.json()
    conflict = setup.client.post(
        withdrawal_url, headers=withdrawal_headers, json={**body, "amount_minor": "2001"}
    )
    assert conflict.status_code == 409, conflict.text
    assert conflict.json()["error"]["code"] == "idempotency_payload_conflict"
    updated = setup.client.get(withdrawal_url, headers=member_headers)
    assert updated.status_code == 200, updated.text
    assert updated.json()["balance_minor"] == "4000"
    assert updated.json()["remaining_ordinary_withdrawals"] == 2
    assert updated.json()["calendar_year"] == posted.json()["calendar_year"]

    with Session(pg_engine) as session:
        cycle_version = session.scalar(
            select(ContributionCycle.version).where(ContributionCycle.id == cycle_id)
        )
    assert cycle_version is not None
    closeout = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{cycle_id}/closeout",
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "request_type": "end",
            "expected_cycle_version": cycle_version,
            "reason": "Do not refund withdrawn goal funds.",
        },
    )
    assert closeout.status_code == 409, closeout.text
    assert (
        closeout.json()["error"]["code"] == "personal_goal_withdrawn_closeout_settlement_required"
    )

    with Session(pg_engine) as session:
        cycle = session.get(ContributionCycle, cycle_id)
        wallet_balance = session.scalar(
            select(FinanceWalletBalance.posted_minor)
            .join(FinanceWallet, FinanceWallet.id == FinanceWalletBalance.wallet_id)
            .where(FinanceWallet.identity_id == member_id)
        )
        assert cycle is not None and cycle.collected_minor == 4_000
        assert wallet_balance == 6_000
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionGoalWithdrawal)
                .where(ContributionGoalWithdrawal.member_identity_id == member_id)
            )
            == 1
        )
        assert (
            session.scalar(
                select(ContributionGoalWithdrawalQuota.withdrawal_count).where(
                    ContributionGoalWithdrawalQuota.member_identity_id == member_id
                )
            )
            == 1
        )

    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.finance.policies.models import FinanceEligibilityPolicy

    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        administrator = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert administrator is not None
        admin_id = administrator.id
        policy_id = uuid4()
        published_at = now - timedelta(days=4)
        created_audit = append_audit(
            session,
            actor_type="user",
            actor_id=admin_id,
            action="finance.eligibility_policy.draft.created",
            resource_type="finance_eligibility_policy",
            resource_id=policy_id,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "eligibility_requirements"},
        )
        published_audit = append_audit(
            session,
            actor_type="user",
            actor_id=admin_id,
            action="finance.eligibility_policy.published",
            resource_type="finance_eligibility_policy",
            resource_id=policy_id,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "eligibility_requirements"},
        )
        session.add(
            FinanceEligibilityPolicy(
                id=policy_id,
                branch_organization_id=setup.branch_id,
                branch_organization_kind="branch",
                version=1,
                state="published",
                kyc_required=True,
                activation_fee_required=False,
                grace_period_seconds=0,
                notice_effective_at=now - timedelta(days=3),
                created_by=admin_id,
                created_audit_record_id=created_audit.id,
                published_audit_record_id=published_audit.id,
                created_at=published_at,
                published_at=published_at,
                effective_at=now - timedelta(days=2),
            )
        )
    restricted = setup.client.post(
        withdrawal_url,
        headers={**member_headers, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert restricted.status_code == 403, restricted.text
    assert restricted.json()["error"]["code"] == "finance_member_restricted"


def test_platform_imports_immutable_statement_and_reads_reconciliation(
    setup: Setup, pg_engine: Engine
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    from conftest import migration_config

    from alembic import command
    from uvse_api.api.journeys.finance_provider_statement_worker import (
        dispatch_provider_statement_reconciliation_jobs,
    )
    from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
    from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
    from uvse_api.domains.finance.reconciliation.models import FinanceProviderStatementBatch
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
    from uvse_api.infrastructure.jobs.models import DurableJob
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    route = "/api/v1/admin/finance/provider-statements"
    cases_route = "/api/v1/admin/finance/provider-statement-cases"
    end = datetime.now(UTC) - timedelta(seconds=5)
    start = end - timedelta(hours=2)
    receipt = "SANDBOX-RECEIPT-9835"
    payload = {
        "provider_key": "mpesa_daraja_stk",
        "statement_reference": "SANDBOX-STK-SAMPLE",
        "window_start": start.isoformat(),
        "window_end": end.isoformat(),
        "records": [
            {
                "line_number": 1,
                "record_kind": "deposit",
                "provider_reference": receipt,
                "direction": "credit",
                "amount_minor": "1000",
                "currency": "KES",
                "occurred_at": start.isoformat(),
            }
        ],
    }
    key = token_urlsafe(24)
    headers = {**setup.admin_headers, "Idempotency-Key": key}
    denied = setup.client.post(route, headers=headers, json=payload)
    assert denied.status_code == 403, denied.text
    assert denied.json()["error"]["code"] == "mfa_recent_proof_required"
    assigned, _ = kyc_reviewer(
        pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo"
    )
    assert setup.client.get(route, headers=assigned).status_code == 403
    no_proof = setup.client.post(
        f"{cases_route}/{uuid4()}/actions",
        headers=headers,
        json={"action": "claim", "expected_version": 0},
    )
    assert no_proof.status_code == 403
    assert no_proof.json()["error"]["code"] == "mfa_recent_proof_required"

    second_token = token_urlsafe(32)

    with Session(pg_engine) as session, session.begin():
        identity_session = session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest
                == hashlib.sha256(setup.admin_token.encode()).hexdigest()
            )
        )
        assert identity_session is not None
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        second = Identity(
            email="second-platform-operator@example.com",
            status="active",
            security_version=1,
            activated_at=clock,
        )
        session.add(second)
        session.flush()
        legal = get_legal_policy(session)
        legal.record_consents(
            second.id,
            tuple(
                AcceptedLegalReference(
                    doc.id, doc.document_type, doc.version, doc.content_hash, True
                )
                for doc in legal.current_documents()
            ),
            uuid4(),
        )
        grant = PlatformGrant(user_id=second.id, status="active", starts_at=clock)
        session.add(grant)
        session.flush()
        second_session = IdentitySession(
            user_id=second.id,
            token_digest=hashlib.sha256(second_token.encode()).hexdigest(),
            audience="admin",
            purpose="business",
            security_version=1,
            platform_grant_id=grant.id,
            created_at=clock,
            expires_at=clock + timedelta(hours=1),
        )
        session.add(second_session)
        session.flush()
        for identity_session in (identity_session, second_session):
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

    invalid = setup.client.post(
        route,
        headers=setup.admin_headers,
        json={**payload, "window_end": (end + timedelta(days=1)).isoformat()},
    )
    assert invalid.status_code == 422
    imported = setup.client.post(route, headers=headers, json=payload)
    assert imported.status_code == 201, imported.text
    batch = imported.json()
    assert batch["job_status"] == "pending"
    assert batch["line_count"] == 1
    assert len(batch["source_sha256"]) == 64
    assert receipt not in imported.text
    replay = setup.client.post(route, headers=headers, json=payload)
    assert replay.status_code == 201 and replay.json() == batch
    same_file = setup.client.post(route, headers=setup.admin_headers, json=payload)
    assert same_file.status_code == 201 and same_file.json() == batch
    conflict = setup.client.post(
        route, headers=setup.admin_headers, json={**payload, "records": []}
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "finance_provider_statement_source_conflict"

    results_route = f"{route}/{batch['batch_id']}/findings"
    assert setup.client.get(results_route, headers=assigned).status_code == 403
    assert dispatch_provider_statement_reconciliation_jobs(pg_engine) == 1
    page = setup.client.get(results_route, headers=setup.admin_headers)
    assert page.status_code == 200, page.text
    assert page.json()["batch"]["job_status"] == "completed"
    assert page.json()["items"][0]["outcome"] == "missing_internal_intent"
    assert page.json()["items"][0]["receipt_suffix"] == "9835"
    assert receipt not in page.text

    assert setup.client.get(cases_route, headers=assigned).status_code == 403
    case_page = setup.client.get(cases_route, headers=setup.admin_headers)
    assert case_page.status_code == 200, case_page.text
    case = case_page.json()["items"][0]
    assert case["finding"]["finding_id"] == page.json()["items"][0]["finding_id"]
    assert case["finding"]["receipt_suffix"] == "9835" and receipt not in case_page.text
    assert case["state"] == "open" and case["owner_id"] is None and case["version"] == 0
    assert case["severity"] == "medium"
    assert case["recommended_action"] == "trace_internal_intent"
    actions_route = f"{cases_route}/{case['finding']['finding_id']}/actions"

    def act(action: str, revision: int, key: str, *, reported_headers=None):
        return setup.client.post(
            actions_route,
            headers={**(reported_headers or setup.admin_headers), "Idempotency-Key": key},
            json={"action": action, "expected_version": revision},
        )

    assert act("claim", 0, token_urlsafe(24), reported_headers=assigned).status_code == 403
    claim_keys = (token_urlsafe(24), token_urlsafe(24))
    with ThreadPoolExecutor(max_workers=2) as executor:
        submitted = tuple(executor.map(lambda value: act("claim", 0, value), claim_keys))
    claimed = next(result for result in submitted if result.status_code == 200)
    rejected = next(result for result in submitted if result.status_code != 200)
    assert rejected.status_code == 409
    assert rejected.json()["error"]["code"] == "finance_provider_case_revision_conflict"
    assert claimed.json()["state"] == "investigating"
    assert claimed.json()["is_owned_by_you"] is True and claimed.json()["version"] == 1
    replay_key = claim_keys[submitted.index(claimed)]
    assert act("claim", 0, replay_key).json() == claimed.json()
    second_headers = {"Authorization": f"Bearer {second_token}"}
    other_case = setup.client.get(cases_route, headers=second_headers)
    assert other_case.status_code == 200, other_case.text
    assert other_case.json()["items"][0]["is_owned_by_you"] is False
    forbidden = act("release", 1, token_urlsafe(24), reported_headers=second_headers)
    assert forbidden.status_code == 403
    assert forbidden.json()["error"]["code"] == "finance_provider_case_owner_required"
    assert (
        setup.client.get(cases_route, headers=setup.admin_headers, params={"state": "open"}).json()[
            "items"
        ]
        == []
    )

    released = act("release", 1, token_urlsafe(24))
    assert released.status_code == 200 and released.json()["state"] == "open"
    assert released.json()["version"] == 2 and released.json()["owner_id"] is None
    reclaimed = act("claim", 2, token_urlsafe(24))
    assert reclaimed.status_code == 200 and reclaimed.json()["version"] == 3
    escalated = act("escalate", 3, token_urlsafe(24))
    assert escalated.status_code == 200 and escalated.json()["state"] == "escalated"
    assert escalated.json()["version"] == 4
    assert act("release", 4, token_urlsafe(24)).status_code == 409
    assert setup.client.get(results_route, headers=setup.admin_headers).json() == page.json()

    assert (
        setup.client.get(route, headers=setup.admin_headers).json()["items"][0]["batch_id"]
        == batch["batch_id"]
    )
    with Session(pg_engine) as session, session.begin():
        assert session.scalar(select(func.count()).select_from(FinanceProviderStatementBatch)) == 1
        assert session.scalar(select(func.count()).select_from(DurableJob)) == 1
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 0
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.action == "finance.provider_statement.imported")
            )
            == 1
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.action == "finance.provider_statement_case.changed")
            )
            == 4
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(OutboxEvent)
                .where(OutboxEvent.event_type == "finance.provider_statement_case.changed")
            )
            == 4
        )
        with pytest.raises(DBAPIError, match="Provider statement case history must be retained"):
            with session.begin_nested():
                session.execute(text("DELETE FROM uvse_finance_provider_statement_case"))

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        with pytest.raises(RuntimeError, match="Provider statement case history must be retained"):
            command.downgrade(config, "0094_activation_fee_recovery")


@pytest.mark.postgres
def test_cbo_subscription_payment_routes_require_scoped_mfa_and_pin(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    import hmac

    from uvse_api.api.journeys import finance_requests
    from uvse_api.api.journeys.finance_cbo_subscription_worker import run_cbo_subscription_scheduler
    from uvse_api.domains.audit.contracts import append_audit
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.domains.finance.subscriptions.models import FinanceCboSubscriptionObligation
    from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
    from uvse_api.domains.iam.credentials.passwords import hash_password
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
    from uvse_api.domains.iam.wallet_pin.models import WalletPin
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    cbo_headers, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
        email="subscription-cbo-admin@example.com",
    )
    branch_headers, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    foundation_headers, _ = kyc_reviewer(
        pg_engine, role="foundation_admin", organization_id=setup.foundation_id, kind="foundation"
    )
    with Session(pg_engine) as session, session.begin():
        scope = SqlOrganizationAuthority(session).scope(setup.cbo_id)
        assert scope is not None
        wallet = ensure_organization_wallet(session, scope=scope)
        cash = ensure_account(
            session,
            code="subscription:http:cash",
            name="HTTP fixture cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.subscription_funded",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            scope_id=setup.cbo_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="finance.test.subscription_funded",
            source_id=wallet.id,
            audit_record_id=audit.id,
            lines=(
                JournalLine(cash, "debit", 325_000),
                JournalLine(wallet.ledger_account_id, "credit", 325_000),
            ),
        )
    assert (
        run_cbo_subscription_scheduler(
            pg_engine, setup.crypto, now=datetime.now(UTC) + timedelta(days=150), limit=10
        )
        == 1
    )
    with Session(pg_engine) as session:
        obligation = session.scalar(select(FinanceCboSubscriptionObligation))
        assert obligation is not None
        obligation_id = obligation.id

    base = f"/api/v1/admin/finance/cbos/{setup.cbo_id}"
    collection = f"{base}/subscription-obligations/{obligation_id}/payments"
    queue = "/api/v1/admin/finance/cbo-subscription-approvals"
    key = token_urlsafe(24)
    proposal = {"amount_minor": "175000", "wallet_pin": "123456"}
    headers = {**cbo_headers, "Idempotency-Key": key}

    denied = setup.client.post(collection, headers=headers, json=proposal)
    assert (
        denied.status_code == 403 and denied.json()["error"]["code"] == "mfa_recent_proof_required"
    )
    assert setup.client.get(collection, headers=branch_headers).status_code == 403
    assert setup.client.get(queue, headers=foundation_headers).status_code == 403
    assert setup.client.get(queue, headers=cbo_headers).status_code == 403

    with Session(pg_engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        for selected in (cbo_headers, branch_headers):
            token = selected["Authorization"].split(" ", 1)[1]
            persisted = session.scalar(
                select(IdentitySession).where(
                    IdentitySession.token_digest == hashlib.sha256(token.encode()).hexdigest()
                )
            )
            assert persisted is not None
            factor = MfaFactor(
                user_id=persisted.user_id,
                enrollment_session_id=persisted.id,
                state="verified",
                sealed_secret="test-factor",
                created_at=now - timedelta(hours=1),
                expires_at=now + timedelta(hours=1),
                verified_at=now,
                last_counter=1,
                revision=1,
            )
            session.add(factor)
            session.flush()
            session.add(
                MfaSessionProof(
                    session_id=persisted.id,
                    user_id=persisted.user_id,
                    factor_id=factor.id,
                    factor_revision=1,
                    security_version=persisted.security_version,
                    audience="admin",
                    method="totp",
                    verified_at=now,
                )
            )
            if selected is cbo_headers:
                pin_digest = hmac.new(
                    b"p" * 64,
                    b"uvse.wallet-pin.v1\0" + persisted.user_id.bytes + b"\0" + b"123456",
                    hashlib.sha256,
                ).hexdigest()
                session.add(
                    WalletPin(
                        user_id=persisted.user_id,
                        password_hash=hash_password(pin_digest),
                        pepper_version="v1",
                        revision=1,
                        failed_attempts=0,
                    )
                )

    wrong_pin = setup.client.post(
        collection, headers=headers, json={**proposal, "wallet_pin": "654321"}
    )
    assert (
        wrong_pin.status_code == 422 and wrong_pin.json()["error"]["code"] == "wallet_pin_invalid"
    )
    pending = setup.client.post(collection, headers=headers, json=proposal)
    assert pending.status_code == 201, pending.text
    assert pending.json()["state"] == "pending"
    assert setup.client.post(collection, headers=headers, json=proposal).json() == pending.json()
    conflict = setup.client.post(
        collection, headers=headers, json={**proposal, "amount_minor": "175001"}
    )
    assert conflict.status_code == 409

    payment = pending.json()["payment_id"]
    decision = f"{base}/subscription-payments/{payment}/decision"
    rejected_scope = setup.client.post(decision, headers=headers, json={"approve": True})
    assert rejected_scope.status_code == 403
    item = setup.client.get(queue, headers=branch_headers).json()["items"][0]
    assert item["payment"]["payment_id"] == payment
    assert item["payment"]["is_own_request"] is False
    branch_key = {**branch_headers, "Idempotency-Key": token_urlsafe(24)}
    held = setup.client.post(decision, headers=branch_key, json={"approve": True})
    assert held.status_code == 200, held.text
    assert held.json()["state"] == "held"
    assert (
        setup.client.post(decision, headers=branch_key, json={"approve": True}).json()
        == held.json()
    )
    summary = setup.client.get(collection, headers=cbo_headers)
    assert summary.status_code == 200, summary.text
    assert summary.json()["pending_minor"] == "0"
    assert summary.json()["held_minor"] == "175000"
    assert summary.json()["receipt"] is None

    cancelled = setup.client.post(f"{base}/subscription-payments/{payment}/cancel", headers=headers)
    assert cancelled.status_code == 200, cancelled.text
    assert cancelled.json()["state"] == "cancelled"
    assert setup.client.get(collection, headers=cbo_headers).json()["held_minor"] == "0"


@pytest.mark.postgres
def test_group_penalty_views_use_selected_audience_and_require_step_up_for_payment(
    setup: Setup, pg_engine: Engine
) -> None:
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    group, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    cbo, _ = kyc_reviewer(pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo")
    personal = "/api/v1/client/finance/group-penalties"
    group_route = f"/api/v1/admin/finance/groups/{setup.group_id}/penalties"
    assert setup.client.get(personal, headers=member).json() == {"items": [], "next_before": None}
    assert setup.client.get(group_route, headers=group).json() == {"items": [], "next_before": None}
    assert setup.client.get(group_route, headers=cbo).status_code == 403
    assert (
        setup.client.get(
            f"/api/v1/admin/finance/groups/{uuid4()}/penalties", headers=group
        ).status_code
        == 403
    )
    assert setup.client.get(personal, headers=group).status_code in {401, 403}
    denied = setup.client.post(
        f"{personal}/{uuid4()}/pay",
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
        json={"wallet_pin": "123456"},
    )
    assert (
        denied.status_code == 403 and denied.json()["error"]["code"] == "mfa_recent_proof_required"
    )
