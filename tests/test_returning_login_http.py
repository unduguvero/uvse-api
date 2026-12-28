"""Returning credentials and an owned current selection yield real business access."""

from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from time import monotonic, sleep

import pyotp
import pytest
from sqlalchemy import Engine
from test_signup_http import Setup, ready_for_completion
from test_signup_http import setup as setup


def fresh_totp(engine: Engine, secret: str) -> str:
    from sqlalchemy import func, select
    from sqlalchemy.orm import Session

    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.domains.iam.mfa.models import MfaFactor

    deadline = monotonic() + 35
    while monotonic() < deadline:
        with Session(engine) as session:
            now = session.scalar(select(func.clock_timestamp()))
            assert now is not None
            last_counter = session.scalar(
                select(MfaFactor.last_counter)
                .join(Identity, Identity.id == MfaFactor.user_id)
                .where(Identity.email == "new@example.com")
            )
        assert last_counter is not None
        current_counter = int(now.timestamp()) // 30
        if current_counter >= last_counter:
            return pyotp.TOTP(secret).at((last_counter + 1) * 30)
        sleep(0.05)
    raise AssertionError("A fresh TOTP counter did not become available.")


def current_totp(engine: Engine, secret: str) -> str:
    from sqlalchemy import func, select
    from sqlalchemy.orm import Session

    with Session(engine) as session:
        now = session.scalar(select(func.clock_timestamp()))
    assert now is not None
    return pyotp.TOTP(secret).at(now + timedelta(seconds=30))


def completed(setup: Setup, pg_engine: Engine, audience: str, role: str) -> str:
    headers, _, secret = ready_for_completion(setup, pg_engine, audience=audience, role=role)
    base = f"/api/v1/onboarding/{audience}"
    summary = setup.client.get(base + "/summary", headers=headers)
    assert summary.status_code == 200, summary.text
    response = setup.client.post(
        base + "/confirm",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"state_version": summary.json()["state_version"], "confirmed": True},
    )
    assert response.status_code == 200, response.text
    return secret


@pytest.mark.parametrize(
    ("audience", "role"), [("client", "member"), ("admin", "foundation_admin")]
)
def test_real_returning_password_totp_selection_and_existing_workspace(
    setup: Setup, pg_engine: Engine, audience: str, role: str
) -> None:
    secret = completed(setup, pg_engine, audience, role)
    response = setup.client.post(
        "/api/v1/auth/login",
        json={
            "email": "new@example.com",
            "password": "correct private password 123",
            "audience": audience,
        },
    )
    assert response.status_code == 200, response.text
    challenge = response.json()
    assert challenge["purpose"] == "login_totp" and challenge["required_factor"] == "totp"
    assert "access_token" not in challenge
    for bearer in [challenge["challenge_token"]]:
        denied = setup.client.get(
            "/api/v1/auth/session",
            params={"audience": audience},
            headers={"Authorization": f"Bearer {bearer}"},
        )
        assert denied.status_code == 401
    response = setup.client.post(
        "/api/v1/auth/login/totp",
        json={
            "audience": audience,
            "challenge_token": challenge["challenge_token"],
            "code": current_totp(pg_engine, secret),
        },
    )
    assert response.status_code == 200, response.text
    proof = response.json()
    assert proof["purpose"] == "login_selection" and proof["expires_at"] == challenge["expires_at"]
    assert "access_token" not in proof
    assert (
        setup.client.get(
            "/api/v1/auth/session",
            params={"audience": audience},
            headers={"Authorization": f"Bearer {proof['proof_token']}"},
        ).status_code
        == 401
    )
    preview = proof["preview"]
    assert preview["missing_gates"] == [] and len(preview["contexts"]) == 1
    selection = preview["contexts"][0]["reference"]
    response = setup.client.post(
        "/api/v1/auth/login/complete",
        json={
            "audience": audience,
            "proof_token": proof["proof_token"],
            "context": selection,
        },
    )
    assert response.status_code == 200, response.text
    business = response.json()
    assert business["purpose"] == "business" and business["role"] == role
    assert "receipt_id" not in business and len(business["refresh_token"]) == 48
    headers = {"Authorization": f"Bearer {business['access_token']}"}
    assert (
        setup.client.get(
            "/api/v1/auth/session", params={"audience": audience}, headers=headers
        ).status_code
        == 200
    )
    path = "/api/v1/client/home" if audience == "client" else "/api/v1/admin/workspace"
    response = setup.client.get(path, headers=headers)
    assert response.status_code == 200, response.text
    replay = setup.client.post(
        "/api/v1/auth/login/complete",
        json={"audience": audience, "proof_token": proof["proof_token"], "context": selection},
    )
    assert replay.status_code == 403 and business["access_token"] not in replay.text


@pytest.mark.parametrize(
    ("account_audience", "wrong_audience", "role"),
    [("client", "admin", "member"), ("admin", "client", "foundation_admin")],
)
def test_account_cannot_complete_login_in_the_other_app_audience(
    setup: Setup,
    pg_engine: Engine,
    account_audience: str,
    wrong_audience: str,
    role: str,
) -> None:
    secret = completed(setup, pg_engine, account_audience, role)
    started = setup.client.post(
        "/api/v1/auth/login",
        json={
            "email": "new@example.com",
            "password": "correct private password 123",
            "audience": wrong_audience,
        },
    )
    assert started.status_code == 200, started.text
    proved = setup.client.post(
        "/api/v1/auth/login/totp",
        json={
            "audience": wrong_audience,
            "challenge_token": started.json()["challenge_token"],
            "code": current_totp(pg_engine, secret),
        },
    )
    assert proved.status_code == 200, proved.text
    assert proved.json()["preview"]["contexts"] == []
    assert "complete_login" not in proved.json()["preview"]["allowed_actions"]

    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.domains.organizations.models import AdminAssignment, Membership

    placement = Membership if account_audience == "client" else AdminAssignment
    with Session(pg_engine) as session:
        placement_id = session.scalar(
            select(placement.id)
            .join(Identity, Identity.id == placement.user_id)
            .where(Identity.email == "new@example.com")
        )
    assert placement_id is not None
    kind = "membership" if account_audience == "client" else "admin_assignment"
    denied = setup.client.post(
        "/api/v1/auth/login/complete",
        json={
            "audience": wrong_audience,
            "proof_token": proved.json()["proof_token"],
            "context": {"kind": kind, "id": str(placement_id)},
        },
    )
    assert denied.status_code == 403
    assert "access_token" not in denied.text


def test_new_legal_publication_blocks_existing_business_but_keeps_logout(
    setup: Setup, pg_engine: Engine
) -> None:
    from uuid import uuid4

    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from uvse_api.domains.compliance.contracts import (
        AcceptedLegalReference,
        LegalDocumentType,
        get_legal_policy,
    )
    from uvse_api.domains.compliance.service import publish_document
    from uvse_api.domains.iam.identities.models import Identity

    with Session(pg_engine) as session, session.begin():
        user = session.scalars(select(Identity).where(Identity.email == "admin@example.com")).one()
        legal = get_legal_policy(session)
        legal.record_consents(
            user.id,
            tuple(
                AcceptedLegalReference(
                    doc.id, doc.document_type, doc.version, doc.content_hash, True
                )
                for doc in legal.current_documents()
            ),
            uuid4(),
        )
    assert (
        setup.client.get("/api/v1/admin/workspace", headers=setup.admin_headers).status_code == 200
    )
    with Session(pg_engine) as session, session.begin():
        publish_document(
            session,
            document_type=LegalDocumentType.PRIVACY_POLICY,
            version="renewed-2",
            title="Renewed test",
            content="Test updated terms",
            operator_id=uuid4(),
            reason_code="test_fixture",
            request_id=uuid4(),
        )
    for path in [
        "/api/v1/admin/workspace",
        "/api/v1/auth/session?audience=admin",
        "/api/v1/kyc/admin",
    ]:
        response = setup.client.get(path, headers=setup.admin_headers)
        assert response.status_code == 403, (path, response.text)
        assert response.json()["error"]["code"] == "legal_acceptance_required"
    response = setup.client.post(
        "/api/v1/auth/logout", headers=setup.admin_headers, json={"audience": "admin"}
    )
    assert response.status_code == 204, response.text


def test_workspace_switch_requires_fresh_totp_and_replaces_exact_business_session(
    setup: Setup, pg_engine: Engine
) -> None:
    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.domains.organizations.models import AdminAssignment, Organization

    secret = completed(setup, pg_engine, "admin", "foundation_admin")
    with Session(pg_engine) as session, session.begin():
        identity = session.scalars(
            select(Identity).where(Identity.email == "new@example.com")
        ).one()
        target_organization = Organization(kind="foundation", name="Second Foundation")
        session.add(target_organization)
        session.flush()
        target = AdminAssignment(
            user_id=identity.id,
            organization_id=target_organization.id,
            scope_kind="foundation",
            role="foundation_admin",
            state="active",
            starts_at=datetime.now(UTC) - timedelta(seconds=1),
        )
        session.add(target)
        session.flush()
        target_id = target.id
        target_organization_id = target_organization.id

    challenge = setup.client.post(
        "/api/v1/auth/login",
        json={
            "email": "new@example.com",
            "password": "correct private password 123",
            "audience": "admin",
        },
    )
    assert challenge.status_code == 200, challenge.text
    proof = setup.client.post(
        "/api/v1/auth/login/totp",
        json={
            "audience": "admin",
            "challenge_token": challenge.json()["challenge_token"],
            "code": current_totp(pg_engine, secret),
        },
    )
    assert proof.status_code == 200, proof.text
    current = next(
        item["reference"]
        for item in proof.json()["preview"]["contexts"]
        if item["reference"]["kind"] == "admin_assignment"
    )
    login = setup.client.post(
        "/api/v1/auth/login/complete",
        json={
            "audience": "admin",
            "proof_token": proof.json()["proof_token"],
            "context": current,
        },
    )
    assert login.status_code == 200, login.text
    old = login.json()
    headers = {"Authorization": f"Bearer {old['access_token']}"}

    choices = setup.client.get("/api/v1/auth/workspaces?audience=admin", headers=headers)
    assert choices.status_code == 200, choices.text
    choice_ids = {row["reference"]["id"] for row in choices.json()["items"]}
    assert current["id"] in choice_ids and str(target_id) in choice_ids

    body = {
        "audience": "admin",
        "context": {"kind": "admin_assignment", "id": str(target_id)},
        "code": "000000",
    }
    denied = setup.client.post("/api/v1/auth/workspaces/switch", headers=headers, json=body)
    assert denied.status_code == 403, denied.text
    assert (
        setup.client.get("/api/v1/auth/session?audience=admin", headers=headers).status_code == 200
    )

    body["code"] = fresh_totp(pg_engine, secret)
    switched = setup.client.post("/api/v1/auth/workspaces/switch", headers=headers, json=body)
    assert switched.status_code == 200, switched.text
    new = switched.json()
    assert new["session_id"] != old["session_id"]
    assert new["assignment_id"] == str(target_id)
    assert new["organization_id"] == str(target_organization_id)
    assert new["role"] == "foundation_admin"
    assert len(new["refresh_token"]) == 48
    assert (
        setup.client.get(
            "/api/v1/admin/workspace", headers={"Authorization": f"Bearer {new['access_token']}"}
        ).status_code
        == 200
    )
    assert (
        setup.client.get("/api/v1/auth/session?audience=admin", headers=headers).status_code == 401
    )

    old_refresh = setup.client.post(
        "/api/v1/auth/refresh", json={"audience": "admin", "refresh_token": old["refresh_token"]}
    )
    assert old_refresh.status_code == 403

    # Prove an unconsumed, fully MFA-proved login cannot become a replacement
    # business session after the identity closes.
    pending_challenge = setup.client.post(
        "/api/v1/auth/login",
        json={
            "email": "new@example.com",
            "password": "correct private password 123",
            "audience": "admin",
        },
    )
    assert pending_challenge.status_code == 200, pending_challenge.text
    pending_proof = setup.client.post(
        "/api/v1/auth/login/totp",
        json={
            "audience": "admin",
            "challenge_token": pending_challenge.json()["challenge_token"],
            "code": fresh_totp(pg_engine, secret),
        },
    )
    assert pending_proof.status_code == 200, pending_proof.text
    pending_context = pending_proof.json()["preview"]["contexts"][0]["reference"]

    from sqlalchemy import func, select
    from sqlalchemy.orm import Session

    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.domains.iam.sessions.models import IdentitySession

    with Session(pg_engine) as session:
        existing_business_sessions = session.scalar(
            select(func.count())
            .select_from(IdentitySession)
            .join(Identity, Identity.id == IdentitySession.user_id)
            .where(Identity.email == "new@example.com", IdentitySession.purpose == "business")
        )
        assert existing_business_sessions is not None

    with Session(pg_engine) as session, session.begin():
        identity = session.scalars(
            select(Identity).where(Identity.email == "new@example.com").with_for_update()
        ).one()
        identity.status = "closed"
        identity.security_version += 1
        closed_identity_id = identity.id

    closed_session = setup.client.get(
        "/api/v1/auth/session?audience=admin",
        headers={"Authorization": f"Bearer {new['access_token']}"},
    )
    assert closed_session.status_code == 401
    closed_refresh = setup.client.post(
        "/api/v1/auth/refresh",
        json={"audience": "admin", "refresh_token": new["refresh_token"]},
    )
    assert closed_refresh.status_code == 403
    switch = setup.client.post(
        "/api/v1/auth/workspaces/switch",
        headers={"Authorization": f"Bearer {new['access_token']}"},
        json={
            "audience": "admin",
            "context": {"kind": "admin_assignment", "id": str(target_id)},
            "code": fresh_totp(pg_engine, secret),
        },
    )
    assert switch.status_code == 401
    first_completion = setup.client.post(
        "/api/v1/auth/login/complete",
        json={
            "audience": "admin",
            "proof_token": pending_proof.json()["proof_token"],
            "context": pending_context,
        },
    )
    assert first_completion.status_code == 403
    replay_completion = setup.client.post(
        "/api/v1/auth/login/complete",
        json={
            "audience": "admin",
            "proof_token": pending_proof.json()["proof_token"],
            "context": pending_context,
        },
    )
    assert replay_completion.status_code == 403
    new_login = setup.client.post(
        "/api/v1/auth/login",
        json={
            "email": "new@example.com",
            "password": "correct private password 123",
            "audience": "admin",
        },
    )
    assert new_login.status_code == 403
    with Session(pg_engine) as session:
        business_session_count = session.scalar(
            select(func.count())
            .select_from(IdentitySession)
            .where(
                IdentitySession.user_id == closed_identity_id,
                IdentitySession.purpose == "business",
            )
        )
        assert business_session_count == existing_business_sessions


def test_workspace_switch_rejects_cross_audience_and_foreign_contexts(
    setup: Setup, pg_engine: Engine
) -> None:
    from uuid import uuid4

    secret = completed(setup, pg_engine, "admin", "foundation_admin")
    challenge = setup.client.post(
        "/api/v1/auth/login",
        json={
            "email": "new@example.com",
            "password": "correct private password 123",
            "audience": "admin",
        },
    )
    proof = setup.client.post(
        "/api/v1/auth/login/totp",
        json={
            "audience": "admin",
            "challenge_token": challenge.json()["challenge_token"],
            "code": pyotp.TOTP(secret).at(datetime.now(UTC) + timedelta(seconds=30)),
        },
    )
    selection = proof.json()["preview"]["contexts"][0]["reference"]
    login = setup.client.post(
        "/api/v1/auth/login/complete",
        json={
            "audience": "admin",
            "proof_token": proof.json()["proof_token"],
            "context": selection,
        },
    )
    assert login.status_code == 200, login.text
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    cross_audience = setup.client.post(
        "/api/v1/auth/workspaces/switch",
        headers=headers,
        json={
            "audience": "client",
            "context": {"kind": "membership", "id": str(uuid4())},
            "code": fresh_totp(pg_engine, secret),
        },
    )
    assert cross_audience.status_code == 401
    foreign_body = {
        "audience": "admin",
        "context": {"kind": "admin_assignment", "id": str(uuid4())},
        "code": fresh_totp(pg_engine, secret),
    }
    foreign = setup.client.post(
        "/api/v1/auth/workspaces/switch",
        headers=headers,
        json=foreign_body,
    )
    assert foreign.status_code == 403
    replay = setup.client.post("/api/v1/auth/workspaces/switch", headers=headers, json=foreign_body)
    assert replay.status_code == 403
    assert (
        setup.client.get("/api/v1/auth/session?audience=admin", headers=headers).status_code == 200
    )

    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from uvse_api.domains.audit.records.models import AuditRecord

    with Session(pg_engine) as session:
        denied = session.scalars(
            select(AuditRecord).where(AuditRecord.action == "sessions.workspace_switch_denied")
        ).all()
    assert denied and all(row.outcome == "denied" for row in denied)


def test_denied_login_is_generic_redacted_and_commits_peer_first_budgets(
    setup: Setup, pg_engine: Engine
) -> None:
    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.infrastructure.outbox.models import OutboxEvent
    from uvse_api.infrastructure.security.rate_limits import RateLimitBucket

    for index in range(11):
        response = setup.client.post(
            "/api/v1/auth/login",
            json={
                "email": "unknown-sensitive@example.com",
                "password": "bad-sensitive-password",
                "audience": "client",
            },
            headers={"X-Request-ID": "untrusted-client-id"},
        )
        assert response.status_code == (403 if index < 10 else 429), response.text
        assert response.headers["cache-control"] == "no-store"
        assert "unknown-sensitive" not in response.text and "bad-sensitive" not in response.text
        assert response.json()["error"]["code"] == (
            "login_denied" if index < 10 else "rate_limited"
        )
    with Session(pg_engine) as session:
        rows = list(
            session.scalars(select(AuditRecord).where(AuditRecord.action == "login.denied"))
        )
        assert len(rows) == 10 and len({row.request_id for row in rows}) == 10
        assert all(
            row.actor_type == "system"
            and row.actor_id is None
            and row.resource_id == row.request_id
            for row in rows
        )
        retained = repr(
            [
                row.__dict__
                for model in (AuditRecord, OutboxEvent, RateLimitBucket)
                for row in session.scalars(select(model))
            ]
        )
        assert "unknown-sensitive" not in retained and "bad-sensitive" not in retained
        subject = session.get(
            RateLimitBucket,
            setup.crypto.digest(
                "unknown-sensitive@example.com", context="rate-limit:login_password:subject"
            ),
        )
        assert subject is not None and subject.attempts == 10


@pytest.mark.parametrize("field", ["role", "organization_id", "capabilities"])
def test_incoming_context_authority_fields_are_rejected_and_redacted(
    setup: Setup, field: str
) -> None:
    response = setup.client.post(
        "/api/v1/auth/login/complete",
        json={
            "audience": "admin",
            "proof_token": "a" * 43,
            "context": {
                "kind": "admin_assignment",
                "id": "00000000-0000-0000-0000-000000000001",
                field: "injected-sensitive-value",
            },
        },
    )
    assert response.status_code == 422 and "injected-sensitive-value" not in response.text
    assert response.headers["cache-control"] == "no-store"


def test_pending_account_keeps_restricted_resume_and_cannot_start_returning_login(
    setup: Setup, pg_engine: Engine
) -> None:
    from test_signup_http import invite, registration_body

    _, proof = invite(setup, pg_engine)
    registered = setup.client.post(
        "/api/v1/auth/register",
        json=registration_body(setup, proof, "client"),
        headers={"Idempotency-Key": token_urlsafe(24)},
    )
    assert registered.status_code == 201, registered.text
    credentials = {
        "email": "new@example.com",
        "password": "correct private password 123",
        "audience": "client",
    }
    denied = setup.client.post("/api/v1/auth/login", json=credentials)
    assert denied.status_code == 403 and denied.json()["error"]["code"] == "login_denied"
    resumed = setup.client.post("/api/v1/auth/onboarding/resume", json=credentials)
    assert resumed.status_code == 200, resumed.text
    assert resumed.json()["purpose"] == "onboarding"
    assert (
        setup.client.get(
            "/api/v1/client/home",
            headers={"Authorization": f"Bearer {resumed.json()['access_token']}"},
        ).status_code
        == 403
    )


def test_http_totp_wrong_audience_replay_and_lockout_preserve_real_attempts(
    setup: Setup, pg_engine: Engine
) -> None:
    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.mfa.models import MfaFactor

    seed = completed(setup, pg_engine, "client", "member")
    credentials = {
        "email": "new@example.com",
        "password": "correct private password 123",
        "audience": "client",
    }
    first = setup.client.post("/api/v1/auth/login", json=credentials).json()
    second = setup.client.post("/api/v1/auth/login", json=credentials).json()
    code = pyotp.TOTP(seed).at(datetime.now(UTC) + timedelta(seconds=30))
    wrong_audience = setup.client.post(
        "/api/v1/auth/login/totp",
        json={"audience": "admin", "challenge_token": first["challenge_token"], "code": code},
    )
    assert wrong_audience.status_code == 403
    proved = setup.client.post(
        "/api/v1/auth/login/totp",
        json={"audience": "client", "challenge_token": first["challenge_token"], "code": code},
    )
    assert proved.status_code == 200, proved.text
    # A different challenge still shares the real factor replay counter.
    for _ in range(5):
        replay = setup.client.post(
            "/api/v1/auth/login/totp",
            json={
                "audience": "client",
                "challenge_token": second["challenge_token"],
                "code": code,
            },
        )
        assert replay.status_code == 403 and replay.headers["cache-control"] == "no-store"
    with Session(pg_engine) as session:
        factor = session.scalars(select(MfaFactor)).one()
        second_row = session.get(LoginChallenge, second["challenge_id"])
        assert factor.attempts == 5 and factor.locked_until is not None
        assert second_row is not None and second_row.attempts == 5
    blocked = setup.client.post("/api/v1/auth/login", json=credentials)
    assert blocked.status_code == 403 and blocked.json()["error"]["code"] == "login_denied"
    # An already proved secret cannot bypass the factor's shared lockout.
    discovery = setup.client.post(
        "/api/v1/auth/login/contexts",
        json={"audience": "client", "proof_token": proved.json()["proof_token"]},
    )
    assert discovery.status_code == 403
