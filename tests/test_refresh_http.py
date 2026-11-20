"""Actual initial credentials expose one-use refresh with committed replay revocation."""

from datetime import timedelta
from hashlib import sha256
from secrets import token_urlsafe
from uuid import UUID

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_signup_http import Setup, kyc_reviewer, ready_for_completion
from test_signup_http import setup as setup

from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily
from uvse_api.domains.iam.sessions.service import _clock


def initial_pair(setup: Setup, pg_engine: Engine, audience="client", role="member"):
    headers, _, _ = ready_for_completion(setup, pg_engine, audience=audience, role=role)
    base = f"/api/v1/onboarding/{audience}"
    summary = setup.client.get(base + "/summary", headers=headers)
    response = setup.client.post(
        base + "/confirm",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"state_version": summary.json()["state_version"], "confirmed": True},
    )
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.parametrize(
    ("audience", "role", "scope", "kind"),
    [
        ("client", "member", None, None),
        ("admin", "foundation_admin", "foundation_id", "foundation"),
        ("admin", "branch_admin", "branch_id", "branch"),
        ("admin", "cbo_admin", "cbo_id", "cbo"),
        ("admin", "group_leader", "group_id", "group"),
        ("admin", "platform_admin", None, None),
    ],
)
def test_business_profile_edit_updates_only_own_revisioned_profile(
    setup: Setup,
    pg_engine: Engine,
    audience: str,
    role: str,
    scope: str | None,
    kind: str | None,
) -> None:
    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.domains.iam.profiles.models import Profile

    if role == "member":
        pair = initial_pair(setup, pg_engine, audience, role)
        headers = {"Authorization": f"Bearer {pair['access_token']}"}
    else:
        if scope is None:
            headers = {"Authorization": f"Bearer {setup.admin_token}"}
            token = setup.admin_token
        else:
            assert kind is not None
            headers, _ = kyc_reviewer(
                pg_engine,
                role=role,
                organization_id=getattr(setup, scope),
                kind=kind,
            )
            token = headers["Authorization"].removeprefix("Bearer ")
        with Session(pg_engine) as session, session.begin():
            record = session.scalar(
                select(IdentitySession).where(
                    IdentitySession.token_digest == sha256(token.encode()).hexdigest()
                )
            )
            assert record is not None
            identity = session.get(Identity, record.user_id)
            assert identity is not None
            identity.email_verified_at = record.created_at
            session.add(
                Profile(
                    user_id=identity.id,
                    first_name="Existing",
                    middle_name=None,
                    last_name="Admin",
                    phone="+254712345678",
                    revision=1,
                )
            )
    path = f"/api/v1/{audience}/profile"
    body = {
        "first_name": "Amina",
        "middle_name": "Wanjiku",
        "last_name": "User",
        "phone": "+254712345679",
        "expected_revision": 1,
    }
    updated = setup.client.put(path, headers=headers, json=body)
    assert updated.status_code == 200, updated.text
    assert updated.json()["revision"] == 2
    assert updated.json()["first_name"] == "Amina"
    assert updated.json()["middle_name"] == "Wanjiku"
    assert updated.json()["phone"] == "+254712345679"

    stale = setup.client.put(
        path,
        headers=headers,
        json={
            "first_name": "Wrong",
            "middle_name": None,
            "last_name": "User",
            "phone": "+254712345678",
            "expected_revision": 1,
        },
    )
    assert stale.status_code == 409
    assert setup.client.put(path, json=body).status_code == 401


@pytest.mark.parametrize(
    ("audience", "role"), [("client", "member"), ("admin", "foundation_admin")]
)
def test_initial_pair_copies_real_proof_and_http_refresh_after_access_expiry(
    setup: Setup, pg_engine: Engine, audience: str, role: str
) -> None:
    pair = initial_pair(setup, pg_engine, audience, role)
    assert len(pair["refresh_token"]) == 48
    with Session(pg_engine) as session, session.begin():
        record = session.get(IdentitySession, UUID(pair["session_id"]))
        receipt = session.get(OnboardingCompletion, UUID(pair["receipt_id"]))
        family = session.get(RefreshFamily, UUID(pair["family_id"]))
        assert record is not None and receipt is not None and family is not None
        original = session.get(MfaSessionProof, receipt.confirmation_session_id)
        proof = session.get(MfaSessionProof, record.id)
        assert proof is not None and original is not None
        assert proof.verified_at == original.verified_at == family.authenticated_at
        assert proof.security_version == original.security_version + 1 == record.security_version
        record.expires_at = _clock(session) - timedelta(microseconds=1)
    response = setup.client.post(
        "/api/v1/auth/refresh",
        json={
            "audience": audience,
            "refresh_token": pair["refresh_token"],
        },
    )
    assert response.status_code == 200, response.text
    renewed = response.json()
    assert "receipt_id" not in renewed
    assert renewed["session_id"] == pair["session_id"] and renewed["family_id"] == pair["family_id"]
    assert renewed["refresh_token"] != pair["refresh_token"]
    assert renewed["refresh_absolute_expires_at"] == pair["refresh_absolute_expires_at"]
    for token, status in [(pair["access_token"], 401), (renewed["access_token"], 200)]:
        view = setup.client.get(
            "/api/v1/auth/session",
            params={"audience": audience},
            headers={"Authorization": f"Bearer {token}"},
        )
        assert view.status_code == status, view.text
        assert "refresh_token" not in view.json() and "access_token" not in view.json()
    replay = setup.client.post(
        "/api/v1/auth/refresh",
        json={
            "audience": audience,
            "refresh_token": pair["refresh_token"],
        },
    )
    assert replay.status_code == 403 and replay.json()["error"]["code"] == "refresh_denied"
    assert pair["refresh_token"] not in replay.text and "replay_detected" not in replay.text
    with Session(pg_engine) as session:
        family = session.get(RefreshFamily, UUID(pair["family_id"]))
        record = session.get(IdentitySession, UUID(pair["session_id"]))
        assert family is not None and family.revocation_reason == "refresh_reused"
        assert record is not None and record.revoked_at is not None
    assert (
        setup.client.post(
            "/api/v1/auth/refresh",
            json={
                "audience": audience,
                "refresh_token": renewed["refresh_token"],
            },
        ).status_code
        == 403
    )


def test_refresh_input_is_strict_and_secret_redacted(setup: Setup):
    for token in ["secret", "uvr1_" + "!" * 43, "uvr1_" + "a" * 44]:
        result = setup.client.post(
            "/api/v1/auth/refresh", json={"audience": "client", "refresh_token": token}
        )
        assert result.status_code == 422 and token not in result.text
        assert result.headers["cache-control"] == "no-store"


def test_own_logout_closes_family_without_legal_or_scope_gate(setup: Setup, pg_engine: Engine):
    from uuid import uuid4

    from uvse_api.domains.compliance.contracts import LegalDocumentType
    from uvse_api.domains.compliance.service import publish_document

    pair = initial_pair(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        publish_document(
            session,
            document_type=LegalDocumentType.PRIVACY_POLICY,
            version="renewed",
            title="Renewed",
            content="Test renewed privacy",
            operator_id=uuid4(),
            reason_code="test_fixture",
            request_id=uuid4(),
        )
    headers = {"Authorization": f"Bearer {pair['access_token']}"}
    assert (
        setup.client.post(
            "/api/v1/auth/refresh",
            json={"audience": "client", "refresh_token": pair["refresh_token"]},
        ).status_code
        == 403
    )
    assert (
        setup.client.post(
            "/api/v1/auth/logout", headers=headers, json={"audience": "client"}
        ).status_code
        == 204
    )
    with Session(pg_engine) as session:
        family = session.get(RefreshFamily, UUID(pair["family_id"]))
        assert family is not None and family.revocation_reason == "user_revoked"


def test_refresh_budget_is_peer_first_and_unknown_credential_denial_is_generic(
    setup: Setup, pg_engine: Engine
):
    from sqlalchemy import func

    from uvse_api.infrastructure.security.rate_limits import RateLimitBucket

    token = "uvr1_" + "a" * 43
    for _ in range(10):
        result = setup.client.post(
            "/api/v1/auth/refresh", json={"audience": "client", "refresh_token": token}
        )
        assert result.status_code == 403 and result.json()["error"]["code"] == "refresh_denied"
    result = setup.client.post(
        "/api/v1/auth/refresh", json={"audience": "client", "refresh_token": token}
    )
    assert result.status_code == 429
    with Session(pg_engine) as session, session.begin():
        peer = session.scalars(
            select(RateLimitBucket).where(
                RateLimitBucket.key_digest
                == setup.crypto.digest("testclient", context="rate-limit:session_refresh:peer")
            )
        ).one()
        peer.attempts = 100
        subjects = session.scalar(select(func.count()).select_from(RateLimitBucket))
    result = setup.client.post(
        "/api/v1/auth/refresh", json={"audience": "client", "refresh_token": "uvr1_" + "b" * 43}
    )
    assert result.status_code == 429
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(RateLimitBucket)) == subjects
        assert token not in repr([row.__dict__ for row in session.scalars(select(RateLimitBucket))])


def test_http_late_view_delay_crossing_presented_refresh_deadline_rolls_rotation_back(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
):
    from sqlalchemy import text

    from uvse_api.api.journeys.completion import CompletionWorkflow
    from uvse_api.domains.iam.sessions.refresh_models import RefreshToken

    pair = initial_pair(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        family = session.get(RefreshFamily, UUID(pair["family_id"]))
        token = session.scalars(
            select(RefreshToken).where(RefreshToken.family_id == UUID(pair["family_id"]))
        ).one()
        assert family is not None
        family.idle_expires_at = token.expires_at = _clock(session) + timedelta(seconds=1)
    original = CompletionWorkflow.session_view

    def delay(workflow, actor, *, token=None):
        view = original(workflow, actor, token=token)
        workflow.session.execute(text("SELECT pg_sleep(1.1)"))
        return view

    monkeypatch.setattr(CompletionWorkflow, "session_view", delay)
    response = setup.client.post(
        "/api/v1/auth/refresh", json={"audience": "client", "refresh_token": pair["refresh_token"]}
    )
    assert response.status_code == 403 and response.json()["error"]["code"] == "refresh_denied"
    with Session(pg_engine) as session:
        record = session.get(IdentitySession, UUID(pair["session_id"]))
        token = session.scalars(
            select(RefreshToken).where(RefreshToken.family_id == UUID(pair["family_id"]))
        ).one()
        assert (
            record is not None and record.credential_generation == 1 and token.consumed_at is None
        )


def test_initial_proof_mutation_during_mandatory_effect_rolls_entire_activation_back(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
):
    from sqlalchemy import text

    import uvse_api.domains.iam.sessions.initial as module

    headers, _, _ = ready_for_completion(setup, pg_engine)
    summary = setup.client.get("/api/v1/onboarding/client/summary", headers=headers).json()
    original = module.enqueue

    def mutate(current, **kwargs):
        result = original(current, **kwargs)
        if kwargs["event_type"] == "sessions.initial_issued":
            current.execute(
                text(
                    "UPDATE uvse_mfa_session_proof SET verified_at=verified_at-interval '1 second' WHERE session_id IN (SELECT confirmation_session_id FROM uvse_onboarding_completion)"
                )
            )
        return result

    monkeypatch.setattr(module, "enqueue", mutate)
    response = setup.client.post(
        "/api/v1/onboarding/client/confirm",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"state_version": summary["state_version"], "confirmed": True},
    )
    assert response.status_code == 403, response.text
    with Session(pg_engine) as session:
        assert list(session.scalars(select(OnboardingCompletion))) == []
        assert list(session.scalars(select(RefreshFamily))) == []


def test_concurrent_http_refresh_commits_losing_replay_revocation(setup: Setup, pg_engine: Engine):
    from concurrent.futures import ThreadPoolExecutor

    pair = initial_pair(setup, pg_engine)

    def refresh():
        return setup.client.post(
            "/api/v1/auth/refresh",
            json={"audience": "client", "refresh_token": pair["refresh_token"]},
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(lambda _: refresh(), range(2)))
    assert sorted(reply.status_code for reply in replies) == [200, 403]
    winner = next(reply.json() for reply in replies if reply.status_code == 200)
    with Session(pg_engine) as session:
        family = session.get(RefreshFamily, UUID(pair["family_id"]))
        assert family is not None and family.revocation_reason == "refresh_reused"
    assert (
        setup.client.get(
            "/api/v1/auth/session?audience=client",
            headers={"Authorization": f"Bearer {winner['access_token']}"},
        ).status_code
        == 401
    )
