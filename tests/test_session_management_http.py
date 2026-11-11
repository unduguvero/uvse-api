"""Actual business credentials manage their own sessions without tenant/legal gates."""

from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_refresh_http import initial_pair
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily
from uvse_api.infrastructure.outbox.models import OutboxEvent


@pytest.mark.parametrize(
    ("audience", "role"), [("client", "member"), ("admin", "foundation_admin")]
)
def test_actual_business_source_lists_and_self_revokes(
    setup: Setup, pg_engine: Engine, audience, role
):
    pair = initial_pair(setup, pg_engine, audience, role)
    headers = {"Authorization": f"Bearer {pair['access_token']}"}
    response = setup.client.get(
        "/api/v1/auth/sessions", params={"audience": audience}, headers=headers
    )
    assert response.status_code == 200, response.text
    data = response.json()
    current = next(row for row in data["items"] if row["session_id"] == pair["session_id"])
    assert current["current"] and current["status"] == "active"
    assert current["family_id"] == pair["family_id"]
    assert current["device_label"] is None and current["purpose"] == "business"
    assert not set(current) & {
        "token_digest",
        "security_version",
        "factor_id",
        "access_token",
        "refresh_token",
        "assignment_id",
    }
    assert pair["access_token"] not in response.text and pair["refresh_token"] not in response.text
    denied = setup.client.post(
        f"/api/v1/auth/sessions/{uuid4()}/revoke", json={"audience": audience}, headers=headers
    )
    assert denied.status_code == 403
    revoked = setup.client.post(
        f"/api/v1/auth/sessions/{pair['session_id']}/revoke",
        json={"audience": audience},
        headers=headers,
    )
    assert revoked.status_code == 204, revoked.text
    with Session(pg_engine) as session:
        family = session.get(RefreshFamily, UUID(pair["family_id"]))
        assert family is not None and family.revoked_at is not None
    assert (
        setup.client.get(
            "/api/v1/auth/sessions", params={"audience": audience}, headers=headers
        ).status_code
        == 401
    )


@pytest.mark.parametrize(
    ("audience", "role"), [("client", "member"), ("admin", "foundation_admin")]
)
def test_logout_all_increments_once_and_retired_bearer_cannot_repeat(
    setup: Setup, pg_engine: Engine, audience, role
):
    pair = initial_pair(setup, pg_engine, audience, role)
    headers = {"Authorization": f"Bearer {pair['access_token']}"}
    with Session(pg_engine) as session:
        identity = session.get(Identity, UUID(pair["user_id"]))
        assert identity is not None
        version = identity.security_version
    response = setup.client.post(
        "/api/v1/auth/sessions/logout-all", json={"audience": audience}, headers=headers
    )
    assert response.status_code == 204, response.text
    assert (
        setup.client.post(
            "/api/v1/auth/sessions/logout-all", json={"audience": audience}, headers=headers
        ).status_code
        == 401
    )
    with Session(pg_engine) as session:
        identity = session.get(Identity, UUID(pair["user_id"]))
        assert identity is not None and identity.security_version == version + 1
        assert all(
            row.revoked_at is not None
            for row in session.scalars(
                select(IdentitySession).where(IdentitySession.user_id == identity.id)
            )
        )
        assert (
            len(
                list(
                    session.scalars(
                        select(AuditRecord).where(AuditRecord.action == "sessions.logged_out_all")
                    )
                )
            )
            == 1
        )
        assert (
            len(
                list(
                    session.scalars(
                        select(OutboxEvent).where(
                            OutboxEvent.event_type == "sessions.logged_out_all"
                        )
                    )
                )
            )
            == 1
        )


def test_session_management_requires_real_business_bearer_and_strict_input(
    setup: Setup, pg_engine: Engine
):
    pair = initial_pair(setup, pg_engine)
    headers = {"Authorization": f"Bearer {pair['access_token']}"}
    for params in (
        {"audience": "client", "limit": 0},
        {"audience": "client", "limit": 101},
        {"audience": "client", "cursor": "bad"},
        {},
    ):
        assert (
            setup.client.get("/api/v1/auth/sessions", params=params, headers=headers).status_code
            == 422
        )
    for authorization in ({}, {"Authorization": "Bearer " + pair["refresh_token"]}):
        assert (
            setup.client.get(
                "/api/v1/auth/sessions", params={"audience": "client"}, headers=authorization
            ).status_code
            == 401
        )
    assert (
        setup.client.get(
            "/api/v1/auth/sessions", params={"audience": "admin"}, headers=headers
        ).status_code
        == 401
    )
    assert (
        setup.client.post(
            "/api/v1/auth/sessions/logout-all",
            json={"audience": "client", "user_id": pair["user_id"]},
            headers=headers,
        ).status_code
        == 422
    )


@pytest.mark.parametrize(
    ("purpose", "expected"), [("onboarding", 403), ("activation_recovery", 403), ("expired", 401)]
)
def test_management_never_promotes_restricted_or_expired_access(
    setup: Setup, pg_engine: Engine, purpose, expected
):
    import hashlib
    from datetime import timedelta
    from secrets import token_urlsafe

    from test_session_management import own_row

    pair = initial_pair(setup, pg_engine)
    secret = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        source = session.get(IdentitySession, UUID(pair["session_id"]))
        assert source is not None
        own_row(
            session,
            source,
            token_digest=hashlib.sha256(secret.encode()).hexdigest(),
            purpose="onboarding" if purpose == "expired" else purpose,
            membership_id=None,
            **(
                {"expires_at": source.created_at + timedelta(microseconds=1)}
                if purpose == "expired"
                else {}
            ),
        )
    headers = {"Authorization": f"Bearer {secret}"}
    assert (
        setup.client.get(
            "/api/v1/auth/sessions", params={"audience": "client"}, headers=headers
        ).status_code
        == expected
    )
    for suffix in ("logout-all", f"{pair['session_id']}/revoke"):
        assert (
            setup.client.post(
                "/api/v1/auth/sessions/" + suffix, json={"audience": "client"}, headers=headers
            ).status_code
            == expected
        )


def test_http_self_security_survives_legal_change_while_business_and_refresh_deny(
    setup: Setup, pg_engine: Engine
):
    from uvse_api.domains.compliance.contracts import LegalDocumentType
    from uvse_api.domains.compliance.service import publish_document

    pair = initial_pair(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        publish_document(
            session,
            document_type=LegalDocumentType.PRIVACY_POLICY,
            version="renewed",
            title="Renewed",
            content="Renewed privacy",
            operator_id=uuid4(),
            reason_code="test_fixture",
            request_id=uuid4(),
        )
    headers = {"Authorization": f"Bearer {pair['access_token']}"}
    assert setup.client.get(
        "/api/v1/auth/session", params={"audience": "client"}, headers=headers
    ).status_code in (403, 409)
    assert (
        setup.client.post(
            "/api/v1/auth/refresh",
            json={"audience": "client", "refresh_token": pair["refresh_token"]},
        ).status_code
        == 403
    )
    assert (
        setup.client.get(
            "/api/v1/auth/sessions", params={"audience": "client"}, headers=headers
        ).status_code
        == 200
    )
    assert (
        setup.client.post(
            "/api/v1/auth/sessions/logout-all", json={"audience": "client"}, headers=headers
        ).status_code
        == 204
    )
