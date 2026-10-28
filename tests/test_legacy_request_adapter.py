"""No route is auto-enabled; transport only accepts expected legacy audiences."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from uvse_api.domains.iam.authentication.legacy_policy import (
    LegacyAccessClaims,
    LegacyAccessDenied,
    LegacyDjangoAuthenticator,
    LegacySessionEvidence,
)
from uvse_api.domains.iam.authentication.legacy_request import LegacyDjangoRequestAdapter
from uvse_api.domains.iam.contracts import Audience

UID = UUID("00000000-0000-0000-0000-000000000001")
SID = UUID("00000000-0000-0000-0000-000000000002")


class Decoder:
    def decode(self, raw_token: str) -> LegacyAccessClaims:
        if raw_token == "bad":
            raise LegacyAccessDenied("Invalid cryptographic signature")
        audience = Audience(raw_token)
        return LegacyAccessClaims(
            user_id=UID,
            jti="jti",
            audience=audience,
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )


class Sessions:
    def lookup(self, user_id: UUID, jti: str) -> LegacySessionEvidence | None:
        if user_id != UID or jti != "jti":
            return None
        return LegacySessionEvidence(
            session_id=SID,
            user_id=UID,
            jti=jti,
            audience=Audience.CLIENT,
            expires_at=datetime.now(UTC) + timedelta(hours=1),
            status="active",
            is_suspicious=False,
            user_is_active=True,
            profile_exists=True,
            mfa_setup_complete=True,
            account_deletion_requested=False,
        )


class Eligible:
    def eligible(self, session: LegacySessionEvidence) -> bool:
        return session.user_id == UID


def client() -> TestClient:
    app = FastAPI()
    adapter = LegacyDjangoRequestAdapter(LegacyDjangoAuthenticator(
        Decoder(), Sessions(), Eligible()
    ))

    @app.get("/{path:path}")
    def check(request: Request, path: str) -> dict[str, object]:
        del path
        actor = adapter.authenticate(request)
        return {
            "authenticated": actor is not None,
            "audience": actor.audience.value if actor is not None else None,
        }

    return TestClient(app)


def test_known_client_route_is_accepted_with_matching_signed_claims_fixture() -> None:
    result = client().get("/api/client/member/me", headers={"Authorization": "Bearer client"})
    assert result.json() == {"authenticated": True, "audience": "client"}


def test_wrong_audience_cannot_open_admin_or_web() -> None:
    http = client()
    assert not http.get(
        "/api/admin/workspaces/current",
        headers={"Authorization": "Bearer client"},
    ).json()["authenticated"]
    assert not http.get(
        "/api/helpdesk/categories",
        headers={"Authorization": "Bearer client"},
    ).json()["authenticated"]


def test_no_claims_accepted_on_unknown_routes() -> None:
    response = client().get(
        "/api/unknown/private", headers={"Authorization": "Bearer client"}
    )
    assert response.json()["authenticated"] is False


def test_role_headers_do_not_confer_access() -> None:
    response = client().get(
        "/api/client/member/me",
        headers={"X-Role": "super_admin", "X-Audience": "client"},
    )
    assert response.json()["authenticated"] is False


def test_bad_token_fails_closed_even_on_deletion_exception_route() -> None:
    response = client().get(
        "/api/v1/users/me/deletion",
        headers={"Authorization": "Bearer bad"},
    )
    assert response.json()["authenticated"] is False


def test_empty_or_non_bearer_auth_header_is_denied() -> None:
    assert not client().get("/api/client/member/me").json()["authenticated"]
    assert not client().get(
        "/api/client/member/me", headers={"Authorization": "Basic client"}
    ).json()["authenticated"]
