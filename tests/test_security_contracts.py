"""The new contracts must never authorize a request by default."""

from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

import pytest
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient

from uvse_api.api.dependencies.actor import require_actor
from uvse_api.api.dependencies.audience import require_audience
from uvse_api.api.dependencies.authorize import require_permission
from uvse_api.domains.iam.contracts import (
    Audience,
    AuthenticatedActor,
    ResourceScope,
)

_USER_ID = UUID("00000000-0000-0000-0000-000000000001")
_SESSION_ID = UUID("00000000-0000-0000-0000-000000000002")


def actor(audience: Audience, *, expired: bool = False) -> AuthenticatedActor:
    offset = timedelta(minutes=-1 if expired else 30)
    return AuthenticatedActor(
        user_id=_USER_ID,
        session_id=_SESSION_ID,
        audience=audience,
        expires_at=datetime.now(UTC) + offset,
    )


class FakeAuthenticator:
    def __init__(self, principal: AuthenticatedActor | None) -> None:
        self.principal = principal

    def authenticate(self, request: Request) -> AuthenticatedActor | None:
        del request
        return self.principal


class FakeAuthorizer:
    def __init__(self, allowed: bool) -> None:
        self.allowed = allowed

    def authorize(
        self, principal: AuthenticatedActor, action: str, resource: ResourceScope
    ) -> bool:
        return self.allowed and action == "support:read" and resource.resource_type == "ticket"


def app_with_contract_routes() -> FastAPI:
    app = FastAPI()

    @app.get("/admin")
    def admin_route(
        principal: Annotated[AuthenticatedActor, Depends(require_audience(Audience.ADMIN))],
    ) -> dict[str, str]:
        return {"audience": principal.audience.value}

    @app.get("/support")
    def support_route(
        request: Request,
        principal: Annotated[AuthenticatedActor, Depends(require_actor)],
    ) -> dict[str, str]:
        require_permission(
            request,
            principal,
            action="support:read",
            resource=ResourceScope(resource_type="ticket", resource_id=_USER_ID),
        )
        return {"status": "authorized"}

    return app


def test_default_has_no_authentication_provider() -> None:
    client = TestClient(app_with_contract_routes())
    assert (
        client.get("/admin", headers={"X-Role": "super-admin", "X-Audience": "admin"}).status_code
        == 503
    )
    assert client.get("/support").status_code == 503


def test_missing_identity_is_denied() -> None:
    app = app_with_contract_routes()
    app.state.authentication_backend = FakeAuthenticator(None)
    assert TestClient(app).get("/admin").status_code == 401


def test_expired_identity_is_denied() -> None:
    app = app_with_contract_routes()
    app.state.authentication_backend = FakeAuthenticator(actor(Audience.ADMIN, expired=True))
    assert TestClient(app).get("/admin").status_code == 401


def test_cross_audience_is_denied() -> None:
    app = app_with_contract_routes()
    app.state.authentication_backend = FakeAuthenticator(actor(Audience.CLIENT))
    assert TestClient(app).get("/admin").status_code == 403


def test_audience_match_does_not_imply_resource_permission() -> None:
    app = app_with_contract_routes()
    app.state.authentication_backend = FakeAuthenticator(actor(Audience.ADMIN))
    client = TestClient(app)
    assert client.get("/admin").json() == {"audience": "admin"}
    assert client.get("/support").status_code == 503  # No authorizer installed
    app.state.authorization_backend = FakeAuthorizer(False)
    assert client.get("/support").status_code == 403


def test_permission_requires_explicit_allow() -> None:
    app = app_with_contract_routes()
    app.state.authentication_backend = FakeAuthenticator(actor(Audience.ADMIN))
    app.state.authorization_backend = FakeAuthorizer(True)
    assert TestClient(app).get("/support").json() == {"status": "authorized"}


def test_naive_expiry_is_rejected() -> None:
    with pytest.raises(ValueError, match="timezone aware"):
        AuthenticatedActor(
            user_id=_USER_ID,
            session_id=_SESSION_ID,
            audience=Audience.ADMIN,
            expires_at=datetime(2030, 1, 1),
        )


@pytest.mark.parametrize("value", ["web", "onboarding"])
def test_delivery_platform_and_restricted_purpose_are_not_identity_audiences(value: str) -> None:
    with pytest.raises(ValueError):
        Audience(value)


def test_onboarding_session_cannot_access_business_audience_route() -> None:
    from dataclasses import replace

    from uvse_api.domains.iam.contracts import SessionPurpose

    app = app_with_contract_routes()
    app.state.authentication_backend = FakeAuthenticator(
        replace(actor(Audience.ADMIN), purpose=SessionPurpose.ONBOARDING)
    )
    assert TestClient(app).get("/admin").status_code == 403


def test_onboarding_cannot_pass_resource_permission_even_with_allowing_backend() -> None:
    from dataclasses import replace

    from uvse_api.domains.iam.contracts import SessionPurpose

    app = app_with_contract_routes()
    app.state.authentication_backend = FakeAuthenticator(
        replace(actor(Audience.ADMIN), purpose=SessionPurpose.ONBOARDING)
    )
    app.state.authorization_backend = FakeAuthorizer(True)
    assert TestClient(app).get("/support").status_code == 403
