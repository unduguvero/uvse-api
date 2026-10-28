"""Fail-closed principal resolution; real session validation is not implemented."""

from datetime import UTC, datetime

from typing import Protocol

from fastapi import HTTPException, Request, status

from uvse_api.domains.iam.contracts import AuthenticatedActor


class AuthenticationBackend(Protocol):
    """Transport adapter; must validate token and authoritative session state."""

    def authenticate(self, request: Request) -> AuthenticatedActor | None: ...


def get_authenticator(request: Request) -> AuthenticationBackend:
    """Must be installed server-side after IAM migration and security review."""
    backend: AuthenticationBackend | None = getattr(
        request.app.state, "authentication_backend", None
    )
    if backend is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication unavailable",
        )
    return backend


def require_actor(request: Request) -> AuthenticatedActor:
    actor = get_authenticator(request).authenticate(request)
    if actor is None or actor.expires_at <= datetime.now(UTC):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    return actor
