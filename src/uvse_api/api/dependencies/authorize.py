"""Resource-level permission gate; audience checks alone are insufficient."""

from fastapi import HTTPException, Request, status

from uvse_api.domains.iam.contracts import (
    AuthenticatedActor,
    AuthorizationBackend,
    ResourceScope,
    SessionPurpose,
)


def require_permission(
    request: Request,
    actor: AuthenticatedActor,
    *,
    action: str,
    resource: ResourceScope,
) -> None:
    """Call only after the authoritative resource/scope has been loaded."""
    if actor.purpose != SessionPurpose.BUSINESS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Business session required"
        )
    backend: AuthorizationBackend | None = getattr(request.app.state, "authorization_backend", None)
    if backend is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authorization unavailable",
        )
    if not backend.authorize(actor, action, resource):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission denied",
        )
