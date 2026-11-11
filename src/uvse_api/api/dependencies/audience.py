"""Route-declared expected audience; never select it from request body/headers."""

from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, HTTPException, status

from uvse_api.api.dependencies.actor import require_actor
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, SessionPurpose

type ActorDep = Annotated[AuthenticatedActor, Depends(require_actor)]


def require_audience(expected: Audience) -> Callable[..., AuthenticatedActor]:
    """Declare a fixed audience in the route's own server-side dependencies."""

    def dependency(actor: ActorDep) -> AuthenticatedActor:
        if actor.audience != expected or actor.purpose != SessionPurpose.BUSINESS:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Audience not permitted",
            )
        return actor

    return dependency
