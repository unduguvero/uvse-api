"""FastAPI transport bridge for the staged Django authentication contract.

This is not registered in the app factory; no decoder/eligibility is installed.
"""

from fastapi import Request

from uvse_api.domains.iam.authentication.legacy_policy import (
    LegacyAccessDenied,
    LegacyDjangoAuthenticator,
)
from uvse_api.domains.iam.authentication.legacy_routes import (
    legacy_audience_for_path,
    legacy_deletion_route,
    legacy_mfa_setup_route,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor


class LegacyDjangoRequestAdapter:
    """A route-aware HTTP adapter requiring verified decoder/session evidence."""

    def __init__(self, authenticator: LegacyDjangoAuthenticator) -> None:
        self._authenticator = authenticator

    def authenticate(self, request: Request) -> AuthenticatedActor | None:
        path = request.url.path
        auth_header = request.headers.get("authorization", "")
        scheme, _, token = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not token or not token.strip():
            return None

        deletion_route = legacy_deletion_route(path)
        expected = legacy_audience_for_path(path)
        if expected is None and not deletion_route:
            return None
        try:
            if deletion_route:
                # Select only from verified claims and three specific Django paths.
                claims = self._authenticator.decode_access(token.strip())
                if claims.audience not in {Audience.CLIENT, Audience.ADMIN, Audience.WEB}:
                    return None
                expected = claims.audience
            if expected is None:
                return None
            return self._authenticator.authenticate_token(
                token.strip(),
                expected_audience=expected,
                deletion_exception=deletion_route,
                require_mfa=not legacy_mfa_setup_route(path),
            )
        except LegacyAccessDenied:
            return None
