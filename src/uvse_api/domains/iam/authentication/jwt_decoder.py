"""Django SimpleJWT signature adapter. Never installed automatically.

Django's current default SimpleJWT signing algorithm is HS256. This decoder
requires a separately supplied verification key and rejects refresh tokens.
"""

from datetime import UTC, datetime
from uuid import UUID

import jwt
from jwt import InvalidTokenError

from uvse_api.domains.iam.authentication.legacy_policy import (
    LegacyAccessClaims,
    LegacyAccessDenied,
)
from uvse_api.domains.iam.contracts import Audience


class DjangoAccessTokenDecoder:
    """Pinned HS256 and required access-token claims; no global credentials."""

    def __init__(self, verification_key: str) -> None:
        if len(verification_key) < 32:
            raise ValueError("Strong verification key must be supplied explicitly")
        self._verification_key = verification_key

    def decode(self, raw_token: str) -> LegacyAccessClaims:
        try:
            payload = jwt.decode(
                raw_token,
                key=self._verification_key,
                algorithms=["HS256"],
                options={
                    "require": ["exp", "iat", "jti", "user_id", "token_type", "audience"],
                    "verify_aud": False,
                },
            )
            if payload["token_type"] != "access":
                raise ValueError("Not an access token")
            jti = payload["jti"]
            if not isinstance(jti, str) or not 0 < len(jti) <= 100:
                raise ValueError("Invalid token JTI")
            if not isinstance(payload["exp"], int) or isinstance(payload["exp"], bool):
                raise ValueError("Invalid expiry")
            user_id = UUID(str(payload["user_id"]))
            if user_id.version is None:
                raise ValueError("Invalid user UUID")
            return LegacyAccessClaims(
                user_id=user_id,
                jti=jti,
                audience=Audience(payload["audience"]),
                expires_at=datetime.fromtimestamp(payload["exp"], tz=UTC),
            )
        except (InvalidTokenError, KeyError, TypeError, ValueError, OverflowError) as exc:
            raise LegacyAccessDenied("Invalid access token") from exc
