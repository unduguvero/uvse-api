"""Internal one-time credential results composed by the public session transport."""

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from pydantic import SecretStr


@dataclass(frozen=True, slots=True)
class IssuedRefresh:
    family_id: UUID
    session_id: UUID
    refresh_expires_at: datetime
    refresh_absolute_expires_at: datetime
    refresh_token: SecretStr = field(repr=False)


@dataclass(frozen=True, slots=True)
class RotatedCredentials:
    family_id: UUID
    session_id: UUID
    expires_at: datetime
    refresh_expires_at: datetime
    refresh_absolute_expires_at: datetime
    access_token: SecretStr = field(repr=False)
    refresh_token: SecretStr = field(repr=False)
    authorization_expires_at: datetime


@dataclass(frozen=True, slots=True)
class RefreshDenied:
    """Return normally so replay revocation commits; never expose this flag to clients."""

    replay_detected: bool = False
