"""Server-owned bounded lifetimes; only successful refresh advances idle expiry."""

from dataclasses import dataclass
from datetime import timedelta

from uvse_api.domains.iam.contracts import Audience


@dataclass(frozen=True, slots=True)
class SessionLifetime:
    absolute: timedelta
    idle: timedelta
    access: timedelta = timedelta(seconds=900)


def session_lifetime(audience: Audience) -> SessionLifetime:
    if Audience(audience) == Audience.ADMIN:
        return SessionLifetime(timedelta(hours=12), timedelta(minutes=30))
    return SessionLifetime(timedelta(days=30), timedelta(days=7))
