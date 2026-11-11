"""Actual one-time business credentials; restricted sessions stay access-only."""

from dataclasses import dataclass
from datetime import datetime

from uvse_api.domains.iam.sessions.refresh_contracts import IssuedRefresh
from uvse_api.domains.iam.sessions.service import IssuedSession


@dataclass(frozen=True, slots=True)
class IssuedBusinessSession(IssuedSession):
    refresh: IssuedRefresh
    authorization_expires_at: datetime
