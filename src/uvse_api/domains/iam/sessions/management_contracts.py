"""Safe own-session metadata; credentials and selected tenant authority stay private."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import UUID

from uvse_api.domains.iam.contracts import Audience


@dataclass(frozen=True, slots=True)
class OwnSessionView:
    session_id: UUID
    audience: Audience
    purpose: Literal["business"]
    current: bool
    created_at: datetime
    expires_at: datetime
    family_id: UUID | None
    last_refreshed_at: datetime | None
    refresh_expires_at: datetime | None
    refresh_absolute_expires_at: datetime | None
    device_id: UUID | None
    device_label: str | None
    device_platform: str | None
    revoked_at: datetime | None
    status: Literal["active", "expired", "revoked"]


@dataclass(frozen=True, slots=True)
class OwnSessionPage:
    items: tuple[OwnSessionView, ...]
    next_cursor: UUID | None
