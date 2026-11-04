"""General business views and one-time credential responses."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, SecretStr, field_validator

from uvse_api.api.journeys.contracts import Contract
from uvse_api.domains.iam.contracts import Audience


class BusinessSessionView(Contract):
    session_id: UUID
    user_id: UUID
    audience: Audience
    purpose: Literal["business"] = "business"
    expires_at: datetime
    role: str
    organization_id: UUID | None
    organization_name: str | None
    membership_id: UUID | None
    assignment_id: UUID | None
    platform_grant_id: UUID | None
    capabilities: list[str]


class AuthenticatedSessionResponse(BusinessSessionView):
    access_token: str
    token_type: Literal["Bearer"] = "Bearer"
    refresh_token: str
    refresh_expires_at: datetime
    refresh_absolute_expires_at: datetime
    family_id: UUID


class RefreshRequest(Contract):
    audience: Audience
    refresh_token: Annotated[
        SecretStr,
        Field(
            min_length=48, max_length=48, json_schema_extra={"pattern": r"^uvr1_[A-Za-z0-9_-]{43}$"}
        ),
    ]

    @field_validator("refresh_token")
    @classmethod
    def valid_token(cls, token: SecretStr) -> SecretStr:
        import re

        if re.fullmatch(r"uvr1_[A-Za-z0-9_-]{43}", token.get_secret_value()) is None:
            raise ValueError("invalid_refresh_credential")
        return token
