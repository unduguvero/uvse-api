"""Trusted identity and authorization contracts for a future IAM implementation.

Contracts do not validate tokens, resolve sessions, or grant permissions.
Only a configured server-side authenticator may construct a trusted actor.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from fastapi import Request


class Audience(StrEnum):
    CLIENT = "client"
    ADMIN = "admin"
    WEB = "web"
    ONBOARDING = "onboarding"


@dataclass(frozen=True, slots=True)
class AuthenticatedActor:
    user_id: UUID
    session_id: UUID
    audience: Audience
    expires_at: datetime

    def __post_init__(self) -> None:
        if self.expires_at.tzinfo is None or self.expires_at.utcoffset() is None:
            raise ValueError("expires_at must be timezone aware")


@dataclass(frozen=True, slots=True)
class ResourceScope:
    """The actual resource scope, resolved by trusted backend code."""

    resource_type: str
    resource_id: UUID | None = None
    organization_id: UUID | None = None
    tenant_id: UUID | None = None


class AuthenticationBackend(Protocol):
    """Must verify token, session, audience, MFA and current eligibility."""

    def authenticate(self, request: Request) -> AuthenticatedActor | None:
        """Return a verified actor or None. Never trust app-supplied role headers."""
        ...


class AuthorizationBackend(Protocol):
    """Must evaluate action and actual scope against authoritative assignments."""

    def authorize(
        self, actor: AuthenticatedActor, action: str, resource: ResourceScope
    ) -> bool:
        """Return False unless current grants and constraints permit the action."""
        ...
