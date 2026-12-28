"""Trusted identity and authorization contracts for a future IAM implementation.

Contracts do not validate tokens, resolve sessions, or grant permissions.
Only a configured server-side authenticator may construct a trusted actor.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Literal, Protocol
from uuid import UUID

from uvse_api.domains.iam.identities.service import (
    WalletOwnerAdmissionBusy as WalletOwnerAdmissionBusy,
)
from uvse_api.domains.iam.identities.service import (
    WalletOwnerAdmissionError as WalletOwnerAdmissionError,
)
from uvse_api.domains.iam.identities.service import (
    lock_identity_for_personal_wallet_provisioning as lock_identity_for_personal_wallet_provisioning,
)
from uvse_api.domains.iam.identities.service import (
    lock_wallet_owner_status as lock_wallet_owner_status,
)


class Audience(StrEnum):
    CLIENT = "client"
    ADMIN = "admin"


class SessionPurpose(StrEnum):
    """A continuation session is restricted independently of application audience."""

    BUSINESS = "business"
    ONBOARDING = "onboarding"
    ACTIVATION_RECOVERY = "activation_recovery"
    FORMER_MEMBER = "former_member"


@dataclass(frozen=True, slots=True)
class AuthenticatedActor:
    user_id: UUID
    session_id: UUID
    audience: Audience
    expires_at: datetime
    purpose: SessionPurpose = SessionPurpose.BUSINESS
    credential_generation: int = 1

    def __post_init__(self) -> None:
        if type(self.credential_generation) is not int or self.credential_generation < 1:
            raise ValueError("credential_generation must be positive")
        if self.expires_at.tzinfo is None or self.expires_at.utcoffset() is None:
            raise ValueError("expires_at must be timezone aware")


@dataclass(frozen=True, slots=True)
class ResourceScope:
    """The actual resource scope, resolved by trusted backend code."""

    resource_type: str
    resource_id: UUID | None = None
    organization_id: UUID | None = None
    tenant_id: UUID | None = None


class AuthorizationBackend(Protocol):
    """Must evaluate action and actual scope against authoritative assignments."""

    def authorize(self, actor: AuthenticatedActor, action: str, resource: ResourceScope) -> bool:
        """Return False unless current grants and constraints permit the action."""
        ...


class LockedMembershipSessions(Protocol):
    """A transaction-owned lock set for one Client membership's live sessions."""

    def revoke(self, *, clock: datetime, reason: Literal["security_changed"]) -> bool:
        """Revoke the locked session set and refresh families in the caller's transaction."""
        ...


class MembershipSessionAccess(Protocol):
    """Lock and revoke sessions bound to one Client membership."""

    def lock(self, user_id: UUID, membership_id: UUID) -> LockedMembershipSessions: ...
