"""Public organization authority; consumers never import its persistence models."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from sqlalchemy.orm import Session


class OrganizationKind(StrEnum):
    FOUNDATION = "foundation"
    BRANCH = "branch"
    CBO = "cbo"
    GROUP = "group"


class ScopedRole(StrEnum):
    FOUNDATION_ADMIN = "foundation_admin"
    BRANCH_ADMIN = "branch_admin"
    CBO_ADMIN = "cbo_admin"
    GROUP_LEADER = "group_leader"


@dataclass(frozen=True, slots=True)
class OrganizationScope:
    organization_id: UUID
    foundation_id: UUID
    ancestry: tuple[UUID, ...]
    kind: OrganizationKind
    name: str = ""


@dataclass(frozen=True, slots=True)
class AssignmentSnapshot:
    id: UUID
    user_id: UUID
    role: ScopedRole
    scope: OrganizationScope


@dataclass(frozen=True, slots=True)
class MembershipSnapshot:
    id: UUID
    user_id: UUID
    cbo_id: UUID
    group_id: UUID | None
    scope: OrganizationScope


class OrganizationAuthority(Protocol):
    def scope(self, organization_id: UUID, *, lock: bool = False) -> OrganizationScope | None: ...

    def assignment(
        self, assignment_id: UUID, user_id: UUID, *, now: datetime, lock: bool = False
    ) -> AssignmentSnapshot | None: ...

    def membership(
        self, membership_id: UUID, user_id: UUID, *, now: datetime
    ) -> MembershipSnapshot | None: ...


_SCOPED_READ = frozenset({"organizations.read", "assignments.read", "memberships.read"})
_MEMBER_MANAGEMENT = frozenset({"memberships.manage", "invitations.create"})
_ADMIN_OPERATIONS = (
    _SCOPED_READ
    | _MEMBER_MANAGEMENT
    | frozenset({"organizations.create", "audit.read", "kyc.review"})
)


def _delegation(roles: tuple[ScopedRole, ...]) -> frozenset[str]:
    return frozenset(
        f"assignments.{operation}.{role}" for role in roles for operation in ("grant", "revoke")
    )


ROLE_PERMISSIONS: dict[ScopedRole, frozenset[str]] = {
    ScopedRole.FOUNDATION_ADMIN: _ADMIN_OPERATIONS | _delegation(tuple(ScopedRole)),
    ScopedRole.BRANCH_ADMIN: _ADMIN_OPERATIONS
    | _delegation((ScopedRole.CBO_ADMIN, ScopedRole.GROUP_LEADER)),
    ScopedRole.CBO_ADMIN: _ADMIN_OPERATIONS | _delegation((ScopedRole.GROUP_LEADER,)),
    ScopedRole.GROUP_LEADER: _SCOPED_READ | _MEMBER_MANAGEMENT,
}
PLATFORM_PERMISSIONS: frozenset[str] = frozenset().union(*ROLE_PERMISSIONS.values()) | frozenset(
    {"platform.grants.manage"}
)


@dataclass(frozen=True, slots=True)
class PlacementSnapshot:
    id: UUID
    placement_type: str
    organization_id: UUID
    state: str = "pending"


class InvitationPlacementAuthority(Protocol):
    """A trusted proof-bound invitation provider, never client-constructed authority."""

    def authorize_placement(
        self,
        *,
        invitation_id: UUID,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
    ) -> bool: ...

    def authorize_client_placement(
        self,
        *,
        invitation_id: UUID,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
    ) -> bool: ...


class OrganizationEnrollment(Protocol):
    def enroll(
        self,
        *,
        invitation_id: UUID,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
        authority: InvitationPlacementAuthority,
        request_id: UUID,
    ) -> PlacementSnapshot: ...

    def accept_existing(
        self,
        *,
        invitation_id: UUID,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
        authority: InvitationPlacementAuthority,
        request_id: UUID,
    ) -> PlacementSnapshot: ...


@dataclass(frozen=True, slots=True)
class EnrollmentPlacementSnapshot:
    """Exact original placement evidence, never a substitute current grant."""

    id: UUID
    placement_type: str
    user_id: UUID
    target_role: str
    scope: OrganizationScope
    state: str
    version: int
    starts_at: datetime
    expires_at: datetime | None


class PlacementActivationAuthority(Protocol):
    """Trusted IAM capability bound to a proved subject and immutable receipt."""

    def authorize_activation(
        self,
        *,
        placement_id: UUID,
        placement_type: str,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
    ) -> bool: ...


class OrganizationActivation(Protocol):
    def pending(
        self,
        *,
        placement_id: UUID,
        placement_type: str,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
        authority: PlacementActivationAuthority,
    ) -> EnrollmentPlacementSnapshot: ...

    def active(
        self,
        *,
        placement_id: UUID,
        placement_type: str,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
    ) -> EnrollmentPlacementSnapshot: ...

    def activate(
        self,
        *,
        placement_id: UUID,
        placement_type: str,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
        authority: PlacementActivationAuthority,
        expected_version: int,
        request_id: UUID,
    ) -> EnrollmentPlacementSnapshot: ...


def get_organization_activation(session: Session) -> OrganizationActivation:
    from uvse_api.domains.organizations.service import SqlOrganizationActivation

    return SqlOrganizationActivation(session)


@dataclass(frozen=True, slots=True)
class CurrentContext:
    id: UUID
    kind: str
    user_id: UUID
    role: str
    scope: OrganizationScope


@dataclass(frozen=True, slots=True)
class ContextPage:
    contexts: tuple[CurrentContext, ...]
    next_cursor: UUID | None


class OrganizationContextDirectory(Protocol):
    def page(
        self, *, user_id: UUID, kind: str, cursor: UUID | None = None, limit: int = 50
    ) -> ContextPage: ...

    def resolve(self, *, user_id: UUID, kind: str, context_id: UUID) -> CurrentContext | None: ...


def get_organization_context_directory(session: Session) -> OrganizationContextDirectory:
    from uvse_api.domains.organizations.contexts import SqlOrganizationContextDirectory

    return SqlOrganizationContextDirectory(session)
