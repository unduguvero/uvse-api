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


class ExecutiveOffice(StrEnum):
    CHAIRPERSON = "chairperson"
    SECRETARY = "secretary"
    TREASURER = "treasurer"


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


@dataclass(frozen=True, slots=True)
class ExecutiveAppointmentSnapshot:
    id: UUID
    membership_id: UUID
    user_id: UUID
    organization_id: UUID
    office: ExecutiveOffice


class OrganizationAuthority(Protocol):
    def scope(self, organization_id: UUID, *, lock: bool = False) -> OrganizationScope | None: ...

    def assignment(
        self, assignment_id: UUID, user_id: UUID, *, now: datetime, lock: bool = False
    ) -> AssignmentSnapshot | None: ...

    def membership(
        self, membership_id: UUID, user_id: UUID, *, now: datetime, lock: bool = False
    ) -> MembershipSnapshot | None: ...

    def current_membership(
        self, user_id: UUID, *, now: datetime, lock: bool = False
    ) -> MembershipSnapshot | None: ...

    def current_assignment(
        self, user_id: UUID, *, now: datetime, lock: bool = False
    ) -> AssignmentSnapshot | None: ...

    def assignments_for_scope(
        self,
        organization_id: UUID,
        role: ScopedRole,
        *,
        now: datetime,
        lock: bool = False,
    ) -> tuple[AssignmentSnapshot, ...]: ...

    def executive_appointment(
        self,
        membership_id: UUID,
        user_id: UUID,
        organization_id: UUID,
        *,
        now: datetime,
        lock: bool = False,
    ) -> ExecutiveAppointmentSnapshot | None: ...


class MemberIdentityEligibility(Protocol):
    """Lock and validate an active, verified Client identity in the caller's transaction."""

    def is_active_client_member(self, user_id: UUID, *, now: datetime) -> bool: ...


class FoundationAdminIdentityEligibility(Protocol):
    """Check active Admin identity status through the owning IAM boundary."""

    def is_active_identity(self, user_id: UUID, *, now: datetime) -> bool: ...


_SCOPED_READ = frozenset({"organizations.read", "assignments.read", "memberships.read"})
_MEMBER_MANAGEMENT = frozenset({"memberships.manage", "invitations.create"})
_MEMBERSHIP_LIFECYCLE = frozenset(
    {"memberships.end", "memberships.suspend", "memberships.reactivate"}
)
_MEMBERSHIP_APPROVAL = frozenset({"memberships.approve"})
_EXECUTIVE_MANAGEMENT = frozenset({"executives.manage"})
_GROUP_PLACEMENT_REVIEW = frozenset({"placements.review"})
_FINANCE_CONTRIBUTIONS = frozenset({"finance.contribution.read", "finance.contribution.manage"})
_FINANCE_GROW_CATALOGUE = frozenset({"finance.grow.program_catalogue.manage"})
_FINANCE_ELIGIBILITY = frozenset({"finance.eligibility.manage"})
_FINANCE_SUBSCRIPTION_POLICY = frozenset({"finance.subscription_policy.manage"})
_FINANCE_LOAN_PRODUCT_POLICY = frozenset({"finance.loan.product.manage"})
_ADMIN_OPERATIONS = _SCOPED_READ | _MEMBER_MANAGEMENT | frozenset({"audit.read", "kyc.review"})
_RECOVERY_REVIEW = frozenset({"factor_recovery.review"})

_ORGANIZATION_CREATE: dict[ScopedRole, frozenset[str]] = {
    ScopedRole.FOUNDATION_ADMIN: frozenset(
        {"organizations.create.branch", "organizations.create.cbo", "organizations.create.group"}
    ),
    ScopedRole.BRANCH_ADMIN: frozenset({"organizations.create.cbo"}),
    ScopedRole.CBO_ADMIN: frozenset({"organizations.create.group"}),
    ScopedRole.GROUP_LEADER: frozenset(),
}
_ORGANIZATION_UPDATE: dict[ScopedRole, frozenset[str]] = {
    ScopedRole.FOUNDATION_ADMIN: frozenset(
        {"organizations.update.branch", "organizations.update.cbo", "organizations.update.group"}
    ),
    ScopedRole.BRANCH_ADMIN: frozenset({"organizations.update.cbo"}),
    ScopedRole.CBO_ADMIN: frozenset({"organizations.update.group"}),
    ScopedRole.GROUP_LEADER: frozenset({"organizations.update.group"}),
}
_ORGANIZATION_ARCHIVE: dict[ScopedRole, frozenset[str]] = {
    ScopedRole.FOUNDATION_ADMIN: frozenset(
        {"organizations.archive.branch", "organizations.archive.cbo", "organizations.archive.group"}
    ),
    ScopedRole.BRANCH_ADMIN: frozenset({"organizations.archive.cbo"}),
    ScopedRole.CBO_ADMIN: frozenset({"organizations.archive.group"}),
    # The current Group Leader has an active assignment on this Group. An
    # authorized CBO/Branch/Foundation administrator archives it after blockers clear.
    ScopedRole.GROUP_LEADER: frozenset(),
}


def _delegation(roles: tuple[ScopedRole, ...]) -> frozenset[str]:
    return frozenset(
        f"assignments.{operation}.{role}" for role in roles for operation in ("grant", "revoke")
    )


ROLE_PERMISSIONS: dict[ScopedRole, frozenset[str]] = {
    ScopedRole.FOUNDATION_ADMIN: _ADMIN_OPERATIONS
    | _FINANCE_CONTRIBUTIONS
    | _RECOVERY_REVIEW
    | _ORGANIZATION_CREATE[ScopedRole.FOUNDATION_ADMIN]
    | _ORGANIZATION_UPDATE[ScopedRole.FOUNDATION_ADMIN]
    | _ORGANIZATION_ARCHIVE[ScopedRole.FOUNDATION_ADMIN]
    | _MEMBERSHIP_LIFECYCLE
    | _MEMBERSHIP_APPROVAL
    | _FINANCE_SUBSCRIPTION_POLICY
    | _FINANCE_GROW_CATALOGUE
    | _delegation(tuple(ScopedRole)),
    ScopedRole.BRANCH_ADMIN: _ADMIN_OPERATIONS
    | _FINANCE_CONTRIBUTIONS
    | _FINANCE_ELIGIBILITY
    | _FINANCE_GROW_CATALOGUE
    | frozenset(
        {
            "finance.branch.transfer",
            "finance.subscription_payment.approve",
            "finance.emergency_review.manage",
        }
    )
    | _RECOVERY_REVIEW
    | _ORGANIZATION_CREATE[ScopedRole.BRANCH_ADMIN]
    | _ORGANIZATION_UPDATE[ScopedRole.BRANCH_ADMIN]
    | _ORGANIZATION_ARCHIVE[ScopedRole.BRANCH_ADMIN]
    | _MEMBERSHIP_LIFECYCLE
    | _MEMBERSHIP_APPROVAL
    | _delegation((ScopedRole.CBO_ADMIN, ScopedRole.GROUP_LEADER)),
    ScopedRole.CBO_ADMIN: _ADMIN_OPERATIONS
    | _FINANCE_CONTRIBUTIONS
    | _FINANCE_LOAN_PRODUCT_POLICY
    | frozenset({"finance.subscription_payment.request"})
    | _RECOVERY_REVIEW
    | _ORGANIZATION_CREATE[ScopedRole.CBO_ADMIN]
    | _ORGANIZATION_UPDATE[ScopedRole.CBO_ADMIN]
    | _ORGANIZATION_ARCHIVE[ScopedRole.CBO_ADMIN]
    | _MEMBERSHIP_LIFECYCLE
    | _MEMBERSHIP_APPROVAL
    | _EXECUTIVE_MANAGEMENT
    | frozenset(
        {
            "finance.organization.request.approve",
            "finance.organization.request.read",
            "finance.organization.reconciliation.read",
            "finance.organization.reconciliation.query",
        }
    )
    | _delegation((ScopedRole.GROUP_LEADER,)),
    ScopedRole.GROUP_LEADER: _SCOPED_READ
    | _FINANCE_CONTRIBUTIONS
    | _MEMBER_MANAGEMENT
    | _EXECUTIVE_MANAGEMENT
    | frozenset(
        {
            "finance.organization.request.approve",
            "finance.organization.request.read",
            "finance.organization.reconciliation.read",
            "finance.organization.reconciliation.query",
        }
    )
    | _ORGANIZATION_UPDATE[ScopedRole.GROUP_LEADER]
    | _ORGANIZATION_ARCHIVE[ScopedRole.GROUP_LEADER]
    | _GROUP_PLACEMENT_REVIEW,
}
PLATFORM_PERMISSIONS: frozenset[str] = frozenset().union(*ROLE_PERMISSIONS.values()) | frozenset(
    {
        "organizations.create",
        "organizations.update.foundation",
        "organizations.archive.foundation",
        "platform.grants.manage",
        "finance.policy.manage",
        "finance.provider_statement.manage",
        "support.case.read",
        "support.case.reply",
        "support.case.status",
    }
)


@dataclass(frozen=True, slots=True)
class PlacementSnapshot:
    id: UUID
    placement_type: str
    organization_id: UUID
    state: str = "pending"
    placement_state: str | None = None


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


class OrganizationInvitationGuard(Protocol):
    """Provides the current pending invitation blocker for an organization archive."""

    def has_pending_for_organizations(self, organization_ids: list[UUID], at: datetime) -> bool: ...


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
