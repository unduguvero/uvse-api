"""Authorize through a live session's selected grant, assignment or membership."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.iam.contracts import (
    Audience,
    AuthenticatedActor,
    ResourceScope,
    SessionPurpose,
)
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.sessions.service import _clock, live_session, matches_actor
from uvse_api.domains.organizations.contracts import (
    PLATFORM_PERMISSIONS,
    ROLE_PERMISSIONS,
    OrganizationAuthority,
    OrganizationScope,
)

_MEMBER_PERMISSIONS = frozenset(
    {
        "organizations.read",
        "member.home.read",
        "memberships.read_self",
        "finance.quote.personal.create",
        "finance.quote.organization.create",
        "finance.contribution.read",
        "finance.contribution.propose",
    }
)


class PersistedAuthorizationBackend:
    """Internal provider; transport installation and real login remain deferred."""

    def __init__(
        self,
        session: Session,
        organizations: OrganizationAuthority,
        *,
        now: datetime | None = None,
    ) -> None:
        self.session = session
        self.organizations = organizations
        self.now = now

    def _platform_grant(self, grant_id: UUID, actor: AuthenticatedActor, clock: datetime) -> bool:
        grant = self.session.scalar(
            select(PlatformGrant)
            .where(PlatformGrant.id == grant_id, PlatformGrant.user_id == actor.user_id)
            .execution_options(populate_existing=True)
        )
        return (
            grant is not None
            and grant.status == "active"
            and grant.revoked_at is None
            and grant.starts_at <= clock
            and (grant.expires_at is None or clock < grant.expires_at)
        )

    def _scope(self, resource: ResourceScope) -> OrganizationScope | None:
        if resource.organization_id is None:
            return None
        scope = self.organizations.scope(resource.organization_id)
        if scope is None or resource.tenant_id not in {None, scope.foundation_id}:
            return None
        if resource.resource_type == "organization" and resource.resource_id not in {
            None,
            scope.organization_id,
        }:
            return None
        return scope

    def authorize(self, actor: AuthenticatedActor, action: str, resource: ResourceScope) -> bool:
        if action not in PLATFORM_PERMISSIONS | _MEMBER_PERMISSIONS:
            return False
        pair = live_session(self.session, actor.session_id, now=self.now)
        if pair is None:
            return False
        record, identity = pair
        clock = _clock(self.session, self.now)
        if (
            not matches_actor(record, actor)
            or record.purpose != SessionPurpose.BUSINESS
            or identity.status != "active"
            or identity.activated_at is None
            or identity.activated_at > clock
            or record.expires_at <= clock
        ):
            return False
        scope = self._scope(resource)
        if actor.audience == Audience.CLIENT:
            if (
                scope is None
                or record.membership_id is None
                or record.assignment_id is not None
                or record.platform_grant_id is not None
                or action not in _MEMBER_PERMISSIONS
            ):
                return False
            membership = self.organizations.membership(
                record.membership_id, actor.user_id, now=clock
            )
            if membership is None or scope.organization_id not in {
                membership.cbo_id,
                membership.group_id,
            }:
                return False
            if action == "organizations.read":
                return resource.resource_type == "organization"
            if action == "finance.contribution.propose":
                return (
                    resource.resource_type == "membership" and resource.resource_id == membership.id
                )
            return resource.resource_type == "membership" and resource.resource_id == membership.id
        if actor.audience != Audience.ADMIN or record.membership_id is not None:
            return False
        if (record.assignment_id is None) == (record.platform_grant_id is None):
            return False
        if record.platform_grant_id is not None:
            if action not in PLATFORM_PERMISSIONS or not self._platform_grant(
                record.platform_grant_id, actor, clock
            ):
                return False
            if action.startswith("support.case."):
                return (
                    action in {"support.case.read", "support.case.reply", "support.case.status"}
                    and resource.resource_type == "support_case"
                    and resource.organization_id is None
                    and resource.tenant_id is None
                )
            if scope is not None:
                return True
            return (
                (
                    action == "organizations.create"
                    and resource.resource_type == "organization"
                    or action == "finance.policy.manage"
                    and resource.resource_type == "finance_policy"
                    or action == "finance.provider_statement.manage"
                    and resource.resource_type == "finance_provider_statement"
                )
                and resource.organization_id is None
                and resource.resource_id is None
                and resource.tenant_id is None
            )
        if scope is None or record.assignment_id is None:
            return False
        assignment = self.organizations.assignment(record.assignment_id, actor.user_id, now=clock)
        return (
            assignment is not None
            and assignment.scope.organization_id in scope.ancestry
            and assignment.scope.foundation_id == scope.foundation_id
            and action in ROLE_PERMISSIONS[assignment.role]
        )
