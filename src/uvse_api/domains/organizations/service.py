"""Live hierarchy authority, pending enrollment and exact capability activation.

The caller owns commit/rollback and may compose these commands with idempotency.
Activation requires a separate proved IAM capability, never a business shortcut.
"""

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contracts import (
    group_membership_has_open_commitments,
    organization_savings_clear_for_archive,
    organization_wallets_clear_for_archive,
)
from uvse_api.domains.iam.contracts import (
    Audience,
    AuthenticatedActor,
    AuthorizationBackend,
    LockedMembershipSessions,
    MembershipSessionAccess,
    ResourceScope,
    SessionPurpose,
)
from uvse_api.domains.organizations.contracts import (
    PLATFORM_PERMISSIONS,
    ROLE_PERMISSIONS,
    AssignmentSnapshot,
    EnrollmentPlacementSnapshot,
    ExecutiveAppointmentSnapshot,
    ExecutiveOffice,
    FoundationAdminIdentityEligibility,
    InvitationPlacementAuthority,
    MemberIdentityEligibility,
    MembershipSnapshot,
    OrganizationInvitationGuard,
    OrganizationKind,
    OrganizationScope,
    PlacementActivationAuthority,
    PlacementSnapshot,
    ScopedRole,
)
from uvse_api.domains.organizations.models import (
    AdminAssignment,
    ExecutiveAppointment,
    GroupPlacementRequest,
    Membership,
    Organization,
)
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue

_PARENT_KINDS: dict[OrganizationKind, OrganizationKind | None] = {
    OrganizationKind.FOUNDATION: None,
    OrganizationKind.BRANCH: OrganizationKind.FOUNDATION,
    OrganizationKind.CBO: OrganizationKind.BRANCH,
    OrganizationKind.GROUP: OrganizationKind.CBO,
}
_ROLE_KINDS = {
    ScopedRole.FOUNDATION_ADMIN: OrganizationKind.FOUNDATION,
    ScopedRole.BRANCH_ADMIN: OrganizationKind.BRANCH,
    ScopedRole.CBO_ADMIN: OrganizationKind.CBO,
    ScopedRole.GROUP_LEADER: OrganizationKind.GROUP,
}


class OrganizationDenied(PermissionError):
    """Current actor cannot operate on the resolved resource scope."""


class OrganizationInvalid(ValueError):
    """Invalid or unavailable hierarchy/resource; no mutation was performed."""


class OrganizationRevisionConflict(ValueError):
    """The caller's organization version is stale."""


class OrganizationArchiveBlocked(ValueError):
    """A safe archive is blocked by current organization dependencies."""

    def __init__(self, blockers: list[str]) -> None:
        super().__init__("organization_archive_blocked")
        self.blockers = blockers


class OrganizationRestoreBlocked(ValueError):
    """A safe restore is blocked by unresolved hierarchy or lifecycle state."""

    def __init__(self, blockers: list[str]) -> None:
        super().__init__("organization_restore_blocked")
        self.blockers = blockers


class AssignmentRevisionConflict(ValueError):
    """The caller's staff assignment revision is stale."""


class LastFoundationAdminConflict(ValueError):
    """The operation would remove the last currently eligible Foundation Admin."""


class AssignmentRoleChangeConflict(ValueError):
    """The requested Admin role or scope conflicts with current assignments."""


class MembershipRevisionConflict(ValueError):
    """The caller's membership revision is stale."""


class MembershipLifecycleConflict(ValueError):
    """The requested lifecycle transition is not allowed from the current state."""


class ExecutiveAppointmentRevisionConflict(ValueError):
    """The caller's executive appointment revision is stale."""


class ExecutiveAppointmentConflict(ValueError):
    """The member or office already has a conflicting active appointment."""


class GroupPlacementRevisionConflict(ValueError):
    """The caller's Group placement request revision is stale."""


class GroupTransferBlocked(ValueError):
    """A Group transfer would break current Group duties or commitments."""


def _aware(now: datetime) -> datetime:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("A timezone-aware clock is required")
    return now


def _clock(session: Session) -> datetime:
    clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return clock


def _scope(
    session: Session, organization_id: UUID, *, lock: bool = False
) -> OrganizationScope | None:
    ancestry: list[UUID] = []
    expected_kind: OrganizationKind | None = None
    own_kind: OrganizationKind | None = None
    own_name = ""
    current_id: UUID | None = organization_id
    while current_id is not None and len(ancestry) < 4:
        statement = (
            select(Organization)
            .where(Organization.id == current_id)
            .execution_options(populate_existing=True)
        )
        if lock:
            statement = statement.with_for_update(read=True)
        row = session.scalar(statement)
        if row is None or row.state != "active" or row.id in ancestry:
            return None
        kind = OrganizationKind(row.kind)
        if expected_kind is not None and kind != expected_kind:
            return None
        if own_kind is None:
            own_kind = kind
            own_name = row.name
        ancestry.append(row.id)
        expected_kind = _PARENT_KINDS[kind]
        if kind is OrganizationKind.FOUNDATION:
            if row.parent_id is not None or own_kind is None:
                return None
            return OrganizationScope(organization_id, row.id, tuple(ancestry), own_kind, own_name)
        if row.parent_id is None:
            return None
        current_id = row.parent_id
    return None


class SqlOrganizationAuthority:
    """Read current database state, including each ancestor; never trust cached ORM rows."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def scope(self, organization_id: UUID, *, lock: bool = False) -> OrganizationScope | None:
        return _scope(self.session, organization_id, lock=lock)

    def assignment(
        self, assignment_id: UUID, user_id: UUID, *, now: datetime, lock: bool = False
    ) -> AssignmentSnapshot | None:
        clock = _aware(now)
        statement = (
            select(AdminAssignment)
            .where(
                AdminAssignment.id == assignment_id,
                AdminAssignment.user_id == user_id,
                AdminAssignment.state == "active",
                AdminAssignment.starts_at <= clock,
                or_(AdminAssignment.expires_at.is_(None), AdminAssignment.expires_at > clock),
            )
            .execution_options(populate_existing=True)
        )
        if lock:
            statement = statement.with_for_update(read=True)
        row = self.session.scalar(statement)
        if row is None:
            return None
        scope = self.scope(row.organization_id, lock=lock)
        role = ScopedRole(row.role)
        if scope is None or scope.kind != _ROLE_KINDS[role]:
            return None
        return AssignmentSnapshot(row.id, row.user_id, role, scope)

    def membership(
        self, membership_id: UUID, user_id: UUID, *, now: datetime, lock: bool = False
    ) -> MembershipSnapshot | None:
        clock = _aware(now)
        statement = select(Membership).where(
            Membership.id == membership_id,
            Membership.user_id == user_id,
            Membership.state == "active",
            Membership.starts_at <= clock,
            or_(Membership.expires_at.is_(None), Membership.expires_at > clock),
        )
        if lock:
            statement = statement.with_for_update(read=True)
        row = self.session.scalar(statement.execution_options(populate_existing=True))
        if row is None:
            return None
        scope = self.scope(row.group_id or row.cbo_id)
        if scope is None or row.cbo_id not in scope.ancestry:
            return None
        return MembershipSnapshot(row.id, row.user_id, row.cbo_id, row.group_id, scope)

    def current_membership(
        self, user_id: UUID, *, now: datetime, lock: bool = False
    ) -> MembershipSnapshot | None:
        clock = _aware(now)
        statement = (
            select(Membership.id)
            .where(
                Membership.user_id == user_id,
                Membership.state == "active",
                Membership.starts_at <= clock,
                or_(Membership.expires_at.is_(None), Membership.expires_at > clock),
            )
            .order_by(Membership.id)
            .limit(1)
        )
        if lock:
            statement = statement.with_for_update(read=True)
        membership_id = self.session.scalar(statement)
        if membership_id is None:
            return None
        return self.membership(membership_id, user_id, now=clock)

    def current_assignment(
        self, user_id: UUID, *, now: datetime, lock: bool = False
    ) -> AssignmentSnapshot | None:
        clock = _aware(now)
        statement = (
            select(AdminAssignment.id)
            .where(
                AdminAssignment.user_id == user_id,
                AdminAssignment.state == "active",
                AdminAssignment.starts_at <= clock,
                or_(AdminAssignment.expires_at.is_(None), AdminAssignment.expires_at > clock),
            )
            .order_by(AdminAssignment.id)
            .limit(1)
        )
        if lock:
            statement = statement.with_for_update(read=True)
        assignment_id = self.session.scalar(statement)
        if assignment_id is None:
            return None
        return self.assignment(assignment_id, user_id, now=clock)

    def assignments_for_scope(
        self,
        organization_id: UUID,
        role: ScopedRole,
        *,
        now: datetime,
        lock: bool = False,
    ) -> tuple[AssignmentSnapshot, ...]:
        clock = _aware(now)
        statement = (
            select(AdminAssignment.id)
            .where(
                AdminAssignment.organization_id == organization_id,
                AdminAssignment.role == role.value,
                AdminAssignment.state == "active",
                AdminAssignment.starts_at <= clock,
                or_(AdminAssignment.expires_at.is_(None), AdminAssignment.expires_at > clock),
            )
            .order_by(AdminAssignment.id)
        )
        if lock:
            statement = statement.with_for_update(read=True)
        snapshots: list[AssignmentSnapshot] = []
        for assignment_id in self.session.scalars(statement):
            row = self.session.get(AdminAssignment, assignment_id)
            if row is None:
                continue
            snapshot = self.assignment(assignment_id, row.user_id, now=clock, lock=lock)
            if snapshot is not None and snapshot.scope.organization_id == organization_id:
                snapshots.append(snapshot)
        return tuple(snapshots)

    def executive_appointment(
        self,
        membership_id: UUID,
        user_id: UUID,
        organization_id: UUID,
        *,
        now: datetime,
        lock: bool = False,
    ) -> ExecutiveAppointmentSnapshot | None:
        clock = _aware(now)
        statement = (
            select(ExecutiveAppointment)
            .where(
                ExecutiveAppointment.membership_id == membership_id,
                ExecutiveAppointment.member_user_id == user_id,
                ExecutiveAppointment.organization_id == organization_id,
                ExecutiveAppointment.state == "active",
                ExecutiveAppointment.appointed_at <= clock,
                or_(
                    ExecutiveAppointment.revoked_at.is_(None),
                    ExecutiveAppointment.revoked_at > clock,
                ),
            )
            .execution_options(populate_existing=True)
        )
        if lock:
            statement = statement.with_for_update(read=True)
        row = self.session.scalar(statement)
        if row is None:
            return None
        return ExecutiveAppointmentSnapshot(
            row.id,
            row.membership_id,
            row.member_user_id,
            row.organization_id,
            ExecutiveOffice(row.office),
        )


def _authorize(
    session: Session,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    action: str,
    scope: OrganizationScope | None,
) -> None:
    if (
        actor.audience != Audience.ADMIN
        or actor.purpose != SessionPurpose.BUSINESS
        or actor.expires_at <= _clock(session)
    ):
        raise OrganizationDenied("Current Admin business session required")
    resource = ResourceScope(
        resource_type="organization",
        resource_id=scope.organization_id if scope else None,
        organization_id=scope.organization_id if scope else None,
        tenant_id=scope.foundation_id if scope else None,
    )
    if not authorizer.authorize(actor, action, resource):
        raise OrganizationDenied("Permission denied")


def _required_scope(session: Session, organization_id: UUID) -> OrganizationScope:
    scope = _scope(session, organization_id, lock=True)
    if scope is None:
        raise OrganizationInvalid("Organization scope is unavailable")
    return scope


def lock_assignment_foundation_changes(session: Session, assignment_id: UUID) -> UUID | None:
    """Serialize staff changes by source Foundation before they lock assignment rows."""
    require_transaction(session)
    organization_id = session.scalar(
        select(AdminAssignment.organization_id).where(AdminAssignment.id == assignment_id)
    )
    if organization_id is None:
        return None
    scope = _scope(session, organization_id)
    if scope is None:
        return None
    lock_key = f"uvse.foundation_assignment_change:{scope.foundation_id}"
    # A transaction advisory lock avoids upgrading the Foundation's shared
    # hierarchy lock after session or assignment rows have already been read.
    session.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(lock_key, 0))))
    return scope.foundation_id


def _guard_last_foundation_admin(
    session: Session,
    *,
    row: AdminAssignment,
    scope: OrganizationScope,
    now: datetime,
    identity_eligibility: FoundationAdminIdentityEligibility | None,
) -> None:
    if (
        row.role != ScopedRole.FOUNDATION_ADMIN.value
        or scope.kind is not OrganizationKind.FOUNDATION
        or row.state != "active"
        or row.starts_at > now
        or (row.expires_at is not None and row.expires_at <= now)
    ):
        return
    if identity_eligibility is None:
        raise OrganizationInvalid("foundation_admin_eligibility_unavailable")
    eligible_assignment_count = 0
    target_is_eligible = False
    candidates = session.execute(
        select(AdminAssignment.id, AdminAssignment.user_id)
        .join(Organization, Organization.id == AdminAssignment.organization_id)
        .where(
            AdminAssignment.organization_id == scope.foundation_id,
            AdminAssignment.scope_kind == OrganizationKind.FOUNDATION.value,
            AdminAssignment.role == ScopedRole.FOUNDATION_ADMIN.value,
            AdminAssignment.state == "active",
            AdminAssignment.starts_at <= now,
            or_(AdminAssignment.expires_at.is_(None), AdminAssignment.expires_at > now),
            Organization.kind == OrganizationKind.FOUNDATION.value,
            Organization.state == "active",
        )
    )
    for assignment_id, user_id in candidates:
        if not identity_eligibility.is_active_identity(user_id, now=now):
            continue
        eligible_assignment_count += 1
        target_is_eligible = target_is_eligible or assignment_id == row.id
        if eligible_assignment_count > 1:
            return
    if target_is_eligible:
        raise LastFoundationAdminConflict("last_foundation_admin_required")


def _required_restore_parent_scope(
    session: Session,
    parent_id: UUID,
    expected_parent_kind: OrganizationKind,
) -> OrganizationScope:
    try:
        scope = _required_scope(session, parent_id)
    except OrganizationInvalid as error:
        raise OrganizationRestoreBlocked(["inactive_ancestor_organizations"]) from error
    if scope.kind != expected_parent_kind:
        raise OrganizationInvalid("Organization parent is unavailable")
    return scope


def _effects(
    session: Session,
    *,
    actor: AuthenticatedActor,
    request_id: UUID,
    action: str,
    event_type: str,
    resource_type: str,
    resource_id: UUID,
    scope_id: UUID,
    state: str,
    version: int = 1,
) -> None:
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        scope_id=scope_id,
        request_id=request_id,
        outcome="success",
        details={"state": state, "version": version},
    )
    enqueue(
        session,
        audit=audit,
        event_type=event_type,
        resource_type=resource_type,
        resource_id=resource_id,
    )


def create_organization(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    kind: OrganizationKind,
    name: str,
    parent_id: UUID | None = None,
) -> Organization:
    require_transaction(session)
    name = name.strip()
    if not name or len(name) > 160:
        raise OrganizationInvalid("Organization name must contain 1 to 160 characters")
    parent_kind = _PARENT_KINDS[kind]
    scope: OrganizationScope | None = None
    if parent_kind is None:
        if parent_id is not None:
            raise OrganizationInvalid("Foundation cannot have a parent")
    else:
        if parent_id is None:
            raise OrganizationInvalid("Parent organization required")
        scope = _required_scope(session, parent_id)
        if scope.kind != parent_kind:
            raise OrganizationInvalid("Incorrect parent organization kind")
    create_action = (
        "organizations.create" if scope is None else f"organizations.create.{kind.value}"
    )
    _authorize(session, actor, authorizer, create_action, scope)
    row = Organization(
        kind=kind.value,
        name=name,
        parent_id=parent_id,
        parent_kind=parent_kind.value if parent_kind else None,
    )
    with session.begin_nested():
        session.add(row)
        session.flush()
        _authorize(session, actor, authorizer, create_action, scope)
        _effects(
            session,
            actor=actor,
            request_id=request_id,
            action="organizations.create",
            event_type="organization.created",
            resource_type="organization",
            resource_id=row.id,
            scope_id=row.id,
            state=row.state,
        )
        _authorize(session, actor, authorizer, create_action, scope)
    return row


def update_organization(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    organization_id: UUID,
    expected_version: int,
    name: str,
    contact_name: str | None,
    contact_email: str | None,
    contact_phone: str | None,
    contact_public: bool,
) -> Organization:
    require_transaction(session)
    row = session.scalar(
        select(Organization)
        .where(Organization.id == organization_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None or row.state != "active":
        raise OrganizationInvalid("Organization scope is unavailable")
    scope = _required_scope(session, organization_id)
    action = f"organizations.update.{row.kind}"
    _authorize(session, actor, authorizer, action, scope)
    if row.version != expected_version:
        raise OrganizationRevisionConflict("organization_revision_conflict")
    normalized_name = name.strip()
    if not normalized_name or len(normalized_name) > 160:
        raise OrganizationInvalid("Organization name must contain 1 to 160 characters")
    email = contact_email.strip().lower() if contact_email else None
    if email is not None and (len(email) > 254 or "@" not in email):
        raise OrganizationInvalid("Organization contact email is invalid")
    normalized_contact_name = contact_name.strip() if contact_name else None
    normalized_phone = contact_phone.strip() if contact_phone else None
    if normalized_contact_name == "":
        normalized_contact_name = None
    if normalized_phone == "":
        normalized_phone = None
    row.name = normalized_name
    row.contact_name = normalized_contact_name
    row.contact_email = email
    row.contact_phone = normalized_phone
    row.contact_public = contact_public
    row.version += 1
    session.flush()
    _authorize(session, actor, authorizer, action, scope)
    _effects(
        session,
        actor=actor,
        request_id=request_id,
        action=action,
        event_type="organization.updated",
        resource_type="organization",
        resource_id=row.id,
        scope_id=row.id,
        state=row.state,
        version=row.version,
    )
    return row


def _descendant_ids(session: Session, root_id: UUID) -> list[UUID]:
    found = [root_id]
    frontier = [root_id]
    while frontier:
        children = list(
            session.scalars(
                select(Organization.id)
                .where(Organization.parent_id.in_(frontier))
                .order_by(Organization.id)
            )
        )
        frontier = [child_id for child_id in children if child_id not in found]
        found.extend(frontier)
    return found


def archive_organization(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    organization_id: UUID,
    expected_version: int,
    invitation_guard: OrganizationInvitationGuard,
) -> Organization:
    require_transaction(session)
    row = session.scalar(
        select(Organization)
        .where(Organization.id == organization_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None or row.state != "active":
        raise OrganizationInvalid("Organization scope is unavailable")
    scope = _required_scope(session, organization_id)
    action = f"organizations.archive.{row.kind}"
    _authorize(session, actor, authorizer, action, scope)
    if row.version != expected_version:
        raise OrganizationRevisionConflict("organization_revision_conflict")

    ids = _descendant_ids(session, organization_id)
    now = _clock(session)
    blockers: list[str] = []
    if not (
        organization_wallets_clear_for_archive(session, organization_ids=ids)
        and organization_savings_clear_for_archive(session, organization_ids=ids)
    ):
        blockers.append("outstanding_wallet_balance")
    if (
        session.scalar(
            select(Organization.id)
            .where(
                Organization.parent_id == organization_id,
                Organization.state == "active",
            )
            .limit(1)
        )
        is not None
    ):
        blockers.append("active_child_organizations")
    if (
        session.scalar(
            select(AdminAssignment.id)
            .where(
                AdminAssignment.organization_id.in_(ids),
                AdminAssignment.state.in_(("pending", "active")),
                AdminAssignment.starts_at <= now,
                or_(AdminAssignment.expires_at.is_(None), AdminAssignment.expires_at > now),
            )
            .limit(1)
        )
        is not None
    ):
        blockers.append("current_staff_assignments")
    if (
        session.scalar(
            select(Membership.id)
            .where(
                Membership.cbo_id.in_(ids) | Membership.group_id.in_(ids),
                Membership.state.in_(("pending", "active")),
                Membership.starts_at <= now,
                or_(Membership.expires_at.is_(None), Membership.expires_at > now),
            )
            .limit(1)
        )
        is not None
    ):
        blockers.append("current_memberships")
    if invitation_guard.has_pending_for_organizations(ids, now):
        blockers.append("pending_invitations")
    if blockers:
        raise OrganizationArchiveBlocked(blockers)

    # Blocker scans and lock waits can outlive the authorization read. Re-read
    # the selected authority before changing hierarchy state.
    _authorize(session, actor, authorizer, action, scope)
    row.state = "inactive"
    row.version += 1
    session.flush()
    _effects(
        session,
        actor=actor,
        request_id=request_id,
        action=action,
        event_type="organization.archived",
        resource_type="organization",
        resource_id=row.id,
        scope_id=row.id,
        state=row.state,
        version=row.version,
    )
    return row


def restore_organization(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    organization_id: UUID,
    expected_version: int,
) -> Organization:
    """Restore one archived organization under its current archive authority."""
    require_transaction(session)
    row = session.scalar(
        select(Organization)
        .where(Organization.id == organization_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None or row.state != "inactive":
        raise OrganizationInvalid("Inactive organization is unavailable")

    kind = OrganizationKind(row.kind)
    authorization_action = f"organizations.archive.{kind}"
    expected_parent_kind = _PARENT_KINDS[kind]
    parent_id: UUID | None = None
    if expected_parent_kind is None:
        if row.parent_id is not None or row.parent_kind is not None:
            raise OrganizationInvalid("Foundation hierarchy is unavailable")
        if authorization_action not in PLATFORM_PERMISSIONS or any(
            authorization_action in permissions for permissions in ROLE_PERMISSIONS.values()
        ):
            raise OrganizationDenied("Foundation archive authority is not platform-only")
        # Platform grants are checked globally through the same current-grant
        # path used by workspace bootstrap and root organization operations.
        _authorize(session, actor, authorizer, "organizations.create", None)
        scope_id = row.id
    else:
        if row.parent_id is None or row.parent_kind != expected_parent_kind.value:
            raise OrganizationInvalid("Organization hierarchy is unavailable")
        parent_id = row.parent_id
        parent_scope = _required_restore_parent_scope(session, parent_id, expected_parent_kind)
        _authorize(session, actor, authorizer, authorization_action, parent_scope)
        scope_id = row.id

    if row.version != expected_version:
        raise OrganizationRevisionConflict("organization_revision_conflict")

    organization_ids = _descendant_ids(session, row.id)
    descendants = organization_ids[1:]
    now = _clock(session)
    blockers: list[str] = []
    if (
        session.scalar(
            select(AdminAssignment.id)
            .where(
                AdminAssignment.organization_id.in_(organization_ids),
                AdminAssignment.state.in_(("pending", "active")),
                or_(AdminAssignment.expires_at.is_(None), AdminAssignment.expires_at > now),
            )
            .limit(1)
        )
        is not None
    ):
        blockers.append("unresolved_staff_assignments")
    if (
        session.scalar(
            select(Membership.id)
            .where(
                Membership.cbo_id.in_(organization_ids) | Membership.group_id.in_(organization_ids),
                Membership.state.in_(("pending", "active")),
                or_(Membership.expires_at.is_(None), Membership.expires_at > now),
            )
            .limit(1)
        )
        is not None
    ):
        blockers.append("unresolved_memberships")
    active_descendant = (
        session.scalar(
            select(Organization.id)
            .where(Organization.id.in_(descendants), Organization.state == "active")
            .limit(1)
        )
        if descendants
        else None
    )
    if active_descendant is not None:
        blockers.append("active_descendant_organizations")
    if blockers:
        raise OrganizationRestoreBlocked(blockers)

    # Revalidate the selected authority after hierarchy reads and lock waits.
    if parent_id is None:
        _authorize(session, actor, authorizer, "organizations.create", None)
    else:
        if expected_parent_kind is None:
            raise OrganizationInvalid("Organization parent is unavailable")
        current_parent_scope = _required_restore_parent_scope(
            session, parent_id, expected_parent_kind
        )
        _authorize(session, actor, authorizer, authorization_action, current_parent_scope)
    row.state = "active"
    row.version += 1
    session.flush()
    _effects(
        session,
        actor=actor,
        request_id=request_id,
        action=f"organizations.restore.{kind}",
        event_type="organization.restored",
        resource_type="organization",
        resource_id=row.id,
        scope_id=scope_id,
        state=row.state,
        version=row.version,
    )
    return row


def _validity(starts_at: datetime | None, expires_at: datetime | None) -> None:
    if starts_at is not None:
        _aware(starts_at)
    if expires_at is not None:
        _aware(expires_at)
    if starts_at is not None and expires_at is not None and expires_at <= starts_at:
        raise OrganizationInvalid("Expiry must follow assignment start")


def provision_assignment(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    user_id: UUID,
    organization_id: UUID,
    role: ScopedRole,
    starts_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> AdminAssignment:
    require_transaction(session)
    scope = _required_scope(session, organization_id)
    if scope.kind != _ROLE_KINDS[role]:
        raise OrganizationInvalid("Role does not match organization kind")
    _authorize(session, actor, authorizer, f"assignments.grant.{role}", scope)
    start = starts_at if starts_at is not None else _clock(session)
    _validity(start, expires_at)
    row = AdminAssignment(
        user_id=user_id,
        organization_id=organization_id,
        scope_kind=scope.kind.value,
        role=role.value,
        state="pending",
        starts_at=start,
        expires_at=expires_at,
    )
    # INSERT can wait on a target identity FK or a concurrent unique row.
    # Revalidate afterward; a caught denial must not commit the inserted row.
    with session.begin_nested():
        session.add(row)
        session.flush()
        _authorize(session, actor, authorizer, f"assignments.grant.{role}", scope)
        _effects(
            session,
            actor=actor,
            request_id=request_id,
            action=f"assignments.grant.{role}",
            event_type="assignment.provisioned",
            resource_type="admin_assignment",
            resource_id=row.id,
            scope_id=organization_id,
            state="pending",
        )
    return row


def provision_membership(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    user_id: UUID,
    cbo_id: UUID,
    group_id: UUID | None = None,
    starts_at: datetime | None = None,
    expires_at: datetime | None = None,
) -> Membership:
    require_transaction(session)
    scope = _required_scope(session, group_id or cbo_id)
    if group_id is None:
        if scope.kind is not OrganizationKind.CBO:
            raise OrganizationInvalid("Membership requires a CBO")
    elif (
        scope.kind is not OrganizationKind.GROUP
        or len(scope.ancestry) < 2
        or scope.ancestry[1] != cbo_id
    ):
        raise OrganizationInvalid("Membership Group must belong to its CBO")
    _authorize(session, actor, authorizer, "memberships.manage", scope)
    start = starts_at if starts_at is not None else _clock(session)
    _validity(start, expires_at)
    row = Membership(
        user_id=user_id,
        cbo_id=cbo_id,
        group_id=group_id,
        group_parent_id=cbo_id if group_id else None,
        state="pending",
        starts_at=start,
        expires_at=expires_at,
    )
    # INSERT can wait on a target identity FK or a concurrent unique row.
    # Revalidate afterward; a caught denial must not commit the inserted row.
    with session.begin_nested():
        session.add(row)
        session.flush()
        _authorize(session, actor, authorizer, "memberships.manage", scope)
        _effects(
            session,
            actor=actor,
            request_id=request_id,
            action="memberships.manage",
            event_type="membership.provisioned",
            resource_type="membership",
            resource_id=row.id,
            scope_id=scope.organization_id,
            state="pending",
        )
    return row


def revoke_assignment(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    assignment_id: UUID,
    expected_version: int,
    identity_eligibility: FoundationAdminIdentityEligibility | None = None,
) -> AdminAssignment:
    require_transaction(session)
    locked_foundation_id = lock_assignment_foundation_changes(session, assignment_id)
    row = session.scalar(
        select(AdminAssignment)
        .where(AdminAssignment.id == assignment_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None:
        raise OrganizationInvalid("Assignment unavailable")
    if row.user_id == actor.user_id:
        raise OrganizationDenied("An administrator cannot revoke their current assignment")
    scope = _required_scope(session, row.organization_id)
    if locked_foundation_id is not None and scope.foundation_id != locked_foundation_id:
        raise AssignmentRevisionConflict("assignment_revision_conflict")
    action = f"assignments.revoke.{row.role}"
    _authorize(session, actor, authorizer, action, scope)
    if row.version != expected_version:
        raise AssignmentRevisionConflict("assignment_revision_conflict")
    if row.state != "revoked":
        clock = _clock(session)
        _guard_last_foundation_admin(
            session,
            row=row,
            scope=scope,
            now=clock,
            identity_eligibility=identity_eligibility,
        )
        row.state = "revoked"
        row.revoked_at = clock
        row.version += 1
        session.flush()
        _effects(
            session,
            actor=actor,
            request_id=request_id,
            action=action,
            event_type="assignment.revoked",
            resource_type="admin_assignment",
            resource_id=row.id,
            scope_id=scope.organization_id,
            state="revoked",
            version=row.version,
        )
    return row


@dataclass(frozen=True, slots=True)
class AssignmentRoleChangeResult:
    assignment: AdminAssignment
    audit_record_id: UUID
    source_organization_id: UUID


def change_assignment_role(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    assignment_id: UUID,
    expected_version: int,
    organization_id: UUID,
    role: ScopedRole,
    identity_eligibility: FoundationAdminIdentityEligibility | None = None,
) -> AssignmentRoleChangeResult:
    require_transaction(session)
    locked_foundation_id = lock_assignment_foundation_changes(session, assignment_id)
    row = session.scalar(
        select(AdminAssignment)
        .where(AdminAssignment.id == assignment_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None or row.user_id == actor.user_id:
        raise OrganizationDenied("Assignment is unavailable to this administrator")

    source_scope = _required_scope(session, row.organization_id)
    if locked_foundation_id is not None and source_scope.foundation_id != locked_foundation_id:
        raise AssignmentRevisionConflict("assignment_revision_conflict")
    destination_scope = _required_scope(session, organization_id)
    source_role = ScopedRole(row.role)
    destination_role = ScopedRole(role)
    _authorize(session, actor, authorizer, f"assignments.revoke.{source_role}", source_scope)
    _authorize(
        session,
        actor,
        authorizer,
        f"assignments.grant.{destination_role}",
        destination_scope,
    )

    if row.version != expected_version:
        raise AssignmentRevisionConflict("assignment_revision_conflict")
    clock = _clock(session)
    if (
        row.state != "active"
        or row.starts_at > clock
        or (row.expires_at is not None and row.expires_at <= clock)
    ):
        raise OrganizationInvalid("assignment_unavailable")
    if destination_scope.kind != _ROLE_KINDS[destination_role]:
        raise OrganizationInvalid("assignment_role_scope_invalid")
    if row.organization_id == organization_id and row.role == destination_role.value:
        raise OrganizationInvalid("assignment_change_noop")
    _guard_last_foundation_admin(
        session,
        row=row,
        scope=source_scope,
        now=clock,
        identity_eligibility=identity_eligibility,
    )

    next_version = row.version + 1
    try:
        with session.begin_nested():
            row.organization_id = destination_scope.organization_id
            row.scope_kind = destination_scope.kind.value
            row.role = destination_role.value
            row.version = next_version
            try:
                session.flush()
            except IntegrityError as error:
                constraint_name = getattr(
                    getattr(error.orig, "diag", None), "constraint_name", None
                )
                if constraint_name != "uq_admin_assignment_current":
                    raise
                raise AssignmentRoleChangeConflict("assignment_conflict") from error

            # An update can wait on a uniqueness conflict. Recheck both grants
            # after the wait before allowing the assignment and evidence to commit.
            _authorize(
                session, actor, authorizer, f"assignments.revoke.{source_role}", source_scope
            )
            _authorize(
                session,
                actor,
                authorizer,
                f"assignments.grant.{destination_role}",
                destination_scope,
            )
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="assignments.role_changed",
                resource_type="admin_assignment",
                resource_id=row.id,
                scope_id=source_scope.organization_id,
                request_id=request_id,
                outcome="success",
                details={
                    "from_organization_id": str(source_scope.organization_id),
                    "from_role": source_role.value,
                    "state": row.state,
                    "to_organization_id": str(destination_scope.organization_id),
                    "to_role": destination_role.value,
                    "version": row.version,
                },
            )
            enqueue(
                session,
                audit=audit,
                event_type="assignment.role_changed",
                resource_type="admin_assignment",
                resource_id=row.id,
            )
    except AssignmentRoleChangeConflict:
        raise

    return AssignmentRoleChangeResult(row, audit.id, source_scope.organization_id)


def revoke_membership(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    membership_id: UUID,
    expected_version: int,
) -> Membership:
    require_transaction(session)
    row = session.scalar(
        select(Membership)
        .where(Membership.id == membership_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None:
        raise OrganizationInvalid("Membership unavailable")
    scope = _required_scope(session, row.group_id or row.cbo_id)
    _authorize(session, actor, authorizer, "memberships.end", scope)
    if row.version != expected_version:
        raise MembershipRevisionConflict("membership_revision_conflict")
    if row.state != "revoked":
        clock = _clock(session)  # Sample before changing state: queries may autoflush.
        requests = session.scalars(
            select(GroupPlacementRequest)
            .where(
                GroupPlacementRequest.membership_id == row.id,
                GroupPlacementRequest.state == "pending",
            )
            .with_for_update()
        ).all()
        for placement_request in requests:
            placement_request.state = "cancelled"
            placement_request.decided_at = clock
            placement_request.decided_by = actor.user_id
            placement_request.version += 1
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="group_placement_request.cancelled",
                resource_type="group_placement_request",
                resource_id=placement_request.id,
                scope_id=placement_request.group_id,
                request_id=request_id,
                outcome="success",
                details={"state": "cancelled", "version": placement_request.version},
            )
            enqueue(
                session,
                audit=audit,
                event_type="group_placement_request.cancelled",
                resource_type="group_placement_request",
                resource_id=placement_request.id,
            )
        appointments = session.scalars(
            select(ExecutiveAppointment)
            .where(
                ExecutiveAppointment.membership_id == row.id,
                ExecutiveAppointment.state == "active",
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        ).all()
        for appointment in appointments:
            appointment.state = "revoked"
            appointment.revoked_at = clock
            appointment.version += 1
            _effects(
                session,
                actor=actor,
                request_id=request_id,
                action="executives.revoked_membership_end",
                event_type="executive.revoked",
                resource_type="executive_appointment",
                resource_id=appointment.id,
                scope_id=appointment.organization_id,
                state="revoked",
                version=appointment.version,
            )
        row.state = "revoked"
        row.revoked_at = clock
        row.version += 1
        session.flush()
        _effects(
            session,
            actor=actor,
            request_id=request_id,
            action="memberships.end",
            event_type="membership.revoked",
            resource_type="membership",
            resource_id=row.id,
            scope_id=scope.organization_id,
            state="revoked",
            version=row.version,
        )
    return row


def _lock_membership_for_lifecycle(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    membership_id: UUID,
    permission: str,
    session_access: MembershipSessionAccess,
) -> tuple[Membership, OrganizationScope, LockedMembershipSessions]:
    """Lock Client identity, its membership sessions, then the membership row."""
    candidate = session.get(Membership, membership_id, populate_existing=True)
    if candidate is None:
        raise OrganizationInvalid("Membership unavailable")
    initial_scope = _scope(session, candidate.group_id or candidate.cbo_id)
    if initial_scope is None:
        raise OrganizationInvalid("Organization scope is unavailable")
    _authorize(session, actor, authorizer, permission, initial_scope)

    identity_id = candidate.user_id
    locked_sessions = session_access.lock(identity_id, membership_id)
    row = session.scalar(
        select(Membership)
        .where(Membership.id == membership_id, Membership.user_id == identity_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None:
        raise OrganizationInvalid("Membership unavailable")
    scope = _required_scope(session, row.group_id or row.cbo_id)
    _authorize(session, actor, authorizer, permission, scope)
    return row, scope, locked_sessions


def suspend_membership(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    membership_id: UUID,
    expected_version: int,
    session_access: MembershipSessionAccess,
) -> Membership:
    require_transaction(session)
    row, scope, sessions = _lock_membership_for_lifecycle(
        session,
        actor=actor,
        authorizer=authorizer,
        membership_id=membership_id,
        permission="memberships.suspend",
        session_access=session_access,
    )
    if row.version != expected_version:
        raise MembershipRevisionConflict("membership_revision_conflict")
    if row.state == "revoked":
        raise MembershipLifecycleConflict("membership_state_conflict")
    if row.state == "active":
        clock = _clock(session)
        row.state = "suspended"
        row.version += 1
        sessions.revoke(clock=clock, reason="security_changed")
        session.flush()
        _effects(
            session,
            actor=actor,
            request_id=request_id,
            action="memberships.suspend",
            event_type="membership.suspended",
            resource_type="membership",
            resource_id=row.id,
            scope_id=scope.organization_id,
            state="suspended",
            version=row.version,
        )
    elif row.state != "suspended":
        raise MembershipLifecycleConflict("membership_state_conflict")
    return row


def reactivate_membership(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    membership_id: UUID,
    expected_version: int,
    session_access: MembershipSessionAccess,
) -> Membership:
    require_transaction(session)
    row, scope, _sessions = _lock_membership_for_lifecycle(
        session,
        actor=actor,
        authorizer=authorizer,
        membership_id=membership_id,
        permission="memberships.reactivate",
        session_access=session_access,
    )
    if row.version != expected_version:
        raise MembershipRevisionConflict("membership_revision_conflict")
    if row.state == "active":
        return row
    if row.state != "suspended":
        raise MembershipLifecycleConflict("membership_state_conflict")

    row.state = "active"
    row.version += 1
    session.flush()
    _effects(
        session,
        actor=actor,
        request_id=request_id,
        action="memberships.reactivate",
        event_type="membership.reactivated",
        resource_type="membership",
        resource_id=row.id,
        scope_id=scope.organization_id,
        state="active",
        version=row.version,
    )
    return row


def appoint_executive(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    organization_id: UUID,
    membership_id: UUID,
    office: ExecutiveOffice,
    expected_version: int | None,
    identity_eligibility: MemberIdentityEligibility,
) -> ExecutiveAppointment:
    """Appoint or change one active member office in an exact CBO or Group."""
    require_transaction(session)
    membership = session.scalar(
        select(Membership)
        .where(Membership.id == membership_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    scope = _required_scope(session, organization_id)
    if scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}:
        raise OrganizationInvalid("executive_organization_invalid")
    _authorize(session, actor, authorizer, "executives.manage", scope)
    clock = _clock(session)
    organization = session.scalar(
        select(Organization).where(Organization.id == organization_id).with_for_update()
    )
    if (
        membership is None
        or organization is None
        or membership.state != "active"
        or membership.starts_at > clock
        or (membership.expires_at is not None and membership.expires_at <= clock)
        or not identity_eligibility.is_active_client_member(membership.user_id, now=clock)
        or (scope.kind is OrganizationKind.CBO and membership.cbo_id != organization_id)
        or (scope.kind is OrganizationKind.GROUP and membership.group_id != organization_id)
    ):
        raise OrganizationInvalid("executive_membership_unavailable")
    current = session.scalar(
        select(ExecutiveAppointment)
        .where(
            ExecutiveAppointment.membership_id == membership_id,
            ExecutiveAppointment.organization_id == organization_id,
            ExecutiveAppointment.state == "active",
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if current is not None:
        if expected_version is None:
            raise ExecutiveAppointmentRevisionConflict("executive_version_required")
        if current.version != expected_version:
            raise ExecutiveAppointmentRevisionConflict("executive_revision_conflict")
        if current.office == office.value:
            return current
        current.state = "revoked"
        current.revoked_at = clock
        current.version += 1
        session.flush()
        _effects(
            session,
            actor=actor,
            request_id=request_id,
            action="executives.office_changed",
            event_type="executive.revoked",
            resource_type="executive_appointment",
            resource_id=current.id,
            scope_id=organization_id,
            state="revoked",
            version=current.version,
        )
    elif expected_version is not None:
        raise ExecutiveAppointmentRevisionConflict("executive_revision_conflict")

    appointment = ExecutiveAppointment(
        membership_id=membership.id,
        member_user_id=membership.user_id,
        organization_id=organization_id,
        organization_kind=scope.kind.value,
        office=office.value,
        state="active",
        appointed_by=actor.user_id,
        appointed_at=clock,
    )
    try:
        with session.begin_nested():
            session.add(appointment)
            session.flush()
    except IntegrityError as error:
        raise ExecutiveAppointmentConflict("executive_office_unavailable") from error
    _effects(
        session,
        actor=actor,
        request_id=request_id,
        action="executives.appointed",
        event_type="executive.appointed",
        resource_type="executive_appointment",
        resource_id=appointment.id,
        scope_id=organization_id,
        state="active",
        version=appointment.version,
    )
    return appointment


def demote_executive(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    appointment_id: UUID,
    expected_version: int,
) -> ExecutiveAppointment:
    """Demote an appointed Client member while preserving the history row."""
    require_transaction(session)
    membership_id = session.scalar(
        select(ExecutiveAppointment.membership_id).where(ExecutiveAppointment.id == appointment_id)
    )
    if membership_id is None:
        raise OrganizationInvalid("executive_appointment_unavailable")
    membership = session.scalar(
        select(Membership)
        .where(Membership.id == membership_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    row = session.scalar(
        select(ExecutiveAppointment)
        .where(ExecutiveAppointment.id == appointment_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None or membership is None:
        raise OrganizationInvalid("executive_appointment_unavailable")
    scope = _required_scope(session, row.organization_id)
    _authorize(session, actor, authorizer, "executives.manage", scope)
    if row.version != expected_version:
        raise ExecutiveAppointmentRevisionConflict("executive_revision_conflict")
    if row.state == "active":
        clock = _clock(session)  # Sample before mutation: the clock query can autoflush.
        row.state = "revoked"
        row.revoked_at = clock
        row.version += 1
        session.flush()
        _effects(
            session,
            actor=actor,
            request_id=request_id,
            action="executives.demoted",
            event_type="executive.demoted",
            resource_type="executive_appointment",
            resource_id=row.id,
            scope_id=row.organization_id,
            state="revoked",
            version=row.version,
        )
    return row


def decide_pending_membership(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    membership_id: UUID,
    expected_version: int,
    decision: str,
) -> Membership:
    """Approve or reject a pending CBO admission or initial Group placement."""
    require_transaction(session)
    if decision not in {"approve", "reject"}:
        raise OrganizationInvalid("membership_decision_invalid")
    row = session.scalar(
        select(Membership)
        .where(Membership.id == membership_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None:
        raise OrganizationInvalid("membership_unavailable")
    organization_id = row.group_id or row.cbo_id
    scope = _required_scope(session, organization_id)
    is_group_placement = row.group_id is not None
    action = "placements.review" if is_group_placement else "memberships.approve"
    _authorize(session, actor, authorizer, action, scope)
    if row.version != expected_version:
        raise MembershipRevisionConflict("membership_revision_conflict")
    if row.state != "pending":
        raise OrganizationInvalid("membership_decision_unavailable")
    clock = _clock(session)
    if decision == "approve":
        if row.starts_at > clock or (row.expires_at is not None and row.expires_at <= clock):
            raise OrganizationInvalid("membership_decision_unavailable")
        row.state = "active"
    else:
        row.state = "revoked"
        row.revoked_at = clock
    row.version += 1
    session.flush()
    action_name = "membership.approved" if decision == "approve" else "membership.rejected"
    _effects(
        session,
        actor=actor,
        request_id=request_id,
        action=action_name,
        event_type=action_name,
        resource_type="membership",
        resource_id=row.id,
        scope_id=scope.organization_id,
        state=row.state,
        version=row.version,
    )
    return row


def decide_group_placement_request(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    placement_request_id: UUID,
    expected_version: int,
    decision: str,
) -> GroupPlacementRequest:
    """Review a direct placement or a same-CBO Group transfer request."""
    require_transaction(session)
    if decision not in {"approve", "reject"}:
        raise OrganizationInvalid("membership_decision_invalid")
    row = session.scalar(
        select(GroupPlacementRequest)
        .where(GroupPlacementRequest.id == placement_request_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None:
        raise OrganizationInvalid("membership_decision_unavailable")
    scope = _required_scope(session, row.group_id)
    if scope.kind is not OrganizationKind.GROUP or scope.ancestry[1] != row.cbo_id:
        raise OrganizationInvalid("membership_decision_unavailable")
    _authorize(session, actor, authorizer, "placements.review", scope)
    if row.version != expected_version:
        raise GroupPlacementRevisionConflict("membership_revision_conflict")
    if row.state != "pending":
        raise OrganizationInvalid("membership_decision_unavailable")
    membership = session.scalar(
        select(Membership)
        .where(Membership.id == row.membership_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    is_transfer = row.source_group_id is not None
    if (
        membership is None
        or membership.user_id != row.user_id
        or membership.cbo_id != row.cbo_id
        or membership.state != "active"
        or (
            membership.group_id != row.source_group_id
            if is_transfer
            else membership.group_id is not None
        )
    ):
        raise OrganizationInvalid("membership_decision_unavailable")
    if actor.user_id == membership.user_id:
        raise OrganizationDenied("placement_self_review_denied")
    clock = _clock(session)
    if decision == "approve":
        if is_transfer:
            source_group_id = row.source_group_id
            if source_group_id is None:
                raise GroupTransferBlocked("group_transfer_blocked")
            source_scope = _required_scope(session, source_group_id)
            if (
                source_scope.kind is not OrganizationKind.GROUP
                or source_scope.ancestry[1] != row.cbo_id
                or _group_transfer_has_blockers(
                    session,
                    membership=membership,
                    source_group_id=source_group_id,
                )
            ):
                raise GroupTransferBlocked("group_transfer_blocked")
        membership.group_id = row.group_id
        membership.group_parent_id = row.cbo_id
        membership.version += 1
        row.state = "approved"
        action_name = (
            "group_transfer.approved" if is_transfer else "group_placement_request.approved"
        )
    else:
        row.state = "rejected"
        action_name = (
            "group_transfer.rejected" if is_transfer else "group_placement_request.rejected"
        )
    row.decided_at = clock
    row.decided_by = actor.user_id
    row.version += 1
    session.flush()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action=action_name,
        resource_type="group_placement_request",
        resource_id=row.id,
        scope_id=row.group_id,
        request_id=request_id,
        outcome="success",
        details={
            "state": row.state,
            "version": row.version,
            **(
                {
                    "from_organization_id": str(row.source_group_id),
                    "to_organization_id": str(row.group_id),
                }
                if is_transfer
                else {}
            ),
        },
    )
    enqueue(
        session,
        audit=audit,
        event_type=action_name,
        resource_type="group_placement_request",
        resource_id=row.id,
    )
    return row


def _group_transfer_has_blockers(
    session: Session,
    *,
    membership: Membership,
    source_group_id: UUID,
) -> bool:
    executive_appointment_id = session.scalar(
        select(ExecutiveAppointment.id)
        .where(
            ExecutiveAppointment.membership_id == membership.id,
            ExecutiveAppointment.organization_id == source_group_id,
            ExecutiveAppointment.state == "active",
        )
        .with_for_update(read=True)
        .limit(1)
    )
    return executive_appointment_id is not None or group_membership_has_open_commitments(
        session,
        membership_id=membership.id,
        member_user_id=membership.user_id,
        group_id=source_group_id,
    )


def request_group_transfer(
    session: Session,
    *,
    actor: AuthenticatedActor,
    authorizer: AuthorizationBackend,
    request_id: UUID,
    membership_id: UUID,
    destination_group_id: UUID,
    expected_version: int,
) -> GroupPlacementRequest:
    """Open a same-CBO Group transfer for destination Group Leader review."""
    require_transaction(session)
    membership = session.scalar(
        select(Membership)
        .where(Membership.id == membership_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if membership is None:
        raise OrganizationInvalid("group_transfer_unavailable")

    cbo_scope = _required_scope(session, membership.cbo_id)
    if cbo_scope.kind is not OrganizationKind.CBO:
        raise OrganizationInvalid("group_transfer_unavailable")
    _authorize(session, actor, authorizer, "memberships.manage", cbo_scope)
    if membership.version != expected_version:
        raise MembershipRevisionConflict("membership_revision_conflict")
    if membership.state != "active" or membership.group_id is None:
        raise OrganizationInvalid("group_transfer_unavailable")
    if membership.group_id == destination_group_id:
        raise OrganizationInvalid("group_transfer_destination_invalid")

    source_scope = _required_scope(session, membership.group_id)
    destination_scope = _required_scope(session, destination_group_id)
    if (
        source_scope.kind is not OrganizationKind.GROUP
        or source_scope.ancestry[1] != membership.cbo_id
        or destination_scope.kind is not OrganizationKind.GROUP
        or destination_scope.ancestry[1] != membership.cbo_id
    ):
        raise OrganizationInvalid("group_transfer_destination_invalid")
    if _group_transfer_has_blockers(
        session,
        membership=membership,
        source_group_id=membership.group_id,
    ):
        raise GroupTransferBlocked("group_transfer_blocked")

    pending_id = session.scalar(
        select(GroupPlacementRequest.id)
        .where(
            GroupPlacementRequest.membership_id == membership.id,
            GroupPlacementRequest.state == "pending",
        )
        .with_for_update(read=True)
        .limit(1)
    )
    if pending_id is not None:
        raise GroupTransferBlocked("group_transfer_pending")

    row = GroupPlacementRequest(
        membership_id=membership.id,
        user_id=membership.user_id,
        group_id=destination_group_id,
        source_group_id=membership.group_id,
        cbo_id=membership.cbo_id,
    )
    try:
        with session.begin_nested():
            session.add(row)
            session.flush()
    except IntegrityError as error:
        raise GroupTransferBlocked("group_transfer_pending") from error

    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="group_transfer.requested",
        resource_type="group_placement_request",
        resource_id=row.id,
        scope_id=membership.cbo_id,
        request_id=request_id,
        outcome="success",
        details={
            "from_organization_id": str(membership.group_id),
            "to_organization_id": str(destination_group_id),
            "version": row.version,
        },
    )
    enqueue(
        session,
        audit=audit,
        event_type="group_transfer.requested",
        resource_type="group_placement_request",
        resource_id=row.id,
    )
    return row


class SqlOrganizationEnrollment:
    """Write pending placement using an exact proof-bound invitation capability.

    This has no business-session shortcut. Only the invitation provider can
    validate the recipient and current issuer authority. Caller owns the full
    registration transaction, including identity, consent, evidence and mail.
    """

    def __init__(self, session: Session) -> None:
        self.session = session

    def enroll(
        self,
        *,
        invitation_id: UUID,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
        authority: InvitationPlacementAuthority,
        request_id: UUID,
    ) -> PlacementSnapshot:
        require_transaction(self.session)

        def authorize() -> None:
            if not authority.authorize_placement(
                invitation_id=invitation_id,
                user_id=user_id,
                organization_id=organization_id,
                target_role=target_role,
            ):
                raise OrganizationDenied("Invitation placement denied")

        authorize()
        scope = _required_scope(self.session, organization_id)
        clock = _clock(self.session)
        row: AdminAssignment | Membership
        if target_role == "member":
            if scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}:
                raise OrganizationInvalid("Membership requires CBO or Group")
            group_id = organization_id if scope.kind is OrganizationKind.GROUP else None
            cbo_id = scope.ancestry[1] if group_id is not None else organization_id
            row = Membership(
                user_id=user_id,
                cbo_id=cbo_id,
                group_id=group_id,
                group_parent_id=cbo_id if group_id is not None else None,
                state="pending",
                starts_at=clock,
            )
            placement_type = "membership"
        else:
            try:
                role = ScopedRole(target_role)
            except ValueError:
                raise OrganizationInvalid("Unsupported invited role") from None
            if scope.kind != _ROLE_KINDS[role]:
                raise OrganizationInvalid("Role does not match organization kind")
            row = AdminAssignment(
                user_id=user_id,
                organization_id=organization_id,
                scope_kind=scope.kind.value,
                role=role.value,
                state="pending",
                starts_at=clock,
            )
            placement_type = "admin_assignment"
        with self.session.begin_nested():
            self.session.add(row)
            self.session.flush()
            authorize()  # Insertion may wait on a FK or uniqueness conflict.
            audit = append_audit(
                self.session,
                actor_type="user",
                actor_id=user_id,
                action="invitation.placement_created",
                resource_type=placement_type,
                resource_id=row.id,
                scope_id=organization_id,
                request_id=request_id,
                outcome="success",
                details={"state": "pending"},
            )
            enqueue(
                self.session,
                audit=audit,
                event_type="invitation.placement_created",
                resource_type=placement_type,
                resource_id=row.id,
            )
        return PlacementSnapshot(row.id, placement_type, organization_id)

    def accept_existing(
        self,
        *,
        invitation_id: UUID,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
        authority: InvitationPlacementAuthority,
        request_id: UUID,
    ) -> PlacementSnapshot:
        """Accept a Client invitation through a transaction-bound IAM capability."""
        require_transaction(self.session)

        def authorize() -> None:
            if target_role != "member" or not authority.authorize_client_placement(
                invitation_id=invitation_id,
                user_id=user_id,
                organization_id=organization_id,
                target_role=target_role,
            ):
                raise OrganizationDenied("client_invitation_placement_denied")

        authorize()
        scope = _required_scope(self.session, organization_id)
        if scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}:
            raise OrganizationInvalid("Membership requires CBO or Group")
        cbo_id = (
            scope.ancestry[1] if scope.kind is OrganizationKind.GROUP else scope.organization_id
        )
        clock = _clock(self.session)
        with self.session.begin_nested():
            current = self.session.scalar(
                select(Membership)
                .where(
                    Membership.user_id == user_id,
                    Membership.cbo_id == cbo_id,
                    Membership.state.in_(("pending", "active")),
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if scope.kind is OrganizationKind.GROUP and current is not None:
                if (
                    current.state != "active"
                    or current.group_id is not None
                    or current.starts_at > clock
                    or (current.expires_at is not None and current.expires_at <= clock)
                ):
                    raise OrganizationInvalid("invitation_membership_conflict")
                existing_request = self.session.scalar(
                    select(GroupPlacementRequest.id)
                    .where(
                        GroupPlacementRequest.membership_id == current.id,
                        GroupPlacementRequest.state == "pending",
                    )
                    .with_for_update()
                )
                if existing_request is not None:
                    raise OrganizationInvalid("invitation_membership_conflict")
                placement_request = GroupPlacementRequest(
                    membership_id=current.id,
                    user_id=user_id,
                    group_id=organization_id,
                    cbo_id=cbo_id,
                )
                self.session.add(placement_request)
                self.session.flush()
                audit = append_audit(
                    self.session,
                    actor_type="user",
                    actor_id=user_id,
                    action="invitation.group_placement_requested",
                    resource_type="group_placement_request",
                    resource_id=placement_request.id,
                    scope_id=organization_id,
                    request_id=request_id,
                    outcome="success",
                    details={"state": "pending"},
                )
                enqueue(
                    self.session,
                    audit=audit,
                    event_type="invitation.group_placement_requested",
                    resource_type="group_placement_request",
                    resource_id=placement_request.id,
                )
                authorize()
                return PlacementSnapshot(
                    placement_request.id,
                    "group_placement_request",
                    organization_id,
                    state="active",
                    placement_state="pending_review",
                )
            elif current is not None:
                raise OrganizationInvalid("invitation_membership_conflict")
            else:
                row = Membership(
                    user_id=user_id,
                    cbo_id=cbo_id,
                    group_id=organization_id if scope.kind is OrganizationKind.GROUP else None,
                    group_parent_id=cbo_id if scope.kind is OrganizationKind.GROUP else None,
                    state="pending",
                    starts_at=clock,
                )
                self.session.add(row)
                self.session.flush()
            authorize()
            audit = append_audit(
                self.session,
                actor_type="user",
                actor_id=user_id,
                action="invitation.placement_created",
                resource_type="membership",
                resource_id=row.id,
                scope_id=organization_id,
                request_id=request_id,
                outcome="success",
                details={"state": row.state, "version": row.version},
            )
            enqueue(
                self.session,
                audit=audit,
                event_type="invitation.placement_created",
                resource_type="membership",
                resource_id=row.id,
            )
        return PlacementSnapshot(row.id, "membership", organization_id, row.state)


@dataclass(frozen=True, slots=True)
class _ActivationTarget:
    placement_id: UUID
    placement_type: str
    user_id: UUID
    organization_id: UUID
    target_role: str


def _activation_authorize(
    authority: PlacementActivationAuthority, target: _ActivationTarget
) -> None:
    if not authority.authorize_activation(
        placement_id=target.placement_id,
        placement_type=target.placement_type,
        user_id=target.user_id,
        organization_id=target.organization_id,
        target_role=target.target_role,
    ):
        raise OrganizationDenied("placement_activation_denied")


def _activation_scope(session: Session, organization_id: UUID) -> OrganizationScope:
    before = _scope(session, organization_id)
    if before is None:
        raise OrganizationInvalid("placement_scope_unavailable")
    # Root to leaf is stable for overlapping scopes. Refresh the full ancestry
    # after all waits; a reparented/inactivated scope cannot reuse stale evidence.
    for ancestor_id in reversed(before.ancestry):
        session.scalar(
            select(Organization)
            .where(Organization.id == ancestor_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
    after = _scope(session, organization_id)
    if after is None or after.ancestry != before.ancestry or after.kind != before.kind:
        raise OrganizationInvalid("placement_scope_unavailable")
    return after


class SqlOrganizationActivation:
    """Activate only the original pending placement under a live IAM capability.

    IAM owns identity/session locks and atomic account activation; this provider
    owns hierarchy and placement locks. It never finds an equivalent replacement
    assignment or treats KYC status as authority. Caller owns the outer transaction.
    """

    def __init__(self, session: Session) -> None:
        self.session = session

    def _validate(
        self,
        row: AdminAssignment | Membership | None,
        target: _ActivationTarget,
        scope: OrganizationScope,
        *,
        state: str,
    ) -> AdminAssignment | Membership:
        clock = _clock(self.session)
        if (
            row is None
            or row.id != target.placement_id
            or row.user_id != target.user_id
            or row.state != state
            or row.revoked_at is not None
            or row.starts_at > clock
            or (row.expires_at is not None and row.expires_at <= clock)
        ):
            raise OrganizationInvalid("placement_unavailable")
        if isinstance(row, Membership):
            if (
                target.target_role != "member"
                or (row.group_id or row.cbo_id) != target.organization_id
                or row.cbo_id not in scope.ancestry
                or scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}
                or (row.group_id is not None and row.group_parent_id != row.cbo_id)
            ):
                raise OrganizationInvalid("placement_binding_mismatch")
        else:
            try:
                role = ScopedRole(target.target_role)
            except ValueError:
                raise OrganizationInvalid("placement_binding_mismatch") from None
            if (
                row.role != role
                or row.organization_id != target.organization_id
                or row.scope_kind != scope.kind
                or scope.kind != _ROLE_KINDS[role]
            ):
                raise OrganizationInvalid("placement_binding_mismatch")
        return row

    def _pending(
        self, target: _ActivationTarget, authority: PlacementActivationAuthority
    ) -> tuple[AdminAssignment | Membership, OrganizationScope]:
        require_transaction(self.session)
        if target.placement_type not in {"membership", "admin_assignment"}:
            raise OrganizationInvalid("placement_kind_invalid")
        _activation_authorize(authority, target)
        scope = _activation_scope(self.session, target.organization_id)
        row: AdminAssignment | Membership | None
        if target.placement_type == "membership":
            row = self.session.scalar(
                select(Membership)
                .where(Membership.id == target.placement_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        else:
            row = self.session.scalar(
                select(AdminAssignment)
                .where(AdminAssignment.id == target.placement_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        _activation_authorize(authority, target)
        return self._validate(row, target, scope, state="pending"), scope

    @staticmethod
    def _snapshot(
        row: AdminAssignment | Membership, target: _ActivationTarget, scope: OrganizationScope
    ) -> EnrollmentPlacementSnapshot:
        return EnrollmentPlacementSnapshot(
            row.id,
            target.placement_type,
            row.user_id,
            target.target_role,
            scope,
            row.state,
            row.version,
            row.starts_at,
            row.expires_at,
        )

    def pending(
        self,
        *,
        placement_id: UUID,
        placement_type: str,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
        authority: PlacementActivationAuthority,
    ) -> EnrollmentPlacementSnapshot:
        target = _ActivationTarget(
            placement_id, placement_type, user_id, organization_id, target_role
        )
        row, scope = self._pending(target, authority)
        return self._snapshot(row, target, scope)

    def active(
        self,
        *,
        placement_id: UUID,
        placement_type: str,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
    ) -> EnrollmentPlacementSnapshot:
        """Trusted exact-record reader; the IAM caller separately proves authority."""
        require_transaction(self.session)
        if placement_type not in {"membership", "admin_assignment"}:
            raise OrganizationInvalid("placement_kind_invalid")
        target = _ActivationTarget(
            placement_id, placement_type, user_id, organization_id, target_role
        )
        scope = _activation_scope(self.session, organization_id)
        row: Membership | AdminAssignment | None
        if placement_type == "membership":
            row = self.session.scalar(
                select(Membership)
                .where(Membership.id == placement_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
        else:
            row = self.session.scalar(
                select(AdminAssignment)
                .where(AdminAssignment.id == placement_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
        return self._snapshot(self._validate(row, target, scope, state="active"), target, scope)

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
    ) -> EnrollmentPlacementSnapshot:
        if type(expected_version) is not int or expected_version < 1:
            raise OrganizationInvalid("placement_revision_conflict")
        target = _ActivationTarget(
            placement_id, placement_type, user_id, organization_id, target_role
        )
        row, scope = self._pending(target, authority)
        if row.version != expected_version:
            raise OrganizationInvalid("placement_revision_conflict")
        with self.session.begin_nested():
            row.state = "active"
            row.version += 1
            self.session.flush()
            _activation_authorize(authority, target)
            self._validate(row, target, scope, state="active")
            audit = append_audit(
                self.session,
                actor_type="user",
                actor_id=user_id,
                action="onboarding.placement_activated",
                resource_type=placement_type,
                resource_id=row.id,
                scope_id=organization_id,
                request_id=request_id,
                outcome="success",
                details={"state": "active", "version": row.version},
            )
            enqueue(
                self.session,
                audit=audit,
                event_type="onboarding.placement_activated",
                resource_type=placement_type,
                resource_id=row.id,
            )
            _activation_authorize(authority, target)
            self._validate(row, target, scope, state="active")
        return self._snapshot(row, target, scope)
