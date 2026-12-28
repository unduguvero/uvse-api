"""Audience-scoped community reads derived from current selected authority."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session, aliased

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.sessions.management import SqlMembershipSessionAccess
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.contracts import (
    ExecutiveOffice,
    OrganizationKind,
    OrganizationScope,
    ScopedRole,
)
from uvse_api.domains.organizations.models import (
    AdminAssignment,
    ExecutiveAppointment,
    GroupPlacementRequest,
    Membership,
    Organization,
)
from uvse_api.domains.organizations.service import (
    AssignmentRevisionConflict,
    AssignmentRoleChangeConflict,
    ExecutiveAppointmentConflict,
    ExecutiveAppointmentRevisionConflict,
    GroupPlacementRevisionConflict,
    GroupTransferBlocked,
    LastFoundationAdminConflict,
    MembershipLifecycleConflict,
    MembershipRevisionConflict,
    OrganizationInvalid,
    _clock,
    appoint_executive,
    change_assignment_role,
    decide_group_placement_request,
    decide_pending_membership,
    demote_executive,
    lock_assignment_foundation_changes,
    reactivate_membership,
    request_group_transfer,
    revoke_assignment,
    revoke_membership,
    suspend_membership,
)
from uvse_api.infrastructure.idempotency.service import StoredResult, execute_once

router = APIRouter(
    tags=["Community"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 422, 429, 503)},
)


def _community_action_audit_id(
    session: Session,
    *,
    request_id: UUID,
    action: str,
    resource_id: UUID,
    resource_type: str = "group_placement_request",
) -> UUID:
    audit_id = session.scalar(
        select(AuditRecord.id)
        .where(
            AuditRecord.request_id == request_id,
            AuditRecord.action == action,
            AuditRecord.resource_type == resource_type,
            AuditRecord.resource_id == resource_id,
            AuditRecord.outcome == "success",
        )
        .limit(1)
    )
    if audit_id is None:
        raise JourneyError("community_audit_unavailable", 503)
    return audit_id


def _queue_community_action_notice(
    workflow: CompletionWorkflow,
    *,
    event_id: UUID,
    recipient_id: UUID,
    audience: Audience,
    notice_kind: str,
    resource_id: UUID,
    organization_id: UUID,
    audit_id: UUID,
    resource_type: str = "group_placement_request",
) -> None:
    identity = workflow.session.get(Identity, recipient_id, populate_existing=True)
    if identity is None:
        raise JourneyError("community_notification_recipient_unavailable", 503)
    event = NotificationEvent(
        event_id=event_id,
        recipient_id=recipient_id,
        audience=audience,
        notice_kind=notice_kind,
        resource_type=resource_type,
        resource_id=resource_id,
        organization_id=organization_id,
    )
    NotificationInboxService(workflow.session).enqueue(event, audit_record_id=audit_id)
    workflow.email_queue.enqueue_event_email(
        recipient=identity.email,
        event=event,
        audit_record_id=audit_id,
    )


class CommunityOrganizationView(Contract):
    id: UUID
    kind: OrganizationKind
    name: str
    parent_id: UUID | None
    state: str
    version: int
    contact_name: str | None
    contact_email: str | None
    contact_phone: str | None
    contact_public: bool


class PublishedCommunityContact(Contract):
    name: str | None
    email: str | None
    phone: str | None


class ClientCommunityOrganizationView(Contract):
    id: UUID
    kind: OrganizationKind
    name: str
    parent_id: UUID | None
    public_contact: PublishedCommunityContact | None


class CommunityMemberView(Contract):
    membership_id: UUID
    display_name: Annotated[str, Field(min_length=1, max_length=242)]


class ClientCommunityResponse(Contract):
    cbo: ClientCommunityOrganizationView
    group: ClientCommunityOrganizationView | None
    membership_state: Literal["active"]
    cbo_executive_office: ExecutiveOffice | None
    group_executive_office: ExecutiveOffice | None
    member_directory_state: Literal["not_in_group", "available", "empty"]
    members: list[CommunityMemberView]
    next_cursor: UUID | None


class AdminCommunityResponse(Contract):
    role: Literal["platform_admin", "foundation_admin", "branch_admin", "cbo_admin", "group_leader"]
    scope: CommunityOrganizationView | None
    organizations: list[CommunityOrganizationView]
    next_cursor: UUID | None


class AdminStaffView(Contract):
    assignment_id: UUID
    user_id: UUID
    display_name: str
    email: str
    organization_id: UUID
    organization_name: str
    role: str
    state: str
    version: int
    starts_at: datetime
    expires_at: datetime | None


class AdminStaffResponse(Contract):
    organization_id: UUID
    assignments: list[AdminStaffView]
    next_cursor: UUID | None


class StaffRevokeRequest(Contract):
    expected_version: Annotated[int, Field(strict=True, ge=1)]


class StaffRoleChangeRequest(Contract):
    expected_version: Annotated[int, Field(strict=True, ge=1)]
    organization_id: UUID
    role: ScopedRole


class AdminStaffStateView(Contract):
    assignment_id: UUID
    user_id: UUID
    organization_id: UUID
    role: str
    state: str
    version: int


class AdminPeopleMemberView(Contract):
    membership_id: UUID
    display_name: str
    cbo_id: UUID
    cbo_name: str
    group_id: UUID | None
    organization_name: str
    state: Literal["pending", "active", "suspended", "revoked"]
    version: int
    starts_at: datetime
    expires_at: datetime | None
    executive_appointment_id: UUID | None
    executive_office: ExecutiveOffice | None
    executive_version: int | None


class AdminPeopleResponse(Contract):
    organization_id: UUID
    memberships: list[AdminPeopleMemberView]
    next_cursor: UUID | None


class MembershipEndRequest(Contract):
    expected_version: Annotated[int, Field(strict=True, ge=1)]


def _membership_directory_state(
    state: str,
) -> Literal["pending", "active", "suspended", "revoked"]:
    match state:
        case "pending":
            return "pending"
        case "active":
            return "active"
        case "suspended":
            return "suspended"
        case "revoked":
            return "revoked"
        case _:
            raise RuntimeError("Membership state violates its database constraint")


def _membership_lifecycle_state(state: str) -> Literal["active", "suspended", "revoked"]:
    if state == "active":
        return "active"
    if state == "suspended":
        return "suspended"
    if state == "revoked":
        return "revoked"
    raise RuntimeError("Membership lifecycle state violates its database constraint")


class ExecutiveAppointmentRequest(Contract):
    office: ExecutiveOffice
    expected_version: Annotated[int | None, Field(strict=True, ge=1)] = None


class ExecutiveDemotionRequest(Contract):
    expected_version: Annotated[int, Field(strict=True, ge=1)]


class AdminExecutiveStateView(Contract):
    appointment_id: UUID
    membership_id: UUID
    organization_id: UUID
    office: ExecutiveOffice
    state: Literal["active", "revoked"]
    version: int


class SqlMemberIdentityEligibility:
    """IAM identity status adapter for the Organizations public eligibility port."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def is_active_client_member(self, user_id: UUID, *, now: datetime) -> bool:
        identity_id = self.session.scalar(
            select(Identity.id)
            .where(
                Identity.id == user_id,
                Identity.status == "active",
                Identity.activated_at.is_not(None),
                Identity.activated_at <= now,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        return identity_id is not None


class SqlFoundationAdminIdentityEligibility:
    """Read active Admin identity status through IAM-owned persistence."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def is_active_identity(self, user_id: UUID, *, now: datetime) -> bool:
        identity_id = self.session.scalar(
            select(Identity.id)
            .where(
                Identity.id == user_id,
                Identity.status == "active",
                Identity.activated_at.is_not(None),
                Identity.activated_at <= now,
            )
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        return identity_id is not None


def _executive_appointment_state(row: ExecutiveAppointment) -> Literal["active", "revoked"]:
    if row.state == "active":
        return "active"
    if row.state == "revoked":
        return "revoked"
    raise JourneyError("executive_appointment_unavailable", 409)


class AdminMembershipStateView(Contract):
    membership_id: UUID
    state: Literal["active", "suspended", "revoked"]
    version: int


class AdminApprovalView(Contract):
    membership_id: UUID
    display_name: str
    organization_id: UUID
    organization_name: str
    decision_type: Literal["cbo_admission", "group_placement"]
    state: Literal["pending"]
    version: int
    starts_at: datetime


class AdminApprovalsResponse(Contract):
    organization_id: UUID
    memberships: list[AdminApprovalView]
    next_cursor: UUID | None
    placement_requests: list["AdminGroupPlacementRequestView"] = Field(default_factory=list)
    next_placement_request_cursor: UUID | None = None


class AdminGroupPlacementRequestView(Contract):
    request_id: UUID
    membership_id: UUID
    display_name: str
    organization_id: UUID
    organization_name: str
    state: Literal["pending"]
    version: int
    created_at: datetime
    source_group_id: UUID | None = None
    source_group_name: str | None = None


class AdminGroupTransferRequest(Contract):
    destination_group_id: UUID
    expected_version: Annotated[int, Field(strict=True, ge=1)]


class AdminGroupTransferView(Contract):
    request_id: UUID
    membership_id: UUID
    state: Literal["pending"]
    version: int
    source_group_id: UUID
    destination_group_id: UUID


class AdminGroupPlacementDecisionView(Contract):
    request_id: UUID
    request_state: Literal["approved", "rejected"]
    membership_id: UUID
    membership_state: Literal["active"]
    version: int


class MembershipDecisionRequest(Contract):
    decision: Literal["approve", "reject"]
    expected_version: Annotated[int, Field(strict=True, ge=1)]


def _organization(session: Session, organization_id: UUID) -> Organization | None:
    row = session.scalar(
        select(Organization)
        .where(Organization.id == organization_id)
        .execution_options(populate_existing=True)
    )
    return row


def _community_organization(
    row: Organization, *, public_only: bool = False
) -> CommunityOrganizationView:
    expose_contact = not public_only or row.contact_public
    return CommunityOrganizationView(
        id=row.id,
        kind=OrganizationKind(row.kind),
        name=row.name,
        parent_id=row.parent_id,
        state=row.state,
        version=row.version,
        contact_name=row.contact_name if expose_contact else None,
        contact_email=row.contact_email if expose_contact else None,
        contact_phone=row.contact_phone if expose_contact else None,
        contact_public=row.contact_public if not public_only else expose_contact,
    )


def _client_community_organization(row: Organization) -> ClientCommunityOrganizationView:
    contact = (
        PublishedCommunityContact(
            name=row.contact_name,
            email=row.contact_email,
            phone=row.contact_phone,
        )
        if row.contact_public
        else None
    )
    return ClientCommunityOrganizationView(
        id=row.id,
        kind=OrganizationKind(row.kind),
        name=row.name,
        parent_id=row.parent_id,
        public_contact=contact,
    )


@router.get("/client/community", response_model=ClientCommunityResponse)
def client_community(
    request: Request,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> ClientCommunityResponse | JSONResponse:
    def run(session: Session) -> ClientCommunityResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("client_community", str(actor.user_id), limit=60)

        def read() -> ClientCommunityResponse:
            selected = workflow.session_view(actor)
            if selected.membership_id is None:
                raise PermissionError("community_membership_denied")
            clock = _clock(session)
            membership = workflow.organizations.membership(
                selected.membership_id, actor.user_id, now=clock
            )
            if membership is None:
                raise PermissionError("community_membership_denied")
            cbo = _organization(session, membership.cbo_id)
            group = (
                _organization(session, membership.group_id)
                if membership.group_id is not None
                else None
            )
            cbo_scope = workflow.organizations.scope(membership.cbo_id, lock=True)
            group_scope = (
                workflow.organizations.scope(membership.group_id, lock=True)
                if membership.group_id is not None
                else None
            )
            if (
                cbo is None
                or cbo_scope is None
                or cbo_scope.kind != OrganizationKind.CBO
                or cbo_scope.foundation_id != membership.scope.foundation_id
                or (
                    membership.group_id is not None
                    and (
                        group is None
                        or group_scope is None
                        or group_scope.kind != OrganizationKind.GROUP
                        or membership.cbo_id not in group_scope.ancestry
                    )
                )
            ):
                raise PermissionError("community_membership_denied")

            directory_state: Literal["not_in_group", "available", "empty"]
            members: list[CommunityMemberView] = []
            next_cursor: UUID | None = None
            if cursor is not None and group is None:
                raise JourneyError("community_cursor_invalid", 422)
            if group is None:
                directory_state = "not_in_group"
            else:
                directory_state = "empty"
                clock = _clock(session)
                if cursor is not None:
                    cursor_row = session.execute(
                        select(Membership, Identity.status, Identity.activated_at)
                        .join(Identity, Identity.id == Membership.user_id)
                        .where(
                            Membership.id == cursor,
                            Membership.starts_at <= clock,
                            (Membership.expires_at.is_(None)) | (Membership.expires_at > clock),
                            Identity.status == "active",
                            Identity.activated_at.is_not(None),
                            Identity.activated_at <= clock,
                        )
                        .with_for_update(read=True)
                        .execution_options(populate_existing=True)
                    ).one_or_none()
                    if (
                        cursor_row is None
                        or cursor_row.Membership.group_id != group.id
                        or cursor_row.Membership.cbo_id != membership.cbo_id
                        or cursor_row.Membership.user_id == actor.user_id
                        or cursor_row.Membership.state != "active"
                    ):
                        raise JourneyError("community_cursor_invalid", 422)
                statement = (
                    select(Membership, Identity.activated_at, Profile)
                    .join(Identity, Identity.id == Membership.user_id)
                    .outerjoin(Profile, Profile.user_id == Identity.id)
                    .where(
                        Membership.group_id == group.id,
                        Membership.cbo_id == membership.cbo_id,
                        Membership.state == "active",
                        Membership.starts_at <= clock,
                        (Membership.expires_at.is_(None)) | (Membership.expires_at > clock),
                        Membership.user_id != actor.user_id,
                        Identity.status == "active",
                        Identity.activated_at.is_not(None),
                        Identity.activated_at <= clock,
                    )
                    .order_by(Membership.id)
                    .limit(limit + 1)
                    .with_for_update(read=True, of=Membership)
                    .execution_options(populate_existing=True)
                )
                if cursor is not None:
                    statement = statement.where(Membership.id > cursor)
                rows = list(session.execute(statement))
                for row in rows[:limit]:
                    profile = row.Profile
                    display_name = (
                        " ".join(
                            part
                            for part in (
                                profile.first_name,
                                profile.middle_name,
                                profile.last_name,
                            )
                            if part
                        )
                        if profile is not None
                        else "Member"
                    )
                    display_name = display_name.strip() or "Member"
                    members.append(
                        CommunityMemberView(
                            membership_id=row.Membership.id,
                            display_name=display_name,
                        )
                    )
                if len(rows) > limit:
                    next_cursor = rows[limit - 1].Membership.id
                if members:
                    directory_state = "available"

            appointments = {
                appointment.organization_id: ExecutiveOffice(appointment.office)
                for appointment in session.scalars(
                    select(ExecutiveAppointment)
                    .where(
                        ExecutiveAppointment.membership_id == membership.id,
                        ExecutiveAppointment.state == "active",
                        ExecutiveAppointment.organization_id.in_(
                            [membership.cbo_id]
                            + ([membership.group_id] if membership.group_id is not None else [])
                        ),
                    )
                    .with_for_update(read=True)
                    .execution_options(populate_existing=True)
                )
            }

            # Recheck selected authority after all directory row locks/waits.
            final = workflow.session_view(actor)
            if final.membership_id != selected.membership_id:
                raise PermissionError("community_membership_denied")
            return ClientCommunityResponse(
                cbo=_client_community_organization(cbo),
                group=_client_community_organization(group) if group is not None else None,
                membership_state="active",
                cbo_executive_office=appointments.get(membership.cbo_id),
                group_executive_office=(
                    appointments.get(membership.group_id)
                    if membership.group_id is not None
                    else None
                ),
                member_directory_state=directory_state,
                members=members,
                next_cursor=next_cursor,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get("/admin/community", response_model=AdminCommunityResponse)
def admin_community(
    request: Request,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    search: Annotated[str | None, Query(min_length=1, max_length=120)] = None,
    kind: OrganizationKind | None = None,
) -> AdminCommunityResponse | JSONResponse:
    def run(session: Session) -> AdminCommunityResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("admin_community", str(actor.user_id), limit=60)

        def read() -> AdminCommunityResponse:
            selected = workflow.session_view(actor)
            current_scope_id = selected.organization_id
            role_values: dict[
                str,
                tuple[
                    Literal[
                        "platform_admin",
                        "foundation_admin",
                        "branch_admin",
                        "cbo_admin",
                        "group_leader",
                    ],
                    OrganizationKind | None,
                ],
            ] = {
                "platform_admin": ("platform_admin", None),
                "foundation_admin": ("foundation_admin", OrganizationKind.FOUNDATION),
                "branch_admin": ("branch_admin", OrganizationKind.BRANCH),
                "cbo_admin": ("cbo_admin", OrganizationKind.CBO),
                "group_leader": ("group_leader", OrganizationKind.GROUP),
            }
            role_entry = role_values.get(selected.role)
            if role_entry is None:
                raise PermissionError("community_scope_denied")
            role, expected_scope_kind = role_entry
            scope_row = (
                _organization(session, current_scope_id) if current_scope_id is not None else None
            )
            current_scope = (
                workflow.organizations.scope(current_scope_id, lock=True)
                if current_scope_id is not None
                else None
            )
            if (expected_scope_kind is None) != (current_scope_id is None) or (
                expected_scope_kind is not None
                and (
                    scope_row is None
                    or current_scope is None
                    or current_scope.kind != expected_scope_kind
                )
            ):
                raise PermissionError("community_scope_denied")
            statement = select(Organization).where(Organization.state == "active")
            if current_scope_id is not None:
                descendants = (
                    select(Organization.id)
                    .where(
                        Organization.id == current_scope_id,
                        Organization.state == "active",
                    )
                    .cte(name="community_descendants", recursive=True)
                )
                child = Organization.__table__.alias("community_child")
                descendants = descendants.union_all(
                    select(child.c.id)
                    .join(descendants, child.c.parent_id == descendants.c.id)
                    .where(child.c.state == "active")
                )
                statement = statement.where(Organization.id.in_(select(descendants.c.id)))
            if cursor is not None:
                cursor_scope = workflow.organizations.scope(cursor)
                if cursor_scope is None or (
                    current_scope_id is not None and current_scope_id not in cursor_scope.ancestry
                ):
                    raise JourneyError("community_cursor_invalid", 422)
                if kind is not None and cursor_scope.kind is not kind:
                    raise JourneyError("community_cursor_invalid", 422)
                statement = statement.where(Organization.id > cursor)
            if search is not None:
                needle = search.strip()
                if not needle:
                    raise JourneyError("community_search_invalid", 422)
                statement = statement.where(Organization.name.ilike(f"%{needle}%"))
            if kind is not None:
                statement = statement.where(Organization.kind == kind.value)
            rows = list(
                session.scalars(
                    statement.order_by(Organization.id)
                    .limit(limit + 1)
                    .with_for_update(read=True)
                    .execution_options(populate_existing=True)
                )
            )
            visible: list[Organization] = []
            for row in rows[:limit]:
                candidate = workflow.organizations.scope(row.id, lock=True)
                if candidate is None:
                    continue
                if current_scope_id is not None and current_scope_id not in candidate.ancestry:
                    continue
                if not workflow.authorizer.authorize(
                    actor,
                    "organizations.read",
                    ResourceScope(
                        "organization",
                        resource_id=row.id,
                        organization_id=row.id,
                        tenant_id=candidate.foundation_id,
                    ),
                ):
                    continue
                visible.append(row)
            final = workflow.session_view(actor)
            if (
                final.assignment_id != selected.assignment_id
                or final.platform_grant_id != selected.platform_grant_id
                or final.organization_id != selected.organization_id
            ):
                raise PermissionError("community_scope_denied")
            return AdminCommunityResponse(
                role=role,
                scope=_community_organization(scope_row) if scope_row is not None else None,
                organizations=[_community_organization(row) for row in visible],
                next_cursor=rows[limit - 1].id if len(rows) > limit and visible else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get("/admin/community/staff", response_model=AdminStaffResponse)
def admin_staff(
    request: Request,
    organization_id: UUID,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> AdminStaffResponse | JSONResponse:
    def run(session: Session) -> AdminStaffResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("admin_staff", str(actor.user_id), limit=60)

        def read() -> AdminStaffResponse:
            selected = workflow.session_view(actor)
            root = workflow.organizations.scope(organization_id, lock=True)
            if root is None or not workflow.authorizer.authorize(
                actor,
                "assignments.read",
                ResourceScope(
                    "organization",
                    resource_id=organization_id,
                    organization_id=organization_id,
                    tenant_id=root.foundation_id,
                ),
            ):
                raise PermissionError("community_staff_denied")

            descendants = (
                select(Organization.id)
                .where(Organization.id == organization_id, Organization.state == "active")
                .cte(name="staff_descendants", recursive=True)
            )
            child = Organization.__table__.alias("staff_child")
            descendants = descendants.union_all(
                select(child.c.id)
                .join(descendants, child.c.parent_id == descendants.c.id)
                .where(child.c.state == "active")
            )
            allowed_ids = select(descendants.c.id)
            if cursor is not None:
                if (
                    session.scalar(
                        select(AdminAssignment.id).where(
                            AdminAssignment.id == cursor,
                            AdminAssignment.organization_id.in_(allowed_ids),
                        )
                    )
                    is None
                ):
                    raise JourneyError("community_cursor_invalid", 422)
            statement = (
                select(AdminAssignment, Identity.email, Profile, Organization.name)
                .select_from(AdminAssignment)
                .join(Identity, Identity.id == AdminAssignment.user_id)
                .outerjoin(Profile, Profile.user_id == Identity.id)
                .join(Organization, Organization.id == AdminAssignment.organization_id)
                .where(AdminAssignment.organization_id.in_(allowed_ids))
                .order_by(AdminAssignment.id)
                .limit(limit + 1)
                .with_for_update(read=True, of=AdminAssignment)
                .execution_options(populate_existing=True)
            )
            if cursor is not None:
                statement = statement.where(AdminAssignment.id > cursor)
            rows = list(session.execute(statement))
            assignments: list[AdminStaffView] = []
            for assignment, email, profile, organization_name in rows[:limit]:
                display_name = (
                    " ".join(
                        part
                        for part in (
                            profile.first_name if profile else None,
                            profile.middle_name if profile else None,
                            profile.last_name if profile else None,
                        )
                        if part
                    ).strip()
                    or email
                )
                assignments.append(
                    AdminStaffView(
                        assignment_id=assignment.id,
                        user_id=assignment.user_id,
                        display_name=display_name,
                        email=email,
                        organization_id=assignment.organization_id,
                        organization_name=organization_name,
                        role=assignment.role,
                        state=assignment.state,
                        version=assignment.version,
                        starts_at=assignment.starts_at,
                        expires_at=assignment.expires_at,
                    )
                )
            final = workflow.session_view(actor)
            if (
                final.assignment_id != selected.assignment_id
                or final.platform_grant_id != selected.platform_grant_id
            ):
                raise PermissionError("community_staff_denied")
            return AdminStaffResponse(
                organization_id=organization_id,
                assignments=assignments,
                next_cursor=assignments[-1].assignment_id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/admin/community/staff/{assignment_id}/revoke",
    response_model=AdminStaffStateView,
    responses={409: {"model": ErrorResponse}},
)
def revoke_staff(
    assignment_id: UUID,
    body: StaffRevokeRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> AdminStaffStateView | JSONResponse:
    def run(session: Session) -> AdminStaffStateView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("admin_staff_revoke", str(actor.user_id), limit=30)

        def revoke() -> AdminStaffStateView:
            lock_assignment_foundation_changes(session, assignment_id)
            workflow.session_view(actor)
            target = session.scalar(
                select(AdminAssignment)
                .where(AdminAssignment.id == assignment_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            target_scope = (
                workflow.organizations.scope(target.organization_id, lock=True)
                if target is not None
                else None
            )
            if (
                target is None
                or target.user_id == actor.user_id
                or target_scope is None
                or not workflow.authorizer.authorize(
                    actor,
                    f"assignments.revoke.{target.role}",
                    ResourceScope(
                        "organization",
                        resource_id=target.organization_id,
                        organization_id=target.organization_id,
                        tenant_id=target_scope.foundation_id,
                    ),
                )
            ):
                raise PermissionError("community_staff_denied")

            def mutate(_session: Session) -> StoredResult:
                try:
                    row = revoke_assignment(
                        session,
                        actor=actor,
                        authorizer=workflow.authorizer,
                        request_id=workflow.request_id,
                        assignment_id=assignment_id,
                        expected_version=body.expected_version,
                        identity_eligibility=SqlFoundationAdminIdentityEligibility(session),
                    )
                except LastFoundationAdminConflict as error:
                    raise JourneyError("last_foundation_admin_required", 409) from error
                except AssignmentRevisionConflict as error:
                    raise JourneyError("assignment_revision_conflict", 409) from error
                if row.version > body.expected_version:
                    audit_id = _community_action_audit_id(
                        session,
                        request_id=workflow.request_id,
                        action=f"assignments.revoke.{row.role}",
                        resource_type="admin_assignment",
                        resource_id=row.id,
                    )
                    _queue_community_action_notice(
                        workflow,
                        event_id=audit_id,
                        recipient_id=row.user_id,
                        audience=Audience.ADMIN,
                        notice_kind="community.assignment.revoked",
                        resource_type="admin_assignment",
                        resource_id=row.id,
                        organization_id=row.organization_id,
                        audit_id=audit_id,
                    )
                view = AdminStaffStateView(
                    assignment_id=row.id,
                    user_id=row.user_id,
                    organization_id=row.organization_id,
                    role=row.role,
                    state=row.state,
                    version=row.version,
                )
                return StoredResult(200, view.model_dump(mode="json"))

            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="assignments.revoke",
                key=idempotency_key,
                payload={"assignment_id": str(assignment_id), **body.model_dump(mode="json")},
                command=mutate,
            )
            return AdminStaffStateView.model_validate(stored.body)

        return command(request, session, revoke)

    return execute(request, run)


@router.post(
    "/admin/community/staff/{assignment_id}/role-change",
    response_model=AdminStaffStateView,
    responses={409: {"model": ErrorResponse}},
)
def change_staff_role(
    assignment_id: UUID,
    body: StaffRoleChangeRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> AdminStaffStateView | JSONResponse:
    def run(session: Session) -> AdminStaffStateView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("admin_staff_role_change", str(actor.user_id), limit=30)

        def change() -> AdminStaffStateView:
            lock_assignment_foundation_changes(session, assignment_id)
            selected = workflow.session_view(actor)
            target = session.scalar(
                select(AdminAssignment)
                .where(AdminAssignment.id == assignment_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            source_scope = (
                workflow.organizations.scope(target.organization_id, lock=True)
                if target is not None
                else None
            )
            destination_scope = workflow.organizations.scope(body.organization_id, lock=True)
            if (
                target is None
                or target.user_id == actor.user_id
                or source_scope is None
                or destination_scope is None
                or not workflow.authorizer.authorize(
                    actor,
                    f"assignments.revoke.{target.role}",
                    ResourceScope(
                        "organization",
                        resource_id=source_scope.organization_id,
                        organization_id=source_scope.organization_id,
                        tenant_id=source_scope.foundation_id,
                    ),
                )
                or not workflow.authorizer.authorize(
                    actor,
                    f"assignments.grant.{body.role}",
                    ResourceScope(
                        "organization",
                        resource_id=destination_scope.organization_id,
                        organization_id=destination_scope.organization_id,
                        tenant_id=destination_scope.foundation_id,
                    ),
                )
            ):
                raise PermissionError("community_staff_denied")

            def mutate(_session: Session) -> StoredResult:
                try:
                    result = change_assignment_role(
                        session,
                        actor=actor,
                        authorizer=workflow.authorizer,
                        request_id=workflow.request_id,
                        assignment_id=assignment_id,
                        expected_version=body.expected_version,
                        organization_id=body.organization_id,
                        role=body.role,
                        identity_eligibility=SqlFoundationAdminIdentityEligibility(session),
                    )
                except AssignmentRevisionConflict as error:
                    raise JourneyError("assignment_revision_conflict", 409) from error
                except LastFoundationAdminConflict as error:
                    raise JourneyError("last_foundation_admin_required", 409) from error
                except AssignmentRoleChangeConflict as error:
                    raise JourneyError("assignment_conflict", 409) from error
                except ValueError as error:
                    code = str(error)
                    if code == "assignment_role_scope_invalid":
                        raise JourneyError(code, 422) from error
                    if code == "assignment_change_noop":
                        raise JourneyError(code, 409) from error
                    if code == "assignment_unavailable":
                        raise JourneyError(code, 409) from error
                    raise

                _queue_community_action_notice(
                    workflow,
                    event_id=workflow.request_id,
                    recipient_id=result.assignment.user_id,
                    audience=Audience.ADMIN,
                    notice_kind="community.assignment.role_changed",
                    resource_type="admin_assignment",
                    resource_id=result.assignment.id,
                    organization_id=result.source_organization_id,
                    audit_id=result.audit_record_id,
                )
                view = AdminStaffStateView(
                    assignment_id=result.assignment.id,
                    user_id=result.assignment.user_id,
                    organization_id=result.assignment.organization_id,
                    role=result.assignment.role,
                    state=result.assignment.state,
                    version=result.assignment.version,
                )
                return StoredResult(200, view.model_dump(mode="json"))

            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="assignments.role_change",
                key=idempotency_key,
                payload={
                    "assignment_id": str(assignment_id),
                    **body.model_dump(mode="json"),
                },
                command=mutate,
            )
            final = workflow.session_view(actor)
            if (
                final.assignment_id != selected.assignment_id
                or final.platform_grant_id != selected.platform_grant_id
            ):
                raise PermissionError("community_staff_denied")
            return AdminStaffStateView.model_validate(stored.body)

        return command(request, session, change)

    return execute(request, run)


@router.get("/admin/community/people", response_model=AdminPeopleResponse)
def admin_people(
    request: Request,
    organization_id: UUID,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    search: Annotated[str | None, Query(max_length=120)] = None,
) -> AdminPeopleResponse | JSONResponse:
    def run(session: Session) -> AdminPeopleResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("admin_community_people", str(actor.user_id), limit=60)

        def read() -> AdminPeopleResponse:
            selected = workflow.session_view(actor)
            root = workflow.organizations.scope(organization_id, lock=True)
            if root is None or not workflow.authorizer.authorize(
                actor,
                "memberships.read",
                ResourceScope(
                    "organization",
                    resource_id=organization_id,
                    organization_id=organization_id,
                    tenant_id=root.foundation_id,
                ),
            ):
                raise PermissionError("community_people_denied")

            descendants = (
                select(Organization.id)
                .where(Organization.id == organization_id, Organization.state == "active")
                .cte(name="people_descendants", recursive=True)
            )
            child = Organization.__table__.alias("people_child")
            descendants = descendants.union_all(
                select(child.c.id)
                .join(descendants, child.c.parent_id == descendants.c.id)
                .where(child.c.state == "active")
            )
            allowed_ids = select(descendants.c.id)
            if cursor is not None:
                if (
                    session.scalar(
                        select(Membership.id).where(
                            Membership.id == cursor,
                            (Membership.cbo_id.in_(allowed_ids))
                            | (Membership.group_id.in_(allowed_ids)),
                        )
                    )
                    is None
                ):
                    raise JourneyError("community_cursor_invalid", 422)

            cbo = aliased(Organization, name="people_cbo")
            statement = (
                select(Membership, Profile, Organization.name, cbo.name, ExecutiveAppointment)
                .select_from(Membership)
                .outerjoin(Profile, Profile.user_id == Membership.user_id)
                .outerjoin(
                    ExecutiveAppointment,
                    and_(
                        ExecutiveAppointment.membership_id == Membership.id,
                        ExecutiveAppointment.organization_id == organization_id,
                        ExecutiveAppointment.state == "active",
                    ),
                )
                .join(
                    Organization,
                    Organization.id == func.coalesce(Membership.group_id, Membership.cbo_id),
                )
                .join(cbo, cbo.id == Membership.cbo_id)
                .where(
                    (Membership.cbo_id.in_(allowed_ids)) | (Membership.group_id.in_(allowed_ids))
                )
                .order_by(Membership.id)
                .limit(limit + 1)
                .with_for_update(read=True, of=Membership)
                .execution_options(populate_existing=True)
            )
            normalized_search = (search or "").strip()
            if normalized_search:
                escaped_search = (
                    normalized_search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                )
                search_display_name = func.coalesce(
                    func.nullif(
                        func.trim(
                            func.concat_ws(
                                " ",
                                Profile.first_name,
                                Profile.middle_name,
                                Profile.last_name,
                            )
                        ),
                        "",
                    ),
                    "Member",
                )
                statement = statement.where(
                    search_display_name.ilike(f"%{escaped_search}%", escape="\\")
                )
            if cursor is not None:
                statement = statement.where(Membership.id > cursor)
            rows = list(session.execute(statement))
            memberships: list[AdminPeopleMemberView] = []
            for membership, profile, organization_name, cbo_name, appointment in rows[:limit]:
                display_name = (
                    " ".join(
                        part
                        for part in (
                            profile.first_name if profile else None,
                            profile.middle_name if profile else None,
                            profile.last_name if profile else None,
                        )
                        if part
                    ).strip()
                    or "Member"
                )
                memberships.append(
                    AdminPeopleMemberView(
                        membership_id=membership.id,
                        display_name=display_name,
                        cbo_id=membership.cbo_id,
                        cbo_name=cbo_name,
                        group_id=membership.group_id,
                        organization_name=organization_name,
                        state=_membership_directory_state(membership.state),
                        version=membership.version,
                        starts_at=membership.starts_at,
                        expires_at=membership.expires_at,
                        executive_appointment_id=appointment.id if appointment else None,
                        executive_office=(
                            ExecutiveOffice(appointment.office) if appointment else None
                        ),
                        executive_version=appointment.version if appointment else None,
                    )
                )
            final = workflow.session_view(actor)
            if (
                final.assignment_id != selected.assignment_id
                or final.platform_grant_id != selected.platform_grant_id
            ):
                raise PermissionError("community_people_denied")
            return AdminPeopleResponse(
                organization_id=organization_id,
                memberships=memberships,
                next_cursor=memberships[-1].membership_id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


def _authorized_executive_scope(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, organization_id: UUID
) -> OrganizationScope:
    selected = workflow.session_view(actor)
    scope = workflow.organizations.scope(organization_id, lock=True)
    expected_role = {
        OrganizationKind.CBO: ScopedRole.CBO_ADMIN,
        OrganizationKind.GROUP: ScopedRole.GROUP_LEADER,
    }
    if (
        scope is None
        or scope.kind not in expected_role
        or selected.organization_id != organization_id
        or selected.role != expected_role[scope.kind].value
        or not workflow.authorizer.authorize(
            actor,
            "executives.manage",
            ResourceScope(
                "organization",
                resource_id=organization_id,
                organization_id=organization_id,
                tenant_id=scope.foundation_id,
            ),
        )
    ):
        raise PermissionError("executive_management_denied")
    return scope


@router.put(
    "/admin/community/organizations/{organization_id}/executives/{membership_id}",
    response_model=AdminExecutiveStateView,
    responses={409: {"model": ErrorResponse}},
)
def put_executive_appointment(
    organization_id: UUID,
    membership_id: UUID,
    body: ExecutiveAppointmentRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> AdminExecutiveStateView | JSONResponse:
    def run(session: Session) -> AdminExecutiveStateView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("admin_executive_appointment", str(actor.user_id), limit=30)

        def appoint() -> AdminExecutiveStateView:
            _authorized_executive_scope(workflow, actor, organization_id)

            def mutate(_session: Session) -> StoredResult:
                try:
                    row = appoint_executive(
                        session,
                        actor=actor,
                        authorizer=workflow.authorizer,
                        request_id=workflow.request_id,
                        organization_id=organization_id,
                        membership_id=membership_id,
                        office=body.office,
                        expected_version=body.expected_version,
                        identity_eligibility=SqlMemberIdentityEligibility(session),
                    )
                except ExecutiveAppointmentRevisionConflict as error:
                    raise JourneyError("executive_revision_conflict", 409) from error
                except ExecutiveAppointmentConflict as error:
                    raise JourneyError("executive_office_unavailable", 409) from error
                view = AdminExecutiveStateView(
                    appointment_id=row.id,
                    membership_id=row.membership_id,
                    organization_id=row.organization_id,
                    office=ExecutiveOffice(row.office),
                    state=_executive_appointment_state(row),
                    version=row.version,
                )
                return StoredResult(200, view.model_dump(mode="json"))

            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="executives.appoint",
                key=idempotency_key,
                payload={
                    "organization_id": str(organization_id),
                    "membership_id": str(membership_id),
                    **body.model_dump(mode="json"),
                },
                command=mutate,
            )
            return AdminExecutiveStateView.model_validate(stored.body)

        return command(request, session, appoint)

    return execute(request, run)


@router.post(
    "/admin/community/executives/{appointment_id}/demote",
    response_model=AdminExecutiveStateView,
    responses={409: {"model": ErrorResponse}},
)
def post_executive_demotion(
    appointment_id: UUID,
    body: ExecutiveDemotionRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> AdminExecutiveStateView | JSONResponse:
    def run(session: Session) -> AdminExecutiveStateView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("admin_executive_demotion", str(actor.user_id), limit=30)

        def demote() -> AdminExecutiveStateView:
            target = session.scalar(
                select(ExecutiveAppointment)
                .where(ExecutiveAppointment.id == appointment_id)
                .execution_options(populate_existing=True)
            )
            if target is None:
                raise PermissionError("executive_management_denied")
            _authorized_executive_scope(workflow, actor, target.organization_id)

            def mutate(_session: Session) -> StoredResult:
                try:
                    row = demote_executive(
                        session,
                        actor=actor,
                        authorizer=workflow.authorizer,
                        request_id=workflow.request_id,
                        appointment_id=appointment_id,
                        expected_version=body.expected_version,
                    )
                except ExecutiveAppointmentRevisionConflict as error:
                    raise JourneyError("executive_revision_conflict", 409) from error
                view = AdminExecutiveStateView(
                    appointment_id=row.id,
                    membership_id=row.membership_id,
                    organization_id=row.organization_id,
                    office=ExecutiveOffice(row.office),
                    state=_executive_appointment_state(row),
                    version=row.version,
                )
                return StoredResult(200, view.model_dump(mode="json"))

            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="executives.demote",
                key=idempotency_key,
                payload={
                    "appointment_id": str(appointment_id),
                    **body.model_dump(mode="json"),
                },
                command=mutate,
            )
            return AdminExecutiveStateView.model_validate(stored.body)

        return command(request, session, demote)

    return execute(request, run)


@router.post(
    "/admin/community/people/{membership_id}/end",
    response_model=AdminMembershipStateView,
    responses={409: {"model": ErrorResponse}},
)
def end_membership(
    membership_id: UUID,
    body: MembershipEndRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> AdminMembershipStateView | JSONResponse:
    def run(session: Session) -> AdminMembershipStateView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("admin_community_membership_end", str(actor.user_id), limit=30)
        workflow.session_view(actor)

        def end() -> AdminMembershipStateView:
            target = session.scalar(
                select(Membership)
                .where(Membership.id == membership_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            target_scope = (
                workflow.organizations.scope(target.group_id or target.cbo_id, lock=True)
                if target is not None
                else None
            )
            if (
                target is None
                or target_scope is None
                or not workflow.authorizer.authorize(
                    actor,
                    "memberships.end",
                    ResourceScope(
                        "organization",
                        resource_id=target_scope.organization_id,
                        organization_id=target_scope.organization_id,
                        tenant_id=target_scope.foundation_id,
                    ),
                )
            ):
                raise PermissionError("community_people_denied")

            def mutate(_session: Session) -> StoredResult:
                try:
                    row = revoke_membership(
                        session,
                        actor=actor,
                        authorizer=workflow.authorizer,
                        request_id=workflow.request_id,
                        membership_id=membership_id,
                        expected_version=body.expected_version,
                    )
                except MembershipRevisionConflict as error:
                    raise JourneyError("membership_revision_conflict", 409) from error
                if row.version > body.expected_version:
                    audit_id = _community_action_audit_id(
                        session,
                        request_id=workflow.request_id,
                        action="memberships.end",
                        resource_type="membership",
                        resource_id=row.id,
                    )
                    _queue_community_action_notice(
                        workflow,
                        event_id=audit_id,
                        recipient_id=row.user_id,
                        audience=Audience.CLIENT,
                        notice_kind="community.membership.ended",
                        resource_type="membership",
                        resource_id=row.id,
                        organization_id=row.group_id or row.cbo_id,
                        audit_id=audit_id,
                    )
                view = AdminMembershipStateView(
                    membership_id=row.id,
                    state=_membership_lifecycle_state(row.state),
                    version=row.version,
                )
                return StoredResult(200, view.model_dump(mode="json"))

            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="memberships.end",
                key=idempotency_key,
                payload={"membership_id": str(membership_id), **body.model_dump(mode="json")},
                command=mutate,
            )
            return AdminMembershipStateView.model_validate(stored.body)

        return command(request, session, end)

    return execute(request, run)


def _change_membership_lifecycle(
    membership_id: UUID,
    body: MembershipEndRequest,
    request: Request,
    idempotency_key: str,
    *,
    action: Literal["suspend", "reactivate"],
) -> AdminMembershipStateView | JSONResponse:
    def run(session: Session) -> AdminMembershipStateView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget(f"admin_community_membership_{action}", str(actor.user_id), limit=30)
        workflow.session_view(actor)
        operation = f"memberships.{action}"

        def change() -> AdminMembershipStateView:
            def mutate(_session: Session) -> StoredResult:
                try:
                    service = suspend_membership if action == "suspend" else reactivate_membership
                    row = service(
                        session,
                        actor=actor,
                        authorizer=workflow.authorizer,
                        request_id=workflow.request_id,
                        membership_id=membership_id,
                        expected_version=body.expected_version,
                        session_access=SqlMembershipSessionAccess(session),
                    )
                except MembershipRevisionConflict as error:
                    raise JourneyError("membership_revision_conflict", 409) from error
                except MembershipLifecycleConflict as error:
                    raise JourneyError("membership_state_conflict", 409) from error
                except OrganizationInvalid as error:
                    raise JourneyError("community_people_denied", 403) from error
                if row.version > body.expected_version:
                    audit_id = _community_action_audit_id(
                        session,
                        request_id=workflow.request_id,
                        action=operation,
                        resource_type="membership",
                        resource_id=row.id,
                    )
                    notice_kind = (
                        "community.membership.suspended"
                        if action == "suspend"
                        else "community.membership.reactivated"
                    )
                    _queue_community_action_notice(
                        workflow,
                        event_id=audit_id,
                        recipient_id=row.user_id,
                        audience=Audience.CLIENT,
                        notice_kind=notice_kind,
                        resource_type="membership",
                        resource_id=row.id,
                        organization_id=row.group_id or row.cbo_id,
                        audit_id=audit_id,
                    )
                view = AdminMembershipStateView(
                    membership_id=row.id,
                    state=_membership_lifecycle_state(row.state),
                    version=row.version,
                )
                return StoredResult(200, view.model_dump(mode="json"))

            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation=operation,
                key=idempotency_key,
                payload={"membership_id": str(membership_id), **body.model_dump(mode="json")},
                command=mutate,
            )
            return AdminMembershipStateView.model_validate(stored.body)

        return command(request, session, change)

    return execute(request, run)


@router.post(
    "/admin/community/people/{membership_id}/suspend",
    response_model=AdminMembershipStateView,
    responses={409: {"model": ErrorResponse}},
)
def suspend_admin_membership(
    membership_id: UUID,
    body: MembershipEndRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> AdminMembershipStateView | JSONResponse:
    return _change_membership_lifecycle(
        membership_id,
        body,
        request,
        idempotency_key,
        action="suspend",
    )


@router.post(
    "/admin/community/people/{membership_id}/reactivate",
    response_model=AdminMembershipStateView,
    responses={409: {"model": ErrorResponse}},
)
def reactivate_admin_membership(
    membership_id: UUID,
    body: MembershipEndRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> AdminMembershipStateView | JSONResponse:
    return _change_membership_lifecycle(
        membership_id,
        body,
        request,
        idempotency_key,
        action="reactivate",
    )


@router.post(
    "/admin/community/people/{membership_id}/group-transfers",
    response_model=AdminGroupTransferView,
    status_code=201,
    responses={409: {"model": ErrorResponse}},
)
def create_admin_group_transfer(
    membership_id: UUID,
    body: AdminGroupTransferRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> AdminGroupTransferView | JSONResponse:
    def run(session: Session) -> AdminGroupTransferView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("admin_group_transfer_request", str(actor.user_id), limit=30)
        workflow.session_view(actor)

        def create() -> AdminGroupTransferView:
            membership = session.scalar(
                select(Membership)
                .where(Membership.id == membership_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            scope = (
                workflow.organizations.scope(membership.cbo_id, lock=True)
                if membership is not None
                else None
            )
            if membership is None or scope is None or scope.kind is not OrganizationKind.CBO:
                raise JourneyError("group_transfer_unavailable", 404)
            if not workflow.authorizer.authorize(
                actor,
                "memberships.manage",
                ResourceScope(
                    "organization",
                    resource_id=scope.organization_id,
                    organization_id=scope.organization_id,
                    tenant_id=scope.foundation_id,
                ),
            ):
                raise PermissionError("community_people_denied")

            def mutate(_session: Session) -> StoredResult:
                try:
                    row = request_group_transfer(
                        session,
                        actor=actor,
                        authorizer=workflow.authorizer,
                        request_id=workflow.request_id,
                        membership_id=membership_id,
                        destination_group_id=body.destination_group_id,
                        expected_version=body.expected_version,
                    )
                except MembershipRevisionConflict as error:
                    raise JourneyError("membership_revision_conflict", 409) from error
                except GroupTransferBlocked as error:
                    raise JourneyError(str(error), 409) from error
                except OrganizationInvalid as error:
                    status = 422 if str(error) == "group_transfer_destination_invalid" else 404
                    raise JourneyError(str(error), status) from error
                if row.source_group_id is None:
                    raise JourneyError("group_transfer_unavailable", 409)
                reviewers = workflow.organizations.assignments_for_scope(
                    row.group_id,
                    ScopedRole.GROUP_LEADER,
                    now=_clock(session),
                    lock=True,
                )
                if not reviewers:
                    raise JourneyError("group_transfer_reviewer_unavailable", 409)
                audit_id = _community_action_audit_id(
                    session,
                    request_id=workflow.request_id,
                    action="group_transfer.requested",
                    resource_id=row.id,
                )
                for assignment in reviewers:
                    _queue_community_action_notice(
                        workflow,
                        event_id=audit_id,
                        recipient_id=assignment.user_id,
                        audience=Audience.ADMIN,
                        notice_kind="community.group_transfer.requested",
                        resource_id=row.id,
                        organization_id=row.cbo_id,
                        audit_id=audit_id,
                    )
                view = AdminGroupTransferView(
                    request_id=row.id,
                    membership_id=row.membership_id,
                    state="pending",
                    version=row.version,
                    source_group_id=row.source_group_id,
                    destination_group_id=row.group_id,
                )
                return StoredResult(201, view.model_dump(mode="json"))

            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="memberships.group_transfer_request",
                key=idempotency_key,
                payload={
                    "membership_id": str(membership_id),
                    **body.model_dump(mode="json"),
                },
                command=mutate,
            )
            return AdminGroupTransferView.model_validate(stored.body)

        return command(request, session, create)

    return execute(request, run)


@router.get("/admin/community/approvals", response_model=AdminApprovalsResponse)
def admin_membership_approvals(
    request: Request,
    organization_id: UUID,
    cursor: UUID | None = None,
    placement_cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> AdminApprovalsResponse | JSONResponse:
    def run(session: Session) -> AdminApprovalsResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("admin_community_approvals", str(actor.user_id), limit=60)

        def read() -> AdminApprovalsResponse:
            selected = workflow.session_view(actor)
            scope = workflow.organizations.scope(organization_id, lock=True)
            if scope is None or scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}:
                raise PermissionError("community_approvals_denied")
            action = (
                "placements.review"
                if scope.kind is OrganizationKind.GROUP
                else "memberships.approve"
            )
            resource = ResourceScope(
                "organization",
                resource_id=organization_id,
                organization_id=organization_id,
                tenant_id=scope.foundation_id,
            )
            if not workflow.authorizer.authorize(actor, action, resource):
                raise PermissionError("community_approvals_denied")

            statement = (
                select(Membership, Profile, Organization.name)
                .outerjoin(Profile, Profile.user_id == Membership.user_id)
                .join(
                    Organization,
                    Organization.id == func.coalesce(Membership.group_id, Membership.cbo_id),
                )
                .where(
                    Membership.state == "pending",
                    (Membership.group_id == organization_id)
                    if scope.kind is OrganizationKind.GROUP
                    else (Membership.cbo_id == organization_id) & Membership.group_id.is_(None),
                )
                .order_by(Membership.id)
                .limit(limit + 1)
                .with_for_update(read=True, of=Membership)
                .execution_options(populate_existing=True)
            )
            if cursor is not None:
                cursor_exists = session.scalar(
                    select(Membership.id).where(
                        Membership.id == cursor,
                        (Membership.group_id == organization_id)
                        if scope.kind is OrganizationKind.GROUP
                        else (Membership.cbo_id == organization_id) & Membership.group_id.is_(None),
                    )
                )
                if cursor_exists is None:
                    raise JourneyError("community_cursor_invalid", 422)
                statement = statement.where(Membership.id > cursor)
            rows = list(session.execute(statement))
            items = [
                AdminApprovalView(
                    membership_id=membership.id,
                    display_name=(
                        " ".join(
                            part
                            for part in (
                                profile.first_name if profile else None,
                                profile.middle_name if profile else None,
                                profile.last_name if profile else None,
                            )
                            if part
                        ).strip()
                        or "Member"
                    ),
                    organization_id=organization_id,
                    organization_name=organization_name,
                    decision_type=("group_placement" if membership.group_id else "cbo_admission"),
                    state="pending",
                    version=membership.version,
                    starts_at=membership.starts_at,
                )
                for membership, profile, organization_name in rows[:limit]
            ]
            final = workflow.session_view(actor)
            if (
                final.assignment_id != selected.assignment_id
                or final.platform_grant_id != selected.platform_grant_id
                or final.organization_id != selected.organization_id
            ):
                raise PermissionError("community_approvals_denied")
            placement_requests: list[AdminGroupPlacementRequestView] = []
            next_placement_request_cursor = None
            if scope.kind is OrganizationKind.GROUP:
                source_group = aliased(Organization)
                request_statement = (
                    select(
                        GroupPlacementRequest,
                        Profile,
                        Organization.name,
                        source_group.name,
                    )
                    .outerjoin(Profile, Profile.user_id == GroupPlacementRequest.user_id)
                    .join(Organization, Organization.id == GroupPlacementRequest.group_id)
                    .outerjoin(
                        source_group,
                        source_group.id == GroupPlacementRequest.source_group_id,
                    )
                    .where(
                        GroupPlacementRequest.group_id == organization_id,
                        GroupPlacementRequest.state == "pending",
                    )
                    .order_by(GroupPlacementRequest.id)
                    .limit(limit + 1)
                    .with_for_update(read=True, of=GroupPlacementRequest)
                    .execution_options(populate_existing=True)
                )
                if placement_cursor is not None:
                    cursor_exists = session.scalar(
                        select(GroupPlacementRequest.id).where(
                            GroupPlacementRequest.id == placement_cursor,
                            GroupPlacementRequest.group_id == organization_id,
                        )
                    )
                    if cursor_exists is None:
                        raise JourneyError("community_cursor_invalid", 422)
                    request_statement = request_statement.where(
                        GroupPlacementRequest.id > placement_cursor
                    )
                request_rows = list(session.execute(request_statement))
                placement_requests = [
                    AdminGroupPlacementRequestView(
                        request_id=placement.id,
                        membership_id=placement.membership_id,
                        display_name=(
                            " ".join(
                                part
                                for part in (
                                    profile.first_name if profile else None,
                                    profile.middle_name if profile else None,
                                    profile.last_name if profile else None,
                                )
                                if part
                            ).strip()
                            or "Member"
                        ),
                        organization_id=organization_id,
                        organization_name=organization_name,
                        state="pending",
                        version=placement.version,
                        created_at=placement.created_at,
                        source_group_id=placement.source_group_id,
                        source_group_name=source_group_name,
                    )
                    for placement, profile, organization_name, source_group_name in request_rows[
                        :limit
                    ]
                ]
                if len(request_rows) > limit:
                    next_placement_request_cursor = placement_requests[-1].request_id
            return AdminApprovalsResponse(
                organization_id=organization_id,
                memberships=items,
                next_cursor=items[-1].membership_id if len(rows) > limit else None,
                placement_requests=placement_requests,
                next_placement_request_cursor=next_placement_request_cursor,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/admin/community/placement-requests/{placement_request_id}/decision",
    response_model=AdminGroupPlacementDecisionView,
    responses={409: {"model": ErrorResponse}},
)
def decide_group_placement(
    placement_request_id: UUID,
    body: MembershipDecisionRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> AdminGroupPlacementDecisionView | JSONResponse:
    def run(session: Session) -> AdminGroupPlacementDecisionView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("admin_group_placement_decision", str(actor.user_id), limit=30)
        workflow.session_view(actor)

        def decide() -> AdminGroupPlacementDecisionView:
            target = session.scalar(
                select(GroupPlacementRequest)
                .where(GroupPlacementRequest.id == placement_request_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            target_scope = (
                workflow.organizations.scope(target.group_id, lock=True)
                if target is not None
                else None
            )
            if (
                target is None
                or target_scope is None
                or target_scope.kind is not OrganizationKind.GROUP
                or not workflow.authorizer.authorize(
                    actor,
                    "placements.review",
                    ResourceScope(
                        "group_placement_request",
                        resource_id=placement_request_id,
                        organization_id=target_scope.organization_id,
                        tenant_id=target_scope.foundation_id,
                    ),
                )
            ):
                raise PermissionError("community_approvals_denied")

            def mutate(_session: Session) -> StoredResult:
                try:
                    row = decide_group_placement_request(
                        session,
                        actor=actor,
                        authorizer=workflow.authorizer,
                        request_id=workflow.request_id,
                        placement_request_id=placement_request_id,
                        expected_version=body.expected_version,
                        decision=body.decision,
                    )
                except GroupPlacementRevisionConflict as error:
                    raise JourneyError("membership_revision_conflict", 409) from error
                except GroupTransferBlocked as error:
                    raise JourneyError(str(error), 409) from error
                membership = session.get(Membership, row.membership_id)
                if membership is None:
                    raise JourneyError("membership_decision_unavailable", 409)
                if row.source_group_id is not None:
                    action = (
                        "group_transfer.approved"
                        if body.decision == "approve"
                        else "group_transfer.rejected"
                    )
                    audit_id = _community_action_audit_id(
                        session,
                        request_id=workflow.request_id,
                        action=action,
                        resource_id=row.id,
                    )
                    _queue_community_action_notice(
                        workflow,
                        event_id=audit_id,
                        recipient_id=membership.user_id,
                        audience=Audience.CLIENT,
                        notice_kind=f"community.{action}",
                        resource_id=row.id,
                        organization_id=row.group_id,
                        audit_id=audit_id,
                    )
                view = AdminGroupPlacementDecisionView(
                    request_id=row.id,
                    request_state="approved" if body.decision == "approve" else "rejected",
                    membership_id=membership.id,
                    membership_state="active",
                    version=row.version,
                )
                return StoredResult(200, view.model_dump(mode="json"))

            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="memberships.group_placement_decision",
                key=idempotency_key,
                payload={
                    "placement_request_id": str(placement_request_id),
                    **body.model_dump(mode="json"),
                },
                command=mutate,
            )
            return AdminGroupPlacementDecisionView.model_validate(stored.body)

        return command(request, session, decide)

    return execute(request, run)


@router.post(
    "/admin/community/approvals/{membership_id}/decision",
    response_model=AdminMembershipStateView,
    responses={409: {"model": ErrorResponse}},
)
def decide_membership_approval(
    membership_id: UUID,
    body: MembershipDecisionRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> AdminMembershipStateView | JSONResponse:
    def run(session: Session) -> AdminMembershipStateView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("admin_community_approval_decision", str(actor.user_id), limit=30)
        workflow.session_view(actor)

        def decide() -> AdminMembershipStateView:
            target = session.scalar(
                select(Membership)
                .where(Membership.id == membership_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            target_scope = (
                workflow.organizations.scope(target.group_id or target.cbo_id, lock=True)
                if target is not None
                else None
            )
            action = (
                "placements.review"
                if target is not None and target.group_id is not None
                else "memberships.approve"
            )
            if (
                target is None
                or target_scope is None
                or not workflow.authorizer.authorize(
                    actor,
                    action,
                    ResourceScope(
                        "membership",
                        resource_id=membership_id,
                        organization_id=target_scope.organization_id,
                        tenant_id=target_scope.foundation_id,
                    ),
                )
            ):
                raise PermissionError("community_approvals_denied")

            def mutate(_session: Session) -> StoredResult:
                try:
                    row = decide_pending_membership(
                        session,
                        actor=actor,
                        authorizer=workflow.authorizer,
                        request_id=workflow.request_id,
                        membership_id=membership_id,
                        expected_version=body.expected_version,
                        decision=body.decision,
                    )
                except MembershipRevisionConflict as error:
                    raise JourneyError("membership_revision_conflict", 409) from error
                view = AdminMembershipStateView(
                    membership_id=row.id,
                    state=_membership_lifecycle_state(row.state),
                    version=row.version,
                )
                return StoredResult(200, view.model_dump(mode="json"))

            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="memberships.approval_decision",
                key=idempotency_key,
                payload={"membership_id": str(membership_id), **body.model_dump(mode="json")},
                command=mutate,
            )
            return AdminMembershipStateView.model_validate(stored.body)

        return command(request, session, decide)

    return execute(request, run)
