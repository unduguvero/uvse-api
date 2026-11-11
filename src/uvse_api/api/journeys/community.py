"""Audience-scoped community reads derived from current selected authority."""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.iam.contracts import Audience, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.organizations.contracts import OrganizationKind
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.domains.organizations.service import _clock

router = APIRouter(
    tags=["Community"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 422, 429, 503)},
)


class CommunityOrganizationView(Contract):
    id: UUID
    kind: OrganizationKind
    name: str
    parent_id: UUID | None


class CommunityMemberView(Contract):
    membership_id: UUID
    display_name: Annotated[str, Field(min_length=1, max_length=242)]


class ClientCommunityResponse(Contract):
    cbo: CommunityOrganizationView
    group: CommunityOrganizationView | None
    membership_state: Literal["active"]
    member_directory_state: Literal["not_in_group", "available", "empty"]
    members: list[CommunityMemberView]
    next_cursor: UUID | None


class AdminCommunityResponse(Contract):
    role: Literal["platform_admin", "foundation_admin", "branch_admin", "cbo_admin", "group_leader"]
    scope: CommunityOrganizationView | None
    organizations: list[CommunityOrganizationView]


def _organization(session: Session, organization_id: UUID) -> Organization | None:
    row = session.scalar(
        select(Organization)
        .where(Organization.id == organization_id)
        .execution_options(populate_existing=True)
    )
    return row


def _community_organization(row: Organization) -> CommunityOrganizationView:
    return CommunityOrganizationView(
        id=row.id, kind=OrganizationKind(row.kind), name=row.name, parent_id=row.parent_id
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

            # Recheck selected authority after all directory row locks/waits.
            final = workflow.session_view(actor)
            if final.membership_id != selected.membership_id:
                raise PermissionError("community_membership_denied")
            return ClientCommunityResponse(
                cbo=_community_organization(cbo),
                group=_community_organization(group) if group is not None else None,
                membership_state="active",
                member_directory_state=directory_state,
                members=members,
                next_cursor=next_cursor,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get("/admin/community", response_model=AdminCommunityResponse)
def admin_community(request: Request) -> AdminCommunityResponse | JSONResponse:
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
            visible: list[Organization] = []
            for row in session.scalars(
                select(Organization)
                .where(Organization.state == "active")
                .order_by(Organization.id)
                .limit(101)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            ):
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
                if len(visible) > 100:
                    raise JourneyError("community_scope_too_large", 422)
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
            )

        return command(request, session, read)

    return execute(request, run)
