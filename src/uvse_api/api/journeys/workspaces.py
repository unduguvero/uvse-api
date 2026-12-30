"""Initial authorized account workspaces and first-admin organization bootstrap."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import (
    Contract,
    ErrorResponse,
    ProfileView,
    ProfileWriteRequest,
)
from uvse_api.api.journeys.kyc import KycView
from uvse_api.api.journeys.sessions_contracts import BusinessSessionView
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.compliance.contracts import get_kyc_snapshot
from uvse_api.domains.iam.contracts import Audience, ResourceScope
from uvse_api.domains.iam.profiles.service import save_business_profile
from uvse_api.domains.organizations.contracts import OrganizationKind
from uvse_api.domains.organizations.models import Organization
from uvse_api.domains.organizations.service import (
    OrganizationArchiveBlocked,
    OrganizationRestoreBlocked,
    OrganizationRevisionConflict,
    archive_organization,
    create_organization,
    restore_organization,
    update_organization,
)
from uvse_api.infrastructure.idempotency.service import StoredResult, execute_once

router = APIRouter(
    tags=["Initial workspaces"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 409, 422, 429, 503)},
)


class OrganizationView(Contract):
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


class OrganizationCreateRequest(Contract):
    kind: OrganizationKind
    name: Annotated[str, Field(min_length=1, max_length=160)]
    parent_id: UUID | None = None


class OrganizationUpdateRequest(Contract):
    expected_version: Annotated[int, Field(strict=True, ge=1)]
    name: Annotated[str, Field(min_length=1, max_length=160)]
    contact_name: Annotated[str | None, Field(max_length=160)] = None
    contact_email: Annotated[str | None, Field(max_length=254)] = None
    contact_phone: Annotated[str | None, Field(max_length=32)] = None
    contact_public: bool = False


class OrganizationArchiveRequest(Contract):
    expected_version: Annotated[int, Field(strict=True, ge=1)]


class OrganizationRestoreRequest(Contract):
    expected_version: Annotated[int, Field(strict=True, ge=1)]


class WorkspaceView(Contract):
    session: BusinessSessionView
    profile: ProfileView | None
    kyc: KycView
    organizations: list[OrganizationView]


def _workspace(request: Request, audience: Audience) -> WorkspaceView | JSONResponse:
    def run(session: Session) -> WorkspaceView | JSONResponse:
        w = CompletionWorkflow(session, request)
        actor = w.actor(audience, business=True)

        def read() -> WorkspaceView:
            selected = w.session_view(actor)
            profile = w._profile_view(actor.user_id)
            kyc = KycView.model_validate(get_kyc_snapshot(session, actor.user_id, lock=True))
            query = (
                select(Organization)
                .where(Organization.state == "active")
                .order_by(Organization.id)
                .limit(100)
            )
            if selected.organization_id is not None:
                query = query.where(
                    (Organization.id == selected.organization_id)
                    | (Organization.parent_id == selected.organization_id)
                )
            organizations = []
            for row in session.scalars(query):
                scope = w.organizations.scope(row.id, lock=True)
                if scope is not None and w.authorizer.authorize(
                    actor,
                    "organizations.read",
                    ResourceScope(
                        "organization",
                        resource_id=row.id,
                        organization_id=row.id,
                        tenant_id=scope.foundation_id,
                    ),
                ):
                    organizations.append(OrganizationView.model_validate(row))
            selected = w.session_view(actor)
            return WorkspaceView(
                session=selected, profile=profile, kyc=kyc, organizations=organizations
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/admin/organizations/{organization_id}/restore",
    response_model=OrganizationView,
    responses={409: {"model": ErrorResponse}},
)
def restore_org(
    organization_id: UUID,
    body: OrganizationRestoreRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> OrganizationView | JSONResponse:
    def run(session: Session) -> OrganizationView | JSONResponse:
        w = CompletionWorkflow(session, request)
        actor = w.actor(Audience.ADMIN, business=True)
        w.budget("organizations_restore", str(actor.user_id), limit=30)
        w.session_view(actor)

        def change() -> OrganizationView:
            def mutate(_session: Session) -> StoredResult:
                try:
                    row = restore_organization(
                        session,
                        actor=actor,
                        authorizer=w.authorizer,
                        request_id=w.request_id,
                        organization_id=organization_id,
                        expected_version=body.expected_version,
                    )
                except OrganizationRestoreBlocked as error:
                    raise JourneyError(
                        "organization_restore_blocked", 409, blockers=error.blockers
                    ) from error
                except OrganizationRevisionConflict as error:
                    raise JourneyError("organization_revision_conflict", 409) from error
                return StoredResult(
                    200, OrganizationView.model_validate(row).model_dump(mode="json")
                )

            result = execute_once(
                session,
                principal_id=actor.user_id,
                operation="organizations.restore",
                key=idempotency_key,
                payload={"organization_id": str(organization_id), **body.model_dump(mode="json")},
                command=mutate,
            )
            return OrganizationView.model_validate(result.body)

        return command(request, session, change)

    return execute(request, run)


@router.get("/client/home", response_model=WorkspaceView)
def client_home(request: Request) -> WorkspaceView | JSONResponse:
    return _workspace(request, Audience.CLIENT)


@router.get("/admin/workspace", response_model=WorkspaceView)
def admin_workspace(request: Request) -> WorkspaceView | JSONResponse:
    return _workspace(request, Audience.ADMIN)


def _put_profile(
    request: Request, audience: Audience, body: ProfileWriteRequest
) -> ProfileView | JSONResponse:
    def run(session: Session) -> ProfileView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def update() -> ProfileView:
            actor = workflow.actor(audience, business=True)
            workflow.session_view(actor)
            workflow.budget("profile", str(actor.user_id), limit=30)
            save_business_profile(
                session,
                actor=actor,
                first_name=body.first_name,
                middle_name=body.middle_name,
                last_name=body.last_name,
                phone=body.phone,
                expected_revision=body.expected_revision,
                request_id=workflow.request_id,
            )
            result = workflow._profile_view(actor.user_id)
            if result is None:
                raise ValueError("profile_revision_conflict")
            return result

        return command(request, session, update)

    return execute(request, run)


@router.put("/client/profile", response_model=ProfileView)
def put_client_profile(body: ProfileWriteRequest, request: Request) -> ProfileView | JSONResponse:
    return _put_profile(request, Audience.CLIENT, body)


@router.put("/admin/profile", response_model=ProfileView)
def put_admin_profile(body: ProfileWriteRequest, request: Request) -> ProfileView | JSONResponse:
    return _put_profile(request, Audience.ADMIN, body)


@router.post("/admin/organizations", response_model=OrganizationView, status_code=201)
def create_org(
    body: OrganizationCreateRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> OrganizationView | JSONResponse:
    def run(session: Session) -> OrganizationView | JSONResponse:
        w = CompletionWorkflow(session, request)
        actor = w.actor(Audience.ADMIN, business=True)
        w.budget("organizations_create", str(actor.user_id), limit=30)
        w.session_view(actor)

        def create() -> OrganizationView:
            resource = ResourceScope(
                "organization", resource_id=body.parent_id, organization_id=body.parent_id
            )
            create_action = (
                "organizations.create"
                if body.kind is OrganizationKind.FOUNDATION
                else f"organizations.create.{body.kind.value}"
            )
            if not w.authorizer.authorize(actor, create_action, resource):
                raise PermissionError("organization_denied")

            def change(_session: Session) -> StoredResult:
                row = create_organization(
                    session,
                    actor=actor,
                    authorizer=w.authorizer,
                    request_id=w.request_id,
                    kind=body.kind,
                    name=body.name,
                    parent_id=body.parent_id,
                )
                return StoredResult(201, {"id": str(row.id)})

            result = execute_once(
                session,
                principal_id=actor.user_id,
                operation="organizations.create",
                key=idempotency_key,
                payload=body.model_dump(mode="json"),
                command=change,
            )
            row = session.get(Organization, UUID(str(result.body["id"])), populate_existing=True)
            if row is None:
                raise PermissionError("organization_unavailable")
            scope = w.organizations.scope(row.id, lock=True)
            if scope is None or not w.authorizer.authorize(
                actor,
                "organizations.read",
                ResourceScope(
                    "organization",
                    resource_id=row.id,
                    organization_id=row.id,
                    tenant_id=scope.foundation_id,
                ),
            ):
                raise PermissionError("organization_denied")
            return OrganizationView.model_validate(row)

        return command(request, session, create)

    return execute(request, run)


@router.patch(
    "/admin/organizations/{organization_id}",
    response_model=OrganizationView,
    responses={409: {"model": ErrorResponse}},
)
def update_org(
    organization_id: UUID,
    body: OrganizationUpdateRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> OrganizationView | JSONResponse:
    def run(session: Session) -> OrganizationView | JSONResponse:
        w = CompletionWorkflow(session, request)
        actor = w.actor(Audience.ADMIN, business=True)
        w.budget("organizations_update", str(actor.user_id), limit=60)
        w.session_view(actor)

        def change() -> OrganizationView:
            def mutate(_session: Session) -> StoredResult:
                try:
                    row = update_organization(
                        session,
                        actor=actor,
                        authorizer=w.authorizer,
                        request_id=w.request_id,
                        organization_id=organization_id,
                        expected_version=body.expected_version,
                        name=body.name,
                        contact_name=body.contact_name,
                        contact_email=body.contact_email,
                        contact_phone=body.contact_phone,
                        contact_public=body.contact_public,
                    )
                except OrganizationRevisionConflict as error:
                    raise JourneyError("organization_revision_conflict", 409) from error
                return StoredResult(
                    200, OrganizationView.model_validate(row).model_dump(mode="json")
                )

            result = execute_once(
                session,
                principal_id=actor.user_id,
                operation="organizations.update",
                key=idempotency_key,
                payload={"organization_id": str(organization_id), **body.model_dump(mode="json")},
                command=mutate,
            )
            return OrganizationView.model_validate(result.body)

        return command(request, session, change)

    return execute(request, run)


@router.post(
    "/admin/organizations/{organization_id}/archive",
    response_model=OrganizationView,
    responses={409: {"model": ErrorResponse}},
)
def archive_org(
    organization_id: UUID,
    body: OrganizationArchiveRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> OrganizationView | JSONResponse:
    def run(session: Session) -> OrganizationView | JSONResponse:
        w = CompletionWorkflow(session, request)
        actor = w.actor(Audience.ADMIN, business=True)
        w.budget("organizations_archive", str(actor.user_id), limit=30)
        w.session_view(actor)

        def change() -> OrganizationView:
            def mutate(_session: Session) -> StoredResult:
                try:
                    row = archive_organization(
                        session,
                        actor=actor,
                        authorizer=w.authorizer,
                        request_id=w.request_id,
                        organization_id=organization_id,
                        expected_version=body.expected_version,
                        invitation_guard=w.invitations,
                    )
                except OrganizationArchiveBlocked as error:
                    raise JourneyError(
                        "organization_archive_blocked", 409, blockers=error.blockers
                    ) from error
                except OrganizationRevisionConflict as error:
                    raise JourneyError("organization_revision_conflict", 409) from error
                return StoredResult(
                    200, OrganizationView.model_validate(row).model_dump(mode="json")
                )

            result = execute_once(
                session,
                principal_id=actor.user_id,
                operation="organizations.archive",
                key=idempotency_key,
                payload={"organization_id": str(organization_id), **body.model_dump(mode="json")},
                command=mutate,
            )
            return OrganizationView.model_validate(result.body)

        return command(request, session, change)

    return execute(request, run)
