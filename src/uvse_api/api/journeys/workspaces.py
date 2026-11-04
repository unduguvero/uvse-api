"""Initial authorized account workspaces and first-admin organization bootstrap."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse, ProfileView
from uvse_api.api.journeys.kyc import KycView
from uvse_api.api.journeys.sessions_contracts import BusinessSessionView
from uvse_api.api.journeys.transport import command, execute
from uvse_api.domains.compliance.contracts import get_kyc_snapshot
from uvse_api.domains.iam.contracts import Audience, ResourceScope
from uvse_api.domains.organizations.contracts import OrganizationKind
from uvse_api.domains.organizations.models import Organization
from uvse_api.domains.organizations.service import create_organization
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


class OrganizationCreateRequest(Contract):
    kind: OrganizationKind
    name: Annotated[str, Field(min_length=1, max_length=160)]
    parent_id: UUID | None = None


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


@router.get("/client/home", response_model=WorkspaceView)
def client_home(request: Request) -> WorkspaceView | JSONResponse:
    return _workspace(request, Audience.CLIENT)


@router.get("/admin/workspace", response_model=WorkspaceView)
def admin_workspace(request: Request) -> WorkspaceView | JSONResponse:
    return _workspace(request, Audience.ADMIN)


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

        def create() -> OrganizationView:
            resource = ResourceScope(
                "organization", resource_id=body.parent_id, organization_id=body.parent_id
            )
            if not w.authorizer.authorize(actor, "organizations.create", resource):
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
