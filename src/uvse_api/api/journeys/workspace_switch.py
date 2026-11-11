"""Fresh-TOTP workspace discovery and atomic scoped session replacement."""

import hashlib
from datetime import timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.authentication_contracts import (
    ContextChoice,
    SelectedContext,
    WorkspaceChoicesResponse,
    WorkspaceSwitchRequest,
)
from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import ErrorResponse
from uvse_api.api.journeys.sessions_contracts import AuthenticatedSessionResponse
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.iam.authentication.workspaces import ContextKind
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, SessionPurpose
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.mfa.service import MfaService
from uvse_api.domains.iam.sessions.business import fence_business_pair
from uvse_api.domains.iam.sessions.business_contracts import IssuedBusinessSession
from uvse_api.domains.iam.sessions.management import SessionManagement
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh import RefreshService
from uvse_api.domains.iam.sessions.service import _clock, resolve_token
from uvse_api.domains.organizations.contracts import (
    PLATFORM_PERMISSIONS,
    ROLE_PERMISSIONS,
    OrganizationScope,
    ScopedRole,
    get_organization_context_directory,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    tags=["Workspaces"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 422, 429, 503)},
)


class WorkspaceWorkflow(CompletionWorkflow):
    def business_actor(self, audience: Audience) -> AuthenticatedActor:
        scheme, _, token = self.request.headers.get("authorization", "").partition(" ")
        actor = (
            resolve_token(self.session, token, expected_audience=audience)
            if scheme.lower() == "bearer"
            else None
        )
        if actor is None:
            raise JourneyError("authentication_required", 401)
        if actor.purpose != SessionPurpose.BUSINESS:
            raise JourneyError("access_denied", 403)
        return actor

    @staticmethod
    def _choice(
        reference: SelectedContext,
        role: str,
        scope: OrganizationScope | None,
        capabilities: list[str],
    ) -> ContextChoice:
        return ContextChoice(
            reference=reference,
            role=role,
            organization_id=scope.organization_id if scope else None,
            organization_name=scope.name if scope else None,
            organization_kind=scope.kind if scope else None,
            capabilities=capabilities,
        )

    def choices(self, audience: Audience) -> WorkspaceChoicesResponse:
        actor = self.business_actor(audience)
        self.session_view(actor)
        directory = get_organization_context_directory(self.session)
        kind: ContextKind = "membership" if audience == Audience.CLIENT else "admin_assignment"
        page = directory.page(user_id=actor.user_id, kind=kind, limit=100)
        items = [
            self._choice(
                SelectedContext(kind=kind, id=context.id),
                context.role,
                context.scope,
                ["member.home.read", "memberships.read_self", "organizations.read"]
                if kind == "membership"
                else sorted(ROLE_PERMISSIONS[ScopedRole(context.role)]),
            )
            for context in page.contexts
        ]
        if page.next_cursor is not None:
            raise JourneyError("workspace_list_too_large", 422)
        if audience == Audience.ADMIN:
            clock = _clock(self.session)
            grants = list(
                self.session.scalars(
                    select(PlatformGrant)
                    .where(PlatformGrant.user_id == actor.user_id, PlatformGrant.status == "active")
                    .order_by(PlatformGrant.id)
                    .limit(101)
                    .with_for_update(read=True)
                    .execution_options(populate_existing=True)
                )
            )
            if len(grants) > 100:
                raise JourneyError("workspace_list_too_large", 422)
            items.extend(
                self._choice(
                    SelectedContext(kind="platform_grant", id=grant.id),
                    "platform_admin",
                    None,
                    sorted(PLATFORM_PERMISSIONS),
                )
                for grant in grants
                if grant.revoked_at is None
                and grant.starts_at <= clock
                and (grant.expires_at is None or grant.expires_at > clock)
            )
        return WorkspaceChoicesResponse(items=items)

    def _target(
        self, actor: AuthenticatedActor, reference: SelectedContext
    ) -> tuple[ContextKind, UUID] | None:
        if reference.kind == "platform_grant":
            if actor.audience != Audience.ADMIN:
                return None
            grant = self.session.scalar(
                select(PlatformGrant)
                .where(PlatformGrant.id == reference.id, PlatformGrant.user_id == actor.user_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            clock = _clock(self.session)
            if (
                grant is None
                or grant.status != "active"
                or grant.revoked_at is not None
                or grant.starts_at > clock
                or (grant.expires_at is not None and grant.expires_at <= clock)
            ):
                return None
            return "platform_grant", grant.id
        expected: ContextKind = (
            "membership" if actor.audience == Audience.CLIENT else "admin_assignment"
        )
        if reference.kind != expected:
            return None
        target = get_organization_context_directory(self.session).resolve(
            user_id=actor.user_id, kind=expected, context_id=reference.id
        )
        return (expected, target.id) if target is not None else None

    def _denied(self, actor: AuthenticatedActor) -> None:
        audit = append_audit(
            self.session,
            actor_type="user",
            actor_id=actor.user_id,
            action="sessions.workspace_switch_denied",
            resource_type="session",
            resource_id=actor.session_id,
            request_id=self.request_id,
            outcome="denied",
            details={"audience": actor.audience.value, "purpose": "business"},
        )
        enqueue(
            self.session,
            audit=audit,
            event_type="sessions.workspace_switch_denied",
            resource_type="session",
            resource_id=actor.session_id,
        )
        self.session.flush()

    def switch(self, body: WorkspaceSwitchRequest) -> AuthenticatedSessionResponse | JSONResponse:
        actor = self.business_actor(body.audience)
        # Hold current legal publication and validate the source before MFA writes.
        self.session_view(actor)
        mfa = MfaService(self.session, self.protector, recovery_authority=self.completed_authority)
        if not mfa.prove(actor, code=body.code, request_id=self.request_id):
            return error_response(self.request, JourneyError("workspace_switch_denied", 403))
        target = self._target(actor, body.context)
        if target is None:
            # Return normally so a valid TOTP remains consumed even when a stale or foreign
            # target is rejected. The command savepoint commits the proof and denial audit.
            self._denied(actor)
            return error_response(self.request, JourneyError("workspace_switch_denied", 403))

        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == actor.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        proof = self.session.get(MfaSessionProof, actor.session_id, populate_existing=True)
        if identity is None or proof is None or proof.method != "totp":
            raise PermissionError("workspace_switch_denied")
        new_session_id = uuid4()
        source_proof = MfaSessionProof(
            session_id=new_session_id,
            user_id=proof.user_id,
            factor_id=proof.factor_id,
            factor_revision=proof.factor_revision,
            security_version=proof.security_version,
            audience=proof.audience,
            method="totp",
            recovery_bundle_id=None,
            verified_at=proof.verified_at,
        )

        SessionManagement(self.session, self.email_queue).revoke_own(
            actor, session_id=actor.session_id, request_id=self.request_id
        )
        now = _clock(self.session)
        secret = token_urlsafe(32)
        kind, context_id = target
        record = IdentitySession(
            id=new_session_id,
            user_id=actor.user_id,
            audience=actor.audience.value,
            purpose=SessionPurpose.BUSINESS.value,
            security_version=identity.security_version,
            token_digest=hashlib.sha256(secret.encode("ascii")).hexdigest(),
            created_at=now,
            expires_at=now + timedelta(seconds=900),
            membership_id=context_id if kind == "membership" else None,
            assignment_id=context_id if kind == "admin_assignment" else None,
            platform_grant_id=context_id if kind == "platform_grant" else None,
        )
        self.session.add(record)
        self.session.flush()
        source_proof.session_id = record.id
        self.session.add(source_proof)
        self.session.flush()
        refresh = RefreshService(self.session, self.email_queue).attach(
            session_id=record.id,
            audience=actor.audience,
            request_id=self.request_id,
        )
        issued = IssuedBusinessSession(
            record.id,
            record.expires_at,
            SecretStr(secret),
            refresh,
            source_proof.verified_at + timedelta(seconds=300),
        )
        evidence = fence_business_pair(self.session, issued)
        switched_actor = resolve_token(self.session, secret, expected_audience=actor.audience)
        if switched_actor is None:
            raise PermissionError("workspace_switch_denied")
        view = self.session_view(switched_actor, token=secret)
        audit = append_audit(
            self.session,
            actor_type="user",
            actor_id=actor.user_id,
            action="sessions.workspace_switched",
            resource_type="session",
            resource_id=record.id,
            request_id=self.request_id,
            outcome="success",
            details={"audience": actor.audience.value, "purpose": "business"},
        )
        enqueue(
            self.session,
            audit=audit,
            event_type="sessions.workspace_switched",
            resource_type="session",
            resource_id=record.id,
        )
        self.session.flush()
        if self._target(actor, body.context) != target:
            raise PermissionError("workspace_switch_denied")
        fence_business_pair(self.session, issued, expected=evidence)
        return AuthenticatedSessionResponse(
            **view.model_dump(),
            access_token=secret,
            refresh_token=refresh.refresh_token.get_secret_value(),
            refresh_expires_at=refresh.refresh_expires_at,
            refresh_absolute_expires_at=refresh.refresh_absolute_expires_at,
            family_id=refresh.family_id,
        )


@router.get("/auth/workspaces", response_model=WorkspaceChoicesResponse)
def own_workspaces(request: Request, audience: Audience) -> WorkspaceChoicesResponse | JSONResponse:
    def run(session: Session) -> WorkspaceChoicesResponse | JSONResponse:
        workflow = WorkspaceWorkflow(session, request)
        actor = workflow.business_actor(audience)
        workflow.budget("workspace_choices", str(actor.user_id), limit=30)
        return command(request, session, lambda: workflow.choices(audience))

    return execute(request, run)


@router.post("/auth/workspaces/switch", response_model=AuthenticatedSessionResponse)
def switch_workspace(
    body: WorkspaceSwitchRequest, request: Request
) -> AuthenticatedSessionResponse | JSONResponse:
    def run(session: Session) -> AuthenticatedSessionResponse | JSONResponse:
        workflow = WorkspaceWorkflow(session, request)
        actor = workflow.business_actor(body.audience)
        workflow.budget("workspace_switch", str(actor.user_id), limit=5)
        return command(request, session, lambda: workflow.switch(body))

    return execute(request, run)
