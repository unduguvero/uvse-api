"""Exact confirmation, real scoped session issuance and bounded lost-response recovery."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.application import Workflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.sessions_contracts import (
    AuthenticatedSessionResponse,
    BusinessSessionView,
)
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.iam.contracts import (
    Audience,
    AuthenticatedActor,
    ResourceScope,
    SessionPurpose,
)
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.service import MfaService
from uvse_api.domains.iam.onboarding.activation import OnboardingActivation
from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
from uvse_api.domains.iam.onboarding.authority import ActiveCompletionAuthority, OnboardingAuthority
from uvse_api.domains.iam.onboarding.completion_recovery import CompletionRecoveryService
from uvse_api.domains.iam.onboarding.contracts import FinalConfirmationRequest, OnboardingSummary
from uvse_api.domains.iam.persons.service import SqlPersonLinkAuthority
from uvse_api.domains.iam.sessions.business import fence_business_pair
from uvse_api.domains.iam.sessions.business_contracts import IssuedBusinessSession
from uvse_api.domains.iam.sessions.initial import InitialSessionIssuer
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import _clock, resolve_token
from uvse_api.domains.organizations.contracts import (
    PLATFORM_PERMISSIONS,
    ROLE_PERMISSIONS,
    ScopedRole,
    get_organization_activation,
)

router = APIRouter(
    tags=["Onboarding completion"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 409, 422, 429, 503)},
)
ConfirmationKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


class BusinessSessionResponse(AuthenticatedSessionResponse):
    receipt_id: UUID


class CompletionRecoveryRequest(Contract):
    audience: Audience
    password: Annotated[SecretStr, Field(min_length=1, max_length=1024)]


class CompletionRecoveryView(Contract):
    challenge_id: UUID
    session_id: UUID
    audience: Audience
    purpose: Literal["activation_recovery"] = "activation_recovery"
    expires_at: datetime
    access_token: str
    token_type: Literal["Bearer"] = "Bearer"


class CompletionRecoveryProof(Contract):
    audience: Audience
    challenge_id: UUID
    code: Annotated[str, Field(pattern=r"^[0-9]{6}$")]


class CompletionWorkflow(Workflow):
    @property
    def person_links(self) -> SqlPersonLinkAuthority:
        return SqlPersonLinkAuthority(self.session)

    @property
    def completed_authority(self) -> ActiveCompletionAuthority:
        return ActiveCompletionAuthority(self.session, self.invitations)

    @property
    def mfa(self) -> MfaService:
        return MfaService(self.session, self.protector, recovery_authority=self.completed_authority)

    @property
    def recovery(self) -> CompletionRecoveryService:
        return CompletionRecoveryService(
            self.session, self.protector, authority=self.completed_authority, mfa=self.mfa
        )

    def activation(self, actor: AuthenticatedActor) -> OnboardingActivation:
        authority = OnboardingAuthority(self.session, actor, self.invitations)
        authority.hold()
        return OnboardingActivation(
            self.session,
            mfa=self.mfa,
            notices=self.email_queue,
            organizations=get_organization_activation(self.session),
            authority=authority,
            protector=self.protector,
            completion_authority=self.completed_authority,
        )

    def bearer(self) -> str:
        scheme, _, token = self.request.headers.get("authorization", "").partition(" ")
        if scheme.lower() != "bearer":
            raise JourneyError("authentication_required", 401)
        return token

    def recovery_actor(self, audience: Audience) -> AuthenticatedActor:
        actor = resolve_token(self.session, self.bearer(), expected_audience=audience)
        if actor is None:
            raise JourneyError("authentication_required", 401)
        if actor.purpose != SessionPurpose.ACTIVATION_RECOVERY:
            raise JourneyError("session_purpose_denied", 403)
        return actor

    def session_view(
        self, actor: AuthenticatedActor, *, token: str | None = None
    ) -> BusinessSessionView:
        self.require_current_legal(actor.user_id)
        self.session.scalar(
            select(Identity)
            .where(Identity.id == actor.user_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        record = self.session.scalar(
            select(IdentitySession)
            .where(IdentitySession.id == actor.session_id, IdentitySession.user_id == actor.user_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        if record is None or record.purpose != SessionPurpose.BUSINESS:
            raise PermissionError("business_session_denied")
        role: str
        scope_id: UUID | None = None
        scope_name: str | None = None
        capabilities: list[str]
        clock = _clock(self.session)
        if actor.audience == Audience.CLIENT and record.membership_id is not None:
            membership = self.organizations.membership(
                record.membership_id, actor.user_id, now=clock
            )
            if membership is None:
                raise PermissionError("business_session_denied")
            scope_id = membership.scope.organization_id
            scope_name = membership.scope.name
            role = "member"
            if not self.authorizer.authorize(
                actor,
                "member.home.read",
                ResourceScope(
                    "membership",
                    resource_id=membership.id,
                    organization_id=scope_id,
                    tenant_id=membership.scope.foundation_id,
                ),
            ):
                raise PermissionError("business_session_denied")
            capabilities = ["member.home.read", "memberships.read_self", "organizations.read"]
        elif actor.audience == Audience.ADMIN and record.assignment_id is not None:
            assignment = self.organizations.assignment(
                record.assignment_id, actor.user_id, now=clock, lock=True
            )
            if assignment is None:
                raise PermissionError("business_session_denied")
            scope_id = assignment.scope.organization_id
            scope_name = assignment.scope.name
            role = assignment.role.value
            if not self.authorizer.authorize(
                actor,
                "organizations.read",
                ResourceScope(
                    "organization",
                    resource_id=scope_id,
                    organization_id=scope_id,
                    tenant_id=assignment.scope.foundation_id,
                ),
            ):
                raise PermissionError("business_session_denied")
            capabilities = sorted(ROLE_PERMISSIONS[assignment.role])
        elif actor.audience == Audience.ADMIN and record.platform_grant_id is not None:
            grant = self.session.scalar(
                select(PlatformGrant)
                .where(
                    PlatformGrant.id == record.platform_grant_id,
                    PlatformGrant.user_id == actor.user_id,
                )
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            if grant is None or not self.authorizer.authorize(
                actor, "organizations.create", ResourceScope("organization")
            ):
                raise PermissionError("business_session_denied")
            role = "platform_admin"
            capabilities = sorted(PLATFORM_PERMISSIONS)
        else:
            raise PermissionError("business_session_denied")
        # Actual expiry/security version is sampled after every scope/grant wait.
        resolved = resolve_token(
            self.session,
            token if token is not None else self.bearer(),
            expected_audience=actor.audience,
        )
        if resolved is None or resolved != actor:
            raise PermissionError("business_session_denied")
        return BusinessSessionView(
            session_id=record.id,
            user_id=record.user_id,
            audience=actor.audience,
            expires_at=record.expires_at,
            role=role,
            organization_id=scope_id,
            organization_name=scope_name,
            membership_id=record.membership_id,
            assignment_id=record.assignment_id,
            platform_grant_id=record.platform_grant_id,
            capabilities=capabilities,
        )

    def issued_response(
        self, receipt: OnboardingCompletion, issued: IssuedBusinessSession
    ) -> BusinessSessionResponse:
        evidence = fence_business_pair(self.session, issued)
        actor = resolve_token(
            self.session,
            issued.token.get_secret_value(),
            expected_audience=Audience(receipt.audience),
        )
        if actor is None:
            raise PermissionError("business_session_denied")
        # session_view normally revalidates the presented bearer; issuance has its
        # own retained completion/proof fences and a newly generated actual session.
        record = self.session.get(IdentitySession, issued.session_id, populate_existing=True)
        if record is None:
            raise PermissionError("business_session_denied")
        scope = (
            self.organizations.scope(receipt.organization_id) if receipt.organization_id else None
        )
        role = receipt.target_role
        capabilities = (
            sorted(
                PLATFORM_PERMISSIONS
                if receipt.platform_grant_id
                else ROLE_PERMISSIONS[ScopedRole(role)]
            )
            if actor.audience == Audience.ADMIN
            else ["member.home.read", "memberships.read_self", "organizations.read"]
        )
        response = BusinessSessionResponse(
            session_id=issued.session_id,
            user_id=receipt.user_id,
            audience=Audience(receipt.audience),
            expires_at=issued.expires_at,
            role=role,
            organization_id=receipt.organization_id,
            organization_name=scope.name if scope else None,
            membership_id=receipt.membership_id,
            assignment_id=receipt.assignment_id,
            platform_grant_id=receipt.platform_grant_id,
            capabilities=capabilities,
            access_token=issued.token.get_secret_value(),
            receipt_id=receipt.id,
            refresh_token=issued.refresh.refresh_token.get_secret_value(),
            refresh_expires_at=issued.refresh.refresh_expires_at,
            refresh_absolute_expires_at=issued.refresh.refresh_absolute_expires_at,
            family_id=issued.refresh.family_id,
        )
        fence_business_pair(self.session, issued, expected=evidence)
        return response

    def issue(
        self,
        receipt: OnboardingCompletion,
        *,
        replacement_of: UUID | None = None,
        recovery_actor: AuthenticatedActor | None = None,
    ) -> BusinessSessionResponse:
        issued = InitialSessionIssuer(
            self.session, authority=self.completed_authority, mfa=self.mfa, notices=self.email_queue
        ).issue(
            receipt,
            request_id=self.request_id,
            replacement_of=replacement_of,
            recovery_actor=recovery_actor,
        )
        return self.issued_response(receipt, issued)


@router.get("/onboarding/{audience}/summary", response_model=OnboardingSummary)
def summary(audience: Audience, request: Request) -> OnboardingSummary | JSONResponse:
    def run(session: Session) -> OnboardingSummary | JSONResponse:
        w = CompletionWorkflow(session, request)
        actor = w.actor(audience)
        return command(request, session, lambda: w.activation(actor).summary(actor))

    return execute(request, run)


@router.post("/onboarding/{audience}/confirm", response_model=BusinessSessionResponse)
def confirm(
    audience: Audience,
    body: FinalConfirmationRequest,
    request: Request,
    idempotency_key: ConfirmationKey,
) -> BusinessSessionResponse | JSONResponse:
    def run(session: Session) -> BusinessSessionResponse | JSONResponse:
        w = CompletionWorkflow(session, request)
        actor = w.actor(audience)
        w.budget("onboarding_confirm", str(actor.user_id), limit=10)

        def activate() -> BusinessSessionResponse:
            result = w.activation(actor).confirm(
                actor, confirmation=body, idempotency_key=idempotency_key, request_id=w.request_id
            )
            receipt = session.get(OnboardingCompletion, result.receipt_id, populate_existing=True)
            if receipt is None:
                raise PermissionError("completion_unavailable")
            return w.issue(receipt)

        # One savepoint contains every owner transition AND bearer issuance.
        return command(request, session, activate)

    return execute(request, run)


@router.get("/auth/session", response_model=BusinessSessionView)
def current_session(
    request: Request, audience: Annotated[Audience, Query()]
) -> BusinessSessionView | JSONResponse:
    def run(session: Session) -> BusinessSessionView | JSONResponse:
        w = CompletionWorkflow(session, request)
        return command(request, session, lambda: w.session_view(w.actor(audience, business=True)))

    return execute(request, run)


@router.post("/auth/onboarding/completion-recovery", response_model=CompletionRecoveryView)
def start_completion_recovery(
    body: CompletionRecoveryRequest, request: Request, idempotency_key: ConfirmationKey
) -> CompletionRecoveryView | JSONResponse:
    def run(session: Session) -> CompletionRecoveryView | JSONResponse:
        w = CompletionWorkflow(session, request)
        token = w.bearer()
        w.budget("completion_recovery_start", token, limit=5)

        def start() -> CompletionRecoveryView | JSONResponse:
            issued = w.recovery.start(
                original_confirmation_token=token,
                idempotency_key=idempotency_key,
                password=body.password.get_secret_value(),
                audience=body.audience,
                request_id=w.request_id,
            )
            if issued is None:
                return error_response(request, JourneyError("completion_recovery_denied", 403))
            return CompletionRecoveryView(
                challenge_id=issued.challenge_id,
                session_id=issued.session_id,
                audience=body.audience,
                expires_at=issued.expires_at,
                access_token=issued.token.get_secret_value(),
            )

        return command(request, session, start)

    return execute(request, run)


@router.post("/auth/onboarding/completion-recovery/confirm", response_model=BusinessSessionResponse)
def finish_completion_recovery(
    body: CompletionRecoveryProof, request: Request
) -> BusinessSessionResponse | JSONResponse:
    def run(session: Session) -> BusinessSessionResponse | JSONResponse:
        w = CompletionWorkflow(session, request)
        actor = w.recovery_actor(body.audience)
        w.budget("completion_recovery_confirm", str(actor.user_id), limit=20)

        def finish() -> BusinessSessionResponse | JSONResponse:
            if not w.mfa.prove(actor, code=body.code, request_id=w.request_id):
                return error_response(request, JourneyError("totp_invalid", 422))
            result = w.recovery.finish(
                actor,
                challenge_id=body.challenge_id,
                issuer=lambda receipt, previous: InitialSessionIssuer(
                    session, authority=w.completed_authority, mfa=w.mfa, notices=w.email_queue
                ).issue(
                    receipt, request_id=w.request_id, replacement_of=previous, recovery_actor=actor
                ),
                request_id=w.request_id,
            )
            receipt = session.get(OnboardingCompletion, result.receipt_id, populate_existing=True)
            if receipt is None:
                raise PermissionError("completion_unavailable")
            return w.issued_response(receipt, result.issued)

        return command(request, session, finish)

    return execute(request, run)
