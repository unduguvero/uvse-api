"""First-party invitation/signup transport; complete security/activation routes compose separately."""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse

from uvse_api.api.journeys.application import Workflow
from uvse_api.api.journeys.contracts import (
    AdditionalAdminAssignmentRequest,
    AdditionalAdminAssignmentResponse,
    AdminInvitationView,
    ChallengeResponse,
    ClientInvitationListResponse,
    ClientInvitationResponse,
    ClientInvitationResponseRequest,
    ConfirmEmailRequest,
    ConsentRequest,
    ContinuationResponse,
    CreateInvitationRequest,
    CurrentLegalResponse,
    ErrorResponse,
    InvitationHistoryResponse,
    InvitationListResponse,
    InvitationView,
    LogoutRequest,
    OnboardingStateResponse,
    PasswordResetConfirmRequest,
    PasswordResetStartRequest,
    PasswordResetStartResponse,
    ProfileView,
    ProfileWriteRequest,
    RegisterRequest,
    ResolveInvitationRequest,
    ResumeRequest,
)
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.iam.contracts import Audience

router = APIRouter(
    tags=["Invitation signup"],
    responses={code: {"model": ErrorResponse} for code in (400, 401, 403, 404, 409, 422, 429, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


@router.get("/legal/current", response_model=CurrentLegalResponse)
def current_legal(request: Request) -> CurrentLegalResponse | JSONResponse:
    return execute(
        request,
        lambda session: command(
            request, session, lambda: Workflow(session, request).current_legal()
        ),
    )


@router.post(
    "/invitations/resolve", response_model=InvitationView, response_model_exclude_none=True
)
def resolve_invitation(
    body: ResolveInvitationRequest, request: Request
) -> InvitationView | JSONResponse:
    def run(workflow: Workflow) -> InvitationView | JSONResponse:
        workflow.budget("resolve", body.proof)
        return command(request, workflow.session, lambda: workflow.resolve(body))

    return execute(request, lambda session: run(Workflow(session, request)))


@router.post("/auth/register", response_model=ContinuationResponse, status_code=201)
def register(
    body: RegisterRequest, request: Request, idempotency_key: IdempotencyKey
) -> ContinuationResponse | JSONResponse:
    def run(workflow: Workflow) -> ContinuationResponse | JSONResponse:
        workflow.budget("register", body.invitation_proof)
        return command(request, workflow.session, lambda: workflow.register(body, idempotency_key))

    return execute(request, lambda session: run(Workflow(session, request)))


@router.post("/auth/onboarding/resume", response_model=ContinuationResponse)
def resume(body: ResumeRequest, request: Request) -> ContinuationResponse | JSONResponse:
    def run(workflow: Workflow) -> ContinuationResponse | JSONResponse:
        workflow.budget("resume", workflow.resume_subject(body.email), limit=5)
        return command(request, workflow.session, lambda: workflow.resume(body))

    return execute(request, lambda session: run(Workflow(session, request)))


@router.post(
    "/auth/password-reset/start",
    response_model=PasswordResetStartResponse,
    status_code=202,
    responses={202: {"model": PasswordResetStartResponse}},
)
def start_password_reset(
    body: PasswordResetStartRequest, request: Request
) -> PasswordResetStartResponse | JSONResponse:
    def run(workflow: Workflow) -> PasswordResetStartResponse | JSONResponse:
        workflow.budget("password_reset_start", workflow.resume_subject(body.email), limit=5)
        result = command(request, workflow.session, lambda: workflow.start_password_reset(body))
        if isinstance(result, JSONResponse):
            return result
        return PasswordResetStartResponse(
            challenge_id=result.challenge_id, expires_at=result.expires_at
        )

    return execute(request, lambda session: run(Workflow(session, request)))


@router.post(
    "/auth/password-reset/confirm",
    response_model=None,
    status_code=204,
    response_class=Response,
)
def confirm_password_reset(
    body: PasswordResetConfirmRequest, request: Request
) -> Response | JSONResponse:
    def run(workflow: Workflow) -> Response | JSONResponse:
        workflow.budget(
            "password_reset_confirm",
            workflow.protector.digest(str(body.challenge_id), "password-reset-rate"),
            limit=10,
        )
        result = command(request, workflow.session, lambda: workflow.confirm_password_reset(body))
        if isinstance(result, JSONResponse):
            return result
        if not result:
            return error_response(request, JourneyError("password_reset_denied", 403))
        return Response(status_code=204)

    return execute(request, lambda session: run(Workflow(session, request)))


@router.get("/onboarding/{audience}/state", response_model=OnboardingStateResponse)
def onboarding_state(
    audience: Audience, request: Request
) -> OnboardingStateResponse | JSONResponse:
    return execute(
        request,
        lambda session: command(
            request, session, lambda: Workflow(session, request).state(audience)
        ),
    )


@router.post("/onboarding/{audience}/consent", response_model=OnboardingStateResponse)
def consent(
    audience: Audience, body: ConsentRequest, request: Request
) -> OnboardingStateResponse | JSONResponse:
    return execute(
        request,
        lambda session: command(
            request, session, lambda: Workflow(session, request).consent(audience, body)
        ),
    )


@router.post("/onboarding/{audience}/email-verification", response_model=ChallengeResponse)
def issue_verification(audience: Audience, request: Request) -> ChallengeResponse | JSONResponse:
    def run(workflow: Workflow) -> ChallengeResponse | JSONResponse:
        actor = workflow.actor(audience)
        workflow.budget("verification", str(actor.user_id), limit=10)
        return command(request, workflow.session, lambda: workflow.issue_verification(audience))

    return execute(request, lambda session: run(Workflow(session, request)))


@router.post(
    "/onboarding/{audience}/email-verification/confirm", response_model=OnboardingStateResponse
)
def confirm_verification(
    audience: Audience, body: ConfirmEmailRequest, request: Request
) -> OnboardingStateResponse | JSONResponse:
    def run(workflow: Workflow) -> OnboardingStateResponse | JSONResponse:
        actor = workflow.actor(audience)
        workflow.budget("confirm", str(actor.user_id), limit=20)
        # Wrong codes return a response, preserving attempts in the outer transaction.
        return command(
            request, workflow.session, lambda: workflow.confirm_verification(audience, body)
        )

    return execute(request, lambda session: run(Workflow(session, request)))


@router.post("/auth/logout", status_code=204, response_class=Response)
def logout(body: LogoutRequest, request: Request) -> Response:
    def run(workflow: Workflow) -> Response:
        workflow.logout(body.audience)
        return Response(status_code=204)

    return execute(
        request, lambda session: command(request, session, lambda: run(Workflow(session, request)))
    )


@router.post("/admin/invitations", response_model=AdminInvitationView, status_code=201)
def create_invitation(
    body: CreateInvitationRequest, request: Request, idempotency_key: IdempotencyKey
) -> AdminInvitationView | JSONResponse:
    def run(workflow: Workflow) -> AdminInvitationView | JSONResponse:
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("invite", str(actor.user_id), limit=30)
        return command(
            request, workflow.session, lambda: workflow.create_invitation(body, idempotency_key)
        )

    return execute(request, lambda session: run(Workflow(session, request)))


@router.post(
    "/admin/invitations/additional-assignment/accept",
    response_model=AdditionalAdminAssignmentResponse,
)
def accept_additional_admin_assignment(
    body: AdditionalAdminAssignmentRequest, request: Request, idempotency_key: IdempotencyKey
) -> AdditionalAdminAssignmentResponse | JSONResponse:
    def run(workflow: Workflow) -> AdditionalAdminAssignmentResponse | JSONResponse:
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("invite_additional_admin_assignment", str(actor.user_id), limit=15)
        return command(
            request,
            workflow.session,
            lambda: workflow.accept_additional_admin_assignment(body, idempotency_key),
        )

    return execute(request, lambda session: run(Workflow(session, request)))


@router.get("/client/invitations", response_model=ClientInvitationListResponse)
def list_client_invitations(
    request: Request,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> ClientInvitationListResponse | JSONResponse:
    return execute(
        request,
        lambda session: command(
            request,
            session,
            lambda: Workflow(session, request).list_client_invitations(cursor, limit),
        ),
    )


@router.post("/client/invitations/{invitation_id}/respond", response_model=ClientInvitationResponse)
def respond_client_invitation(
    invitation_id: UUID,
    body: ClientInvitationResponseRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ClientInvitationResponse | JSONResponse:
    def run(workflow: Workflow) -> ClientInvitationResponse | JSONResponse:
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("client_invitation_response", str(actor.user_id), limit=30)
        return command(
            request,
            workflow.session,
            lambda: workflow.respond_client_invitation(invitation_id, body, idempotency_key),
        )

    return execute(request, lambda session: run(Workflow(session, request)))


@router.get("/admin/invitations", response_model=InvitationListResponse)
def list_invitations(
    request: Request, organization_id: UUID, limit: Annotated[int, Query(ge=1, le=100)] = 100
) -> InvitationListResponse | JSONResponse:
    return execute(
        request,
        lambda session: command(
            request,
            session,
            lambda: Workflow(session, request).list_invitations(organization_id, limit),
        ),
    )


@router.get("/admin/invitations/{invitation_id}", response_model=AdminInvitationView)
def get_invitation(invitation_id: UUID, request: Request) -> AdminInvitationView | JSONResponse:
    return execute(
        request,
        lambda session: command(
            request, session, lambda: Workflow(session, request).get_invitation(invitation_id)
        ),
    )


def _change_invitation(
    request: Request, invitation_id: UUID, action: Literal["reissue", "revoke", "resend"], key: str
) -> AdminInvitationView | JSONResponse:
    def run(workflow: Workflow) -> AdminInvitationView | JSONResponse:
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("invite_change", str(actor.user_id), limit=30)
        return command(
            request,
            workflow.session,
            lambda: workflow.change_invitation(invitation_id, action, key),
        )

    return execute(request, lambda session: run(Workflow(session, request)))


@router.post("/admin/invitations/{invitation_id}/reissue", response_model=AdminInvitationView)
def reissue_invitation(
    invitation_id: UUID, request: Request, idempotency_key: IdempotencyKey
) -> AdminInvitationView | JSONResponse:
    return _change_invitation(request, invitation_id, "reissue", idempotency_key)


@router.post("/admin/invitations/{invitation_id}/resend", response_model=AdminInvitationView)
def resend_invitation(
    invitation_id: UUID, request: Request, idempotency_key: IdempotencyKey
) -> AdminInvitationView | JSONResponse:
    """Resend rotates the single-use proof; previously mailed links stop working."""
    return _change_invitation(request, invitation_id, "resend", idempotency_key)


@router.post("/admin/invitations/{invitation_id}/revoke", response_model=AdminInvitationView)
def revoke_invitation(
    invitation_id: UUID, request: Request, idempotency_key: IdempotencyKey
) -> AdminInvitationView | JSONResponse:
    return _change_invitation(request, invitation_id, "revoke", idempotency_key)


@router.get("/admin/invitations/{invitation_id}/history", response_model=InvitationHistoryResponse)
def invitation_history(
    invitation_id: UUID, request: Request
) -> InvitationHistoryResponse | JSONResponse:
    return execute(
        request,
        lambda session: command(
            request, session, lambda: Workflow(session, request).invitation_history(invitation_id)
        ),
    )


@router.get("/onboarding/{audience}/profile", response_model=ProfileView | None)
def get_profile(audience: Audience, request: Request) -> ProfileView | None | JSONResponse:
    return execute(
        request,
        lambda session: command(
            request, session, lambda: Workflow(session, request).get_profile(audience)
        ),
    )


@router.put("/onboarding/{audience}/profile", response_model=ProfileView)
def put_profile(
    audience: Audience, body: ProfileWriteRequest, request: Request
) -> ProfileView | JSONResponse:
    def run(workflow: Workflow) -> ProfileView | JSONResponse:
        actor = workflow.actor(audience)
        workflow.budget("profile", str(actor.user_id), limit=30)
        return command(request, workflow.session, lambda: workflow.put_profile(audience, body))

    return execute(request, lambda session: run(Workflow(session, request)))
