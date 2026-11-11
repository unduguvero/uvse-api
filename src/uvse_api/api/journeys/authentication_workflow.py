"""Transaction-bound returning login composition without receipt or secret replay caches."""

from fastapi.responses import JSONResponse

from uvse_api.api.journeys.authentication_contracts import (
    ContextChoice,
    LoginChallengeResponse,
    LoginCompleteRequest,
    LoginContextsRequest,
    LoginPreviewResponse,
    LoginProofResponse,
    LoginRequest,
    LoginTotpRequest,
    SelectedContext,
)
from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import LegalDocumentView
from uvse_api.api.journeys.sessions_contracts import AuthenticatedSessionResponse
from uvse_api.api.journeys.transport import JourneyError, error_response
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.iam.authentication.service import LoginChallengeService
from uvse_api.domains.iam.authentication.workspaces import LoginPreview, ReturningLoginService
from uvse_api.domains.iam.sessions.business import fence_business_pair
from uvse_api.domains.iam.sessions.service import resolve_token
from uvse_api.infrastructure.outbox.service import enqueue


class AuthenticationWorkflow(CompletionWorkflow):
    @property
    def login(self) -> LoginChallengeService:
        return LoginChallengeService(self.session, self.protector)

    @property
    def returning(self) -> ReturningLoginService:
        return ReturningLoginService(self.session, self.protector, self.email_queue)

    def denied(self) -> JSONResponse:
        audit = append_audit(
            self.session,
            actor_type="system",
            actor_id=None,
            action="login.denied",
            resource_type="login_request",
            resource_id=self.request_id,
            request_id=self.request_id,
            outcome="denied",
        )
        enqueue(
            self.session,
            audit=audit,
            event_type="login.denied",
            resource_type="login_request",
            resource_id=self.request_id,
        )
        return error_response(self.request, JourneyError("login_denied", 403))

    def begin_login(self, body: LoginRequest) -> LoginChallengeResponse | JSONResponse:
        issued = self.login.begin(
            email=body.email,
            password=body.password.get_secret_value(),
            audience=body.audience,
            request_id=self.request_id,
        )
        if issued is None:
            return error_response(self.request, JourneyError("login_denied", 403))
        return LoginChallengeResponse(
            challenge_id=issued.challenge_id,
            challenge_token=issued.token.get_secret_value(),
            expires_at=issued.expires_at,
        )

    @staticmethod
    def preview_view(preview: LoginPreview) -> LoginPreviewResponse:
        return LoginPreviewResponse(
            user_id=preview.user_id,
            audience=preview.audience,
            expires_at=preview.expires_at,
            missing_gates=list(preview.missing_gates),
            ready=not preview.missing_gates,
            allowed_actions=list(preview.allowed_actions),
            legal_documents=[
                LegalDocumentView.model_validate(doc) for doc in preview.legal_documents
            ],
            contexts=[
                ContextChoice(
                    reference=SelectedContext.model_validate(choice.reference),
                    role=choice.role,
                    organization_id=choice.scope.organization_id if choice.scope else None,
                    organization_name=choice.scope.name if choice.scope else None,
                    organization_kind=choice.scope.kind if choice.scope else None,
                    capabilities=list(choice.capabilities),
                )
                for choice in preview.contexts
            ],
            next_cursor=preview.next_cursor,
            preferred_context=SelectedContext.model_validate(preview.preferred_context)
            if preview.preferred_context
            else None,
            selected_context=SelectedContext.model_validate(preview.selected_context)
            if preview.selected_context
            else None,
        )

    def prove_login(self, body: LoginTotpRequest) -> LoginProofResponse | JSONResponse:
        self.legal.current_documents()  # Before the first identity/factor lock.
        issued = self.login.prove(
            token=body.challenge_token.get_secret_value(),
            audience=body.audience,
            code=body.code,
            request_id=self.request_id,
        )
        if issued is None:
            return error_response(self.request, JourneyError("login_denied", 403))
        token = issued.token.get_secret_value()
        preview = self.returning.preview(token=token, audience=body.audience)
        return LoginProofResponse(
            challenge_id=issued.challenge_id,
            proof_token=token,
            expires_at=issued.expires_at,
            preview=self.preview_view(preview),
        )

    def contexts(self, body: LoginContextsRequest) -> LoginPreviewResponse:
        return self.preview_view(
            self.returning.preview(
                token=body.proof_token.get_secret_value(),
                audience=body.audience,
                cursor=body.cursor,
                limit=body.limit,
            )
        )

    def complete_login(self, body: LoginCompleteRequest) -> AuthenticatedSessionResponse:
        issued = self.returning.complete(
            token=body.proof_token.get_secret_value(),
            audience=body.audience,
            context=body.context.reference(),
            acceptances=tuple(item.reference() for item in body.legal_acceptances),
            request_id=self.request_id,
        )
        evidence = fence_business_pair(self.session, issued)
        token = issued.token.get_secret_value()
        actor = resolve_token(self.session, token, expected_audience=body.audience)
        if actor is None:
            raise PermissionError("business_session_denied")
        view = self.session_view(actor, token=token)
        response = AuthenticatedSessionResponse(
            **view.model_dump(),
            access_token=token,
            refresh_token=issued.refresh.refresh_token.get_secret_value(),
            refresh_expires_at=issued.refresh.refresh_expires_at,
            refresh_absolute_expires_at=issued.refresh.refresh_absolute_expires_at,
            family_id=issued.refresh.family_id,
        )
        fence_business_pair(self.session, issued, expected=evidence)
        return response
