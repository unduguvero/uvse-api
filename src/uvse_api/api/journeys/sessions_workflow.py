"""Public one-use refresh composition inside the command savepoint."""

from uuid import UUID

from fastapi.responses import JSONResponse

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.sessions_contracts import (
    AuthenticatedSessionResponse,
    OwnSessionPageResponse,
    RefreshRequest,
    SessionManagementRequest,
)
from uvse_api.api.journeys.transport import JourneyError, error_response
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, SessionPurpose
from uvse_api.domains.iam.sessions.business import fence_business_pair
from uvse_api.domains.iam.sessions.business_contracts import IssuedBusinessSession
from uvse_api.domains.iam.sessions.management import SessionManagement
from uvse_api.domains.iam.sessions.refresh import RefreshService
from uvse_api.domains.iam.sessions.refresh_contracts import IssuedRefresh, RefreshDenied
from uvse_api.domains.iam.sessions.service import resolve_token


class SessionWorkflow(CompletionWorkflow):
    def management_actor(self, audience: Audience) -> AuthenticatedActor:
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

    def own_sessions(
        self, audience: Audience, cursor: UUID | None, limit: int
    ) -> OwnSessionPageResponse:
        actor = self.management_actor(audience)
        page = SessionManagement(self.session, self.email_queue).list_own(
            actor, cursor=cursor, limit=limit
        )
        return OwnSessionPageResponse.model_validate(page)

    def revoke_session(self, body: SessionManagementRequest, session_id: UUID) -> None:
        actor = self.management_actor(body.audience)
        SessionManagement(self.session, self.email_queue).revoke_own(
            actor, session_id=session_id, request_id=self.request_id
        )

    def logout_all(self, body: SessionManagementRequest) -> None:
        actor = self.management_actor(body.audience)
        SessionManagement(self.session, self.email_queue).logout_all(
            actor, request_id=self.request_id
        )

    def refresh(self, body: RefreshRequest) -> AuthenticatedSessionResponse | JSONResponse:
        try:
            result = RefreshService(self.session, self.email_queue).rotate(
                token=body.refresh_token.get_secret_value(),
                audience=body.audience,
                request_id=self.request_id,
            )
        except PermissionError:
            raise JourneyError("refresh_denied", 403) from None
        if isinstance(result, RefreshDenied):
            # A normal return is essential: replay revocation must commit.
            return error_response(self.request, JourneyError("refresh_denied", 403))
        issued = IssuedBusinessSession(
            result.session_id,
            result.expires_at,
            result.access_token,
            IssuedRefresh(
                result.family_id,
                result.session_id,
                result.refresh_expires_at,
                result.refresh_absolute_expires_at,
                result.refresh_token,
            ),
            result.authorization_expires_at,
        )
        try:
            evidence = fence_business_pair(
                self.session, issued, deadline=result.authorization_expires_at
            )
            actor = resolve_token(
                self.session,
                result.access_token.get_secret_value(),
                expected_audience=body.audience,
            )
            if actor is None:
                raise PermissionError("refresh_denied")
            view = self.session_view(actor, token=result.access_token.get_secret_value())
            response = AuthenticatedSessionResponse(
                **view.model_dump(),
                access_token=result.access_token.get_secret_value(),
                refresh_token=result.refresh_token.get_secret_value(),
                family_id=result.family_id,
                refresh_expires_at=result.refresh_expires_at,
                refresh_absolute_expires_at=result.refresh_absolute_expires_at,
            )
            fence_business_pair(
                self.session, issued, expected=evidence, deadline=result.authorization_expires_at
            )
            return response
        except (PermissionError, JourneyError):
            raise JourneyError("refresh_denied", 403) from None
