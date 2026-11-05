"""Refresh is a public credential route, never an access-bearer exchange."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import ErrorResponse
from uvse_api.api.journeys.sessions_contracts import (
    AuthenticatedSessionResponse,
    OwnSessionPageResponse,
    RefreshRequest,
    SessionManagementRequest,
)
from uvse_api.api.journeys.sessions_workflow import SessionWorkflow
from uvse_api.api.journeys.transport import command, execute
from uvse_api.domains.iam.contracts import Audience

router = APIRouter(
    tags=["Sessions"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 422, 429, 503)},
)


@router.post("/auth/refresh", response_model=AuthenticatedSessionResponse)
def refresh(body: RefreshRequest, request: Request) -> AuthenticatedSessionResponse | JSONResponse:
    def run(session: Session) -> AuthenticatedSessionResponse | JSONResponse:
        workflow = SessionWorkflow(session, request)
        workflow.budget("session_refresh", body.refresh_token.get_secret_value(), limit=10)
        return command(request, session, lambda: workflow.refresh(body))

    return execute(request, run)


@router.get("/auth/sessions", response_model=OwnSessionPageResponse)
def own_sessions(
    request: Request,
    audience: Audience,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> OwnSessionPageResponse | JSONResponse:
    return execute(
        request,
        lambda session: command(
            request,
            session,
            lambda: SessionWorkflow(session, request).own_sessions(audience, cursor, limit),
        ),
    )


@router.post(
    "/auth/sessions/logout-all", status_code=204, response_class=Response, response_model=None
)
def logout_all(body: SessionManagementRequest, request: Request) -> Response | JSONResponse:
    def run(session: Session) -> Response:
        SessionWorkflow(session, request).logout_all(body)
        return Response(status_code=204)

    return execute(request, lambda session: command(request, session, lambda: run(session)))


@router.post(
    "/auth/sessions/{session_id}/revoke",
    status_code=204,
    response_class=Response,
    response_model=None,
)
def revoke_session(
    session_id: UUID, body: SessionManagementRequest, request: Request
) -> Response | JSONResponse:
    def run(session: Session) -> Response:
        SessionWorkflow(session, request).revoke_session(body, session_id)
        return Response(status_code=204)

    return execute(request, lambda session: command(request, session, lambda: run(session)))
