"""Refresh is a public credential route, never an access-bearer exchange."""

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import ErrorResponse
from uvse_api.api.journeys.sessions_contracts import AuthenticatedSessionResponse, RefreshRequest
from uvse_api.api.journeys.sessions_workflow import SessionWorkflow
from uvse_api.api.journeys.transport import command, execute

router = APIRouter(
    tags=["Sessions"], responses={code: {"model": ErrorResponse} for code in (403, 422, 429, 503)}
)


@router.post("/auth/refresh", response_model=AuthenticatedSessionResponse)
def refresh(body: RefreshRequest, request: Request) -> AuthenticatedSessionResponse | JSONResponse:
    def run(session: Session) -> AuthenticatedSessionResponse | JSONResponse:
        workflow = SessionWorkflow(session, request)
        workflow.budget("session_refresh", body.refresh_token.get_secret_value(), limit=10)
        return command(request, session, lambda: workflow.refresh(body))

    return execute(request, run)
