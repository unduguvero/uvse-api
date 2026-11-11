"""Credentials → TOTP → safe current context discovery → exact business session."""

from collections.abc import Callable

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from uvse_api.api.journeys.authentication_contracts import (
    LoginChallengeResponse,
    LoginCompleteRequest,
    LoginContextsRequest,
    LoginPreviewResponse,
    LoginProofResponse,
    LoginRequest,
    LoginTotpRequest,
)
from uvse_api.api.journeys.authentication_workflow import AuthenticationWorkflow
from uvse_api.api.journeys.contracts import ErrorResponse
from uvse_api.api.journeys.sessions_contracts import AuthenticatedSessionResponse
from uvse_api.api.journeys.transport import command, execute

router = APIRouter(
    tags=["Returning login"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 409, 422, 429, 503)},
)


def _run[T](
    request: Request, operation: str, subject: str, action: Callable[[AuthenticationWorkflow], T]
) -> T | JSONResponse:
    def run(session: Session) -> T | JSONResponse:
        w = AuthenticationWorkflow(session, request)
        w.budget(operation, subject, limit=10)
        result = command(request, session, lambda: action(w))
        # A failed savepoint never loses the redacted generic denial evidence.
        if isinstance(result, JSONResponse) and result.status_code == 403:
            return w.denied()
        return result

    return execute(request, run)


@router.post("/auth/login", response_model=LoginChallengeResponse)
def login(body: LoginRequest, request: Request) -> LoginChallengeResponse | JSONResponse:
    return _run(
        request,
        "login_password",
        AuthenticationWorkflow.resume_subject(body.email),
        lambda w: w.begin_login(body),
    )


@router.post("/auth/login/totp", response_model=LoginProofResponse)
def login_totp(body: LoginTotpRequest, request: Request) -> LoginProofResponse | JSONResponse:
    return _run(
        request,
        "login_totp",
        body.challenge_token.get_secret_value(),
        lambda w: w.prove_login(body),
    )


@router.post("/auth/login/contexts", response_model=LoginPreviewResponse)
def login_contexts(
    body: LoginContextsRequest, request: Request
) -> LoginPreviewResponse | JSONResponse:
    return _run(
        request, "login_contexts", body.proof_token.get_secret_value(), lambda w: w.contexts(body)
    )


@router.post("/auth/login/complete", response_model=AuthenticatedSessionResponse)
def login_complete(
    body: LoginCompleteRequest, request: Request
) -> AuthenticatedSessionResponse | JSONResponse:
    return _run(
        request,
        "login_complete",
        body.proof_token.get_secret_value(),
        lambda w: w.complete_login(body),
    )
