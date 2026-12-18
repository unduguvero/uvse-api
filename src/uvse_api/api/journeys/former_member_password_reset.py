"""Sandbox-only verified-email password reset for restricted former-member access."""

from datetime import datetime
from uuid import UUID

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.application import Workflow
from uvse_api.api.journeys.contracts import (
    ErrorResponse,
    PasswordResetConfirmRequest,
    PasswordResetStartRequest,
    PasswordResetStartResponse,
)
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.core.config import get_settings
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.member_exit.models import (
    MEMBER_EXIT_RESOURCE,
    MemberExitCase,
    MemberExitCompletion,
    MemberExitReview,
)
from uvse_api.domains.iam.credentials.reset_service import PasswordResetService

router = APIRouter(
    tags=["Sandbox former member password recovery"],
    responses={code: {"model": ErrorResponse} for code in (403, 404, 422, 429, 503)},
)

_START = "/auth/former-member/password-reset/start"
_CONFIRM = "/auth/former-member/password-reset/confirm"


def _verified_exit(session: Session, user_id: UUID) -> tuple[UUID, datetime] | None:
    """Return only internally consistent, immutable final voluntary-exit evidence."""
    evidence = session.execute(
        select(MemberExitCompletion, MemberExitCase, MemberExitReview, AuditRecord)
        .join(MemberExitCase, MemberExitCase.id == MemberExitCompletion.case_id)
        .join(
            MemberExitReview,
            (MemberExitReview.case_id == MemberExitCompletion.case_id)
            & (MemberExitReview.number == MemberExitCompletion.review_number),
        )
        .join(AuditRecord, AuditRecord.id == MemberExitCompletion.audit_id)
        .where(MemberExitCompletion.member_id == user_id)
    ).one_or_none()
    if evidence is None:
        return None
    completion, case, review, audit = evidence
    if (
        case.member_id != user_id
        or review.outcome != "reviewed_clear"
        or review.blockers != []
        or audit.actor_type != "user"
        or audit.actor_id != user_id
        or audit.action != "finance.member_exit.completed"
        or audit.resource_type != MEMBER_EXIT_RESOURCE
        or audit.resource_id != completion.case_id
        or audit.outcome != "success"
        or audit.occurred_at > completion.completed_at
        or audit.details.get("terms_sha256") != f"sha256:{review.checklist_sha256}"
    ):
        return None
    return completion.case_id, completion.completed_at


def _unavailable(request: Request, response: Response) -> JSONResponse | None:
    response.headers["Cache-Control"] = "no-store"
    if not is_local_sandbox(get_settings()):
        return error_response(request, JourneyError("former_member_unavailable", 404))
    return None


@router.post(
    _START,
    response_model=PasswordResetStartResponse,
    status_code=202,
    responses={202: {"model": PasswordResetStartResponse}},
)
def start_former_member_password_reset(
    body: PasswordResetStartRequest, request: Request, response: Response
) -> PasswordResetStartResponse | JSONResponse:
    if (unavailable := _unavailable(request, response)) is not None:
        return unavailable

    def run(session: Session) -> PasswordResetStartResponse | JSONResponse:
        workflow = Workflow(session, request)
        workflow.budget("password_reset_start", workflow.resume_subject(body.email), limit=5)
        result = command(
            request,
            session,
            lambda: PasswordResetService(
                workflow.session, workflow.protector, workflow.email_queue
            ).start_former_member(
                email=body.email,
                audience=body.audience,
                request_id=workflow.request_id,
                exit_lookup=lambda user_id: _verified_exit(session, user_id),
            ),
        )
        if isinstance(result, JSONResponse):
            return result
        return PasswordResetStartResponse(
            challenge_id=result.challenge_id, expires_at=result.expires_at
        )

    return execute(request, run)


@router.post(
    _CONFIRM,
    response_model=None,
    status_code=204,
    response_class=Response,
)
def confirm_former_member_password_reset(
    body: PasswordResetConfirmRequest, request: Request, response: Response
) -> Response | JSONResponse:
    if (unavailable := _unavailable(request, response)) is not None:
        return unavailable

    def run(session: Session) -> Response | JSONResponse:
        workflow = Workflow(session, request)
        workflow.budget(
            "password_reset_confirm",
            workflow.protector.digest(str(body.challenge_id), "password-reset-rate"),
            limit=10,
        )
        result = command(
            request,
            session,
            lambda: PasswordResetService(
                workflow.session, workflow.protector, workflow.email_queue
            ).confirm_former_member(
                challenge_id=body.challenge_id,
                code=body.code,
                new_password=body.new_password.get_secret_value(),
                request_id=workflow.request_id,
                exit_lookup=lambda user_id: _verified_exit(session, user_id),
            ),
        )
        if isinstance(result, JSONResponse):
            return result
        if not result:
            return error_response(request, JourneyError("password_reset_denied", 403))
        return Response(status_code=204, headers={"Cache-Control": "no-store"})

    return execute(request, run)
