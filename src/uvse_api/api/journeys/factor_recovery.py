"""Email-proofed request and private photo-ID submission for lost TOTP factors."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Body, Header, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import Field, SecretStr
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse, Proof
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.recovery.service import FactorRecoveryService
from uvse_api.integrations.private_storage.cipher import PrivateAssetCipher

router = APIRouter(
    tags=["Manual factor recovery"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 413, 422, 429, 503)},
)


class FactorRecoveryStartRequest(Contract):
    email: Annotated[str, Field(min_length=3, max_length=254)]
    password: SecretStr
    audience: Audience


class FactorRecoveryStartResponse(Contract):
    request_token: Proof
    expires_at: datetime


class FactorRecoveryEmailRequest(Contract):
    request_token: Proof
    code: Annotated[str, Field(min_length=6, max_length=6)]


class FactorRecoveryEmailResponse(Contract):
    upload_token: Proof
    expires_at: datetime


class FactorRecoverySubmissionResponse(Contract):
    case_id: UUID
    state: str
    version: Annotated[int, Field(strict=True, ge=1)]
    submitted_at: datetime


class FactorRecoveryReviewItemResponse(Contract):
    case_id: UUID
    subject_id: UUID
    audience: Audience
    organization_id: UUID
    submitted_at: datetime
    version: Annotated[int, Field(strict=True, ge=1)]


class FactorRecoveryReviewQueueResponse(Contract):
    cases: list[FactorRecoveryReviewItemResponse]


class FactorRecoveryReviewRequest(Contract):
    expected_version: Annotated[int, Field(strict=True, ge=1)]
    decision: Literal["approved", "rejected"]
    reason_code: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_.:-]{0,63}$")]


class FactorRecoveryEnrollmentRequest(Contract):
    reset_proof: Proof


class FactorRecoveryEnrollmentResponse(Contract):
    enrollment_token: Proof
    enrollment_id: UUID
    expires_at: datetime
    secret: str
    otpauth_uri: str


class FactorRecoveryEnrollmentVerifyRequest(Contract):
    enrollment_token: Proof
    code: Annotated[str, Field(pattern=r"^[0-9]{6}$")]


class FactorRecoveryEnrollmentVerifyResponse(Contract):
    bundle_id: UUID
    recovery_codes: list[str]


class FactorRecoveryEnrollmentAckRequest(Contract):
    enrollment_token: Proof
    bundle_id: UUID


def _service(workflow: CompletionWorkflow, *, private_bytes: bool = False) -> FactorRecoveryService:
    cipher = None
    if private_bytes:
        key = workflow.settings.private_asset_encryption_key
        if key is None:
            raise JourneyError("private_storage_configuration_required", 503)
        try:
            cipher = PrivateAssetCipher(key)
        except ValueError:
            raise JourneyError("private_storage_configuration_required", 503) from None
    return FactorRecoveryService(
        workflow.session,
        workflow.protector,
        workflow.email_queue,
        cipher,
        workflow.organizations,
        workflow.authorizer,
    )


@router.post("/auth/factor-recovery/start", response_model=FactorRecoveryStartResponse)
def start_factor_recovery(
    body: FactorRecoveryStartRequest, request: Request
) -> FactorRecoveryStartResponse | JSONResponse:
    def run(session: Session) -> FactorRecoveryStartResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        workflow.budget("factor_recovery_start", workflow.resume_subject(body.email), limit=5)
        result = command(
            request,
            session,
            lambda: _service(workflow).start(
                email=body.email,
                password=body.password.get_secret_value(),
                audience=body.audience,
                request_id=workflow.request_id,
            ),
        )
        if isinstance(result, JSONResponse):
            return result
        return FactorRecoveryStartResponse(
            request_token=result.request_token, expires_at=result.expires_at
        )

    return execute(request, run)


@router.post("/auth/factor-recovery/verify-email", response_model=FactorRecoveryEmailResponse)
def verify_factor_recovery_email(
    body: FactorRecoveryEmailRequest, request: Request
) -> FactorRecoveryEmailResponse | JSONResponse:
    def run(session: Session) -> FactorRecoveryEmailResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        workflow.budget(
            "factor_recovery_email",
            workflow.protector.digest(body.request_token, "factor-recovery-rate"),
            limit=10,
        )

        def verify() -> FactorRecoveryEmailResponse | JSONResponse:
            capability = _service(workflow).verify_email(
                request_token=body.request_token,
                code=body.code,
                request_id=workflow.request_id,
            )
            if capability is None:
                return error_response(request, JourneyError("factor_recovery_denied", 403))
            return FactorRecoveryEmailResponse(
                upload_token=capability.upload_token, expires_at=capability.expires_at
            )

        return command(request, session, verify)

    return execute(request, run)


@router.post(
    "/auth/factor-recovery/evidence",
    response_model=FactorRecoverySubmissionResponse,
    status_code=202,
    responses={202: {"model": FactorRecoverySubmissionResponse}},
)
def submit_factor_recovery_evidence(
    request: Request,
    authorization: Annotated[str, Header(alias="Authorization")],
    content_type: Annotated[str, Header(alias="Content-Type")],
    content: Annotated[bytes, Body(media_type="application/octet-stream")],
) -> FactorRecoverySubmissionResponse | JSONResponse:
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return error_response(request, JourneyError("factor_recovery_denied", 403))
    if len(content) > 4 * 1024 * 1024:
        return error_response(request, JourneyError("factor_recovery_denied", 403))

    def run(session: Session) -> FactorRecoverySubmissionResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        workflow.budget(
            "factor_recovery_evidence",
            workflow.protector.digest(token, "factor-recovery-rate"),
            limit=5,
        )

        def submit() -> FactorRecoverySubmissionResponse | JSONResponse:
            result = _service(workflow, private_bytes=True).submit_evidence(
                upload_token=token,
                content=content,
                content_type=content_type,
                request_id=workflow.request_id,
            )
            if result is None:
                return error_response(request, JourneyError("factor_recovery_denied", 403))
            return FactorRecoverySubmissionResponse(
                case_id=result.case_id,
                state=result.state,
                version=result.version,
                submitted_at=result.submitted_at,
            )

        result = command(request, session, submit)
        if isinstance(result, JSONResponse):
            return result
        return result

    return execute(request, run)


@router.get("/admin/factor-recovery/pending", response_model=FactorRecoveryReviewQueueResponse)
def pending_factor_recovery(
    request: Request,
    organization_id: UUID,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> FactorRecoveryReviewQueueResponse | JSONResponse:
    def run(session: Session) -> FactorRecoveryReviewQueueResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("factor_recovery_review_queue", str(actor.user_id), limit=120)

        def read() -> FactorRecoveryReviewQueueResponse:
            cases = _service(workflow).review_queue(
                actor, organization_id=organization_id, limit=limit
            )
            return FactorRecoveryReviewQueueResponse(
                cases=[
                    FactorRecoveryReviewItemResponse(
                        case_id=item.case_id,
                        subject_id=item.subject_id,
                        audience=Audience(item.audience),
                        organization_id=item.organization_id,
                        submitted_at=item.submitted_at,
                        version=item.version,
                    )
                    for item in cases
                ]
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(
    "/admin/factor-recovery/{case_id}/evidence",
    response_class=Response,
    response_model=None,
)
def read_factor_recovery_evidence(case_id: UUID, request: Request) -> Response | JSONResponse:
    def run(session: Session) -> Response | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("factor_recovery_evidence_read", str(actor.user_id), limit=30)

        def read() -> Response:
            evidence = _service(workflow, private_bytes=True).read_evidence(
                actor, case_id=case_id, request_id=workflow.request_id
            )
            return Response(
                evidence.content,
                media_type=evidence.media_type,
                headers={
                    "Cache-Control": "no-store",
                    "Pragma": "no-cache",
                    "X-Content-Type-Options": "nosniff",
                    "Content-Disposition": f'inline; filename="{case_id}."',
                },
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/admin/factor-recovery/{case_id}/review",
    response_model=FactorRecoveryReviewItemResponse,
)
def review_factor_recovery(
    case_id: UUID, body: FactorRecoveryReviewRequest, request: Request
) -> FactorRecoveryReviewItemResponse | JSONResponse:
    def run(session: Session) -> FactorRecoveryReviewItemResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("factor_recovery_review", str(actor.user_id), limit=30)

        def review() -> FactorRecoveryReviewItemResponse:
            result = _service(workflow).review(
                actor,
                case_id=case_id,
                decision=body.decision,
                expected_version=body.expected_version,
                reason_code=body.reason_code,
                request_id=workflow.request_id,
            )
            return FactorRecoveryReviewItemResponse(
                case_id=result.case_id,
                subject_id=result.subject_id,
                audience=Audience(result.audience),
                organization_id=result.organization_id,
                submitted_at=result.submitted_at,
                version=result.version,
            )

        return command(request, session, review)

    return execute(request, run)


@router.post(
    "/auth/factor-recovery/enrollment",
    response_model=FactorRecoveryEnrollmentResponse,
)
def begin_factor_recovery_enrollment(
    body: FactorRecoveryEnrollmentRequest, request: Request
) -> FactorRecoveryEnrollmentResponse | JSONResponse:
    def run(session: Session) -> FactorRecoveryEnrollmentResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        workflow.budget(
            "factor_recovery_reset",
            workflow.protector.digest(body.reset_proof, "factor-recovery-reset-rate"),
            limit=5,
        )

        def begin() -> FactorRecoveryEnrollmentResponse | JSONResponse:
            result = _service(workflow).begin_reenrollment(
                reset_proof=body.reset_proof,
                request_id=workflow.request_id,
            )
            if result is None:
                return error_response(request, JourneyError("factor_recovery_denied", 403))
            return FactorRecoveryEnrollmentResponse(
                enrollment_token=result.enrollment_token,
                enrollment_id=result.enrollment_id,
                expires_at=result.expires_at,
                secret=result.secret.get_secret_value(),
                otpauth_uri=result.otpauth_uri.get_secret_value(),
            )

        return command(request, session, begin)

    return execute(request, run)


@router.post(
    "/auth/factor-recovery/enrollment/verify",
    response_model=FactorRecoveryEnrollmentVerifyResponse,
)
def verify_factor_recovery_enrollment(
    body: FactorRecoveryEnrollmentVerifyRequest, request: Request
) -> FactorRecoveryEnrollmentVerifyResponse | JSONResponse:
    def run(session: Session) -> FactorRecoveryEnrollmentVerifyResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        workflow.budget(
            "factor_recovery_enrollment_verify",
            workflow.protector.digest(body.enrollment_token, "factor-recovery-enrollment-rate"),
            limit=8,
        )

        def verify() -> FactorRecoveryEnrollmentVerifyResponse | JSONResponse:
            result = _service(workflow).verify_reenrollment(
                enrollment_token=body.enrollment_token,
                code=body.code,
                request_id=workflow.request_id,
            )
            if result is None:
                return error_response(request, JourneyError("factor_recovery_denied", 403))
            return FactorRecoveryEnrollmentVerifyResponse(
                bundle_id=result.bundle_id,
                recovery_codes=[code.get_secret_value() for code in result.recovery_codes],
            )

        return command(request, session, verify)

    return execute(request, run)


@router.post("/auth/factor-recovery/enrollment/acknowledge", response_model=None)
def acknowledge_factor_recovery_enrollment(
    body: FactorRecoveryEnrollmentAckRequest, request: Request
) -> Response | JSONResponse:
    def run(session: Session) -> Response | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        workflow.budget(
            "factor_recovery_enrollment_ack",
            workflow.protector.digest(body.enrollment_token, "factor-recovery-enrollment-rate"),
            limit=10,
        )

        def acknowledge() -> Response | JSONResponse:
            accepted = _service(workflow).acknowledge_reenrollment(
                enrollment_token=body.enrollment_token,
                bundle_id=body.bundle_id,
                request_id=workflow.request_id,
            )
            if not accepted:
                return error_response(request, JourneyError("factor_recovery_denied", 403))
            return Response(status_code=200, headers={"Cache-Control": "no-store"})

        return command(request, session, acknowledge)

    return execute(request, run)
