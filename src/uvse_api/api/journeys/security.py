"""Explicit one-time factor material and independently protected Wallet PIN commands."""

from collections.abc import Callable
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr, StrictBool, field_validator
from sqlalchemy.orm import Session

from uvse_api.api.journeys.application import Workflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse, OnboardingStateResponse
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.core.config import get_settings
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.service import MfaService
from uvse_api.domains.iam.wallet_pin.service import PinService

router = APIRouter(
    tags=["Account security"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 409, 422, 429, 503)},
)
Code = Annotated[str, Field(pattern=r"^[0-9]{6}$")]


class EnrollmentView(Contract):
    enrollment_id: UUID
    expires_at: datetime
    secret: str
    otpauth_uri: str


class RecoveryView(Contract):
    bundle_id: UUID
    codes: list[str]


class EnrollmentRequest(Contract):
    enrollment_id: UUID


class ConfirmTotpRequest(EnrollmentRequest):
    code: Code


class TotpRequest(Contract):
    code: Code


class RecoveryAckRequest(Contract):
    bundle_id: UUID
    acknowledged: StrictBool


class RecoveryProofRequest(Contract):
    code: Annotated[SecretStr, Field(min_length=1, max_length=128)]


class PinCreateRequest(Contract):
    pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]
    confirmation: Annotated[SecretStr, Field(min_length=6, max_length=6)]

    @field_validator("pin", "confirmation")
    @classmethod
    def ascii_digits(cls, value: SecretStr) -> SecretStr:
        if any(c not in "0123456789" for c in value.get_secret_value()):
            raise ValueError("wallet_pin_invalid")
        return value


class PinProofRequest(Contract):
    pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]


class PinChangeRequest(Contract):
    old_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]
    new_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]
    confirmation: Annotated[SecretStr, Field(min_length=6, max_length=6)]


class PinResetRequest(Contract):
    password: Annotated[SecretStr, Field(min_length=1, max_length=1024)]
    new_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]
    confirmation: Annotated[SecretStr, Field(min_length=6, max_length=6)]


class ProofView(Contract):
    verified: bool


class PinView(Contract):
    configured: bool
    revision: int
    attempts_remaining: int
    retry_after_seconds: int


class SecurityWorkflow(Workflow):
    @property
    def mfa(self) -> MfaService:
        return MfaService(self.session, self.protector)

    @property
    def pin(self) -> PinService:
        settings = get_settings()
        try:
            return PinService(
                self.session,
                self.mfa,
                peppers=settings.wallet_pin_peppers,
                active_pepper_version=settings.wallet_pin_active_pepper_version,
            )
        except ValueError:
            raise JourneyError("wallet_pin_configuration_required", 503) from None

    def notice(self, actor: AuthenticatedActor, kind: str) -> None:
        identity = self.session.get(Identity, actor.user_id, populate_existing=True)
        if identity is None:
            raise PermissionError("security_subject_denied")
        self.email_queue.enqueue_notice(
            recipient=identity.email,
            notice_kind=kind,
            resource_type="identity",
            resource_id=identity.id,
            audience=actor.audience,
            request_id=self.request_id,
        )


def run_security[T](
    request: Request,
    audience: Audience,
    operation: str,
    action: Callable[[SecurityWorkflow, AuthenticatedActor], T],
    *,
    business: bool = False,
    limit: int = 20,
) -> T | JSONResponse:
    def run(session: Session) -> T | JSONResponse:
        workflow = SecurityWorkflow(session, request)
        actor = workflow.actor(audience, business=business)
        workflow.budget(operation, str(actor.user_id), limit=limit)

        def guarded_action() -> T:
            if not business:
                workflow.source(actor)
            replacement_fence = (
                workflow.pin.capture_replacement_proof(actor)
                if business and operation in {"pin_change", "pin_reset"}
                else None
            )
            result = action(workflow, actor)
            workflow.actor(audience, business=business)
            if not business:
                workflow.source(actor)
            success = not isinstance(result, JSONResponse) or result.status_code < 400
            if (
                success
                and operation
                in {"mfa_confirm", "mfa_prove", "mfa_ack", "mfa_regenerate", "pin_create"}
                and not workflow.mfa.require_recent(actor)
            ):
                raise PermissionError("mfa_recent_proof_required")
            if success and replacement_fence is not None:
                workflow.pin.validate_replacement_proof(actor, replacement_fence)
            return result

        return command(request, session, guarded_action)

    return execute(request, run)


@router.post(
    "/onboarding/{audience}/totp/enrollment", response_model=EnrollmentView, status_code=201
)
def start_totp(audience: Audience, request: Request) -> EnrollmentView | JSONResponse:
    def action(w: SecurityWorkflow, a: AuthenticatedActor) -> EnrollmentView:
        issued = w.mfa.start(a, request_id=w.request_id)
        return EnrollmentView(
            enrollment_id=issued.id,
            expires_at=issued.expires_at,
            secret=issued.secret.get_secret_value(),
            otpauth_uri=issued.otpauth_uri.get_secret_value(),
        )

    return run_security(request, audience, "mfa_start", action, limit=5)


@router.post("/onboarding/{audience}/totp/cancel", response_model=OnboardingStateResponse)
def cancel_totp(
    audience: Audience, body: EnrollmentRequest, request: Request
) -> OnboardingStateResponse | JSONResponse:
    def action(w: SecurityWorkflow, a: AuthenticatedActor) -> OnboardingStateResponse:
        w.mfa.cancel(a, enrollment_id=body.enrollment_id, request_id=w.request_id)
        return w.state(audience)

    return run_security(request, audience, "mfa_cancel", action)


@router.post("/onboarding/{audience}/totp/confirm", response_model=RecoveryView)
def confirm_totp(
    audience: Audience, body: ConfirmTotpRequest, request: Request
) -> RecoveryView | JSONResponse:
    def action(w: SecurityWorkflow, a: AuthenticatedActor) -> RecoveryView | JSONResponse:
        issued = w.mfa.confirm(
            a, enrollment_id=body.enrollment_id, code=body.code, request_id=w.request_id
        )
        if issued is None:
            return error_response(request, JourneyError("totp_invalid", 422))
        w.notice(a, "mfa.verified")
        w.state(audience)
        return RecoveryView(bundle_id=issued.id, codes=[c.get_secret_value() for c in issued.codes])

    return run_security(request, audience, "mfa_confirm", action)


def _prove(
    request: Request, audience: Audience, body: TotpRequest, *, business: bool
) -> ProofView | JSONResponse:
    def action(w: SecurityWorkflow, a: AuthenticatedActor) -> ProofView | JSONResponse:
        if not w.mfa.prove(a, code=body.code, request_id=w.request_id):
            return error_response(request, JourneyError("totp_invalid", 422))
        return ProofView(verified=True)

    return run_security(request, audience, "mfa_prove", action, business=business)


@router.post("/onboarding/{audience}/totp/prove", response_model=ProofView)
def prove_onboarding_totp(
    audience: Audience, body: TotpRequest, request: Request
) -> ProofView | JSONResponse:
    return _prove(request, audience, body, business=False)


@router.post("/security/{audience}/totp/prove", response_model=ProofView)
def prove_business_totp(
    audience: Audience, body: TotpRequest, request: Request
) -> ProofView | JSONResponse:
    return _prove(request, audience, body, business=True)


@router.post("/onboarding/{audience}/recovery/acknowledge", response_model=OnboardingStateResponse)
def acknowledge_recovery(
    audience: Audience, body: RecoveryAckRequest, request: Request
) -> OnboardingStateResponse | JSONResponse:
    def action(w: SecurityWorkflow, a: AuthenticatedActor) -> OnboardingStateResponse:
        if not body.acknowledged:
            raise JourneyError("acknowledgement_required", 422)
        w.mfa.acknowledge_recovery(a, bundle_id=body.bundle_id, request_id=w.request_id)
        return w.state(audience)

    return run_security(request, audience, "mfa_ack", action)


@router.post("/onboarding/{audience}/recovery/regenerate", response_model=RecoveryView)
def regenerate_recovery(audience: Audience, request: Request) -> RecoveryView | JSONResponse:
    def action(w: SecurityWorkflow, a: AuthenticatedActor) -> RecoveryView:
        issued = w.mfa.regenerate_recovery(a, request_id=w.request_id)
        w.notice(a, "mfa.recovery_generated")
        w.state(audience)
        return RecoveryView(bundle_id=issued.id, codes=[c.get_secret_value() for c in issued.codes])

    return run_security(request, audience, "mfa_regenerate", action, limit=5)


@router.post("/onboarding/{audience}/recovery/consume", response_model=ProofView)
def consume_recovery(
    audience: Audience, body: RecoveryProofRequest, request: Request
) -> ProofView | JSONResponse:
    def action(w: SecurityWorkflow, a: AuthenticatedActor) -> ProofView | JSONResponse:
        if not w.mfa.consume_recovery(
            a, code=body.code.get_secret_value(), request_id=w.request_id
        ):
            return error_response(request, JourneyError("recovery_invalid", 422))
        w.notice(a, "mfa.recovery_consumed")
        return ProofView(verified=True)

    return run_security(request, audience, "mfa_recovery", action, limit=10)


@router.post("/onboarding/{audience}/wallet-pin", response_model=OnboardingStateResponse)
def create_pin(
    audience: Audience, body: PinCreateRequest, request: Request
) -> OnboardingStateResponse | JSONResponse:
    def action(
        w: SecurityWorkflow, a: AuthenticatedActor
    ) -> OnboardingStateResponse | JSONResponse:
        previous = w.pin.snapshot(a.user_id)
        result = w.pin.create(
            a,
            pin=body.pin.get_secret_value(),
            confirmation=body.confirmation.get_secret_value(),
            request_id=w.request_id,
        )
        if result is None:
            return error_response(request, JourneyError("wallet_pin_invalid", 422))
        if not previous.configured:
            w.notice(a, "wallet_pin.created")
        return w.state(audience)

    return run_security(request, audience, "pin_create", action)


@router.post("/security/{audience}/wallet-pin/verify", response_model=ProofView)
def verify_pin(
    audience: Audience, body: PinProofRequest, request: Request
) -> ProofView | JSONResponse:
    def action(w: SecurityWorkflow, a: AuthenticatedActor) -> ProofView | JSONResponse:
        if not w.pin.verify(a, pin=body.pin.get_secret_value(), request_id=w.request_id):
            return error_response(request, JourneyError("wallet_pin_invalid", 422))
        return ProofView(verified=True)

    return run_security(request, audience, "pin_verify", action, business=True)


@router.post("/security/{audience}/wallet-pin/change", response_model=PinView)
def change_pin(
    audience: Audience, body: PinChangeRequest, request: Request
) -> PinView | JSONResponse:
    def action(w: SecurityWorkflow, a: AuthenticatedActor) -> PinView | JSONResponse:
        if not w.pin.change(
            a,
            old_pin=body.old_pin.get_secret_value(),
            new_pin=body.new_pin.get_secret_value(),
            confirmation=body.confirmation.get_secret_value(),
            request_id=w.request_id,
        ):
            return error_response(request, JourneyError("wallet_pin_invalid", 422))
        w.notice(a, "wallet_pin.changed")
        return PinView.model_validate(w.pin.snapshot(a.user_id))

    return run_security(request, audience, "pin_change", action, business=True)


@router.post("/security/{audience}/wallet-pin/reset", response_model=PinView)
def reset_pin(
    audience: Audience, body: PinResetRequest, request: Request
) -> PinView | JSONResponse:
    def action(w: SecurityWorkflow, a: AuthenticatedActor) -> PinView | JSONResponse:
        if not w.pin.reset(
            a,
            password=body.password.get_secret_value(),
            new_pin=body.new_pin.get_secret_value(),
            confirmation=body.confirmation.get_secret_value(),
            request_id=w.request_id,
        ):
            return error_response(request, JourneyError("credentials_invalid", 422))
        w.notice(a, "wallet_pin.reset")
        return PinView.model_validate(w.pin.snapshot(a.user_id))

    return run_security(request, audience, "pin_reset", action, business=True, limit=5)
