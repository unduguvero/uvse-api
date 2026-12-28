"""Commit commands before returning; retain rate budgets on expected denials."""

from collections.abc import Callable
from uuid import UUID, uuid4

from fastapi import Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException

from uvse_api.infrastructure.database.session import get_engine

_GOAL_CLOSEOUT_MESSAGES = {
    "finance_goal_closeout_exception_required": (
        "The goal owner has used the annual personal-goal withdrawal allowance. "
        "This closeout requires exceptional approval."
    ),
    "finance_goal_withdrawal_timezone_unconfigured": (
        "The personal-goal financial calendar is unavailable. Please try again later."
    ),
}


class JourneyError(Exception):
    def __init__(
        self,
        code: str,
        status: int = 409,
        retry_after: int | None = None,
        blockers: list[str] | None = None,
    ) -> None:
        self.code, self.status, self.retry_after, self.blockers = (
            code,
            status,
            retry_after,
            blockers,
        )


def request_id(request: Request) -> UUID:
    # Never trust a client-supplied correlation value as audit identity.
    if not hasattr(request.state, "journey_request_id"):
        request.state.journey_request_id = uuid4()
    value: UUID = request.state.journey_request_id
    return value


def error_response(request: Request, error: JourneyError) -> JSONResponse:
    headers = {"Cache-Control": "no-store", "Pragma": "no-cache"}
    if error.retry_after is not None:
        headers["Retry-After"] = str(error.retry_after)
    detail: dict[str, object] = {
        "code": error.code,
        "message": _GOAL_CLOSEOUT_MESSAGES.get(error.code, error.code.replace("_", " ")),
        "request_id": str(request_id(request)),
    }
    if error.blockers is not None:
        detail["blockers"] = error.blockers
    return JSONResponse(
        status_code=error.status,
        headers=headers,
        content={"error": detail},
    )


async def validation_error(request: Request, _error: Exception) -> JSONResponse:
    # ValidationError.errors() contains input values, including passwords and proofs.
    return error_response(request, JourneyError("request_invalid", 422))


async def http_error(request: Request, error: Exception) -> JSONResponse:
    return error_response(
        request,
        JourneyError(
            "request_rejected", error.status_code if isinstance(error, HTTPException) else 500
        ),
    )


def execute[T](request: Request, operation: Callable[[Session], T]) -> T | JSONResponse:
    try:
        with Session(get_engine()) as session, session.begin():
            try:
                return operation(session)
            except JourneyError as error:
                return error_response(request, error)
    except JourneyError as error:
        return error_response(request, error)
    except (SQLAlchemyError, RuntimeError):
        # Never expose SQL, connection strings, provider details, or secret inputs.
        return error_response(request, JourneyError("service_unavailable", 503))


def command[T](request: Request, session: Session, operation: Callable[[], T]) -> T | JSONResponse:
    try:
        with session.begin_nested():
            return operation()
    except JourneyError as error:
        return error_response(request, error)
    except DBAPIError as error:
        if (
            getattr(getattr(error.orig, "diag", None), "constraint_name", None)
            != "membership_owner_admission"
        ):
            raise
        state = getattr(error.orig, "sqlstate", None)
        if state == "55P03":
            return error_response(
                request, JourneyError("membership_owner_busy", 409, retry_after=1)
            )
        if state == "23514":
            return error_response(request, JourneyError("membership_owner_unavailable", 409))
        raise
    except PermissionError:
        return error_response(request, JourneyError("access_denied", 403))
    except ValueError as error:
        known = {
            "finance_collective_goal_residual_settlement_required": 409,
            "legal_unavailable": 503,
            "legal_outdated": 409,
            "consent_required": 422,
            "invalid_email": 422,
            "profile_invalid": 422,
            "profile_revision_conflict": 409,
            "profile_avatar_invalid": 422,
            "profile_avatar_revision_conflict": 409,
            "profile_avatar_unavailable": 404,
            "profile_required": 409,
            "invalid_password": 422,
            "identity_exists": 409,
            "invitation_unavailable": 404,
            "invitation_cursor_invalid": 422,
            "invitation_revision_conflict": 409,
            "invitation_membership_conflict": 409,
            "invitation_assignment_conflict": 409,
            "membership_revision_conflict": 409,
            "kyc_document_invalid": 422,
            "kyc_document_infected": 422,
            "kyc_document_limit": 409,
            "kyc_document_set_conflict": 409,
            "kyc_document_set_incomplete": 422,
            "kyc_combined_sides_confirmation_required": 422,
            "kyc_national_id_number_invalid": 422,
            "kyc_passport_number_invalid": 422,
            "kyc_passport_number_required": 422,
            "kyc_kra_pin_invalid": 422,
            "kyc_kra_pin_required": 422,
            "kyc_kra_pin_certificate_required": 422,
            "kyc_kra_pin_review_invalid": 422,
            "kyc_kra_pin_review_unavailable": 409,
            "kyc_kra_pin_review_required": 409,
            "kyc_kra_pin_manual_check_required": 422,
            "kyc_revision_conflict": 409,
            "kyc_documents_required": 409,
            "kyc_documents_present": 409,
            "kyc_scanner_unavailable": 503,
            "private_storage_configuration_required": 503,
            "factor_recovery_limit_invalid": 422,
            "factor_recovery_review_invalid": 422,
            "factor_recovery_revision_conflict": 409,
            "factor_recovery_evidence_required": 409,
            "finance_transfer_allocation_key_invalid": 422,
            "finance_transfer_allocation_amount_invalid": 422,
            "finance_transfer_allocation_sum_invalid": 422,
            "finance_transfer_basis_points_invalid": 422,
            "finance_transfer_basis_points_sum_invalid": 422,
            "contribution_cycle_deadline_elapsed": 409,
            "personal_goal_completion_approval_required": 409,
            "personal_goal_withdrawn_closeout_settlement_required": 409,
            "finance_goal_closeout_exception_required": 409,
            "finance_goal_closeout_owner_unavailable": 409,
            "finance_goal_withdrawal_clock_unavailable": 503,
            "finance_goal_withdrawal_timezone_unconfigured": 503,
            "finance_goal_withdrawal_timezone_invalid": 409,
            "finance_goal_withdrawal_timezone_history_conflict": 409,
            "finance_goal_withdrawal_timezone_changed": 409,
            "finance_goal_withdrawal_quota_unavailable": 409,
            "finance_goal_withdrawal_quota_mismatch": 409,
            "merry_go_round_superseded_settlement_required": 409,
            "verification_cooldown": 429,
        }
        code = str(error)
        return error_response(
            request,
            JourneyError(code if code in known else "command_rejected", known.get(code, 409)),
        )
