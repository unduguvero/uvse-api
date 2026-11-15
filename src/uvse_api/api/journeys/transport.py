"""Commit commands before returning; retain rate budgets on expected denials."""

from collections.abc import Callable
from uuid import UUID, uuid4

from fastapi import Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException

from uvse_api.infrastructure.database.session import get_engine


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
        "message": error.code.replace("_", " "),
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
    except PermissionError:
        return error_response(request, JourneyError("access_denied", 403))
    except ValueError as error:
        known = {
            "legal_unavailable": 503,
            "legal_outdated": 409,
            "consent_required": 422,
            "invalid_email": 422,
            "profile_invalid": 422,
            "profile_revision_conflict": 409,
            "invalid_password": 422,
            "identity_exists": 409,
            "invitation_unavailable": 404,
            "invitation_cursor_invalid": 422,
            "invitation_revision_conflict": 409,
            "invitation_membership_conflict": 409,
            "membership_revision_conflict": 409,
            "kyc_document_invalid": 422,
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
            "verification_cooldown": 429,
        }
        code = str(error)
        return error_response(
            request,
            JourneyError(code if code in known else "command_rejected", known.get(code, 409)),
        )
