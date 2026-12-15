"""Private intake for a posted transfer, preserving the original ledger evidence."""

from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, Field, model_validator
from sqlalchemy import func, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from uvse_api.api.journeys import finance_transfer_dispute_review
from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.requests.dispute_models import FinanceTransferDispute
from uvse_api.domains.finance.requests.models import FinanceRequest
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor

router = APIRouter(
    tags=["Member transfer disputes"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)

type DisputeReason = Literal[
    "incorrect_recipient", "incorrect_amount", "duplicate_transfer", "other"
]
type EvidenceDigest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class TransferDisputeRequest(Contract):
    destination_wallet_id: UUID
    reason: DisputeReason
    evidence_id: UUID | None = None
    evidence_sha256: EvidenceDigest | None = None

    @model_validator(mode="after")
    def require_complete_evidence_reference(self) -> "TransferDisputeRequest":
        if (self.evidence_id is None) != (self.evidence_sha256 is None):
            raise ValueError("transfer_dispute_evidence_reference_incomplete")
        return self


class TransferDisputeView(Contract):
    dispute_id: UUID
    transfer_id: UUID
    original_batch_id: UUID
    destination_wallet_id: UUID
    amount_minor: str
    reason: DisputeReason
    currency: Literal["KES"] = "KES"
    state: Literal["submitted"] = "submitted"
    opened_at: AwareDatetime


def _view(row: FinanceTransferDispute) -> TransferDisputeView:
    return TransferDisputeView(
        dispute_id=row.id,
        transfer_id=row.transfer_id,
        original_batch_id=row.original_batch_id,
        destination_wallet_id=row.destination_wallet_id,
        amount_minor=str(row.amount_minor),
        reason=cast(DisputeReason, row.reason),
        opened_at=row.opened_at,
    )


def _actor(workflow: CompletionWorkflow) -> AuthenticatedActor:
    actor = workflow.actor(Audience.CLIENT, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_transfer_disputes_sandbox_unavailable", 503)
    workflow.budget("finance_transfer_disputes", str(actor.user_id), limit=25)
    return actor


@router.post(
    "/client/finance/requests/{transfer_id}/disputes",
    response_model=TransferDisputeView,
    status_code=201,
)
def open_member_transfer_dispute(
    transfer_id: UUID,
    body: TransferDisputeRequest,
    request: Request,
    response: Response,
) -> TransferDisputeView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> TransferDisputeView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def create() -> TransferDisputeView:
            actor = _actor(workflow)
            try:
                owned_transfer = session.scalar(
                    select(FinanceRequest.id)
                    .where(
                        FinanceRequest.id == transfer_id,
                        FinanceRequest.requester_id == actor.user_id,
                        FinanceRequest.requester_audience == "client",
                        FinanceRequest.source_organization_id.is_(None),
                        FinanceRequest.operation == "internal_transfer",
                        FinanceRequest.state == "posted",
                    )
                    .with_for_update(nowait=True, key_share=True)
                )
            except OperationalError as error:
                if getattr(error.orig, "sqlstate", None) == "55P03":
                    raise JourneyError("finance_transfer_dispute_busy", 409) from None
                raise
            if owned_transfer is None:
                raise JourneyError("finance_transfer_dispute_leg_not_found", 404)
            existing = session.scalar(
                select(FinanceTransferDispute).where(
                    FinanceTransferDispute.transfer_id == transfer_id,
                    FinanceTransferDispute.destination_wallet_id == body.destination_wallet_id,
                    FinanceTransferDispute.opened_by == actor.user_id,
                )
            )
            if workflow.actor(Audience.CLIENT, business=True) != actor:
                raise JourneyError("authentication_required", 401)
            if existing is not None:
                if (
                    existing.reason != body.reason
                    or existing.evidence_id != body.evidence_id
                    or existing.evidence_sha256 != body.evidence_sha256
                ):
                    raise JourneyError("finance_transfer_dispute_already_open", 409)
                response.status_code = 200
                return _view(existing)
            leg = session.execute(
                text("""
                    SELECT batch_id, amount_minor
                    FROM uvse_finance_member_transfer_leg(:transfer, :destination, :sender)
                """),
                {
                    "transfer": transfer_id,
                    "destination": body.destination_wallet_id,
                    "sender": actor.user_id,
                },
            ).one_or_none()
            if leg is None:
                raise JourneyError("finance_transfer_dispute_leg_not_found", 404)
            dispute_id = uuid4()
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.transfer.dispute_opened",
                resource_type="finance_transfer_dispute",
                resource_id=dispute_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": body.reason},
            )
            row = FinanceTransferDispute(
                id=dispute_id,
                transfer_id=transfer_id,
                original_batch_id=leg.batch_id,
                destination_wallet_id=body.destination_wallet_id,
                opened_by=actor.user_id,
                amount_minor=leg.amount_minor,
                reason=body.reason,
                evidence_id=body.evidence_id,
                evidence_sha256=body.evidence_sha256,
                opened_at=session.execute(select(func.clock_timestamp())).scalar_one(),
                opened_audit_id=audit.id,
            )
            session.add(row)
            session.flush()
            if workflow.actor(Audience.CLIENT, business=True) != actor:
                raise JourneyError("authentication_required", 401)
            return _view(row)

        return command(request, session, create)

    return execute(request, run)


@router.get("/client/finance/transfer-disputes/{dispute_id}", response_model=TransferDisputeView)
def read_own_member_transfer_dispute(
    dispute_id: UUID, request: Request, response: Response
) -> TransferDisputeView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> TransferDisputeView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> TransferDisputeView:
            actor = _actor(workflow)
            row = session.scalar(
                select(FinanceTransferDispute).where(
                    FinanceTransferDispute.id == dispute_id,
                    FinanceTransferDispute.opened_by == actor.user_id,
                )
            )
            if row is None:
                raise JourneyError("finance_transfer_dispute_not_found", 404)
            if workflow.actor(Audience.CLIENT, business=True) != actor:
                raise JourneyError("authentication_required", 401)
            return _view(row)

        return command(request, session, read)

    return execute(request, run)


router.include_router(finance_transfer_dispute_review.router)
