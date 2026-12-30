"""Sandbox receipt access after a verified voluntary exit."""

from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import func, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.authentication import _run
from uvse_api.api.journeys.authentication_contracts import (
    LoginChallengeResponse,
    LoginRequest,
    LoginTotpRequest,
)
from uvse_api.api.journeys.authentication_workflow import AuthenticationWorkflow
from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import FinanceStatementItem
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.finance_transfer_dispute_review import Provenance, _state
from uvse_api.api.journeys.finance_transfer_disputes import DisputeReason
from uvse_api.api.journeys.transport import (
    JourneyError,
    command,
    error_response,
    execute,
    request_id,
)
from uvse_api.core.config import get_settings
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.member_exit.models import MemberExitCompletion
from uvse_api.domains.finance.requests.dispute_models import (
    FinanceTransferDispute,
    FinanceTransferDisputeReview,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.authentication.service import LoginChallengeService
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.sessions.former_member import (
    issue_former_member_session,
    resolve_former_member_session,
    revoke_former_member_session,
)
from uvse_api.domains.iam.sessions.models import IdentitySession

router = APIRouter(
    tags=["Sandbox former member receipts"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 422, 429, 503)},
)
_AUTH = "/auth/former-member"
_RECEIPTS = "/client/former-member/receipts"


class FormerMemberSessionView(Contract):
    session_id: UUID
    purpose: Literal["former_member"] = "former_member"
    access_token: str
    expires_at: datetime


class FormerMemberReceipts(Contract):
    items: list[FinanceStatementItem]
    next_cursor: UUID | None = None


class FormerMemberTransferDispute(Contract):
    dispute_id: UUID
    amount_minor: str
    currency: Literal["KES"] = "KES"
    opened_at: datetime
    state: Literal["pending", "closed", "settled"]


class FormerMemberTransferDisputeRequest(Contract):
    destination_wallet_id: UUID
    reason: DisputeReason


class FormerMemberReceiptDisputeRequest(Contract):
    reason: DisputeReason


class FormerMemberTransferDisputeIntake(Contract):
    dispute_id: UUID
    amount_minor: str
    currency: Literal["KES"] = "KES"
    opened_at: datetime
    state: Literal["submitted"] = "submitted"


@dataclass(frozen=True)
class _PrivateDispute:
    amount_minor: int
    opened_at: datetime
    provenance: Provenance


def _sandbox_error(request: Request, response: Response) -> JSONResponse | None:
    response.headers["Cache-Control"] = "no-store"
    if not is_local_sandbox(get_settings()):
        return error_response(request, JourneyError("former_member_unavailable", 404))
    return None


def _completion(session: Session, user_id: UUID) -> MemberExitCompletion | None:
    return session.scalar(
        select(MemberExitCompletion).where(MemberExitCompletion.member_id == user_id)
    )


def _login_service(workflow: AuthenticationWorkflow) -> LoginChallengeService:
    return LoginChallengeService(
        workflow.session,
        workflow.protector,
        former_member_allowed=lambda user_id: _completion(workflow.session, user_id) is not None,
    )


@router.post(f"{_AUTH}/login", response_model=LoginChallengeResponse)
def begin_former_member_login(
    body: LoginRequest, request: Request, response: Response
) -> LoginChallengeResponse | JSONResponse:
    if (unavailable := _sandbox_error(request, response)) is not None:
        return unavailable

    def begin(workflow: AuthenticationWorkflow) -> LoginChallengeResponse:
        if body.audience != Audience.CLIENT:
            raise JourneyError("login_denied", 403)
        issued = _login_service(workflow).begin(
            email=body.email,
            password=body.password.get_secret_value(),
            audience=Audience.CLIENT,
            request_id=workflow.request_id,
        )
        if issued is None:
            raise JourneyError("login_denied", 403)
        return LoginChallengeResponse(
            challenge_id=issued.challenge_id,
            challenge_token=issued.token.get_secret_value(),
            expires_at=issued.expires_at,
        )

    return _run(request, "login_password", AuthenticationWorkflow.resume_subject(body.email), begin)


@router.post(f"{_AUTH}/login/totp", response_model=FormerMemberSessionView)
def confirm_former_member_login(
    body: LoginTotpRequest, request: Request, response: Response
) -> FormerMemberSessionView | JSONResponse:
    if (unavailable := _sandbox_error(request, response)) is not None:
        return unavailable

    def confirm(workflow: AuthenticationWorkflow) -> FormerMemberSessionView | JSONResponse:
        if body.audience != Audience.CLIENT:
            raise JourneyError("login_denied", 403)
        login = _login_service(workflow)
        proof = login.prove(
            token=body.challenge_token.get_secret_value(),
            audience=Audience.CLIENT,
            code=body.code,
            request_id=workflow.request_id,
        )
        if proof is None:
            # Keep the failed-TOTP counters in this command's savepoint.
            return error_response(request, JourneyError("login_denied", 403))
        issued = login.consume(
            token=proof.token.get_secret_value(),
            audience=Audience.CLIENT,
            request_id=workflow.request_id,
            consumer=lambda evidence: issue_former_member_session(
                workflow.session, proof=evidence, request_id=workflow.request_id
            ),
        )
        return FormerMemberSessionView(
            session_id=issued.session_id,
            access_token=issued.token.get_secret_value(),
            expires_at=issued.expires_at,
        )

    return _run(request, "login_totp", body.challenge_token.get_secret_value(), confirm)


def _authorization(request: Request) -> str:
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    return token if scheme.lower() == "bearer" else ""


@router.post(f"{_AUTH}/logout", status_code=204, response_model=None)
def logout_former_member(request: Request, response: Response) -> None | JSONResponse:
    if (unavailable := _sandbox_error(request, response)) is not None:
        return unavailable

    def logout(session: Session) -> None:
        record = resolve_former_member_session(
            session, _authorization(request), for_revocation=True
        )
        if record is None:
            raise JourneyError("authentication_required", 401)
        revoke_former_member_session(session, record, request_id(request))

    return execute(request, lambda session: command(request, session, lambda: logout(session)))


def _unexpired_clock(session: Session, record: IdentitySession) -> datetime:
    observed_at = cast(datetime | None, session.scalar(select(func.clock_timestamp())))
    if observed_at is None or observed_at >= record.expires_at:
        raise JourneyError("authentication_required", 401)
    return observed_at


@router.get(_RECEIPTS, response_model=FormerMemberReceipts)
def read_former_member_receipts(
    request: Request,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    cursor: UUID | None = None,
) -> FormerMemberReceipts | JSONResponse:
    if (unavailable := _sandbox_error(request, response)) is not None:
        return unavailable

    def read(session: Session) -> FormerMemberReceipts:
        record = resolve_former_member_session(session, _authorization(request))
        if record is None:
            raise JourneyError("authentication_required", 401)
        completion = _completion(session, record.user_id)
        if completion is None:
            raise JourneyError("authentication_required", 401)
        case_id = completion.case_id

        def receipt_page(
            items: list[FinanceStatementItem], *, next_cursor: UUID | None = None
        ) -> FormerMemberReceipts:
            append_audit(
                session,
                actor_type="user",
                actor_id=record.user_id,
                action="finance.member_exit.receipts_read",
                resource_type="finance_member_exit_case",
                resource_id=case_id,
                request_id=request_id(request),
                outcome="success",
                details={"count": len(items)},
            )
            _unexpired_clock(session, record)
            return FormerMemberReceipts(items=items, next_cursor=next_cursor)

        if completion.wallet_id is None:
            if cursor is not None:
                raise JourneyError("finance_cursor_invalid", 422)
            return receipt_page([])
        wallet = session.scalar(
            select(FinanceWallet)
            .join(FinanceAccount, FinanceAccount.id == FinanceWallet.ledger_account_id)
            .where(
                FinanceWallet.id == completion.wallet_id,
                FinanceWallet.identity_id == record.user_id,
                FinanceWallet.organization_id.is_(None),
                FinanceWallet.purpose == "personal",
                FinanceAccount.code == f"wallet:identity:{record.user_id}:personal",
                FinanceAccount.currency == "KES",
                FinanceAccount.account_type == "liability",
                FinanceAccount.normal_side == "credit",
            )
            .with_for_update(read=True, of=(FinanceWallet, FinanceAccount))
        )
        if wallet is None:
            raise JourneyError("former_member_unavailable", 404)

        statement = (
            select(FinanceJournalEntry, FinanceJournalBatch)
            .join(
                FinanceJournalBatch, FinanceJournalBatch.id == FinanceJournalEntry.journal_batch_id
            )
            .where(FinanceJournalEntry.account_id == wallet.ledger_account_id)
        )
        if cursor is not None:
            previous = session.execute(
                statement.where(FinanceJournalEntry.id == cursor)
            ).one_or_none()
            if previous is None:
                raise JourneyError("finance_cursor_invalid", 422)
            entry, batch = previous
            statement = statement.where(
                (FinanceJournalBatch.posted_at < batch.posted_at)
                | (
                    (FinanceJournalBatch.posted_at == batch.posted_at)
                    & (FinanceJournalEntry.id < entry.id)
                )
            )
        rows = session.execute(
            statement.order_by(
                FinanceJournalBatch.posted_at.desc(), FinanceJournalEntry.id.desc()
            ).limit(limit + 1)
        ).all()
        items = [
            FinanceStatementItem(
                entry_id=entry.id,
                posted_at=batch.posted_at,
                direction=cast(Literal["debit", "credit"], entry.direction),
                amount_minor=str(entry.amount_minor),
                operation=batch.source_type,
            )
            for entry, batch in rows[:limit]
        ]
        return receipt_page(items, next_cursor=items[-1].entry_id if len(rows) > limit else None)

    return execute(request, lambda session: command(request, session, lambda: read(session)))


def _private_dispute(
    session: Session, completion: MemberExitCompletion, dispute_id: UUID
) -> _PrivateDispute:
    row = session.execute(
        text("""
                SELECT dispute.amount_minor, dispute.opened_at, proof.scope_id, proof.scope_kind,
                    proof.provenance_sha256, proof.recipient_membership_id
                FROM uvse_finance_transfer_dispute dispute
                JOIN uvse_finance_transfer_dispute_provenance(:dispute_id) proof
                  ON proof.sender_id = dispute.opened_by
                    AND proof.destination_wallet_id = dispute.destination_wallet_id
                    AND proof.amount_minor = dispute.amount_minor
                    AND proof.original_batch_id = dispute.original_batch_id
                JOIN uvse_finance_wallet wallet ON wallet.id = proof.source_wallet_id
                    AND wallet.ledger_account_id = proof.source_ledger_id
                JOIN uvse_finance_account account ON account.id = proof.source_ledger_id
                JOIN uvse_finance_journal_batch batch ON batch.id = proof.original_batch_id
                JOIN uvse_audit_record intake ON intake.id = dispute.opened_audit_id
                WHERE dispute.id = :dispute_id AND dispute.opened_by = :owner_id
                  AND wallet.id = :wallet_id AND wallet.identity_id = :owner_id
                  AND wallet.organization_id IS NULL AND wallet.purpose = 'personal'
                  AND wallet.currency = 'KES' AND account.currency = 'KES'
                  AND account.code = :owner_account_code
                  AND account.account_type = 'liability' AND account.normal_side = 'credit'
                  AND batch.posted_at <= :completed_at AND batch.created_at <= :completed_at
                  AND proof.settled_at <= :completed_at
                  AND (
                    (dispute.opened_at <= :completed_at AND intake.occurred_at <= :completed_at)
                    OR (
                        intake.details ->> 'exit_case_id' = :case_id
                        AND EXISTS (
                            SELECT 1 FROM uvse_session original_login
                            WHERE original_login.user_id = dispute.opened_by
                              AND original_login.id::text = (intake.details ->> 'former_member_session_id')
                              AND original_login.audience = 'client'
                              AND original_login.purpose = 'former_member'
                              AND original_login.created_at >= :completed_at
                              AND original_login.created_at <= intake.occurred_at
                              AND intake.occurred_at <= dispute.opened_at
                              AND dispute.opened_at < original_login.expires_at
                              AND (original_login.revoked_at IS NULL
                                   OR dispute.opened_at <= original_login.revoked_at)
                        )
                    )
                  )
                FOR SHARE OF wallet, account
        """),
        {
            "dispute_id": dispute_id,
            "owner_id": completion.member_id,
            "wallet_id": completion.wallet_id,
            "owner_account_code": f"wallet:identity:{completion.member_id}:personal",
            "completed_at": completion.completed_at,
            "case_id": str(completion.case_id),
        },
    ).one_or_none()
    if row is None:
        raise JourneyError("former_member_unavailable", 404)
    return _PrivateDispute(
        row.amount_minor,
        row.opened_at,
        Provenance(
            row.scope_id,
            row.scope_kind,
            row.provenance_sha256,
            row.recipient_membership_id,
        ),
    )


@router.get(
    "/client/former-member/transfer-disputes/{dispute_id}",
    response_model=FormerMemberTransferDispute,
)
def read_former_member_transfer_dispute(
    dispute_id: UUID, request: Request, response: Response
) -> FormerMemberTransferDispute | JSONResponse:
    if (unavailable := _sandbox_error(request, response)) is not None:
        return unavailable

    def read(session: Session) -> FormerMemberTransferDispute:
        record = resolve_former_member_session(session, _authorization(request))
        if record is None:
            raise JourneyError("authentication_required", 401)
        completion = _completion(session, record.user_id)
        if completion is None:
            raise JourneyError("authentication_required", 401)
        dispute = _private_dispute(session, completion, dispute_id)

        review_state = _state(
            session,
            dispute_id,
            dispute.provenance,
            session.get(FinanceTransferDisputeReview, dispute_id),
        )
        state: Literal["pending", "closed", "settled"] = "pending"
        if review_state == "settled":
            state = "settled"
        elif review_state in {"review_declined", "recipient_declined", "revoked", "expired"}:
            state = "closed"
        append_audit(
            session,
            actor_type="user",
            actor_id=record.user_id,
            action="finance.member_exit.transfer_dispute_read",
            resource_type="finance_transfer_dispute",
            resource_id=dispute_id,
            request_id=request_id(request),
            outcome="success",
            details={"state": state},
        )
        _unexpired_clock(session, record)
        return FormerMemberTransferDispute(
            dispute_id=dispute_id,
            amount_minor=str(dispute.amount_minor),
            opened_at=dispute.opened_at,
            state=state,
        )

    return execute(request, lambda session: command(request, session, lambda: read(session)))


@router.post(
    "/client/former-member/requests/{transfer_id}/disputes",
    response_model=FormerMemberTransferDisputeIntake,
    status_code=201,
    responses={
        200: {"model": FormerMemberTransferDisputeIntake},
        409: {"model": ErrorResponse},
    },
)
def open_former_member_transfer_dispute(
    transfer_id: UUID,
    body: FormerMemberTransferDisputeRequest,
    request: Request,
    response: Response,
) -> FormerMemberTransferDisputeIntake | JSONResponse:
    return _open_transfer_dispute(
        request,
        response,
        body.reason,
        transfer_id=transfer_id,
        destination_wallet_id=body.destination_wallet_id,
    )


@router.post(
    f"{_RECEIPTS}/{{entry_id}}/transfer-dispute",
    response_model=FormerMemberTransferDisputeIntake,
    status_code=201,
    responses={
        200: {"model": FormerMemberTransferDisputeIntake},
        409: {"model": ErrorResponse},
    },
)
def open_former_member_receipt_dispute(
    entry_id: UUID, body: FormerMemberReceiptDisputeRequest, request: Request, response: Response
) -> FormerMemberTransferDisputeIntake | JSONResponse:
    return _open_transfer_dispute(request, response, body.reason, entry_id=entry_id)


def _open_transfer_dispute(
    request: Request,
    response: Response,
    reason: DisputeReason,
    *,
    transfer_id: UUID | None = None,
    destination_wallet_id: UUID | None = None,
    entry_id: UUID | None = None,
) -> FormerMemberTransferDisputeIntake | JSONResponse:
    if (unavailable := _sandbox_error(request, response)) is not None:
        return unavailable

    def run(session: Session) -> FormerMemberTransferDisputeIntake | JSONResponse:
        record = resolve_former_member_session(session, _authorization(request))
        if record is None:
            raise JourneyError("authentication_required", 401)
        completion = _completion(session, record.user_id)
        if completion is None:
            raise JourneyError("authentication_required", 401)
        CompletionWorkflow(session, request).budget(
            "finance_former_member_transfer_disputes", str(record.user_id), limit=25
        )

        def create() -> FormerMemberTransferDisputeIntake:
            original_transfer_id = transfer_id
            if entry_id is not None:
                # The caller sees only the journal entry ID. Resolve a transfer hint from
                # their wallet, then bind and recheck that exact entry in the locked leg query.
                original_transfer_id = session.scalar(
                    select(FinanceJournalBatch.source_id)
                    .join(
                        FinanceJournalEntry,
                        FinanceJournalEntry.journal_batch_id == FinanceJournalBatch.id,
                    )
                    .join(
                        FinanceWallet,
                        FinanceWallet.ledger_account_id == FinanceJournalEntry.account_id,
                    )
                    .where(
                        FinanceJournalEntry.id == entry_id,
                        FinanceJournalEntry.direction == "debit",
                        FinanceJournalBatch.source_type == "finance.transfer",
                        FinanceWallet.id == completion.wallet_id,
                        FinanceWallet.identity_id == record.user_id,
                    )
                )
                if original_transfer_id is None:
                    _unexpired_clock(session, record)
                    raise JourneyError("former_member_unavailable", 404)

            # Serialize against ordinary intake for the same exact transfer.
            try:
                leg = session.execute(
                    text("""
                        SELECT proof.original_batch_id, proof.amount_minor, proof.destination_wallet_id
                        FROM uvse_finance_member_transfer_posting proof
                        JOIN uvse_finance_request transfer ON transfer.id = proof.transfer_id
                        JOIN uvse_finance_wallet wallet ON wallet.id = proof.source_wallet_id
                            AND wallet.ledger_account_id = proof.source_ledger_id
                        JOIN uvse_finance_account account ON account.id = proof.source_ledger_id
                        JOIN uvse_finance_journal_batch batch ON batch.id = proof.original_batch_id
                        WHERE proof.transfer_id = :transfer_id
                          AND (
                            (CAST(:entry_id AS uuid) IS NULL AND proof.destination_wallet_id = :destination_wallet_id)
                            OR (
                                proof.journal_entry_count = 2
                                AND (SELECT count(*) FROM uvse_finance_request_allocation
                                     WHERE request_id = transfer.id) = 1
                                AND EXISTS (
                                    SELECT 1 FROM uvse_finance_journal_entry debit
                                    WHERE debit.id = :entry_id AND debit.journal_batch_id = batch.id
                                      AND debit.account_id = proof.source_ledger_id
                                      AND debit.direction = 'debit' AND debit.currency = 'KES'
                                      AND debit.amount_minor = transfer.total_debit_minor
                                )
                            )
                          )
                          AND proof.sender_id = :owner_id AND proof.recipient_membership_id IS NOT NULL
                          AND wallet.id = :wallet_id AND wallet.identity_id = :owner_id
                          AND wallet.organization_id IS NULL AND wallet.purpose = 'personal'
                          AND wallet.currency = 'KES' AND account.currency = 'KES'
                          AND account.code = :owner_account_code
                          AND account.account_type = 'liability' AND account.normal_side = 'credit'
                          AND transfer.state = 'posted' AND transfer.journal_batch_id = batch.id
                          AND batch.source_type = 'finance.transfer' AND batch.source_id = transfer.id
                          AND batch.posted_at <= :completed_at AND batch.created_at <= :completed_at
                          AND proof.settled_at <= :completed_at
                          AND proof.journal_entry_count = (
                            SELECT count(*) FROM uvse_finance_journal_entry
                            WHERE journal_batch_id = proof.original_batch_id
                          )
                        FOR NO KEY UPDATE OF transfer NOWAIT FOR SHARE OF wallet, account NOWAIT
                    """),
                    {
                        "transfer_id": original_transfer_id,
                        "destination_wallet_id": destination_wallet_id,
                        "entry_id": entry_id,
                        "owner_id": record.user_id,
                        "wallet_id": completion.wallet_id,
                        "owner_account_code": f"wallet:identity:{record.user_id}:personal",
                        "completed_at": completion.completed_at,
                    },
                ).one_or_none()
            except OperationalError as error:
                if getattr(error.orig, "sqlstate", None) == "55P03":
                    raise JourneyError(
                        "finance_transfer_dispute_busy", 409, retry_after=1
                    ) from None
                raise
            _unexpired_clock(session, record)
            if leg is None:
                raise JourneyError("former_member_unavailable", 404)

            dispute = session.scalar(
                select(FinanceTransferDispute).where(
                    FinanceTransferDispute.transfer_id == original_transfer_id,
                    FinanceTransferDispute.destination_wallet_id == leg.destination_wallet_id,
                    FinanceTransferDispute.opened_by == record.user_id,
                )
            )
            if dispute is None:
                dispute_id = uuid4()
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=record.user_id,
                    action="finance.transfer.dispute_opened",
                    resource_type="finance_transfer_dispute",
                    resource_id=dispute_id,
                    request_id=request_id(request),
                    outcome="success",
                    details={
                        "purpose": reason,
                        "exit_case_id": str(completion.case_id),
                        "former_member_session_id": str(record.id),
                    },
                )
                dispute = FinanceTransferDispute(
                    id=dispute_id,
                    transfer_id=original_transfer_id,
                    original_batch_id=leg.original_batch_id,
                    destination_wallet_id=leg.destination_wallet_id,
                    opened_by=record.user_id,
                    amount_minor=leg.amount_minor,
                    reason=reason,
                    opened_at=_unexpired_clock(session, record),
                    opened_audit_id=audit.id,
                )
                session.add(dispute)
                session.flush()
            else:
                response.status_code = 200
            private = _private_dispute(session, completion, dispute.id)
            _unexpired_clock(session, record)
            if dispute.reason != reason or dispute.evidence_id is not None:
                raise JourneyError("finance_transfer_dispute_already_open", 409)
            return FormerMemberTransferDisputeIntake(
                dispute_id=dispute.id,
                amount_minor=str(private.amount_minor),
                opened_at=private.opened_at,
            )

        return command(request, session, create)

    return execute(request, run)
