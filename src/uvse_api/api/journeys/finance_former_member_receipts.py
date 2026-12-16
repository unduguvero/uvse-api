"""Sandbox receipt access after a verified voluntary exit."""

from datetime import datetime
from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.authentication import _run
from uvse_api.api.journeys.authentication_contracts import (
    LoginChallengeResponse,
    LoginRequest,
    LoginTotpRequest,
)
from uvse_api.api.journeys.authentication_workflow import AuthenticationWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import FinanceStatementItem
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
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
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.authentication.service import LoginChallengeService
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.sessions.former_member import (
    issue_former_member_session,
    resolve_former_member_session,
    revoke_former_member_session,
)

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
            observed_at = session.scalar(select(func.clock_timestamp()))
            if observed_at is None or observed_at >= record.expires_at:
                raise JourneyError("authentication_required", 401)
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
