"""Review, grant or revoke a sandbox own-wallet recovery mandate."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_fixed_deposits import _FixedDepositPinRequest
from uvse_api.api.journeys.finance_group_penalty_payments import IdempotencyKey
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.merry_go_round.recovery import (
    RECOVERY_WAIT,
    RecoveryTerms,
    lock_recovery_escrow,
    lock_recovery_obligation,
    lock_recovery_wallet_account,
    read_recovery_obligation,
    recovery_clock,
    recovery_notice_intact,
    recovery_obligation_matches,
    recovery_terms,
    recovery_turn_active,
)
from uvse_api.domains.finance.merry_go_round.recovery_attempt_models import (
    MerryGoRoundRecoveryAttempt,
)
from uvse_api.domains.finance.merry_go_round.recovery_models import (
    MANDATE_RESOURCE,
    MerryGoRoundRecoveryMandate,
    MerryGoRoundRecoveryNotice,
    MerryGoRoundRecoveryVisibility,
)
from uvse_api.domains.finance.merry_go_round.savings_application_models import (
    MerryGoRoundSavingsRecoveryApplication,
)
from uvse_api.domains.finance.policies.debit_limits import lock_member_wallet_for_movement
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import Membership
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

_PATH = "/client/grow/merry-go-round/obligations/{obligation_id}/recovery"
_NOTICE_PATH = "/client/grow/merry-go-round/recovery-notices/{inbox_id}"
_OPERATION = "finance.contribution.mgr.recovery_mandate"
router = APIRouter(
    tags=["MGR recovery authorization"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)


class RecoveryQuoteRequest(Contract):
    maximum_minor: Annotated[int, Field(strict=True, gt=0, le=9_000_000_000_000_000)]
    expires_at: AwareDatetime


class RecoveryAuthorizationRequest(RecoveryQuoteRequest, _FixedDepositPinRequest):
    terms_digest: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    accept_terms: Literal[True]

    @field_validator("accept_terms", mode="before")
    @classmethod
    def explicit_confirmation(cls, value: object) -> Literal[True]:
        if value is not True:
            raise ValueError("mgr_recovery_explicit_consent_required")
        return True


class RecoveryRevocationRequest(_FixedDepositPinRequest):
    terms_digest: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class RecoveryQuoteView(Contract):
    obligation_id: UUID
    program_id: UUID
    cycle_id: UUID
    participation_id: UUID
    group_id: UUID
    wallet_id: UUID
    currency: Literal["KES"] = "KES"
    source: Literal["own_wallet"] = "own_wallet"
    due_at: datetime
    assigned_minor: str
    outstanding_minor: str
    maximum_minor: str
    eligible_at: datetime
    expires_at: datetime
    terms_digest: str


class RecoveryMandateView(RecoveryQuoteView):
    mandate_id: UUID
    authorized_at: datetime
    revoked_at: datetime | None
    consumed_at: datetime | None = None


class RecoveryAttemptView(Contract):
    attempted_at: datetime
    submitted_minor: str
    eligible_minor: str
    applied_minor: str
    remaining_minor: str
    reason: str


class SavingsRecoveryApplicationView(Contract):
    savings_account_id: UUID
    applied_minor: str
    posted_at: datetime


class RecoveryReviewView(Contract):
    obligation_id: UUID
    program_id: UUID
    cycle_id: UUID
    participation_id: UUID
    inbox_id: UUID
    due_at: datetime
    eligible_at: datetime | None
    outstanding_minor: str | None
    mandate: RecoveryMandateView | None
    attempt: RecoveryAttemptView | None
    savings_application: SavingsRecoveryApplicationView | None = None
    unavailable_reason: Literal["attempt_consumed", "turn_not_collecting"] | None


@dataclass(frozen=True, slots=True)
class RecoveryContext:
    workflow: RequestWorkflow
    actor: AuthenticatedActor
    notice: MerryGoRoundRecoveryNotice
    visibility: MerryGoRoundRecoveryVisibility | None


def _require_current(context: RecoveryContext) -> datetime:
    workflow, actor, notice = context.workflow, context.actor, context.notice
    if workflow.actor(Audience.CLIENT, business=True) != actor:
        raise JourneyError("authentication_required", 401)
    now = recovery_clock(workflow.session)
    member = _selected_member_scope(workflow, actor, now)
    if member.id != notice.membership_id or member.group_id != notice.group_id:
        raise JourneyError("mgr_recovery_unavailable", 404)
    return now


def _context(
    workflow: RequestWorkflow, actor: AuthenticatedActor, obligation_id: UUID
) -> RecoveryContext:
    session = workflow.session
    notice = session.get(MerryGoRoundRecoveryNotice, obligation_id)
    login = session.get(IdentitySession, actor.session_id, populate_existing=True)
    if (
        notice is None
        or notice.member_id != actor.user_id
        or login is None
        or login.membership_id != notice.membership_id
        or not lock_recovery_obligation(session, obligation_id)
        or not recovery_notice_intact(session, notice)
    ):
        raise JourneyError("mgr_recovery_unavailable", 404)
    if workflow.organizations.scope(notice.group_id, lock=True) is None:
        raise JourneyError("mgr_recovery_unavailable", 404)
    identity = session.scalar(
        select(Identity.id).where(Identity.id == actor.user_id).with_for_update(skip_locked=True)
    )
    membership = session.scalar(
        select(Membership.id)
        .where(Membership.id == notice.membership_id)
        .with_for_update(read=True, skip_locked=True)
    )
    if identity is None or membership is None:
        raise JourneyError("mgr_recovery_scope_busy", 409)
    context = RecoveryContext(
        workflow, actor, notice, session.get(MerryGoRoundRecoveryVisibility, obligation_id)
    )
    _require_current(context)
    return context


def _request[T](
    request: Request,
    obligation_id: UUID | None,
    *,
    effect: Callable[[RecoveryContext], T],
    write: bool,
    inbox_id: UUID | None = None,
) -> T | JSONResponse:
    def run(session: Session) -> T | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
            raise JourneyError("mgr_recovery_unavailable", 404)
        workflow.budget(
            "mgr_recovery_write" if write else "mgr_recovery_read",
            str(actor.user_id),
            limit=10 if write else 30,
        )

        def perform() -> T:
            target = obligation_id
            if target is None:
                target = session.scalar(
                    select(MerryGoRoundRecoveryNotice.obligation_id).where(
                        MerryGoRoundRecoveryNotice.inbox_id == inbox_id,
                        MerryGoRoundRecoveryNotice.member_id == actor.user_id,
                    )
                )
            if target is None:
                raise JourneyError("mgr_recovery_unavailable", 404)
            return effect(_context(workflow, actor, target))

        return command(request, session, perform)

    return execute(request, run)


def _terminal_attempt(context: RecoveryContext) -> MerryGoRoundRecoveryAttempt | None:
    return context.workflow.session.get(
        MerryGoRoundRecoveryAttempt, context.notice.obligation_id, populate_existing=True
    )


def _require_available_turn(context: RecoveryContext) -> None:
    if _terminal_attempt(context) is not None:
        raise JourneyError("mgr_recovery_attempt_consumed", 409)
    if not recovery_turn_active(context.workflow.session, context.notice):
        raise JourneyError("mgr_recovery_turn_not_collecting", 409)


def _quote(context: RecoveryContext, body: RecoveryQuoteRequest) -> RecoveryTerms:
    _require_available_turn(context)
    if context.visibility is None:
        raise JourneyError("mgr_recovery_notice_pending", 409)
    session = context.workflow.session
    if not lock_recovery_escrow(session, context.notice):
        raise JourneyError("mgr_recovery_escrow_unavailable", 409)
    try:
        wallet = lock_member_wallet_for_movement(session, context.actor.user_id)
    except ValueError:
        raise JourneyError("finance_wallet_unavailable", 409) from None
    if not lock_recovery_wallet_account(session, wallet):
        raise JourneyError("finance_wallet_unavailable", 409)
    now = _require_current(context)
    _require_available_turn(context)
    obligation = read_recovery_obligation(session, context.notice.obligation_id)
    if obligation is None or now >= body.expires_at:
        raise JourneyError("mgr_recovery_terms_changed", 409)
    try:
        return recovery_terms(
            context.notice,
            context.visibility,
            obligation,
            wallet_id=wallet.id,
            maximum_minor=body.maximum_minor,
            expires_at=body.expires_at,
        )
    except ValueError as error:
        raise JourneyError(str(error), 409) from None


def _quote_view(terms: RecoveryTerms) -> RecoveryQuoteView:
    return RecoveryQuoteView(
        obligation_id=terms.obligation_id,
        program_id=terms.program_id,
        cycle_id=terms.cycle_id,
        participation_id=terms.participation_id,
        group_id=terms.group_id,
        wallet_id=terms.wallet_id,
        due_at=terms.due_at,
        assigned_minor=str(terms.assigned_minor),
        outstanding_minor=str(terms.outstanding_minor),
        maximum_minor=str(terms.maximum_minor),
        eligible_at=terms.eligible_at,
        expires_at=terms.expires_at,
        terms_digest=terms.digest,
    )


def _mandate_view(
    context: RecoveryContext,
    mandate: MerryGoRoundRecoveryMandate,
    *,
    consumed_at: datetime | None = None,
) -> RecoveryMandateView:
    return RecoveryMandateView(
        mandate_id=mandate.id,
        obligation_id=mandate.obligation_id,
        program_id=context.notice.program_id,
        cycle_id=context.notice.cycle_id,
        participation_id=context.notice.participation_id,
        group_id=context.notice.group_id,
        wallet_id=mandate.wallet_id,
        due_at=context.notice.due_at,
        assigned_minor=str(mandate.assigned_minor),
        outstanding_minor=str(mandate.outstanding_minor),
        maximum_minor=str(mandate.maximum_minor),
        eligible_at=mandate.eligible_at,
        expires_at=mandate.expires_at,
        terms_digest=mandate.terms_digest,
        authorized_at=mandate.authorized_at,
        revoked_at=mandate.revoked_at,
        consumed_at=consumed_at,
    )


def _require_recent_mfa(context: RecoveryContext) -> None:
    if not context.workflow.mfa.require_recent(context.actor):
        raise JourneyError("mfa_recent_proof_required", 403)


def _pin(context: RecoveryContext, body: _FixedDepositPinRequest) -> bool:
    _require_recent_mfa(context)
    return context.workflow.pin.verify(
        context.actor,
        pin=body.wallet_pin.get_secret_value(),
        request_id=context.workflow.request_id,
    )


def _audit(
    context: RecoveryContext,
    mandate: MerryGoRoundRecoveryMandate,
    action: Literal["authorized", "revoked"],
) -> UUID:
    audit = append_audit(
        context.workflow.session,
        actor_type="user",
        actor_id=context.actor.user_id,
        action=f"{_OPERATION}_{action}",
        resource_type=MANDATE_RESOURCE,
        resource_id=mandate.id,
        scope_id=context.notice.group_id,
        request_id=context.workflow.request_id,
        outcome="success",
        details={
            "amount_minor": mandate.maximum_minor,
            "terms_sha256": f"sha256:{mandate.terms_digest}",
        },
    )
    return audit.id


def _once(
    context: RecoveryContext,
    *,
    key: str,
    action: str,
    payload: dict[str, str],
    persist: Callable[[Session], StoredResult],
) -> RecoveryMandateView:
    try:
        stored = execute_once(
            context.workflow.session,
            principal_id=context.actor.user_id,
            operation=f"{_OPERATION}.{action}",
            key=key,
            payload={
                "obligation_id": str(context.notice.obligation_id),
                "membership_id": str(context.notice.membership_id),
                **payload,
            },
            command=persist,
        )
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    _require_recent_mfa(context)
    _require_current(context)
    return RecoveryMandateView.model_validate(stored.body)


def _review(context: RecoveryContext) -> RecoveryReviewView:
    session = context.workflow.session
    notice = context.notice
    obligation = read_recovery_obligation(session, notice.obligation_id)
    attempted = _terminal_attempt(context)
    if attempted is not None:
        mandate = session.get(MerryGoRoundRecoveryMandate, attempted.mandate_id)
    else:
        mandate = session.scalar(
            select(MerryGoRoundRecoveryMandate)
            .where(
                MerryGoRoundRecoveryMandate.obligation_id == notice.obligation_id,
                MerryGoRoundRecoveryMandate.revoked_at.is_(None),
                MerryGoRoundRecoveryMandate.expires_at > recovery_clock(session),
            )
            .order_by(MerryGoRoundRecoveryMandate.authorized_at.desc())
            .limit(1)
        )
    outstanding = (
        str(obligation.outstanding_minor)
        if obligation is not None and recovery_obligation_matches(notice, obligation)
        else None
    )
    outcome = None
    savings_application = None
    unavailable: Literal["attempt_consumed", "turn_not_collecting"] | None = None
    if attempted is not None:
        application = session.get(MerryGoRoundSavingsRecoveryApplication, notice.obligation_id)
        if application is None:
            outstanding = str(attempted.remaining_minor)
        else:
            savings_application = SavingsRecoveryApplicationView(
                savings_account_id=application.savings_account_id,
                applied_minor=str(application.applied_minor),
                posted_at=application.posted_at,
            )
            if (
                outstanding is None
                and application.applied_minor == application.outstanding_before_minor
            ):
                outstanding = "0"
        unavailable = "attempt_consumed"
        outcome = RecoveryAttemptView(
            attempted_at=attempted.attempted_at,
            submitted_minor=str(attempted.submitted_minor),
            eligible_minor=str(attempted.eligible_minor),
            applied_minor=str(attempted.applied_minor),
            remaining_minor=str(attempted.remaining_minor),
            reason=attempted.reason,
        )
    elif not recovery_turn_active(session, notice):
        unavailable = "turn_not_collecting"
    return RecoveryReviewView(
        obligation_id=notice.obligation_id,
        inbox_id=notice.inbox_id,
        program_id=notice.program_id,
        cycle_id=notice.cycle_id,
        participation_id=notice.participation_id,
        due_at=notice.due_at,
        eligible_at=context.visibility.observed_at + RECOVERY_WAIT if context.visibility else None,
        outstanding_minor=outstanding,
        mandate=(
            _mandate_view(
                context, mandate, consumed_at=attempted.attempted_at if attempted else None
            )
            if mandate
            else None
        ),
        attempt=outcome,
        savings_application=savings_application,
        unavailable_reason=unavailable,
    )


@router.get(_PATH, response_model=RecoveryReviewView)
def read_mgr_recovery(
    obligation_id: UUID, request: Request, response: Response
) -> RecoveryReviewView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    return _request(request, obligation_id, effect=_review, write=False)


@router.get(_NOTICE_PATH, response_model=RecoveryReviewView)
def resolve_mgr_recovery_notice(
    inbox_id: UUID, request: Request, response: Response
) -> RecoveryReviewView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    return _request(request, None, effect=_review, write=False, inbox_id=inbox_id)


@router.post(f"{_PATH}/quote", response_model=RecoveryQuoteView)
def quote_mgr_recovery(
    obligation_id: UUID, body: RecoveryQuoteRequest, request: Request
) -> RecoveryQuoteView | JSONResponse:
    return _request(
        request,
        obligation_id,
        effect=lambda context: _quote_view(_quote(context, body)),
        write=False,
    )


@router.post(f"{_PATH}/mandate", response_model=RecoveryMandateView, status_code=201)
def authorize_mgr_recovery(
    obligation_id: UUID,
    body: RecoveryAuthorizationRequest,
    key: IdempotencyKey,
    request: Request,
) -> RecoveryMandateView | JSONResponse:
    def authorize(context: RecoveryContext) -> RecoveryMandateView | JSONResponse:
        if not _pin(context, body):
            return error_response(request, JourneyError("wallet_pin_invalid", 422))

        def persist(session: Session) -> StoredResult:
            terms = _quote(context, body)
            _require_recent_mfa(context)
            if terms.digest != body.terms_digest:
                raise JourneyError("mgr_recovery_terms_changed", 409)
            if (
                session.scalar(
                    select(MerryGoRoundRecoveryMandate.id)
                    .where(
                        MerryGoRoundRecoveryMandate.obligation_id == obligation_id,
                        MerryGoRoundRecoveryMandate.revoked_at.is_(None),
                        MerryGoRoundRecoveryMandate.expires_at > recovery_clock(session),
                    )
                    .limit(1)
                )
                is not None
            ):
                raise JourneyError("mgr_recovery_mandate_exists", 409)
            mandate = MerryGoRoundRecoveryMandate(
                id=uuid4(),
                obligation_id=obligation_id,
                wallet_id=terms.wallet_id,
                member_id=terms.member_id,
                membership_version=terms.membership_version,
                assigned_minor=terms.assigned_minor,
                outstanding_minor=terms.outstanding_minor,
                maximum_minor=terms.maximum_minor,
                eligible_at=terms.eligible_at,
                expires_at=terms.expires_at,
                terms_digest=terms.digest,
            )
            mandate.authorization_audit_id = _audit(context, mandate, "authorized")
            session.add(mandate)
            session.flush()
            return StoredResult(201, _mandate_view(context, mandate).model_dump(mode="json"))

        return _once(
            context,
            key=key,
            action="authorize",
            payload={
                "terms_digest": body.terms_digest,
                "maximum_minor": str(body.maximum_minor),
                "expires_at": body.expires_at.astimezone(UTC).isoformat(timespec="microseconds"),
            },
            persist=persist,
        )

    return _request(request, obligation_id, effect=authorize, write=True)


@router.post(f"{_PATH}/mandates/{{mandate_id}}/revoke", response_model=RecoveryMandateView)
def revoke_mgr_recovery(
    obligation_id: UUID,
    mandate_id: UUID,
    body: RecoveryRevocationRequest,
    key: IdempotencyKey,
    request: Request,
) -> RecoveryMandateView | JSONResponse:
    def revoke(context: RecoveryContext) -> RecoveryMandateView | JSONResponse:
        session = context.workflow.session
        mandate = session.get(
            MerryGoRoundRecoveryMandate, mandate_id, with_for_update=True, populate_existing=True
        )
        if (
            mandate is None
            or mandate.obligation_id != obligation_id
            or mandate.member_id != context.actor.user_id
        ):
            raise JourneyError("mgr_recovery_unavailable", 404)
        if mandate.terms_digest != body.terms_digest:
            raise JourneyError("mgr_recovery_terms_changed", 409)
        if not _pin(context, body):
            return error_response(request, JourneyError("wallet_pin_invalid", 422))

        def persist(current: Session) -> StoredResult:
            _require_recent_mfa(context)
            now = _require_current(context)
            if _terminal_attempt(context) is not None:
                raise JourneyError("mgr_recovery_attempt_consumed", 409)
            if mandate.revoked_at is None:
                mandate.revocation_audit_id = _audit(context, mandate, "revoked")
                mandate.revoked_at = now
                current.flush()
                current.refresh(mandate)
            return StoredResult(200, _mandate_view(context, mandate).model_dump(mode="json"))

        return _once(
            context,
            key=key,
            action="revoke",
            payload={"mandate_id": str(mandate_id), "terms_digest": body.terms_digest},
            persist=persist,
        )

    return _request(request, obligation_id, effect=revoke, write=True)
