"""Private notice and separate sandbox consent for ordinary personal-savings recovery."""

from collections.abc import Callable
from datetime import UTC, datetime
from hashlib import sha256
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_mgr_recovery import (
    RecoveryAuthorizationRequest,
    RecoveryContext,
    RecoveryQuoteRequest,
    RecoveryRevocationRequest,
    _context,
    _pin,
    _require_current,
    _require_recent_mfa,
)
from uvse_api.api.journeys.finance_personal_savings import IdempotencyKey
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.merry_go_round.recovery import RECOVERY_WAIT
from uvse_api.domains.finance.merry_go_round.savings_recovery_models import (
    SAVINGS_MANDATE_AUTHORIZED,
    SAVINGS_MANDATE_RESOURCE,
    SAVINGS_MANDATE_REVOKED,
    SAVINGS_NOTICE_RESOURCE,
    MerryGoRoundSavingsRecoveryMandate,
    MerryGoRoundSavingsRecoveryNotice,
)
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.notifications.contracts import (
    MGR_SAVINGS_RECOVERY_NOTICE_KIND,
    NotificationEvent,
)
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

_ROOT = "/client/grow/merry-go-round/obligations/{obligation_id}/savings-recovery"
_PATH = f"{_ROOT}/notices"
_INBOX = "/client/grow/merry-go-round/savings-recovery-notices/{inbox_id}"
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
router = APIRouter(
    tags=["MGR savings recovery authorization"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)


class NoticeRequest(RecoveryQuoteRequest):
    savings_account_id: UUID


class MandateRequest(RecoveryAuthorizationRequest):
    savings_account_id: UUID


class SavingsRecoveryCapacityView(Contract):
    obligation_id: UUID
    savings_account_id: UUID
    source: Literal["own_ordinary_personal_savings"] = "own_ordinary_personal_savings"
    currency: Literal["KES"] = "KES"
    maximum_available_minor: str


class SavingsRecoveryView(Contract):
    notice_id: UUID
    inbox_id: UUID
    obligation_id: UUID
    savings_account_id: UUID
    source: Literal["own_ordinary_personal_savings"] = "own_ordinary_personal_savings"
    currency: Literal["KES"] = "KES"
    maximum_minor: str
    terms_digest: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    published_at: datetime
    eligible_at: datetime | None
    expires_at: datetime
    mandate_id: UUID | None
    authorized_at: datetime | None
    revoked_at: datetime | None
    applied: bool


def _run[T](
    request: Request,
    *,
    effect: Callable[[RecoveryContext, UUID | None], T],
    write: bool,
    obligation_id: UUID | None = None,
    inbox_id: UUID | None = None,
) -> T | JSONResponse:
    def run(session: Session) -> T | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
            raise JourneyError("mgr_savings_recovery_unavailable", 404)
        workflow.budget(
            "mgr_savings_recovery_write" if write else "mgr_savings_recovery_read",
            str(actor.user_id),
            limit=10 if write else 30,
        )

        def perform() -> T:
            target = obligation_id
            if inbox_id is not None:
                target = session.scalar(
                    select(MerryGoRoundSavingsRecoveryNotice.obligation_id).where(
                        MerryGoRoundSavingsRecoveryNotice.inbox_id == inbox_id,
                        MerryGoRoundSavingsRecoveryNotice.member_id == actor.user_id,
                    )
                )
            if target is None:
                raise JourneyError("mgr_savings_recovery_unavailable", 404)
            context = _context(workflow, actor, target)
            return effect(context, inbox_id)

        return command(request, session, perform)

    return execute(request, run)


def _notice(
    context: RecoveryContext, inbox_id: UUID | None, *, lock: bool
) -> MerryGoRoundSavingsRecoveryNotice:
    session = context.workflow.session
    statement = (
        select(MerryGoRoundSavingsRecoveryNotice)
        .where(
            MerryGoRoundSavingsRecoveryNotice.inbox_id == inbox_id,
            MerryGoRoundSavingsRecoveryNotice.member_id == context.actor.user_id,
            MerryGoRoundSavingsRecoveryNotice.obligation_id == context.notice.obligation_id,
        )
        .execution_options(populate_existing=True)
    )
    notice = session.scalar(statement.with_for_update() if lock else statement)
    _require_current(context)
    if notice is None or not session.scalar(
        select(
            func.uvse_mgr_savings_notice_visible(
                notice.inbox_id,
                context.actor.user_id,
                context.actor.session_id,
                context.actor.credential_generation,
            )
        )
    ):
        raise JourneyError("mgr_savings_recovery_unavailable", 404)
    return notice


def _capacity(context: RecoveryContext, savings_id: UUID, amount: int) -> tuple[UUID, int, int]:
    session = context.workflow.session
    if session.scalar(
        select(func.uvse_mgr_savings_fallback_consumed(context.notice.obligation_id))
    ):
        raise JourneyError("mgr_savings_recovery_attempt_consumed", 409)
    # A personal savings movement may hold its ledger before acquiring this member context.
    # Avoid waiting on that ledger while the recovery IAM and contribution locks are held.
    permission = text("SELECT * FROM uvse_mgr_savings_fallback_capacity(:obligation, :savings)")
    args = {"obligation": context.notice.obligation_id, "savings": savings_id}
    advice = session.execute(permission, args).one_or_none()
    if advice is None:
        raise JourneyError("mgr_savings_recovery_source_unavailable", 409)
    if (
        session.scalar(
            select(FinanceSavingsAccount.id)
            .where(FinanceSavingsAccount.id == savings_id)
            .with_for_update(read=True, skip_locked=True)
        )
        is None
        or session.scalar(
            select(FinanceAccount.id)
            .where(FinanceAccount.id == advice.savings_ledger_id)
            .with_for_update(read=True, skip_locked=True)
        )
        is None
    ):
        raise JourneyError("mgr_savings_recovery_source_busy", 409)
    current = session.execute(permission, args).one_or_none()
    _require_current(context)
    if current is None or (
        current.member_id,
        current.membership_id,
        current.group_id,
        current.savings_ledger_id,
    ) != (
        context.actor.user_id,
        context.notice.membership_id,
        context.notice.group_id,
        advice.savings_ledger_id,
    ):
        raise JourneyError("mgr_savings_recovery_source_unavailable", 409)
    if amount > current.maximum_minor:
        raise JourneyError("mgr_savings_recovery_maximum_unavailable", 409)
    return current.savings_ledger_id, current.membership_version, int(current.maximum_minor)


def _digest(notice: MerryGoRoundSavingsRecoveryNotice) -> str:
    interval = notice.expires_at.astimezone(UTC) - _EPOCH
    micros = (interval.days * 86400 + interval.seconds) * 1_000_000 + interval.microseconds
    return sha256(
        "|".join(
            str(part)
            for part in (
                "uvse.mgr.savings-recovery.v1",
                notice.id,
                notice.obligation_id,
                notice.member_id,
                notice.membership_id,
                notice.group_id,
                notice.membership_version,
                notice.savings_account_id,
                notice.savings_ledger_id,
                notice.maximum_minor,
                micros,
            )
        ).encode("ascii")
    ).hexdigest()


def _view(session: Session, notice: MerryGoRoundSavingsRecoveryNotice) -> SavingsRecoveryView:
    mandate = session.scalar(
        select(MerryGoRoundSavingsRecoveryMandate)
        .where(MerryGoRoundSavingsRecoveryMandate.notice_id == notice.id)
        .execution_options(populate_existing=True)
    )
    return SavingsRecoveryView(
        notice_id=notice.id,
        inbox_id=notice.inbox_id,
        obligation_id=notice.obligation_id,
        savings_account_id=notice.savings_account_id,
        maximum_minor=str(notice.maximum_minor),
        terms_digest=notice.terms_digest,
        published_at=notice.created_at,
        eligible_at=notice.observed_at + RECOVERY_WAIT if notice.observed_at is not None else None,
        expires_at=notice.expires_at,
        mandate_id=mandate.id if mandate else None,
        authorized_at=mandate.authorized_at if mandate else None,
        revoked_at=mandate.revoked_at if mandate else None,
        applied=bool(
            mandate and session.scalar(select(func.uvse_mgr_savings_mandate_applied(mandate.id)))
        ),
    )


def _observe(context: RecoveryContext, notice: MerryGoRoundSavingsRecoveryNotice) -> datetime:
    now = _require_current(context)
    if notice.observed_at is None:
        if notice.expires_at <= now + RECOVERY_WAIT:
            raise JourneyError("mgr_savings_recovery_notice_expired", 409)
        notice.observed_at = now
        session = context.workflow.session
        session.flush()
        session.refresh(notice)
    assert notice.observed_at is not None
    return notice.observed_at + RECOVERY_WAIT


def _once(
    context: RecoveryContext,
    *,
    key: str,
    action: str,
    payload: dict[str, str],
    persist: Callable[[Session], StoredResult],
    proof: bool,
) -> SavingsRecoveryView:
    session = context.workflow.session
    try:
        result = execute_once(
            session,
            principal_id=context.actor.user_id,
            key=key,
            operation=f"finance.contribution.mgr.savings_recovery.{action}",
            payload={
                "obligation_id": str(context.notice.obligation_id),
                "membership_id": str(context.notice.membership_id),
                **payload,
            },
            command=persist,
        )
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    stored = SavingsRecoveryView.model_validate(result.body)
    notice = _notice(context, stored.inbox_id, lock=False)
    if proof:
        _require_recent_mfa(context)
        _require_current(context)
    return _view(session, notice)


@router.get(_ROOT, response_model=SavingsRecoveryCapacityView)
def read_mgr_savings_recovery_capacity(
    obligation_id: UUID, request: Request, response: Response
) -> SavingsRecoveryCapacityView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def perform(context: RecoveryContext, _unused: UUID | None) -> SavingsRecoveryCapacityView:
        savings = FinanceSavingsAccount
        account_id = context.workflow.session.scalar(
            select(savings.id).where(
                savings.owner_type == "identity",
                savings.owner_identity_id == context.actor.user_id,
                savings.purpose == "personal_savings",
                savings.state == "active",
            )
        )
        if account_id is None:
            raise JourneyError("mgr_savings_recovery_source_unavailable", 409)
        _, _, available = _capacity(context, account_id, 0)
        return SavingsRecoveryCapacityView(
            obligation_id=obligation_id,
            savings_account_id=account_id,
            maximum_available_minor=str(available),
        )

    return _run(request, effect=perform, write=False, obligation_id=obligation_id)


@router.post(_PATH, response_model=SavingsRecoveryView, status_code=201)
def publish_mgr_savings_recovery_notice(
    obligation_id: UUID,
    body: NoticeRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> SavingsRecoveryView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def perform(context: RecoveryContext, _unused: UUID | None) -> SavingsRecoveryView:
        def persist(session: Session) -> StoredResult:
            ledger, version, _available = _capacity(
                context, body.savings_account_id, body.maximum_minor
            )
            now = _require_current(context)
            if body.expires_at <= now + RECOVERY_WAIT:
                raise JourneyError("mgr_savings_recovery_expiry_too_soon", 409)
            notice = MerryGoRoundSavingsRecoveryNotice(
                id=uuid4(),
                obligation_id=obligation_id,
                member_id=context.actor.user_id,
                membership_id=context.notice.membership_id,
                group_id=context.notice.group_id,
                membership_version=version,
                savings_account_id=body.savings_account_id,
                savings_ledger_id=ledger,
                maximum_minor=body.maximum_minor,
                expires_at=body.expires_at,
            )
            notice.terms_digest = _digest(notice)
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=notice.member_id,
                action="finance.contribution.mgr.savings_recovery_notice",
                resource_type=SAVINGS_NOTICE_RESOURCE,
                resource_id=notice.id,
                scope_id=notice.group_id,
                request_id=context.workflow.request_id,
                outcome="success",
                details={
                    "amount_minor": notice.maximum_minor,
                    "terms_sha256": f"sha256:{notice.terms_digest}",
                },
            )
            notice.audit_id = audit.id
            notice.inbox_id = NotificationInboxService(session).enqueue(
                NotificationEvent(
                    event_id=audit.id,
                    recipient_id=notice.member_id,
                    audience=Audience.CLIENT,
                    notice_kind=MGR_SAVINGS_RECOVERY_NOTICE_KIND,
                    resource_type=SAVINGS_NOTICE_RESOURCE,
                    resource_id=notice.id,
                    organization_id=notice.group_id,
                    maximum_minor=notice.maximum_minor,
                ),
                audit_record_id=audit.id,
            )
            session.add(notice)
            session.flush()
            session.refresh(notice)
            return StoredResult(201, _view(session, notice).model_dump(mode="json"))

        return _once(
            context,
            key=key,
            action="notice",
            proof=False,
            payload={
                "savings_account_id": str(body.savings_account_id),
                "maximum_minor": str(body.maximum_minor),
                "expires_at": body.expires_at.astimezone(UTC).isoformat(),
            },
            persist=persist,
        )

    return _run(request, effect=perform, write=True, obligation_id=obligation_id)


@router.get(_INBOX, response_model=SavingsRecoveryView)
def read_mgr_savings_recovery_notice(
    inbox_id: UUID,
    request: Request,
    response: Response,
) -> SavingsRecoveryView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    return _run(
        request,
        inbox_id=inbox_id,
        write=False,
        effect=lambda context, found: _view(
            context.workflow.session, _notice(context, found, lock=False)
        ),
    )


@router.post(f"{_INBOX}/observe", response_model=SavingsRecoveryView)
def observe_mgr_savings_recovery_notice(
    inbox_id: UUID,
    request: Request,
    response: Response,
) -> SavingsRecoveryView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def perform(context: RecoveryContext, found: UUID | None) -> SavingsRecoveryView:
        notice = _notice(context, found, lock=True)
        _observe(context, notice)
        _require_current(context)
        return _view(context.workflow.session, notice)

    return _run(request, inbox_id=inbox_id, write=True, effect=perform)


def _audit_mandate(
    context: RecoveryContext,
    notice: MerryGoRoundSavingsRecoveryNotice,
    mandate: MerryGoRoundSavingsRecoveryMandate,
    *,
    revoke: bool,
) -> UUID:
    audit = append_audit(
        context.workflow.session,
        actor_type="user",
        actor_id=context.actor.user_id,
        action=SAVINGS_MANDATE_REVOKED if revoke else SAVINGS_MANDATE_AUTHORIZED,
        resource_type=SAVINGS_MANDATE_RESOURCE,
        resource_id=mandate.id,
        scope_id=notice.group_id,
        request_id=context.workflow.request_id,
        outcome="success",
        details={
            "amount_minor": notice.maximum_minor,
            "terms_sha256": f"sha256:{notice.terms_digest}",
        },
    )
    return audit.id


@router.post(f"{_INBOX}/mandate", response_model=SavingsRecoveryView, status_code=201)
def authorize_mgr_savings_recovery(
    inbox_id: UUID,
    body: MandateRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> SavingsRecoveryView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def perform(context: RecoveryContext, found: UUID | None) -> SavingsRecoveryView | JSONResponse:
        notice = _notice(context, found, lock=True)
        if (
            body.terms_digest != notice.terms_digest
            or body.savings_account_id != notice.savings_account_id
            or body.maximum_minor != notice.maximum_minor
            or body.expires_at != notice.expires_at
        ):
            raise JourneyError("mgr_savings_recovery_terms_changed", 409)
        if not _pin(context, body):
            return error_response(request, JourneyError("wallet_pin_invalid", 422))

        def persist(session: Session) -> StoredResult:
            ledger, version, _available = _capacity(
                context, notice.savings_account_id, notice.maximum_minor
            )
            if (ledger, version) != (notice.savings_ledger_id, notice.membership_version):
                raise JourneyError("mgr_savings_recovery_terms_changed", 409)
            eligible_at = _observe(context, notice)
            now = _require_current(context)
            _require_recent_mfa(context)
            if notice.expires_at <= max(eligible_at, now):
                raise JourneyError("mgr_savings_recovery_notice_expired", 409)
            if (
                session.scalar(
                    select(MerryGoRoundSavingsRecoveryMandate.id)
                    .join(
                        MerryGoRoundSavingsRecoveryNotice,
                        MerryGoRoundSavingsRecoveryNotice.id
                        == MerryGoRoundSavingsRecoveryMandate.notice_id,
                    )
                    .where(
                        MerryGoRoundSavingsRecoveryNotice.obligation_id == notice.obligation_id,
                        MerryGoRoundSavingsRecoveryMandate.revoked_at.is_(None),
                        MerryGoRoundSavingsRecoveryNotice.expires_at > now,
                    )
                    .limit(1)
                )
                is not None
                or session.scalar(
                    select(MerryGoRoundSavingsRecoveryMandate.id).where(
                        MerryGoRoundSavingsRecoveryMandate.notice_id == notice.id
                    )
                )
                is not None
            ):
                raise JourneyError("mgr_savings_recovery_mandate_exists", 409)
            mandate = MerryGoRoundSavingsRecoveryMandate(
                id=uuid4(),
                notice_id=notice.id,
                terms_digest=notice.terms_digest,
                eligible_at=eligible_at,
                authorizing_session_id=context.actor.session_id,
                authorizing_generation=context.actor.credential_generation,
            )
            mandate.authorization_audit_id = _audit_mandate(context, notice, mandate, revoke=False)
            session.add(mandate)
            session.flush()
            return StoredResult(201, _view(session, notice).model_dump(mode="json"))

        return _once(
            context,
            key=key,
            action="authorize",
            proof=True,
            payload={"notice_id": str(notice.id), "terms_digest": notice.terms_digest},
            persist=persist,
        )

    return _run(request, inbox_id=inbox_id, write=True, effect=perform)


@router.post(f"{_INBOX}/mandate/revoke", response_model=SavingsRecoveryView)
def revoke_mgr_savings_recovery(
    inbox_id: UUID,
    body: RecoveryRevocationRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> SavingsRecoveryView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def perform(context: RecoveryContext, found: UUID | None) -> SavingsRecoveryView | JSONResponse:
        notice = _notice(context, found, lock=True)
        if body.terms_digest != notice.terms_digest:
            raise JourneyError("mgr_savings_recovery_terms_changed", 409)
        if not _pin(context, body):
            return error_response(request, JourneyError("wallet_pin_invalid", 422))

        def persist(session: Session) -> StoredResult:
            mandate = session.scalar(
                select(MerryGoRoundSavingsRecoveryMandate)
                .where(MerryGoRoundSavingsRecoveryMandate.notice_id == notice.id)
                .with_for_update()
            )
            if mandate is None:
                raise JourneyError("mgr_savings_recovery_unavailable", 404)
            if session.scalar(select(func.uvse_mgr_savings_mandate_applied(mandate.id))):
                raise JourneyError("mgr_savings_recovery_attempt_consumed", 409)
            now = _require_current(context)
            _require_recent_mfa(context)
            if mandate.revoked_at is None:
                mandate.revocation_audit_id = _audit_mandate(context, notice, mandate, revoke=True)
                mandate.revoked_at = now
                session.flush()
                session.refresh(mandate)
            return StoredResult(200, _view(session, notice).model_dump(mode="json"))

        return _once(
            context,
            key=key,
            action="revoke",
            proof=True,
            payload={"notice_id": str(notice.id), "terms_digest": notice.terms_digest},
            persist=persist,
        )

    return _run(request, inbox_id=inbox_id, write=True, effect=perform)
