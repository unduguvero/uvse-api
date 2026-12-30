"""Designated CBO subscription funding with independent review and exact settlement."""

from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr, StrictBool, field_validator
from sqlalchemy import case, func, or_, select, tuple_
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import consume_hold, create_hold, release_hold
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.subscriptions.models import (
    FinanceCboSubscriptionObligation,
    FinanceCboSubscriptionPayment,
    FinanceCboSubscriptionReceipt,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.service import SqlPersonLinkAuthority
from uvse_api.domains.organizations.contracts import (
    AssignmentSnapshot,
    OrganizationKind,
    OrganizationScope,
    ScopedRole,
)
from uvse_api.domains.organizations.models import Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

_HOLD_SOURCE = "finance.cbo_subscription.payment"
_RECEIPT_SOURCE = "finance.cbo_subscription.receipt"
_APPROVAL_WINDOW = timedelta(hours=1)
_REQUEST_PERMISSION = "finance.subscription_payment.request"
_APPROVAL_PERMISSION = "finance.subscription_payment.approve"
PaymentState = Literal["pending", "held", "settled", "rejected", "cancelled", "expired"]
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]

router = APIRouter(
    prefix="/admin/finance",
    tags=["CBO subscription funding"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)


class SubscriptionPaymentRequest(Contract):
    amount_minor: Annotated[str, Field(strict=True, pattern=r"^[1-9][0-9]{0,18}$")]
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]

    @field_validator("amount_minor")
    @classmethod
    def validate_amount(cls, value: str) -> str:
        if int(value) > MAX_MINOR_UNITS:
            raise ValueError("finance_cbo_subscription_amount_invalid")
        return value

    @field_validator("wallet_pin")
    @classmethod
    def validate_pin(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().isascii() or not value.get_secret_value().isdigit():
            raise ValueError("wallet_pin_invalid")
        return value


class SubscriptionPaymentDecision(Contract):
    approve: StrictBool


class SubscriptionPaymentView(Contract):
    payment_id: UUID
    cbo_organization_id: UUID
    obligation_id: UUID
    amount_minor: str
    state: PaymentState
    is_own_request: bool
    created_at: datetime
    expires_at: datetime
    settled_at: datetime | None


class SubscriptionReceiptView(Contract):
    journal_batch_id: UUID
    amount_minor: str
    posted_at: datetime


class SubscriptionPaymentPage(Contract):
    amount_due_minor: str
    held_minor: str
    pending_minor: str
    receipt: SubscriptionReceiptView | None
    items: list[SubscriptionPaymentView]
    next_before: UUID | None


class SubscriptionApprovalItem(Contract):
    payment: SubscriptionPaymentView
    cbo_name: str
    period_number: int
    due_at: datetime


class SubscriptionApprovalPage(Contract):
    items: list[SubscriptionApprovalItem]
    next_after: UUID | None


def _now(session: Session) -> datetime:
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return now


def _lock_obligation(
    session: Session, obligation_id: UUID, cbo_id: UUID
) -> FinanceCboSubscriptionObligation:
    require_transaction(session)
    obligation = session.scalar(
        select(FinanceCboSubscriptionObligation)
        .where(
            FinanceCboSubscriptionObligation.id == obligation_id,
            FinanceCboSubscriptionObligation.cbo_organization_id == cbo_id,
        )
        .with_for_update()
    )
    if obligation is None:
        raise LookupError("finance_cbo_subscription_obligation_unavailable")
    return obligation


def _current_scope(
    organizations: SqlOrganizationAuthority, obligation: FinanceCboSubscriptionObligation
) -> OrganizationScope:
    scope = organizations.scope(obligation.cbo_organization_id, lock=True)
    if (
        scope is None
        or scope.kind is not OrganizationKind.CBO
        or len(scope.ancestry) != 3
        or scope.foundation_id != obligation.foundation_organization_id
    ):
        raise PermissionError("finance_cbo_subscription_funding_access_denied")
    return scope


def _active_assignment(
    session: Session,
    organizations: SqlOrganizationAuthority,
    *,
    assignment_id: UUID,
    user_id: UUID,
    scope_id: UUID,
    role: ScopedRole,
    now: datetime,
) -> AssignmentSnapshot:
    identity = session.get(Identity, user_id, populate_existing=True)
    assignment = organizations.assignment(assignment_id, user_id, now=now, lock=True)
    if (
        identity is None
        or identity.status != "active"
        or assignment is None
        or assignment.role is not role
        or assignment.scope.organization_id != scope_id
    ):
        raise PermissionError("finance_cbo_subscription_funding_access_denied")
    return assignment


def request_subscription_funding(
    session: Session,
    *,
    obligation_id: UUID,
    cbo_id: UUID,
    requester_id: UUID,
    assignment_id: UUID,
    amount_minor: int,
    request_id: UUID,
) -> FinanceCboSubscriptionPayment:
    obligation = _lock_obligation(session, obligation_id, cbo_id)
    now = _now(session)
    people = SqlPersonLinkAuthority(session)
    people.lock_identities((requester_id,))
    organizations = SqlOrganizationAuthority(session)
    _current_scope(organizations, obligation)
    _active_assignment(
        session,
        organizations,
        assignment_id=assignment_id,
        user_id=requester_id,
        scope_id=cbo_id,
        role=ScopedRole.CBO_ADMIN,
        now=now,
    )
    if type(amount_minor) is not int or amount_minor <= 0:
        raise ValueError("finance_cbo_subscription_amount_invalid")
    if session.get(FinanceCboSubscriptionReceipt, obligation.id) is not None:
        raise ValueError("finance_cbo_subscription_already_settled")

    payment = FinanceCboSubscriptionPayment
    committed = session.scalar(
        select(func.coalesce(func.sum(payment.amount_minor), 0)).where(
            payment.obligation_id == obligation.id,
            or_(
                payment.state == "held",
                (payment.state == "pending") & (payment.expires_at > now),
            ),
        )
    )
    if (committed or 0) + amount_minor > obligation.amount_minor:
        raise ValueError("finance_cbo_subscription_overpayment")
    wallet = session.scalar(
        select(FinanceWallet).where(
            FinanceWallet.organization_id == cbo_id,
            FinanceWallet.organization_kind == "cbo",
            FinanceWallet.purpose == "general",
            FinanceWallet.state == "active",
            FinanceWallet.currency == "KES",
        )
    )
    if wallet is None:
        raise ValueError("finance_wallet_unavailable")
    payment_id = uuid4()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=requester_id,
        action="finance.cbo_subscription.payment_requested",
        resource_type="finance_cbo_subscription_payment",
        resource_id=payment_id,
        scope_id=cbo_id,
        request_id=request_id,
        outcome="success",
    )
    row = payment(
        id=payment_id,
        obligation_id=obligation.id,
        source_wallet_id=wallet.id,
        amount_minor=amount_minor,
        state="pending",
        requester_id=requester_id,
        requester_assignment_id=assignment_id,
        requester_person_key=people.person_key(requester_id),
        created_audit_id=audit.id,
        created_at=now,
        expires_at=now + _APPROVAL_WINDOW,
    )
    session.add(row)
    session.flush()
    return row


def _payment_and_obligation(
    session: Session, payment_id: UUID, cbo_id: UUID
) -> tuple[FinanceCboSubscriptionPayment, FinanceCboSubscriptionObligation]:
    payment = FinanceCboSubscriptionPayment
    obligation_id = session.scalar(
        select(payment.obligation_id)
        .join(FinanceCboSubscriptionObligation)
        .where(
            payment.id == payment_id, FinanceCboSubscriptionObligation.cbo_organization_id == cbo_id
        )
    )
    if obligation_id is None:
        raise LookupError("finance_cbo_subscription_payment_unavailable")
    obligation = _lock_obligation(session, obligation_id, cbo_id)
    row = session.get(payment, payment_id, populate_existing=True)
    if row is None:
        raise LookupError("finance_cbo_subscription_payment_unavailable")
    return row, obligation


def _settle_subscription(
    session: Session,
    obligation: FinanceCboSubscriptionObligation,
    wallet: FinanceWallet,
    *,
    reviewer_id: UUID,
    request_id: UUID,
    current_review_time: Callable[[], datetime],
) -> None:
    payment = FinanceCboSubscriptionPayment
    held = list(
        session.scalars(
            select(payment)
            .where(payment.obligation_id == obligation.id, payment.state == "held")
            .order_by(payment.id)
        )
    )
    total_minor = sum(row.amount_minor for row in held)
    if total_minor < obligation.amount_minor:
        return
    if total_minor != obligation.amount_minor:
        raise RuntimeError("finance_cbo_subscription_funding_inconsistent")
    for row in held:
        if row.source_wallet_id != wallet.id or row.hold_id is None:
            raise RuntimeError("finance_cbo_subscription_funding_inconsistent")
        hold = session.get(FinanceHold, row.hold_id)
        if (
            hold is None
            or hold.wallet_id != wallet.id
            or hold.source_type != _HOLD_SOURCE
            or hold.source_id != row.id
            or hold.amount_minor != row.amount_minor
        ):
            raise RuntimeError("finance_cbo_subscription_funding_inconsistent")
        if not consume_hold(session, hold_id=hold.id):
            raise RuntimeError("finance_cbo_subscription_hold_unavailable")
    account_id = ensure_account(
        session,
        code=f"subscription:foundation:{obligation.foundation_organization_id}",
        name="Foundation subscription funds",
        account_type="liability",
        normal_side="credit",
    )
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=reviewer_id,
        action="finance.cbo_subscription.settled",
        resource_type="finance_cbo_subscription_obligation",
        resource_id=obligation.id,
        scope_id=obligation.cbo_organization_id,
        request_id=request_id,
        outcome="success",
    )
    journal_id = post_journal(
        session,
        source_type=_RECEIPT_SOURCE,
        source_id=obligation.id,
        audit_record_id=audit.id,
        lines=(
            JournalLine(wallet.ledger_account_id, "debit", total_minor),
            JournalLine(account_id, "credit", total_minor),
        ),
    )
    # Ledger account locks can outlast the approval window. Roll back the journal
    # and provisional holds if the deciding assignment or payment has expired.
    settled_at = current_review_time()
    for row in held:
        row.state = "settled"
        row.settled_at = settled_at
    session.add(
        FinanceCboSubscriptionReceipt(
            obligation_id=obligation.id,
            journal_batch_id=journal_id,
            foundation_subscription_account_id=account_id,
            audit_record_id=audit.id,
            amount_minor=total_minor,
            posted_at=settled_at,
        )
    )
    session.flush()


def decide_subscription_funding(
    session: Session,
    *,
    payment_id: UUID,
    cbo_id: UUID,
    reviewer_id: UUID,
    assignment_id: UUID,
    approve: bool,
    request_id: UUID,
    environment: str,
) -> FinanceCboSubscriptionPayment:
    if environment == "production":
        raise PermissionError("finance_cbo_subscription_funding_unavailable")
    row, obligation = _payment_and_obligation(session, payment_id, cbo_id)
    people = SqlPersonLinkAuthority(session)
    people.lock_identities((row.requester_id, reviewer_id))
    organizations = SqlOrganizationAuthority(session)
    scope = _current_scope(organizations, obligation)

    def require_review_assignments(now: datetime) -> None:
        _active_assignment(
            session,
            organizations,
            assignment_id=assignment_id,
            user_id=reviewer_id,
            scope_id=scope.ancestry[1],
            role=ScopedRole.BRANCH_ADMIN,
            now=now,
        )
        _active_assignment(
            session,
            organizations,
            assignment_id=row.requester_assignment_id,
            user_id=row.requester_id,
            scope_id=cbo_id,
            role=ScopedRole.CBO_ADMIN,
            now=now,
        )

    def current_review_time() -> datetime:
        now = _now(session)
        if now >= row.expires_at:
            raise ValueError("finance_cbo_subscription_payment_not_pending")
        require_review_assignments(now)
        return now

    require_review_assignments(_now(session))
    if (
        reviewer_id == row.requester_id
        or people.person_key(reviewer_id) == row.requester_person_key
        or people.ever_shared_person(reviewer_id, row.requester_id)
    ):
        raise PermissionError("finance_cbo_subscription_self_approval_denied")
    if row.state != "pending" or _now(session) >= row.expires_at:
        raise ValueError("finance_cbo_subscription_payment_not_pending")
    if session.get(FinanceCboSubscriptionReceipt, obligation.id) is not None:
        raise ValueError("finance_cbo_subscription_already_settled")

    wallet = None
    policy_id = None
    hold_id = None
    if approve:
        lock_wallet_debit_admission(session, row.source_wallet_id)
        wallet = session.get(FinanceWallet, row.source_wallet_id, populate_existing=True)
        if (
            wallet is None
            or wallet.organization_id != cbo_id
            or wallet.organization_kind != "cbo"
            or wallet.state != "active"
            or wallet.purpose != "general"
            or wallet.currency != "KES"
        ):
            raise ValueError("finance_wallet_unavailable")
        policy_id = authorize_wallet_debit(
            session, source=wallet, total_debit_minor=row.amount_minor, environment=environment
        )
        hold = create_hold(
            session,
            wallet_id=wallet.id,
            source_type=_HOLD_SOURCE,
            source_id=row.id,
            amount_minor=row.amount_minor,
        )
        hold_id = hold.id

    current_review_time()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=reviewer_id,
        action="finance.cbo_subscription.payment_approved"
        if approve
        else "finance.cbo_subscription.payment_rejected",
        resource_type="finance_cbo_subscription_payment",
        resource_id=row.id,
        scope_id=cbo_id,
        request_id=request_id,
        outcome="success",
    )
    row.reviewer_id = reviewer_id
    row.reviewer_assignment_id = assignment_id
    row.decision_audit_id = audit.id
    row.hold_id = hold_id
    row.debit_limit_policy_id = policy_id
    row.state = "held" if approve else "rejected"
    session.flush()
    if wallet is not None:
        _settle_subscription(
            session,
            obligation,
            wallet,
            reviewer_id=reviewer_id,
            request_id=request_id,
            current_review_time=current_review_time,
        )
    return row


def cancel_subscription_funding(
    session: Session,
    *,
    payment_id: UUID,
    cbo_id: UUID,
    requester_id: UUID,
    assignment_id: UUID,
    request_id: UUID,
) -> FinanceCboSubscriptionPayment:
    row, obligation = _payment_and_obligation(session, payment_id, cbo_id)
    now = _now(session)
    people = SqlPersonLinkAuthority(session)
    people.lock_identities((requester_id,))
    organizations = SqlOrganizationAuthority(session)
    _current_scope(organizations, obligation)
    _active_assignment(
        session,
        organizations,
        assignment_id=assignment_id,
        user_id=requester_id,
        scope_id=cbo_id,
        role=ScopedRole.CBO_ADMIN,
        now=now,
    )
    if requester_id != row.requester_id:
        raise PermissionError("finance_cbo_subscription_funding_access_denied")
    if row.state not in {"pending", "held"}:
        raise ValueError("finance_cbo_subscription_payment_not_cancellable")
    if row.hold_id is not None:
        lock_wallet_debit_admission(session, row.source_wallet_id)
        if not release_hold(session, hold_id=row.hold_id):
            raise RuntimeError("finance_cbo_subscription_hold_unavailable")
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=requester_id,
        action="finance.cbo_subscription.payment_cancelled",
        resource_type="finance_cbo_subscription_payment",
        resource_id=row.id,
        scope_id=cbo_id,
        request_id=request_id,
        outcome="success",
    )
    row.state = "cancelled"
    row.cancellation_audit_id = audit.id
    session.flush()
    return row


def _selected_assignment(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    role: ScopedRole,
) -> AssignmentSnapshot:
    selected = workflow.session_view(actor)
    if (
        selected.role != role.value
        or selected.assignment_id is None
        or selected.organization_id is None
    ):
        raise JourneyError("finance_cbo_subscription_funding_access_denied", 403)
    try:
        return _active_assignment(
            workflow.session,
            workflow.organizations,
            assignment_id=selected.assignment_id,
            user_id=actor.user_id,
            scope_id=selected.organization_id,
            role=role,
            now=_now(workflow.session),
        )
    except PermissionError as exc:
        raise JourneyError(str(exc), 403) from None


def _selected_cbo_scope(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    cbo_id: UUID,
    role: ScopedRole,
) -> AssignmentSnapshot:
    assignment = _selected_assignment(workflow, actor, role)
    scope = workflow.organizations.scope(cbo_id, lock=True)
    permission = _REQUEST_PERMISSION if role is ScopedRole.CBO_ADMIN else _APPROVAL_PERMISSION
    if (
        scope is None
        or scope.kind is not OrganizationKind.CBO
        or not workflow.authorizer.authorize(
            actor,
            permission,
            ResourceScope(
                "organization",
                resource_id=cbo_id,
                organization_id=cbo_id,
                tenant_id=scope.foundation_id,
            ),
        )
    ):
        raise JourneyError("finance_cbo_subscription_funding_access_denied", 403)
    return assignment


def _require_write(workflow: RequestWorkflow, actor: AuthenticatedActor) -> None:
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    if workflow.settings.environment == "production":
        raise JourneyError("finance_cbo_subscription_funding_unavailable", 503)


def _view(
    row: FinanceCboSubscriptionPayment,
    cbo_id: UUID,
    actor_id: UUID,
    now: datetime,
) -> SubscriptionPaymentView:
    state = "expired" if row.state == "pending" and now >= row.expires_at else row.state
    return SubscriptionPaymentView(
        payment_id=row.id,
        cbo_organization_id=cbo_id,
        obligation_id=row.obligation_id,
        amount_minor=str(row.amount_minor),
        state=cast(PaymentState, state),
        is_own_request=row.requester_id == actor_id,
        created_at=row.created_at,
        expires_at=row.expires_at,
        settled_at=row.settled_at,
    )


def _reject(error: Exception) -> JourneyError:
    code = str(error)
    if isinstance(error, LookupError):
        return JourneyError(code, 404)
    if isinstance(error, PermissionError):
        return JourneyError(code, 403)
    if code == "finance_debit_limit_policy_unavailable":
        return JourneyError(code, 503)
    if code == "finance_cbo_subscription_amount_invalid":
        return JourneyError(code, 422)
    return JourneyError(code, 409)


@router.post(
    "/cbos/{cbo_id}/subscription-obligations/{obligation_id}/payments",
    response_model=SubscriptionPaymentView,
    status_code=201,
)
def propose_subscription_payment(
    cbo_id: UUID,
    obligation_id: UUID,
    body: SubscriptionPaymentRequest,
    key: IdempotencyKey,
    request: Request,
) -> SubscriptionPaymentView | JSONResponse:
    def run(session: Session) -> SubscriptionPaymentView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def submit() -> SubscriptionPaymentView | JSONResponse:
            assignment = _selected_cbo_scope(workflow, actor, cbo_id, ScopedRole.CBO_ADMIN)
            _require_write(workflow, actor)
            if not workflow.pin.verify(
                actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
            ):
                return error_response(request, JourneyError("wallet_pin_invalid", 422))

            def persist(current: Session) -> StoredResult:
                row = request_subscription_funding(
                    current,
                    obligation_id=obligation_id,
                    cbo_id=cbo_id,
                    requester_id=actor.user_id,
                    assignment_id=assignment.id,
                    amount_minor=int(body.amount_minor),
                    request_id=workflow.request_id,
                )
                return StoredResult(
                    201, _view(row, cbo_id, actor.user_id, _now(current)).model_dump(mode="json")
                )

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.cbo_subscription.payment.request",
                    key=key,
                    payload={
                        "cbo_id": str(cbo_id),
                        "obligation_id": str(obligation_id),
                        "amount_minor": body.amount_minor,
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except (LookupError, PermissionError, ValueError) as exc:
                raise _reject(exc) from None
            return SubscriptionPaymentView.model_validate(result.body)

        return command(request, session, submit)

    return execute(request, run)


@router.post(
    "/cbos/{cbo_id}/subscription-payments/{payment_id}/decision",
    response_model=SubscriptionPaymentView,
)
def review_subscription_payment(
    cbo_id: UUID,
    payment_id: UUID,
    body: SubscriptionPaymentDecision,
    key: IdempotencyKey,
    request: Request,
) -> SubscriptionPaymentView | JSONResponse:
    return _payment_action(cbo_id, payment_id, request, key, approve=body.approve)


@router.post(
    "/cbos/{cbo_id}/subscription-payments/{payment_id}/cancel",
    response_model=SubscriptionPaymentView,
)
def withdraw_subscription_payment(
    cbo_id: UUID,
    payment_id: UUID,
    key: IdempotencyKey,
    request: Request,
) -> SubscriptionPaymentView | JSONResponse:
    return _payment_action(cbo_id, payment_id, request, key, approve=None)


def _payment_action(
    cbo_id: UUID, payment_id: UUID, request: Request, key: str, *, approve: bool | None
) -> SubscriptionPaymentView | JSONResponse:
    def run(session: Session) -> SubscriptionPaymentView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def submit() -> SubscriptionPaymentView:
            role = ScopedRole.CBO_ADMIN if approve is None else ScopedRole.BRANCH_ADMIN
            assignment = _selected_cbo_scope(workflow, actor, cbo_id, role)
            _require_write(workflow, actor)

            def persist(current: Session) -> StoredResult:
                if approve is None:
                    row = cancel_subscription_funding(
                        current,
                        payment_id=payment_id,
                        cbo_id=cbo_id,
                        requester_id=actor.user_id,
                        assignment_id=assignment.id,
                        request_id=workflow.request_id,
                    )
                else:
                    row = decide_subscription_funding(
                        current,
                        payment_id=payment_id,
                        cbo_id=cbo_id,
                        reviewer_id=actor.user_id,
                        assignment_id=assignment.id,
                        approve=approve,
                        request_id=workflow.request_id,
                        environment=workflow.settings.environment,
                    )
                return StoredResult(
                    200, _view(row, cbo_id, actor.user_id, _now(current)).model_dump(mode="json")
                )

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.cbo_subscription.payment.cancel"
                    if approve is None
                    else "finance.cbo_subscription.payment.decision",
                    key=key,
                    payload={
                        "cbo_id": str(cbo_id),
                        "payment_id": str(payment_id),
                        "approve": approve,
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except (LookupError, PermissionError, ValueError) as exc:
                raise _reject(exc) from None
            return SubscriptionPaymentView.model_validate(result.body)

        return command(request, session, submit)

    return execute(request, run)


@router.get(
    "/cbos/{cbo_id}/subscription-obligations/{obligation_id}/payments",
    response_model=SubscriptionPaymentPage,
)
def read_subscription_payments(
    cbo_id: UUID,
    obligation_id: UUID,
    request: Request,
    before: UUID | None = None,
    limit: int = Query(default=20, ge=1, le=50),
) -> SubscriptionPaymentPage | JSONResponse:
    def run(session: Session) -> SubscriptionPaymentPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> SubscriptionPaymentPage:
            _selected_cbo_scope(workflow, actor, cbo_id, ScopedRole.CBO_ADMIN)
            try:
                obligation = _lock_obligation(session, obligation_id, cbo_id)
                _current_scope(workflow.organizations, obligation)
            except (LookupError, PermissionError) as exc:
                raise _reject(exc) from None
            now = _now(session)
            payment = FinanceCboSubscriptionPayment
            held, pending = session.execute(
                select(
                    func.coalesce(
                        func.sum(case((payment.state == "held", payment.amount_minor), else_=0)), 0
                    ),
                    func.coalesce(
                        func.sum(
                            case(
                                (
                                    (payment.state == "pending") & (payment.expires_at > now),
                                    payment.amount_minor,
                                ),
                                else_=0,
                            )
                        ),
                        0,
                    ),
                ).where(payment.obligation_id == obligation_id)
            ).one()
            receipt = session.get(FinanceCboSubscriptionReceipt, obligation_id)
            statement = select(payment).where(payment.obligation_id == obligation_id)
            if before is not None:
                anchor = session.get(payment, before)
                if anchor is None or obligation_id != anchor.obligation_id:
                    raise JourneyError("finance_cbo_subscription_cursor_invalid", 422)
                statement = statement.where(
                    tuple_(payment.created_at, payment.id) < (anchor.created_at, anchor.id)
                )
            rows = list(
                session.scalars(
                    statement.order_by(payment.created_at.desc(), payment.id.desc()).limit(
                        limit + 1
                    )
                )
            )
            return SubscriptionPaymentPage(
                amount_due_minor=str(obligation.amount_minor),
                held_minor=str(held),
                pending_minor=str(pending),
                receipt=SubscriptionReceiptView(
                    journal_batch_id=receipt.journal_batch_id,
                    amount_minor=str(receipt.amount_minor),
                    posted_at=receipt.posted_at,
                )
                if receipt is not None
                else None,
                items=[_view(row, cbo_id, actor.user_id, now) for row in rows[:limit]],
                next_before=rows[limit - 1].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get("/cbo-subscription-approvals", response_model=SubscriptionApprovalPage)
def read_subscription_approvals(
    request: Request,
    after: UUID | None = None,
    limit: int = Query(default=20, ge=1, le=50),
) -> SubscriptionApprovalPage | JSONResponse:
    def run(session: Session) -> SubscriptionApprovalPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> SubscriptionApprovalPage:
            assignment = _selected_assignment(workflow, actor, ScopedRole.BRANCH_ADMIN)
            branch_scope = assignment.scope
            now = _now(session)
            payment = FinanceCboSubscriptionPayment
            obligation = FinanceCboSubscriptionObligation
            scoped = (
                select(payment, obligation, Organization.name)
                .join(obligation, obligation.id == payment.obligation_id)
                .join(Organization, Organization.id == obligation.cbo_organization_id)
                .where(
                    Organization.parent_id == branch_scope.organization_id,
                    Organization.kind == "cbo",
                    Organization.state == "active",
                    obligation.foundation_organization_id == branch_scope.foundation_id,
                )
            )
            statement = scoped.where(
                payment.state == "pending",
                payment.expires_at > now,
                payment.requester_id != actor.user_id,
            )
            if after is not None:
                anchor = session.execute(scoped.where(payment.id == after)).first()
                if anchor is None:
                    raise JourneyError("finance_cbo_subscription_cursor_invalid", 422)
                statement = statement.where(
                    tuple_(payment.created_at, payment.id) > (anchor[0].created_at, anchor[0].id)
                )
            rows = session.execute(
                statement.order_by(payment.created_at, payment.id).limit(limit + 1)
            ).all()
            return SubscriptionApprovalPage(
                items=[
                    SubscriptionApprovalItem(
                        payment=_view(row, due.cbo_organization_id, actor.user_id, now),
                        cbo_name=name,
                        period_number=due.period_number,
                        due_at=due.due_at,
                    )
                    for row, due, name in rows[:limit]
                ],
                next_after=rows[limit - 1][0].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)
