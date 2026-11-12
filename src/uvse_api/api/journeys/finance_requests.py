"""Internal KES transfers with atomic holds, scoped source approvals and posting."""

from datetime import datetime, timedelta
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr, StrictBool, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import (
    _active_policies,
    _authorize_quote_source,
    _selected_member_scope,
)
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.core.config import get_settings
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import consume_hold, create_hold, release_hold
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.policies.models import FinanceQuote
from uvse_api.domains.finance.requests.models import FinanceApprovalDecision, FinanceRequest
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.service import MfaService
from uvse_api.domains.iam.persons.service import SqlPersonLinkAuthority
from uvse_api.domains.iam.wallet_pin.service import PinService
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.contracts import (
    AssignmentSnapshot,
    ExecutiveAppointmentSnapshot,
    OrganizationKind,
    OrganizationScope,
    ScopedRole,
)
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Finance requests"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
RequestKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
FINANCE_REQUEST_TTL = timedelta(hours=24)


class FinanceRequestCreate(Contract):
    quote_id: UUID
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]
    justification: Annotated[str | None, Field(max_length=240)] = None

    @field_validator("wallet_pin")
    @classmethod
    def pin_is_ascii_digits(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().isascii() or not value.get_secret_value().isdigit():
            raise ValueError("wallet_pin_invalid")
        return value


class FinanceDecisionRequest(Contract):
    approve: StrictBool
    reason: Annotated[str | None, Field(max_length=240)] = None


class FinanceRequestView(Contract):
    request_id: UUID
    operation: Literal["internal_transfer"] = "internal_transfer"
    source_wallet_id: UUID
    destination_wallet_id: UUID
    source_organization_id: UUID | None
    amount_minor: str
    platform_fee_minor: str = "0"
    total_debit_minor: str
    state: Literal["pending_approval", "posted", "rejected", "cancelled", "expired"]
    required_approvals: int
    completed_approvals: int
    approval_policy_version: int
    justification: str | None
    journal_batch_id: UUID | None
    created_at: datetime
    expires_at: datetime
    settled_at: datetime | None


class FinanceRequestPage(Contract):
    items: list[FinanceRequestView]
    next_cursor: UUID | None


class FinanceTransferDestination(Contract):
    wallet_id: UUID
    organization_id: UUID
    organization_kind: Literal["cbo", "group"]
    organization_name: str
    can_initiate: bool
    posted_minor: str
    held_minor: str
    available_minor: str


class FinanceTransferDestinations(Contract):
    items: list[FinanceTransferDestination]


class FinanceDecisionView(Contract):
    request: FinanceRequestView
    completed_approvals: int


class RequestWorkflow(CompletionWorkflow):
    @property
    def mfa(self) -> MfaService:
        return MfaService(self.session, self.protector, recovery_authority=self.completed_authority)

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

    @property
    def request_authority(self) -> SqlOrganizationAuthority:
        return self.organizations

    @property
    def person_links(self) -> SqlPersonLinkAuthority:
        return SqlPersonLinkAuthority(self.session)

    @property
    def request_email_queue(self) -> SqlEmailQueue:
        return self.email_queue


def _view(session: Session, row: FinanceRequest) -> FinanceRequestView:
    count = (
        session.scalar(
            select(func.count())
            .select_from(FinanceApprovalDecision)
            .where(
                FinanceApprovalDecision.request_id == row.id,
                FinanceApprovalDecision.decision == "approved",
            )
        )
        or 0
    )
    return FinanceRequestView(
        request_id=row.id,
        source_wallet_id=row.source_wallet_id,
        destination_wallet_id=row.destination_wallet_id,
        source_organization_id=row.source_organization_id,
        amount_minor=str(row.amount_minor),
        total_debit_minor=str(row.total_debit_minor),
        state=cast(
            Literal["pending_approval", "posted", "rejected", "cancelled", "expired"], row.state
        ),
        required_approvals=row.required_approvals,
        completed_approvals=count,
        approval_policy_version=row.approval_policy_version,
        justification=row.justification,
        journal_batch_id=row.journal_batch_id,
        created_at=row.created_at,
        expires_at=row.expires_at,
        settled_at=row.settled_at,
    )


def _notify(
    workflow: RequestWorkflow,
    *,
    recipient_id: UUID,
    audience: Audience,
    notice_kind: str,
    row: FinanceRequest,
    audit_id: UUID,
) -> None:
    event_id = audit_id
    event = NotificationEvent(
        event_id=event_id,
        recipient_id=recipient_id,
        audience=audience,
        notice_kind=notice_kind,
        resource_type="finance_request",
        resource_id=row.id,
        organization_id=row.source_organization_id,
    )
    NotificationInboxService(workflow.session).enqueue(event, audit_record_id=audit_id)
    identity = workflow.session.get(Identity, recipient_id, populate_existing=True)
    if identity is None:
        raise ValueError("finance_notification_recipient_unavailable")
    workflow.request_email_queue.enqueue_event_email(
        recipient=identity.email,
        event=event,
        audit_record_id=audit_id,
    )


def _notify_requester(
    workflow: RequestWorkflow, row: FinanceRequest, *, notice_kind: str, audit_id: UUID
) -> None:
    _notify(
        workflow,
        recipient_id=row.requester_id,
        audience=Audience.CLIENT,
        notice_kind=notice_kind,
        row=row,
        audit_id=audit_id,
    )


def _notify_source_approvers(
    workflow: RequestWorkflow,
    row: FinanceRequest,
    scope: OrganizationScope,
    *,
    audit_id: UUID,
    assignments: tuple[AssignmentSnapshot, ...],
) -> None:
    for assignment in assignments:
        _notify(
            workflow,
            recipient_id=assignment.user_id,
            audience=Audience.ADMIN,
            notice_kind="finance.transfer.approval_requested",
            row=row,
            audit_id=audit_id,
        )


def _expire_pending_requests(
    workflow: RequestWorkflow,
    *,
    now: datetime,
    requester_id: UUID | None = None,
    organization_id: UUID | None = None,
    limit: int = 50,
) -> int:
    """Settle a bounded, caller-scoped batch of expired requests and release holds."""
    if (requester_id is None) == (organization_id is None) or not 1 <= limit <= 100:
        raise ValueError("finance_expiry_scope_invalid")
    query = select(FinanceRequest).where(
        FinanceRequest.state == "pending_approval",
        FinanceRequest.expires_at <= now,
    )
    if requester_id is not None:
        query = query.where(FinanceRequest.requester_id == requester_id)
    if organization_id is not None:
        query = query.where(FinanceRequest.source_organization_id == organization_id)
    rows = workflow.session.scalars(
        query.order_by(FinanceRequest.expires_at, FinanceRequest.id)
        .limit(limit)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )
    expired = 0
    for row in rows:
        audit = append_audit(
            workflow.session,
            actor_type="system",
            action="finance.transfer.expired",
            resource_type="finance_request",
            resource_id=row.id,
            scope_id=row.source_organization_id,
            request_id=workflow.request_id,
            outcome="success",
        )
        hold = workflow.session.scalar(
            select(FinanceHold).where(
                FinanceHold.source_type == "finance.request",
                FinanceHold.source_id == row.id,
            )
        )
        if hold is not None:
            release_hold(workflow.session, hold_id=hold.id, state="expired")
        row.state = "expired"
        row.settled_audit_id = audit.id
        row.revision += 1
        workflow.session.flush()
        _notify_requester(workflow, row, notice_kind="finance.transfer.expired", audit_id=audit.id)
        expired += 1
    return expired


def _revalidate_quote(
    workflow: RequestWorkflow, actor: AuthenticatedActor, quote: FinanceQuote, now: datetime
) -> tuple[
    FinanceWallet, FinanceWallet, OrganizationScope | None, ExecutiveAppointmentSnapshot | None
]:
    if quote.state != "issued" or quote.expires_at <= now:
        raise JourneyError("finance_quote_unavailable", 409)
    fee_policy, approval_policy = _active_policies(workflow.session, now=now)
    if fee_policy.id != quote.fee_policy_id or approval_policy.id != quote.approval_policy_id:
        raise JourneyError("finance_quote_stale", 409)
    membership = _selected_member_scope(workflow, actor, now)
    source = workflow.session.scalar(
        select(FinanceWallet)
        .where(FinanceWallet.id == quote.source_wallet_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    destination = (
        workflow.session.scalar(
            select(FinanceWallet)
            .where(FinanceWallet.id == quote.destination_wallet_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        if quote.destination_wallet_id is not None
        else None
    )
    if source is None or destination is None or destination.state != "active":
        raise JourneyError("finance_destination_invalid", 409)
    scope = _authorize_quote_source(workflow, actor, source, membership, now)
    destination_scope = (
        workflow.organizations.scope(destination.organization_id, lock=True)
        if destination.organization_id
        else None
    )
    if destination_scope is None or destination_scope.kind not in {
        OrganizationKind.CBO,
        OrganizationKind.GROUP,
    }:
        raise JourneyError("finance_destination_invalid", 409)
    if source.identity_id is not None:
        if source.identity_id != actor.user_id or destination_scope.organization_id not in {
            membership.cbo_id,
            membership.group_id,
        }:
            raise JourneyError("finance_destination_invalid", 409)
        appointment = None
    else:
        if scope is None:
            raise JourneyError("finance_executive_required", 403)
        appointment = workflow.organizations.executive_appointment(
            membership.id, actor.user_id, scope.organization_id, now=now, lock=True
        )
        if appointment is None:
            raise JourneyError("finance_executive_required", 403)
    return source, destination, scope, appointment


def _post_internal_transfer(
    workflow: RequestWorkflow,
    row: FinanceRequest,
    *,
    actor_id: UUID,
    request_id: UUID,
    now: datetime,
) -> UUID:
    wallets = {
        wallet.id: wallet
        for wallet in workflow.session.scalars(
            select(FinanceWallet)
            .where(FinanceWallet.id.in_([row.source_wallet_id, row.destination_wallet_id]))
            .order_by(FinanceWallet.id)
            .with_for_update()
        )
    }
    source, destination = wallets.get(row.source_wallet_id), wallets.get(row.destination_wallet_id)
    if (
        source is None
        or destination is None
        or source.state != "active"
        or destination.state != "active"
    ):
        raise JourneyError("finance_wallet_unavailable", 409)
    audit = append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor_id,
        action="finance.transfer.posted",
        resource_type="finance_request",
        resource_id=row.id,
        scope_id=row.source_organization_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "internal_transfer"},
    )
    hold = workflow.session.scalar(
        select(FinanceHold).where(
            FinanceHold.source_type == "finance.request", FinanceHold.source_id == row.id
        )
    )
    if hold is None:
        raise JourneyError("finance_hold_unavailable", 503)
    consume_hold(workflow.session, hold_id=hold.id)
    batch_id = post_journal(
        workflow.session,
        source_type="finance.transfer",
        source_id=row.id,
        audit_record_id=audit.id,
        lines=(
            JournalLine(source.ledger_account_id, "debit", row.amount_minor),
            JournalLine(destination.ledger_account_id, "credit", row.amount_minor),
        ),
    )
    row.state = "posted"
    row.journal_batch_id = batch_id
    row.settled_audit_id = audit.id
    row.settled_at = now
    row.revision += 1
    workflow.session.flush()
    return audit.id


@router.post("/client/finance/requests", response_model=FinanceRequestView, status_code=201)
def create_finance_request(
    body: FinanceRequestCreate, request: Request, response: Response, key: RequestKey
) -> FinanceRequestView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceRequestView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_request_create", str(actor.user_id), limit=5)

        def create_authorized() -> FinanceRequestView:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            quote = session.scalar(
                select(FinanceQuote)
                .where(FinanceQuote.id == body.quote_id, FinanceQuote.actor_id == actor.user_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if quote is None or quote.operation != "internal_transfer":
                raise JourneyError("finance_quote_unavailable", 404)
            source, destination, scope, appointment = _revalidate_quote(workflow, actor, quote, now)
            if quote.platform_fee_minor != 0 or quote.total_debit_minor != quote.amount_minor:
                raise JourneyError("finance_quote_stale", 409)
            approvers: tuple[AssignmentSnapshot, ...] = ()
            if scope is not None:
                role = (
                    ScopedRole.GROUP_LEADER
                    if scope.kind == OrganizationKind.GROUP
                    else ScopedRole.CBO_ADMIN
                )
                approvers = workflow.organizations.assignments_for_scope(
                    scope.organization_id, role, now=now, lock=True
                )
                requester_person_key = workflow.person_links.person_key(actor.user_id)
                eligible_keys = {
                    workflow.person_links.person_key(assignment.user_id)
                    for assignment in approvers
                    if assignment.user_id != actor.user_id
                    and workflow.person_links.shared_person(actor.user_id, assignment.user_id)
                    is None
                }
                if len(eligible_keys) < quote.required_source_approvals:
                    raise JourneyError("finance_approval_unavailable", 409)
                if requester_person_key in eligible_keys:
                    raise JourneyError("finance_approval_unavailable", 409)
            request_id = uuid4()
            source_id = scope.organization_id if scope else None
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.transfer.requested",
                resource_type="finance_request",
                resource_id=request_id,
                scope_id=source_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "internal_transfer"},
            )
            row = FinanceRequest(
                id=request_id,
                quote_id=quote.id,
                operation="internal_transfer",
                source_wallet_id=source.id,
                destination_wallet_id=destination.id,
                currency="KES",
                source_organization_id=source_id,
                source_kind=scope.kind.value if scope else None,
                requester_id=actor.user_id,
                requester_appointment_id=appointment.id if appointment else None,
                requester_person_key=workflow.person_links.person_key(actor.user_id),
                amount_minor=quote.amount_minor,
                platform_fee_minor=0,
                total_debit_minor=quote.total_debit_minor,
                approval_policy_id=quote.approval_policy_id,
                approval_policy_version=quote.approval_policy_version,
                required_approvals=quote.required_source_approvals,
                snapshot_digest=quote.snapshot_digest,
                justification=body.justification.strip()
                if body.justification and body.justification.strip()
                else None,
                state="pending_approval",
                expires_at=now + FINANCE_REQUEST_TTL,
                created_audit_id=audit.id,
                created_at=now,
                settled_at=None,
                revision=1,
            )
            session.add(row)
            session.flush()
            create_hold(
                session,
                wallet_id=source.id,
                source_type="finance.request",
                source_id=row.id,
                amount_minor=row.total_debit_minor,
                expires_at=row.expires_at,
            )
            quote.state = "consumed"
            session.flush()
            if scope is None:
                posted_audit = _post_internal_transfer(
                    workflow, row, actor_id=actor.user_id, request_id=workflow.request_id, now=now
                )
                _notify_requester(
                    workflow, row, notice_kind="finance.transfer.posted", audit_id=posted_audit
                )
            else:
                _notify_requester(
                    workflow,
                    row,
                    notice_kind="finance.transfer.request_submitted",
                    audit_id=audit.id,
                )
                _notify_source_approvers(
                    workflow, row, scope, audit_id=audit.id, assignments=approvers
                )
            return _view(session, row)

        if not workflow.mfa.require_recent(actor):
            raise JourneyError("mfa_recent_proof_required", 403)
        if not workflow.pin.verify(
            actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
        ):
            return error_response(request, JourneyError("wallet_pin_invalid", 422))
        # Idempotent replays still re-check current source authority before returning a result.
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise JourneyError("finance_clock_unavailable", 503)
        replay_quote = session.scalar(
            select(FinanceQuote)
            .where(FinanceQuote.id == body.quote_id, FinanceQuote.actor_id == actor.user_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        if replay_quote is None:
            raise JourneyError("finance_quote_unavailable", 404)
        if replay_quote.state == "issued":
            _revalidate_quote(workflow, actor, replay_quote, now)
        else:
            prior_request = session.scalar(
                select(FinanceRequest).where(
                    FinanceRequest.quote_id == replay_quote.id,
                    FinanceRequest.requester_id == actor.user_id,
                )
            )
            if prior_request is None:
                raise JourneyError("finance_quote_unavailable", 409)
            membership = _selected_member_scope(workflow, actor, now)
            source = session.get(FinanceWallet, prior_request.source_wallet_id)
            if source is None:
                raise JourneyError("finance_wallet_unavailable", 404)
            current_scope = _authorize_quote_source(workflow, actor, source, membership, now)
            if (
                current_scope is not None
                and workflow.organizations.executive_appointment(
                    membership.id, actor.user_id, current_scope.organization_id, now=now, lock=True
                )
                is None
            ):
                raise JourneyError("finance_executive_required", 403)

        try:
            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="finance.transfer.create",
                key=key,
                payload={"quote_id": str(body.quote_id), "justification": body.justification},
                command=lambda current: StoredResult(
                    201, create_authorized().model_dump(mode="json")
                ),
            )
        except IdempotencyConflict:
            raise JourneyError("idempotency_payload_conflict", 409) from None
        return FinanceRequestView.model_validate(stored.body)

    return execute(request, run)


@router.get("/client/finance/requests", response_model=FinanceRequestPage)
def list_client_finance_requests(
    request: Request,
    response: Response,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> FinanceRequestPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceRequestPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_request_read", str(actor.user_id), limit=30)

        def read() -> FinanceRequestPage:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            _expire_pending_requests(workflow, now=now, requester_id=actor.user_id)
            query = select(FinanceRequest).where(FinanceRequest.requester_id == actor.user_id)
            if cursor is not None:
                marker = session.get(FinanceRequest, cursor)
                if marker is None or marker.requester_id != actor.user_id:
                    raise JourneyError("finance_request_unavailable", 404)
                query = query.where(FinanceRequest.created_at < marker.created_at)
            rows = list(
                session.scalars(
                    query.order_by(
                        FinanceRequest.created_at.desc(), FinanceRequest.id.desc()
                    ).limit(limit + 1)
                )
            )
            has_more = len(rows) > limit
            rows = rows[:limit]
            return FinanceRequestPage(
                items=[_view(session, row) for row in rows],
                next_cursor=rows[-1].id if has_more and rows else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get("/client/finance/transfer-destinations", response_model=FinanceTransferDestinations)
def list_client_transfer_destinations(
    request: Request, response: Response
) -> FinanceTransferDestinations | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceTransferDestinations | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_destination_read", str(actor.user_id), limit=30)

        def read() -> FinanceTransferDestinations:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership = _selected_member_scope(workflow, actor, now)
            organization_ids = [membership.cbo_id]
            if membership.group_id is not None:
                organization_ids.append(membership.group_id)
            items: list[FinanceTransferDestination] = []
            for organization_id in organization_ids:
                scope = workflow.organizations.scope(organization_id, lock=True)
                if scope is None or scope.kind not in {
                    OrganizationKind.CBO,
                    OrganizationKind.GROUP,
                }:
                    continue
                wallet = session.scalar(
                    select(FinanceWallet).where(
                        FinanceWallet.organization_id == scope.organization_id,
                        FinanceWallet.purpose == "general",
                    )
                )
                if wallet is None:
                    wallet = ensure_organization_wallet(session, scope=scope)
                    append_audit(
                        session,
                        actor_type="user",
                        actor_id=actor.user_id,
                        action="finance.wallet.provisioned",
                        resource_type="finance_wallet",
                        resource_id=wallet.id,
                        scope_id=scope.organization_id,
                        request_id=workflow.request_id,
                        outcome="success",
                        details={"purpose": "general"},
                    )
                balance = session.get(FinanceWalletBalance, wallet.id)
                if balance is None:
                    raise JourneyError("finance_wallet_balance_unavailable", 503)
                items.append(
                    FinanceTransferDestination(
                        wallet_id=wallet.id,
                        organization_id=scope.organization_id,
                        organization_kind=cast(Literal["cbo", "group"], scope.kind.value),
                        organization_name=scope.name,
                        can_initiate=workflow.organizations.executive_appointment(
                            membership.id,
                            actor.user_id,
                            scope.organization_id,
                            now=now,
                        )
                        is not None,
                        posted_minor=str(balance.posted_minor),
                        held_minor=str(balance.held_minor),
                        available_minor=str(balance.posted_minor - balance.held_minor),
                    )
                )
            return FinanceTransferDestinations(items=items)

        return command(request, session, read)

    return execute(request, run)


@router.get("/admin/finance/requests", response_model=FinanceRequestPage)
def list_admin_finance_requests(
    request: Request,
    response: Response,
    organization_id: UUID,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> FinanceRequestPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceRequestPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_request_read", str(actor.user_id), limit=30)

        def read() -> FinanceRequestPage:
            selected = workflow.session_view(actor)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            assignment = (
                workflow.organizations.assignment(
                    selected.assignment_id, actor.user_id, now=now, lock=True
                )
                if selected.assignment_id
                else None
            )
            if (
                assignment is None
                or assignment.scope.organization_id != organization_id
                or assignment.role not in {ScopedRole.GROUP_LEADER, ScopedRole.CBO_ADMIN}
            ):
                raise JourneyError("finance_request_access_denied", 403)
            resource = ResourceScope(
                "finance_request",
                organization_id=organization_id,
                tenant_id=assignment.scope.foundation_id,
            )
            if not workflow.authorizer.authorize(
                actor, "finance.organization.request.read", resource
            ):
                raise JourneyError("finance_request_access_denied", 403)
            _expire_pending_requests(workflow, now=now, organization_id=organization_id)
            query = select(FinanceRequest).where(
                FinanceRequest.source_organization_id == organization_id,
                FinanceRequest.state == "pending_approval",
            )
            if cursor is not None:
                marker = session.get(FinanceRequest, cursor)
                if marker is None or marker.source_organization_id != organization_id:
                    raise JourneyError("finance_request_unavailable", 404)
                query = query.where(FinanceRequest.created_at < marker.created_at)
            rows = list(
                session.scalars(
                    query.order_by(
                        FinanceRequest.created_at.desc(), FinanceRequest.id.desc()
                    ).limit(limit + 1)
                )
            )
            has_more = len(rows) > limit
            rows = rows[:limit]
            return FinanceRequestPage(
                items=[_view(session, row) for row in rows],
                next_cursor=rows[-1].id if has_more and rows else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post("/admin/finance/requests/{request_id}/decision", response_model=FinanceDecisionView)
def decide_finance_request(
    request_id: UUID,
    body: FinanceDecisionRequest,
    request: Request,
    response: Response,
    key: RequestKey,
) -> FinanceDecisionView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceDecisionView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_request_decision", str(actor.user_id), limit=10)

        def decide() -> FinanceDecisionView:
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            selected = workflow.session_view(actor)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            assignment = (
                workflow.organizations.assignment(
                    selected.assignment_id, actor.user_id, now=now, lock=True
                )
                if selected.assignment_id
                else None
            )
            row = session.scalar(
                select(FinanceRequest)
                .where(FinanceRequest.id == request_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if row is None:
                raise JourneyError("finance_request_unavailable", 404)
            if (
                row.source_organization_id is None
                or assignment is None
                or assignment.scope.organization_id != row.source_organization_id
            ):
                raise JourneyError("finance_request_access_denied", 403)
            required_role = (
                ScopedRole.GROUP_LEADER
                if row.source_kind == OrganizationKind.GROUP.value
                else ScopedRole.CBO_ADMIN
            )
            if assignment.role != required_role:
                raise JourneyError("finance_request_access_denied", 403)
            resource = ResourceScope(
                "finance_request",
                resource_id=row.id,
                organization_id=row.source_organization_id,
                tenant_id=assignment.scope.foundation_id,
            )
            if not workflow.authorizer.authorize(
                actor, "finance.organization.request.approve", resource
            ):
                raise JourneyError("finance_request_access_denied", 403)
            if row.state != "pending_approval":
                raise JourneyError("finance_request_not_pending", 409)
            if row.expires_at <= now:
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.transfer.expired",
                    resource_type="finance_request",
                    resource_id=row.id,
                    scope_id=row.source_organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                )
                hold = session.scalar(
                    select(FinanceHold).where(
                        FinanceHold.source_type == "finance.request",
                        FinanceHold.source_id == row.id,
                    )
                )
                if hold is not None:
                    release_hold(session, hold_id=hold.id, state="expired")
                row.state = "expired"
                row.settled_audit_id = audit.id
                row.revision += 1
                session.flush()
                _notify_requester(
                    workflow, row, notice_kind="finance.transfer.expired", audit_id=audit.id
                )
                return FinanceDecisionView(request=_view(session, row), completed_approvals=0)
            if not body.approve and not (body.reason and body.reason.strip()):
                raise JourneyError("finance_decision_reason_required", 422)
            if (
                actor.user_id == row.requester_id
                or workflow.person_links.shared_person(actor.user_id, row.requester_id) is not None
            ):
                raise JourneyError("finance_request_self_approval_denied", 403)
            person_key = workflow.person_links.person_key(actor.user_id)
            if person_key == row.requester_person_key:
                raise JourneyError("finance_request_self_approval_denied", 403)
            existing = session.scalar(
                select(FinanceApprovalDecision).where(
                    FinanceApprovalDecision.request_id == row.id,
                    FinanceApprovalDecision.approver_person_key == str(person_key),
                )
            )
            if existing is not None:
                raise JourneyError("finance_request_duplicate_approver", 409)
            decision = "approved" if body.approve else "rejected"
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action=f"finance.transfer.{decision}",
                resource_type="finance_request",
                resource_id=row.id,
                scope_id=row.source_organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"state": decision},
            )
            session.add(
                FinanceApprovalDecision(
                    request_id=row.id,
                    approver_id=actor.user_id,
                    assignment_id=assignment.id,
                    approver_person_key=str(person_key),
                    decision=decision,
                    reason=body.reason.strip() if body.reason and body.reason.strip() else None,
                    audit_record_id=audit.id,
                )
            )
            session.flush()
            if not body.approve:
                row.state = "rejected"
                row.revision += 1
                hold = session.scalar(
                    select(FinanceHold).where(
                        FinanceHold.source_type == "finance.request",
                        FinanceHold.source_id == row.id,
                    )
                )
                if hold is not None:
                    release_hold(session, hold_id=hold.id)
                session.flush()
                _notify_requester(
                    workflow, row, notice_kind="finance.transfer.rejected", audit_id=audit.id
                )
            else:
                count = (
                    session.scalar(
                        select(func.count())
                        .select_from(FinanceApprovalDecision)
                        .where(
                            FinanceApprovalDecision.request_id == row.id,
                            FinanceApprovalDecision.decision == "approved",
                        )
                    )
                    or 0
                )
                if count >= row.required_approvals:
                    posted_audit = _post_internal_transfer(
                        workflow,
                        row,
                        actor_id=actor.user_id,
                        request_id=workflow.request_id,
                        now=now,
                    )
                    _notify_requester(
                        workflow, row, notice_kind="finance.transfer.posted", audit_id=posted_audit
                    )
                else:
                    row.revision += 1
                    session.flush()
                    _notify_requester(
                        workflow,
                        row,
                        notice_kind="finance.transfer.approved",
                        audit_id=audit.id,
                    )
            return FinanceDecisionView(
                request=_view(session, row),
                completed_approvals=session.scalar(
                    select(func.count())
                    .select_from(FinanceApprovalDecision)
                    .where(
                        FinanceApprovalDecision.request_id == row.id,
                        FinanceApprovalDecision.decision == "approved",
                    )
                )
                or 0,
            )

        # The idempotency layer may return a stored response without running decide(); prove
        # current resource authority before it is allowed to do so.
        selected = workflow.session_view(actor)
        preflight_now = session.scalar(select(func.clock_timestamp()))
        if preflight_now is None:
            raise JourneyError("finance_clock_unavailable", 503)
        preflight_assignment = (
            workflow.organizations.assignment(
                selected.assignment_id, actor.user_id, now=preflight_now, lock=True
            )
            if selected.assignment_id
            else None
        )
        preflight_request = session.get(FinanceRequest, request_id, populate_existing=True)
        if preflight_request is None:
            raise JourneyError("finance_request_unavailable", 404)
        expected_role = (
            ScopedRole.GROUP_LEADER
            if preflight_request.source_kind == OrganizationKind.GROUP.value
            else ScopedRole.CBO_ADMIN
        )
        if (
            preflight_request.source_organization_id is None
            or preflight_assignment is None
            or preflight_assignment.scope.organization_id
            != preflight_request.source_organization_id
            or preflight_assignment.role != expected_role
        ):
            raise JourneyError("finance_request_access_denied", 403)
        if not workflow.authorizer.authorize(
            actor,
            "finance.organization.request.approve",
            ResourceScope(
                "finance_request",
                resource_id=preflight_request.id,
                organization_id=preflight_request.source_organization_id,
                tenant_id=preflight_assignment.scope.foundation_id,
            ),
        ):
            raise JourneyError("finance_request_access_denied", 403)

        try:
            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="finance.transfer.decision",
                key=key,
                payload={
                    "request_id": str(request_id),
                    "approve": body.approve,
                    "reason": body.reason,
                },
                command=lambda current: StoredResult(200, decide().model_dump(mode="json")),
            )
        except IdempotencyConflict:
            raise JourneyError("idempotency_payload_conflict", 409) from None
        return FinanceDecisionView.model_validate(stored.body)

    return execute(request, run)


@router.post("/client/finance/requests/{request_id}/cancel", response_model=FinanceRequestView)
def cancel_finance_request(
    request_id: UUID, request: Request, response: Response, key: RequestKey
) -> FinanceRequestView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceRequestView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)

        def cancel() -> FinanceRequestView:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            row = session.scalar(
                select(FinanceRequest)
                .where(
                    FinanceRequest.id == request_id, FinanceRequest.requester_id == actor.user_id
                )
                .with_for_update()
            )
            if row is None:
                raise JourneyError("finance_request_unavailable", 404)
            if row.state != "pending_approval":
                raise JourneyError("finance_request_not_pending", 409)
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.transfer.cancelled",
                resource_type="finance_request",
                resource_id=row.id,
                scope_id=row.source_organization_id,
                request_id=workflow.request_id,
                outcome="success",
            )
            hold = session.scalar(
                select(FinanceHold).where(
                    FinanceHold.source_type == "finance.request", FinanceHold.source_id == row.id
                )
            )
            if hold is not None:
                release_hold(session, hold_id=hold.id)
            row.state = "cancelled"
            row.settled_audit_id = audit.id
            row.revision += 1
            session.flush()
            _notify_requester(
                workflow, row, notice_kind="finance.transfer.cancelled", audit_id=audit.id
            )
            return _view(session, row)

        try:
            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="finance.transfer.cancel",
                key=key,
                payload={"request_id": str(request_id)},
                command=lambda current: StoredResult(200, cancel().model_dump(mode="json")),
            )
        except IdempotencyConflict:
            raise JourneyError("idempotency_payload_conflict", 409) from None
        return FinanceRequestView.model_validate(stored.body)

    return execute(request, run)
