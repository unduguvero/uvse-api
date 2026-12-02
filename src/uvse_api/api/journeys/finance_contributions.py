"""Scoped contribution obligation and privacy-safe progress contracts."""

from datetime import datetime, timedelta
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field, StrictBool
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_restrictions import member_eligibility_for_membership
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.contributions.models import (
    ContributionObligation,
    ContributionPayment,
    ContributionReminder,
    ContributionSubscription,
)
from uvse_api.domains.finance.contributions.service import remaining_amount_minor
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.contracts import (
    OrganizationKind,
    OrganizationScope,
    ScopedRole,
)
from uvse_api.domains.organizations.models import Membership
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Finance contributions"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


class ContributionObligationCreate(Contract):
    organization_id: UUID
    title: Annotated[str, Field(min_length=1, max_length=120)]
    description: Annotated[str | None, Field(max_length=500)] = None
    target_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]
    due_at: datetime


class ContributionObligationView(Contract):
    obligation_id: UUID
    organization_id: UUID
    organization_kind: Literal["cbo", "group"]
    title: str
    description: str | None
    currency: Literal["KES"]
    target_minor: str
    paid_minor: str
    remaining_minor: str
    due_at: datetime | None
    enrollment_required: bool = False
    subscription_state: (
        Literal[
            "invited", "requested", "active", "declined", "cancelled", "not_subscribed", "legacy"
        ]
        | None
    ) = None
    assigned_minor: str | None = None
    member_paid_minor: str | None = None
    member_remaining_minor: str | None = None
    can_pay: bool = False
    state: Literal["open", "closed", "cancelled"]
    version: int
    created_at: datetime


class ContributionObligationPage(Contract):
    items: list[ContributionObligationView]


class ContributionObligationPaymentItem(Contract):
    payment_id: UUID
    amount_minor: str
    created_at: datetime


class ContributionObligationPaymentPage(Contract):
    items: list[ContributionObligationPaymentItem]
    has_more: bool
    next_before_payment_id: UUID | None


class ContributionAdminObligationPaymentItem(ContributionObligationPaymentItem):
    payer_display_name: str


class ContributionAdminObligationPaymentPage(Contract):
    items: list[ContributionAdminObligationPaymentItem]
    has_more: bool
    next_before_payment_id: UUID | None


class ContributionInviteCreate(Contract):
    membership_id: UUID


class ContributionInvitationDecision(Contract):
    accept: StrictBool


class ContributionSubscriptionDecision(Contract):
    action: Literal["approve", "decline", "cancel"]
    assigned_amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")] | None = None


class ContributionSubscriptionView(Contract):
    subscription_id: UUID
    obligation_id: UUID
    state: Literal["invited", "requested", "active", "declined", "cancelled"]
    assigned_amount_minor: str | None
    member_paid_minor: str
    member_remaining_minor: str | None


class ContributionSubscriptionAdminItem(ContributionSubscriptionView):
    member_id: UUID
    display_name: str


class ContributionSubscriptionAdminPage(Contract):
    items: list[ContributionSubscriptionAdminItem]


def _obligation_view(
    row: ContributionObligation,
    *,
    paid_minor: int,
    subscription_state: str | None = None,
    assigned_minor: int | None = None,
    member_paid_minor: int | None = None,
    can_pay: bool = False,
) -> ContributionObligationView:
    try:
        remaining = remaining_amount_minor(target_minor=row.target_minor, paid_minor=paid_minor)
    except ValueError:
        raise JourneyError("finance_contribution_state_invalid", 503) from None
    return ContributionObligationView(
        obligation_id=row.id,
        organization_id=row.organization_id,
        organization_kind=cast(Literal["cbo", "group"], row.organization_kind),
        title=row.title,
        description=row.description,
        currency="KES",
        target_minor=str(row.target_minor),
        paid_minor=str(paid_minor),
        remaining_minor=str(remaining),
        due_at=row.due_at,
        enrollment_required=row.enrollment_required,
        subscription_state=cast(
            Literal[
                "invited",
                "requested",
                "active",
                "declined",
                "cancelled",
                "not_subscribed",
                "legacy",
            ]
            | None,
            subscription_state,
        ),
        assigned_minor=str(assigned_minor) if assigned_minor is not None else None,
        member_paid_minor=str(member_paid_minor) if member_paid_minor is not None else None,
        member_remaining_minor=(
            str(assigned_minor - member_paid_minor)
            if assigned_minor is not None and member_paid_minor is not None
            else None
        ),
        can_pay=can_pay,
        state=cast(Literal["open", "closed", "cancelled"], row.state),
        version=row.version,
        created_at=row.created_at,
    )


def _payments_totals(session: Session, obligation_ids: list[UUID]) -> dict[UUID, int]:
    if not obligation_ids:
        return {}
    rows = session.execute(
        select(ContributionPayment.obligation_id, func.sum(ContributionPayment.amount_minor))
        .where(ContributionPayment.obligation_id.in_(obligation_ids))
        .group_by(ContributionPayment.obligation_id)
    )
    return {obligation_id: int(amount) for obligation_id, amount in rows}


def _member_payments_totals(
    session: Session, obligation_ids: list[UUID], member_id: UUID
) -> dict[UUID, int]:
    if not obligation_ids:
        return {}
    rows = session.execute(
        select(ContributionPayment.obligation_id, func.sum(ContributionPayment.amount_minor))
        .where(
            ContributionPayment.obligation_id.in_(obligation_ids),
            ContributionPayment.payer_id == member_id,
        )
        .group_by(ContributionPayment.obligation_id)
    )
    return {obligation_id: int(amount) for obligation_id, amount in rows}


def _authorize_contribution_admin(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    organization_id: UUID,
    *,
    now: datetime,
    lock: bool = True,
) -> OrganizationScope:
    scope = workflow.organizations.scope(organization_id, lock=lock)
    if scope is None or scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}:
        raise JourneyError("finance_contribution_scope_unavailable", 404)
    resource = ResourceScope(
        "organization",
        resource_id=scope.organization_id,
        organization_id=scope.organization_id,
        tenant_id=scope.foundation_id,
    )
    if not workflow.authorizer.authorize(actor, "finance.contribution.manage", resource):
        raise JourneyError("finance_contribution_access_denied", 403)
    return scope


def _active_member_for_scope(
    session: Session, scope: OrganizationScope, membership_id: UUID, *, now: datetime
) -> tuple[Membership, Identity, Profile]:
    membership_scope = (
        Membership.group_id == scope.organization_id
        if scope.kind == OrganizationKind.GROUP
        else Membership.cbo_id == scope.organization_id
    )
    membership = session.scalar(
        select(Membership)
        .where(
            Membership.id == membership_id,
            membership_scope,
            Membership.state == "active",
            Membership.starts_at <= now,
            or_(Membership.expires_at.is_(None), Membership.expires_at > now),
        )
        .with_for_update(read=True)
    )
    member_id = membership.user_id if membership is not None else None
    identity = session.scalar(
        select(Identity)
        .where(Identity.id == member_id, Identity.status == "active")
        .with_for_update(read=True)
    )
    profile = session.get(Profile, member_id) if member_id is not None else None
    if membership is None or identity is None or profile is None:
        raise JourneyError("finance_contribution_member_unavailable", 404)
    return membership, identity, profile


def _notify_contribution(
    workflow: CompletionWorkflow,
    *,
    recipient_id: UUID,
    audience: Audience,
    notice_kind: str,
    subscription: ContributionSubscription,
    audit_id: UUID,
    organization_id: UUID,
) -> None:
    event = NotificationEvent(
        event_id=audit_id,
        recipient_id=recipient_id,
        audience=audience,
        notice_kind=notice_kind,
        resource_type="finance_contribution_subscription",
        resource_id=subscription.id,
        organization_id=organization_id,
    )
    NotificationInboxService(workflow.session).enqueue(event, audit_record_id=audit_id)
    identity = workflow.session.get(Identity, recipient_id, populate_existing=True)
    if identity is None:
        raise JourneyError("finance_notification_recipient_unavailable", 503)
    workflow.email_queue.enqueue_event_email(
        recipient=identity.email,
        event=event,
        audit_record_id=audit_id,
    )


def _notify_contribution_admins(
    workflow: CompletionWorkflow,
    *,
    scope: OrganizationScope,
    notice_kind: str,
    subscription: ContributionSubscription,
    audit_id: UUID,
    now: datetime,
) -> None:
    roles = (
        (ScopedRole.CBO_ADMIN,)
        if scope.kind == OrganizationKind.CBO
        else (ScopedRole.GROUP_LEADER, ScopedRole.CBO_ADMIN)
    )
    organization_ids = (
        (scope.organization_id,)
        if scope.kind == OrganizationKind.CBO
        else (scope.organization_id, scope.ancestry[1])
    )
    notified: set[UUID] = set()
    for organization_id, role in zip(organization_ids, roles, strict=True):
        for assignment in workflow.organizations.assignments_for_scope(
            organization_id, role, now=now, lock=True
        ):
            if assignment.user_id in notified:
                continue
            _notify_contribution(
                workflow,
                recipient_id=assignment.user_id,
                audience=Audience.ADMIN,
                notice_kind=notice_kind,
                subscription=subscription,
                audit_id=audit_id,
                organization_id=scope.organization_id,
            )
            notified.add(assignment.user_id)


@router.post(
    "/admin/finance/contributions/obligations",
    response_model=ContributionObligationView,
    status_code=201,
)
def create_contribution_obligation(
    body: ContributionObligationCreate,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ContributionObligationView | JSONResponse:
    def run(session: Session) -> ContributionObligationView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_contribution_create", str(actor.user_id), limit=20)

        def create() -> ContributionObligationView:
            scope = workflow.organizations.scope(body.organization_id, lock=True)
            if scope is None or scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}:
                raise JourneyError("finance_contribution_scope_unavailable", 404)
            resource = ResourceScope(
                "organization",
                resource_id=scope.organization_id,
                organization_id=scope.organization_id,
                tenant_id=scope.foundation_id,
            )
            if not workflow.authorizer.authorize(actor, "finance.contribution.manage", resource):
                raise JourneyError("finance_contribution_access_denied", 403)
            try:
                target_minor = int(body.target_minor)
            except ValueError:
                raise JourneyError("finance_amount_invalid", 422) from None
            if not 1 <= target_minor <= MAX_MINOR_UNITS:
                raise JourneyError("finance_amount_invalid", 422)
            if not body.title.strip():
                raise JourneyError("finance_contribution_title_invalid", 422)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            if body.due_at.tzinfo is None or body.due_at.utcoffset() is None or body.due_at <= now:
                raise JourneyError("finance_contribution_due_at_invalid", 422)

            def persist(current: Session) -> ContributionObligationView:
                obligation_id = uuid4()
                audit = append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.contribution.obligation.created",
                    resource_type="finance_contribution_obligation",
                    resource_id=obligation_id,
                    scope_id=scope.organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"state": "open", "version": 1},
                )
                row = ContributionObligation(
                    id=obligation_id,
                    organization_id=scope.organization_id,
                    organization_kind=scope.kind.value,
                    created_by=actor.user_id,
                    title=body.title.strip(),
                    description=body.description.strip() if body.description else None,
                    currency="KES",
                    target_minor=target_minor,
                    due_at=body.due_at,
                    state="open",
                    enrollment_required=True,
                    version=1,
                    created_audit_id=audit.id,
                )
                current.add(row)
                for lead_time_seconds in (259_200, 86_400, 21_600, 3_600):
                    scheduled_at = body.due_at - timedelta(seconds=lead_time_seconds)
                    current.add(
                        ContributionReminder(
                            obligation_id=obligation_id,
                            lead_time_seconds=lead_time_seconds,
                            scheduled_at=scheduled_at,
                            state="pending" if scheduled_at > now else "skipped",
                            completed_at=None if scheduled_at > now else now,
                        )
                    )
                current.flush()
                return _obligation_view(row, paid_minor=0)

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.obligation.create",
                    key=idempotency_key,
                    payload=body.model_dump(mode="json"),
                    command=lambda current: StoredResult(
                        201, persist(current).model_dump(mode="json")
                    ),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return ContributionObligationView.model_validate(stored.body)

        return command(request, session, create)

    return execute(request, run)


@router.get("/client/finance/contributions", response_model=ContributionObligationPage)
def list_client_contributions(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> ContributionObligationPage | JSONResponse:
    def run(session: Session) -> ContributionObligationPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_contribution_read", str(actor.user_id), limit=120)

        def read() -> ContributionObligationPage:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership = _selected_member_scope(workflow, actor, now)
            rows = list(
                session.scalars(
                    select(ContributionObligation)
                    .where(
                        ContributionObligation.organization_id.in_(
                            [value for value in (membership.cbo_id, membership.group_id) if value]
                        ),
                        ContributionObligation.state.in_(["open", "closed"]),
                    )
                    .order_by(ContributionObligation.created_at.desc(), ContributionObligation.id)
                    .limit(limit)
                )
            )
            totals = _payments_totals(session, [row.id for row in rows])
            member_totals = _member_payments_totals(
                session, [row.id for row in rows], actor.user_id
            )
            subscriptions = list(
                session.scalars(
                    select(ContributionSubscription).where(
                        ContributionSubscription.obligation_id.in_([row.id for row in rows]),
                        ContributionSubscription.member_id == actor.user_id,
                    )
                )
            )
            subscriptions_by_obligation = {item.obligation_id: item for item in subscriptions}
            any_subscriptions = set(
                session.scalars(
                    select(ContributionSubscription.obligation_id)
                    .where(ContributionSubscription.obligation_id.in_([row.id for row in rows]))
                    .distinct()
                )
            )

            def can_member_pay(row: ContributionObligation) -> bool:
                if row.state != "open":
                    return False
                subscription = subscriptions_by_obligation.get(row.id)
                if row.id not in any_subscriptions and not row.enrollment_required:
                    return True
                return (
                    subscription is not None
                    and subscription.state == "active"
                    and subscription.assigned_amount_minor is not None
                    and subscription.assigned_amount_minor > member_totals.get(row.id, 0)
                )

            for organization_id in {row.organization_id for row in rows}:
                scope = workflow.organizations.scope(organization_id)
                if scope is None or not workflow.authorizer.authorize(
                    actor,
                    "finance.contribution.read",
                    ResourceScope(
                        "membership",
                        resource_id=membership.id,
                        organization_id=organization_id,
                        tenant_id=scope.foundation_id,
                    ),
                ):
                    raise JourneyError("finance_contribution_access_denied", 403)
            return ContributionObligationPage(
                items=[
                    _obligation_view(
                        row,
                        paid_minor=totals.get(row.id, 0),
                        subscription_state=(
                            subscriptions_by_obligation[row.id].state
                            if row.id in subscriptions_by_obligation
                            else "not_subscribed"
                            if row.enrollment_required or row.id in any_subscriptions
                            else "legacy"
                        ),
                        assigned_minor=(
                            subscriptions_by_obligation[row.id].assigned_amount_minor
                            if row.id in subscriptions_by_obligation
                            and subscriptions_by_obligation[row.id].state == "active"
                            else None
                        ),
                        member_paid_minor=(
                            member_totals.get(row.id, 0)
                            if row.id in subscriptions_by_obligation
                            and subscriptions_by_obligation[row.id].state == "active"
                            else None
                        ),
                        can_pay=can_member_pay(row),
                    )
                    for row in rows
                ]
            )

        return command(request, session, read)

    return execute(request, run)


@router.get("/admin/finance/contributions", response_model=ContributionObligationPage)
def list_admin_contributions(
    request: Request,
    organization_id: UUID,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> ContributionObligationPage | JSONResponse:
    def run(session: Session) -> ContributionObligationPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_contribution_read", str(actor.user_id), limit=120)

        def read() -> ContributionObligationPage:
            scope = workflow.organizations.scope(organization_id)
            if scope is None or not workflow.authorizer.authorize(
                actor,
                "finance.contribution.read",
                ResourceScope(
                    "organization",
                    resource_id=scope.organization_id,
                    organization_id=scope.organization_id,
                    tenant_id=scope.foundation_id,
                ),
            ):
                raise JourneyError("finance_contribution_access_denied", 403)
            rows = list(
                session.scalars(
                    select(ContributionObligation)
                    .where(ContributionObligation.organization_id == organization_id)
                    .order_by(ContributionObligation.created_at.desc(), ContributionObligation.id)
                    .limit(limit)
                )
            )
            totals = _payments_totals(session, [row.id for row in rows])
            return ContributionObligationPage(
                items=[_obligation_view(row, paid_minor=totals.get(row.id, 0)) for row in rows]
            )

        return command(request, session, read)

    return execute(request, run)


def _contribution_obligation_payment_page(
    session: Session,
    *,
    obligation_id: UUID,
    payer_id: UUID | None,
    limit: int,
    before_payment_id: UUID | None,
) -> tuple[list[ContributionPayment], bool, UUID | None]:
    filters = [ContributionPayment.obligation_id == obligation_id]
    if payer_id is not None:
        filters.append(ContributionPayment.payer_id == payer_id)
    cursor = None
    if before_payment_id is not None:
        cursor = session.scalar(
            select(ContributionPayment).where(
                ContributionPayment.id == before_payment_id,
                *filters,
            )
        )
        if cursor is None:
            raise JourneyError("finance_contribution_payment_cursor_unavailable", 404)
    statement = select(ContributionPayment).where(*filters)
    if cursor is not None:
        statement = statement.where(
            or_(
                ContributionPayment.created_at < cursor.created_at,
                and_(
                    ContributionPayment.created_at == cursor.created_at,
                    ContributionPayment.id < cursor.id,
                ),
            )
        )
    rows = list(
        session.scalars(
            statement.order_by(
                ContributionPayment.created_at.desc(), ContributionPayment.id.desc()
            ).limit(limit + 1)
        )
    )
    has_more = len(rows) > limit
    items = rows[:limit]
    next_before_payment_id = items[-1].id if has_more and items else None
    return items, has_more, next_before_payment_id


@router.get(
    "/client/finance/contributions/{obligation_id}/payments",
    response_model=ContributionObligationPaymentPage,
)
def list_client_contribution_obligation_payments(
    obligation_id: UUID,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    before_payment_id: UUID | None = None,
) -> ContributionObligationPaymentPage | JSONResponse:
    def run(session: Session) -> ContributionObligationPaymentPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_contribution_read", str(actor.user_id), limit=120)

        def read() -> ContributionObligationPaymentPage:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership = _selected_member_scope(workflow, actor, now)
            obligation = session.get(ContributionObligation, obligation_id)
            if obligation is None or obligation.organization_id not in {
                membership.cbo_id,
                membership.group_id,
            }:
                raise JourneyError("finance_contribution_unavailable", 404)
            scope = workflow.organizations.scope(obligation.organization_id)
            if scope is None or not workflow.authorizer.authorize(
                actor,
                "finance.contribution.read",
                ResourceScope(
                    "membership",
                    resource_id=membership.id,
                    organization_id=obligation.organization_id,
                    tenant_id=scope.foundation_id,
                ),
            ):
                raise JourneyError("finance_contribution_access_denied", 403)
            payments, has_more, next_before_payment_id = _contribution_obligation_payment_page(
                session,
                obligation_id=obligation.id,
                payer_id=actor.user_id,
                limit=limit,
                before_payment_id=before_payment_id,
            )
            return ContributionObligationPaymentPage(
                items=[
                    ContributionObligationPaymentItem(
                        payment_id=payment.id,
                        amount_minor=str(payment.amount_minor),
                        created_at=payment.created_at,
                    )
                    for payment in payments
                ],
                has_more=has_more,
                next_before_payment_id=next_before_payment_id,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(
    "/admin/finance/contributions/{obligation_id}/payments",
    response_model=ContributionAdminObligationPaymentPage,
)
def list_admin_contribution_obligation_payments(
    obligation_id: UUID,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    before_payment_id: UUID | None = None,
) -> ContributionAdminObligationPaymentPage | JSONResponse:
    def run(session: Session) -> ContributionAdminObligationPaymentPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_contribution_read", str(actor.user_id), limit=120)

        def read() -> ContributionAdminObligationPaymentPage:
            obligation = session.get(ContributionObligation, obligation_id)
            if obligation is None:
                raise JourneyError("finance_contribution_unavailable", 404)
            scope = workflow.organizations.scope(obligation.organization_id)
            if scope is None or not workflow.authorizer.authorize(
                actor,
                "finance.contribution.read",
                ResourceScope(
                    "organization",
                    resource_id=scope.organization_id,
                    organization_id=scope.organization_id,
                    tenant_id=scope.foundation_id,
                ),
            ):
                raise JourneyError("finance_contribution_access_denied", 403)
            payments, has_more, next_before_payment_id = _contribution_obligation_payment_page(
                session,
                obligation_id=obligation.id,
                payer_id=None,
                limit=limit,
                before_payment_id=before_payment_id,
            )
            items: list[ContributionAdminObligationPaymentItem] = []
            for payment in payments:
                profile = session.get(Profile, payment.payer_id)
                display_name = (
                    " ".join(
                        part
                        for part in (
                            profile.first_name if profile is not None else None,
                            profile.middle_name if profile is not None else None,
                            profile.last_name if profile is not None else None,
                        )
                        if part
                    )
                    or "Member"
                )
                items.append(
                    ContributionAdminObligationPaymentItem(
                        payment_id=payment.id,
                        amount_minor=str(payment.amount_minor),
                        created_at=payment.created_at,
                        payer_display_name=display_name,
                    )
                )
            return ContributionAdminObligationPaymentPage(
                items=items,
                has_more=has_more,
                next_before_payment_id=next_before_payment_id,
            )

        return command(request, session, read)

    return execute(request, run)


def _subscription_view(
    session: Session,
    row: ContributionSubscription,
    *,
    paid_minor: int | None = None,
) -> ContributionSubscriptionView:
    if paid_minor is None:
        paid_minor = int(
            session.scalar(
                select(func.coalesce(func.sum(ContributionPayment.amount_minor), 0)).where(
                    ContributionPayment.obligation_id == row.obligation_id,
                    ContributionPayment.payer_id == row.member_id,
                )
            )
            or 0
        )
    return ContributionSubscriptionView(
        subscription_id=row.id,
        obligation_id=row.obligation_id,
        state=cast(Literal["invited", "requested", "active", "declined", "cancelled"], row.state),
        assigned_amount_minor=(
            str(row.assigned_amount_minor) if row.assigned_amount_minor is not None else None
        ),
        member_paid_minor=str(paid_minor),
        member_remaining_minor=(
            str(max(0, row.assigned_amount_minor - paid_minor))
            if row.assigned_amount_minor is not None
            else None
        ),
    )


def _write_subscription_audit(
    workflow: CompletionWorkflow,
    *,
    actor_id: UUID,
    action: str,
    subscription: ContributionSubscription,
    organization_id: UUID,
    state: str,
) -> UUID:
    return append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor_id,
        action=action,
        resource_type="finance_contribution_subscription",
        resource_id=subscription.id,
        scope_id=organization_id,
        request_id=workflow.request_id,
        outcome="success",
        details={"purpose": "contribution_subscription", "state": state},
    ).id


@router.post(
    "/admin/finance/contributions/{obligation_id}/subscriptions",
    response_model=ContributionSubscriptionView,
    status_code=201,
)
def invite_contribution_member(
    obligation_id: UUID,
    body: ContributionInviteCreate,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ContributionSubscriptionView | JSONResponse:
    def run(session: Session) -> ContributionSubscriptionView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_contribution_manage", str(actor.user_id), limit=40)

        def invite() -> ContributionSubscriptionView:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            obligation = session.scalar(
                select(ContributionObligation)
                .where(ContributionObligation.id == obligation_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if obligation is None or obligation.state != "open":
                raise JourneyError("finance_contribution_unavailable", 404)
            scope = _authorize_contribution_admin(
                workflow, actor, obligation.organization_id, now=now
            )
            membership, _identity, _profile = _active_member_for_scope(
                session, scope, body.membership_id, now=now
            )
            member_id = membership.user_id
            row = session.scalar(
                select(ContributionSubscription)
                .where(
                    ContributionSubscription.obligation_id == obligation.id,
                    ContributionSubscription.member_id == member_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if row is not None and row.state not in {"declined", "cancelled"}:
                raise JourneyError("finance_contribution_subscription_exists", 409)
            audit_id = uuid4()
            if row is None:
                row = ContributionSubscription(
                    id=audit_id,
                    obligation_id=obligation.id,
                    member_id=member_id,
                    state="invited",
                    assigned_amount_minor=None,
                    invited_by=actor.user_id,
                    invitation_audit_id=None,
                    decision_audit_id=None,
                    invited_at=now,
                    requested_at=None,
                    responded_at=None,
                    decided_at=None,
                )
                session.add(row)
                session.flush()
            else:
                row.state = "invited"
                row.assigned_amount_minor = None
                row.invited_by = actor.user_id
                row.invited_at = now
                row.requested_at = None
                row.responded_at = None
                row.decided_at = None
                row.decision_audit_id = None
                row.updated_at = now
                session.flush()
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.contribution.member.invited",
                resource_type="finance_contribution_subscription",
                resource_id=row.id,
                scope_id=obligation.organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "contribution_subscription", "state": "invited"},
            )
            row.invitation_audit_id = audit.id
            session.flush()
            _notify_contribution(
                workflow,
                recipient_id=member_id,
                audience=Audience.CLIENT,
                notice_kind="finance.contribution.invited",
                subscription=row,
                audit_id=audit.id,
                organization_id=obligation.organization_id,
            )
            return _subscription_view(session, row)

        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise JourneyError("finance_clock_unavailable", 503)
        obligation = session.get(ContributionObligation, obligation_id)
        if obligation is None:
            raise JourneyError("finance_contribution_unavailable", 404)
        _authorize_contribution_admin(workflow, actor, obligation.organization_id, now=now)

        def persist() -> ContributionSubscriptionView:
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.subscription.invite",
                    key=idempotency_key,
                    payload={
                        "obligation_id": str(obligation_id),
                        "membership_id": str(body.membership_id),
                    },
                    command=lambda _current: StoredResult(201, invite().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return ContributionSubscriptionView.model_validate(stored.body)

        return command(request, session, persist)

    return execute(request, run)


@router.post(
    "/client/finance/contributions/{obligation_id}/join",
    response_model=ContributionSubscriptionView,
    status_code=201,
)
def request_contribution_membership(
    obligation_id: UUID, request: Request, idempotency_key: IdempotencyKey
) -> ContributionSubscriptionView | JSONResponse:
    def run(session: Session) -> ContributionSubscriptionView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_contribution_manage", str(actor.user_id), limit=20)

        def join() -> ContributionSubscriptionView:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership_snapshot = _selected_member_scope(workflow, actor, now, lock=True)
            obligation = session.scalar(
                select(ContributionObligation)
                .where(ContributionObligation.id == obligation_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if obligation is None or obligation.state != "open":
                raise JourneyError("finance_contribution_unavailable", 404)
            if obligation.organization_id not in {
                membership_snapshot.cbo_id,
                membership_snapshot.group_id,
            }:
                raise JourneyError("finance_contribution_access_denied", 403)
            scope = workflow.organizations.scope(obligation.organization_id, lock=True)
            if scope is None or not workflow.authorizer.authorize(
                actor,
                "finance.contribution.read",
                ResourceScope(
                    "membership",
                    resource_id=membership_snapshot.id,
                    organization_id=obligation.organization_id,
                    tenant_id=scope.foundation_id,
                ),
            ):
                raise JourneyError("finance_contribution_access_denied", 403)
            existing = session.scalar(
                select(ContributionSubscription)
                .where(
                    ContributionSubscription.obligation_id == obligation.id,
                    ContributionSubscription.member_id == actor.user_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if existing is not None and existing.state not in {"declined", "cancelled"}:
                raise JourneyError("finance_contribution_subscription_exists", 409)
            if existing is None:
                row = ContributionSubscription(
                    obligation_id=obligation.id,
                    member_id=actor.user_id,
                    state="requested",
                    assigned_amount_minor=None,
                    invited_by=None,
                    invitation_audit_id=None,
                    decision_audit_id=None,
                    invited_at=None,
                    requested_at=now,
                    responded_at=None,
                    decided_at=None,
                )
                session.add(row)
                session.flush()
            else:
                row = existing
                row.state = "requested"
                row.assigned_amount_minor = None
                row.requested_at = now
                row.responded_at = None
                row.decided_at = None
                row.decision_audit_id = None
                row.updated_at = now
                session.flush()
            audit_id = _write_subscription_audit(
                workflow,
                actor_id=actor.user_id,
                action="finance.contribution.member.join_requested",
                subscription=row,
                organization_id=obligation.organization_id,
                state="requested",
            )
            _notify_contribution_admins(
                workflow,
                scope=scope,
                notice_kind="finance.contribution.join_requested",
                subscription=row,
                audit_id=audit_id,
                now=now,
            )
            return _subscription_view(session, row)

        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise JourneyError("finance_clock_unavailable", 503)
        membership = _selected_member_scope(workflow, actor, now)
        obligation = session.get(ContributionObligation, obligation_id)
        if obligation is None or obligation.organization_id not in {
            membership.cbo_id,
            membership.group_id,
        }:
            raise JourneyError("finance_contribution_access_denied", 403)

        def persist() -> ContributionSubscriptionView:
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.subscription.request",
                    key=idempotency_key,
                    payload={"obligation_id": str(obligation_id)},
                    command=lambda _current: StoredResult(201, join().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return ContributionSubscriptionView.model_validate(stored.body)

        return command(request, session, persist)

    return execute(request, run)


@router.post(
    "/client/finance/contributions/{obligation_id}/invitation",
    response_model=ContributionSubscriptionView,
)
def decide_contribution_invitation(
    obligation_id: UUID,
    body: ContributionInvitationDecision,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ContributionSubscriptionView | JSONResponse:
    def run(session: Session) -> ContributionSubscriptionView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_contribution_manage", str(actor.user_id), limit=20)

        def decide() -> ContributionSubscriptionView:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            obligation = session.scalar(
                select(ContributionObligation)
                .where(ContributionObligation.id == obligation_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            row = session.scalar(
                select(ContributionSubscription)
                .where(
                    ContributionSubscription.obligation_id == obligation_id,
                    ContributionSubscription.member_id == actor.user_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if obligation is None or row is None or row.state != "invited":
                raise JourneyError("finance_contribution_invitation_unavailable", 409)
            membership = _selected_member_scope(workflow, actor, now, lock=True)
            if obligation.organization_id not in {membership.cbo_id, membership.group_id}:
                raise JourneyError("finance_contribution_access_denied", 403)
            row.state = "requested" if body.accept else "declined"
            row.responded_at = now
            row.updated_at = now
            session.flush()
            audit_id = _write_subscription_audit(
                workflow,
                actor_id=actor.user_id,
                action=(
                    "finance.contribution.invitation.accepted"
                    if body.accept
                    else "finance.contribution.invitation.declined"
                ),
                subscription=row,
                organization_id=obligation.organization_id,
                state=row.state,
            )
            if not body.accept:
                row.decision_audit_id = audit_id
                row.decided_at = now
                session.flush()
            scope = workflow.organizations.scope(obligation.organization_id, lock=True)
            if scope is None:
                raise JourneyError("finance_contribution_scope_unavailable", 404)
            _notify_contribution_admins(
                workflow,
                scope=scope,
                notice_kind=(
                    "finance.contribution.invitation_accepted"
                    if body.accept
                    else "finance.contribution.invitation_declined"
                ),
                subscription=row,
                audit_id=audit_id,
                now=now,
            )
            return _subscription_view(session, row)

        obligation = session.get(ContributionObligation, obligation_id)
        if obligation is None:
            raise JourneyError("finance_contribution_invitation_unavailable", 404)

        def persist() -> ContributionSubscriptionView:
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.invitation.decide",
                    key=idempotency_key,
                    payload={"obligation_id": str(obligation_id), "accept": body.accept},
                    command=lambda _current: StoredResult(200, decide().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return ContributionSubscriptionView.model_validate(stored.body)

        return command(request, session, persist)

    return execute(request, run)


@router.post(
    "/admin/finance/contribution-subscriptions/{subscription_id}/decision",
    response_model=ContributionSubscriptionView,
)
def decide_contribution_subscription(
    subscription_id: UUID,
    body: ContributionSubscriptionDecision,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> ContributionSubscriptionView | JSONResponse:
    def run(session: Session) -> ContributionSubscriptionView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_contribution_manage", str(actor.user_id), limit=40)

        def decide() -> ContributionSubscriptionView:
            row = session.scalar(
                select(ContributionSubscription)
                .where(ContributionSubscription.id == subscription_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if row is None:
                raise JourneyError("finance_contribution_subscription_unavailable", 404)
            obligation = session.scalar(
                select(ContributionObligation)
                .where(ContributionObligation.id == row.obligation_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if obligation is None or obligation.state != "open":
                raise JourneyError("finance_contribution_unavailable", 404)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            scope = _authorize_contribution_admin(
                workflow, actor, obligation.organization_id, now=now
            )
            if body.action == "approve":
                membership_scope = (
                    Membership.group_id == scope.organization_id
                    if scope.kind == OrganizationKind.GROUP
                    else Membership.cbo_id == scope.organization_id
                )
                membership_id = session.scalar(
                    select(Membership.id)
                    .where(
                        Membership.user_id == row.member_id,
                        membership_scope,
                        Membership.state == "active",
                        Membership.starts_at <= now,
                        or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                        Membership.revoked_at.is_(None),
                    )
                    .order_by(Membership.id)
                    .limit(1)
                )
                membership = (
                    workflow.organizations.membership(membership_id, row.member_id, now=now)
                    if membership_id is not None
                    else None
                )
                if membership is None:
                    raise JourneyError("finance_contribution_member_unavailable", 404)
                eligibility = member_eligibility_for_membership(workflow, membership, now=now)
                if eligibility.status.restricted:
                    raise JourneyError(
                        "finance_member_restricted",
                        403,
                        blockers=list(eligibility.status.pending_requirements),
                    )
            member_paid = int(
                session.scalar(
                    select(func.coalesce(func.sum(ContributionPayment.amount_minor), 0)).where(
                        ContributionPayment.obligation_id == obligation.id,
                        ContributionPayment.payer_id == row.member_id,
                    )
                )
                or 0
            )
            if body.action == "approve":
                if row.state not in {"requested", "active"}:
                    raise JourneyError("finance_contribution_subscription_state_invalid", 409)
                if member_paid > 0:
                    raise JourneyError("finance_contribution_assignment_locked", 409)
                if body.assigned_amount_minor is None:
                    raise JourneyError("finance_contribution_assignment_required", 422)
                assigned_amount = int(body.assigned_amount_minor)
                if not 1 <= assigned_amount <= MAX_MINOR_UNITS:
                    raise JourneyError("finance_amount_invalid", 422)
                other_assignments = int(
                    session.scalar(
                        select(
                            func.coalesce(
                                func.sum(ContributionSubscription.assigned_amount_minor), 0
                            )
                        ).where(
                            ContributionSubscription.obligation_id == obligation.id,
                            ContributionSubscription.state == "active",
                            ContributionSubscription.id != row.id,
                        )
                    )
                    or 0
                )
                if other_assignments + assigned_amount > obligation.target_minor:
                    raise JourneyError("finance_contribution_assignments_exceed_target", 409)
                row.assigned_amount_minor = assigned_amount
                next_state = "active"
                action = "finance.contribution.member.approved"
                notice_kind = "finance.contribution.join_approved"
            elif body.action == "decline":
                if row.state not in {"invited", "requested"}:
                    raise JourneyError("finance_contribution_subscription_state_invalid", 409)
                if body.assigned_amount_minor is not None:
                    raise JourneyError("finance_contribution_assignment_unexpected", 422)
                next_state = "declined"
                action = "finance.contribution.member.declined"
                notice_kind = "finance.contribution.join_declined"
            else:
                if member_paid > 0:
                    raise JourneyError("finance_contribution_assignment_locked", 409)
                if row.state == "cancelled":
                    raise JourneyError("finance_contribution_subscription_state_invalid", 409)
                if body.assigned_amount_minor is not None:
                    raise JourneyError("finance_contribution_assignment_unexpected", 422)
                next_state = "cancelled"
                action = "finance.contribution.member.cancelled"
                notice_kind = "finance.contribution.join_declined"
            row.decided_at = now
            row.updated_at = now
            audit_id = _write_subscription_audit(
                workflow,
                actor_id=actor.user_id,
                action=action,
                subscription=row,
                organization_id=obligation.organization_id,
                state=next_state,
            )
            row.state = next_state
            row.decision_audit_id = audit_id
            session.flush()
            _notify_contribution(
                workflow,
                recipient_id=row.member_id,
                audience=Audience.CLIENT,
                notice_kind=notice_kind,
                subscription=row,
                audit_id=audit_id,
                organization_id=obligation.organization_id,
            )
            return _subscription_view(session, row, paid_minor=member_paid)

        row = session.get(ContributionSubscription, subscription_id)
        obligation = session.get(ContributionObligation, row.obligation_id) if row else None
        now = session.scalar(select(func.clock_timestamp()))
        if row is None or obligation is None:
            raise JourneyError("finance_contribution_subscription_unavailable", 404)
        if now is None:
            raise JourneyError("finance_clock_unavailable", 503)
        _authorize_contribution_admin(workflow, actor, obligation.organization_id, now=now)

        def persist() -> ContributionSubscriptionView:
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.subscription.decide",
                    key=idempotency_key,
                    payload={
                        "subscription_id": str(subscription_id),
                        **body.model_dump(mode="json"),
                    },
                    command=lambda _current: StoredResult(200, decide().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return ContributionSubscriptionView.model_validate(stored.body)

        return command(request, session, persist)

    return execute(request, run)


@router.get(
    "/admin/finance/contributions/{obligation_id}/subscriptions",
    response_model=ContributionSubscriptionAdminPage,
)
def list_contribution_subscriptions(
    obligation_id: UUID, request: Request
) -> ContributionSubscriptionAdminPage | JSONResponse:
    def run(session: Session) -> ContributionSubscriptionAdminPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_contribution_read", str(actor.user_id), limit=60)
        obligation = session.get(ContributionObligation, obligation_id)
        now = session.scalar(select(func.clock_timestamp()))
        if obligation is None:
            raise JourneyError("finance_contribution_unavailable", 404)
        if now is None:
            raise JourneyError("finance_clock_unavailable", 503)
        _authorize_contribution_admin(workflow, actor, obligation.organization_id, now=now)
        rows = list(
            session.scalars(
                select(ContributionSubscription)
                .where(ContributionSubscription.obligation_id == obligation.id)
                .order_by(ContributionSubscription.created_at, ContributionSubscription.id)
                .limit(101)
            )
        )
        paid_rows = session.execute(
            select(ContributionPayment.payer_id, func.sum(ContributionPayment.amount_minor))
            .where(ContributionPayment.obligation_id == obligation.id)
            .group_by(ContributionPayment.payer_id)
        )
        paid_by_member = {member_id: int(amount) for member_id, amount in paid_rows}
        result: list[ContributionSubscriptionAdminItem] = []
        for row in rows[:100]:
            profile = session.get(Profile, row.member_id)
            if profile is None:
                continue
            view = _subscription_view(session, row, paid_minor=paid_by_member.get(row.member_id, 0))
            result.append(
                ContributionSubscriptionAdminItem(
                    **view.model_dump(),
                    member_id=row.member_id,
                    display_name=" ".join(
                        part
                        for part in (profile.first_name, profile.middle_name, profile.last_name)
                        if part
                    ),
                )
            )
        return ContributionSubscriptionAdminPage(items=result)

    return execute(request, run)


@router.post(
    "/admin/finance/contributions/{obligation_id}/cancel",
    response_model=ContributionObligationView,
)
def cancel_contribution_obligation(
    obligation_id: UUID, request: Request, idempotency_key: IdempotencyKey
) -> ContributionObligationView | JSONResponse:
    def run(session: Session) -> ContributionObligationView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_contribution_manage", str(actor.user_id), limit=20)

        def cancel() -> ContributionObligationView:
            row = session.scalar(
                select(ContributionObligation)
                .where(ContributionObligation.id == obligation_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if row is None or row.state != "open":
                raise JourneyError("finance_contribution_unavailable", 404)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            _authorize_contribution_admin(workflow, actor, row.organization_id, now=now)
            payment_count = session.scalar(
                select(func.count())
                .select_from(ContributionPayment)
                .where(ContributionPayment.obligation_id == row.id)
            )
            if payment_count:
                raise JourneyError("finance_contribution_obligation_has_payments", 409)
            row.state = "cancelled"
            row.version += 1
            append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.contribution.obligation.cancelled",
                resource_type="finance_contribution_obligation",
                resource_id=row.id,
                scope_id=row.organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"state": "cancelled", "version": row.version},
            )
            for reminder in session.scalars(
                select(ContributionReminder)
                .where(
                    ContributionReminder.obligation_id == row.id,
                    ContributionReminder.state == "pending",
                )
                .with_for_update()
            ):
                reminder.state = "skipped"
                reminder.completed_at = now
            session.flush()
            return _obligation_view(row, paid_minor=0)

        now = session.scalar(select(func.clock_timestamp()))
        row = session.get(ContributionObligation, obligation_id)
        if row is None:
            raise JourneyError("finance_contribution_unavailable", 404)
        if now is None:
            raise JourneyError("finance_clock_unavailable", 503)
        _authorize_contribution_admin(workflow, actor, row.organization_id, now=now)

        def persist() -> ContributionObligationView:
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.obligation.cancel",
                    key=idempotency_key,
                    payload={"obligation_id": str(obligation_id)},
                    command=lambda _current: StoredResult(200, cancel().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return ContributionObligationView.model_validate(stored.body)

        return command(request, session, persist)

    return execute(request, run)
