"""Foundation-scoped, versioned CBO subscription policy administration."""

from datetime import datetime
from typing import Annotated, Literal, NoReturn, cast
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field, StrictInt, StringConstraints
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.models import FinanceCboSubscriptionPolicy
from uvse_api.domains.finance.policies.service import (
    MAX_CBO_NOTICE_DELAY_DAYS,
    create_cbo_subscription_policy_draft,
    get_effective_cbo_subscription_policy,
    publish_cbo_subscription_policy,
)
from uvse_api.domains.finance.subscriptions.models import (
    FinanceCboSubscription,
    FinanceCboSubscriptionObligation,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.organizations.contracts import (
    OrganizationKind,
    OrganizationScope,
    ScopedRole,
)
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["CBO subscription policies"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
MAX_PERIOD_MONTHS = 2_147_483_647


class CboSubscriptionPolicyDraftRequest(Contract):
    expected_version: Annotated[StrictInt, Field(ge=0)]
    amount_minor: Annotated[StrictInt, Field(ge=1, le=MAX_MINOR_UNITS)]
    period_months: Annotated[StrictInt, Field(ge=1, le=MAX_PERIOD_MONTHS)]
    reminder_after_days: Annotated[StrictInt, Field(ge=1, le=MAX_CBO_NOTICE_DELAY_DAYS)] | None = (
        None
    )
    escalation_after_days: (
        Annotated[StrictInt, Field(ge=1, le=MAX_CBO_NOTICE_DELAY_DAYS)] | None
    ) = None
    rationale: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)
    ]
    effective_at: datetime


class CboSubscriptionPolicyPublishRequest(Contract):
    expected_version: Annotated[StrictInt, Field(ge=1)]


class CboSubscriptionPolicyView(Contract):
    policy_id: UUID
    foundation_organization_id: UUID | None
    previous_policy_id: UUID | None
    version: int
    scope: Literal["global", "foundation"]
    state: Literal["draft", "published"]
    currency: Literal["KES"] = "KES"
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]*$")]
    period_months: int
    reminder_after_days: int | None = None
    escalation_after_days: int | None = None
    rationale: str
    created_at: datetime
    published_at: datetime | None
    effective_at: datetime


class CboSubscriptionPolicyHistoryResponse(Contract):
    effective_policy: CboSubscriptionPolicyView
    items: list[CboSubscriptionPolicyView]


class CboSubscriptionPolicyMutationResponse(CboSubscriptionPolicyView):
    pass


class CboSubscriptionObligationView(Contract):
    obligation_id: UUID
    period_number: int
    policy_id: UUID
    policy_version: int
    currency: Literal["KES"] = "KES"
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]*$")]
    period_months: int
    period_start_at: datetime
    due_at: datetime
    created_at: datetime


class CboSubscriptionObligationsResponse(Contract):
    cbo_organization_id: UUID
    anchor_at: datetime | None
    next_period_start_at: datetime | None
    next_due_at: datetime | None
    items: list[CboSubscriptionObligationView]
    next_before_period_number: int | None


def _require_cbo_subscription_read_scope(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    cbo_organization_id: UUID,
) -> OrganizationScope:
    view = workflow.session_view(actor)
    scope = workflow.organizations.scope(cbo_organization_id)
    resource = ResourceScope(
        "organization",
        resource_id=cbo_organization_id,
        organization_id=cbo_organization_id,
        tenant_id=scope.foundation_id if scope is not None else None,
    )
    if (
        actor.audience != Audience.ADMIN
        or view.role != ScopedRole.CBO_ADMIN.value
        or view.organization_id != cbo_organization_id
        or scope is None
        or scope.kind is not OrganizationKind.CBO
        or not workflow.authorizer.authorize(actor, "finance.contribution.read", resource)
    ):
        raise JourneyError("finance_cbo_subscription_access_denied", 403)
    return scope


def _obligation_view(row: FinanceCboSubscriptionObligation) -> CboSubscriptionObligationView:
    return CboSubscriptionObligationView(
        obligation_id=row.id,
        period_number=row.period_number,
        policy_id=row.policy_id,
        policy_version=row.policy_version,
        currency=cast(Literal["KES"], row.currency),
        amount_minor=str(row.amount_minor),
        period_months=row.period_months,
        period_start_at=row.period_start_at,
        due_at=row.due_at,
        created_at=row.created_at,
    )


@router.get(
    "/admin/finance/cbos/{cbo_organization_id}/subscription-obligations",
    response_model=CboSubscriptionObligationsResponse,
)
def read_cbo_subscription_obligations(
    cbo_organization_id: UUID,
    request: Request,
    limit: int = Query(default=50, ge=1, le=100),
    before_period_number: int | None = Query(default=None, ge=1),
) -> CboSubscriptionObligationsResponse | JSONResponse:
    def run(session: Session) -> CboSubscriptionObligationsResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> CboSubscriptionObligationsResponse:
            _require_cbo_subscription_read_scope(workflow, actor, cbo_organization_id)
            subscription = session.scalar(
                select(FinanceCboSubscription).where(
                    FinanceCboSubscription.cbo_organization_id == cbo_organization_id
                )
            )
            rows: list[FinanceCboSubscriptionObligation] = []
            if subscription is not None:
                statement = select(FinanceCboSubscriptionObligation).where(
                    FinanceCboSubscriptionObligation.subscription_id == subscription.id
                )
                if before_period_number is not None:
                    statement = statement.where(
                        FinanceCboSubscriptionObligation.period_number < before_period_number
                    )
                rows = list(
                    session.scalars(
                        statement.order_by(
                            FinanceCboSubscriptionObligation.period_number.desc()
                        ).limit(limit)
                    )
                )
            return CboSubscriptionObligationsResponse(
                cbo_organization_id=cbo_organization_id,
                anchor_at=subscription.anchor_at if subscription is not None else None,
                next_period_start_at=(
                    subscription.next_period_start_at if subscription is not None else None
                ),
                next_due_at=subscription.next_due_at if subscription is not None else None,
                items=[_obligation_view(row) for row in rows],
                next_before_period_number=(rows[-1].period_number if len(rows) == limit else None),
            )

        return command(request, session, read)

    return execute(request, run)


def _policy_view(row: FinanceCboSubscriptionPolicy) -> CboSubscriptionPolicyView:
    return CboSubscriptionPolicyView(
        policy_id=row.id,
        foundation_organization_id=row.foundation_organization_id,
        previous_policy_id=row.previous_policy_id,
        version=row.version,
        scope="global" if row.foundation_organization_id is None else "foundation",
        state=cast(Literal["draft", "published"], row.state),
        amount_minor=str(row.amount_minor),
        period_months=row.period_months,
        reminder_after_days=row.reminder_after_days,
        escalation_after_days=row.escalation_after_days,
        rationale=row.rationale,
        created_at=row.created_at,
        published_at=row.published_at,
        effective_at=row.effective_at,
    )


def _require_foundation_policy_scope(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    foundation_organization_id: UUID,
    *,
    require_recent_mfa: bool = False,
) -> OrganizationScope:
    view = workflow.session_view(actor)
    scope = workflow.organizations.scope(foundation_organization_id, lock=True)
    resource = ResourceScope(
        "organization",
        resource_id=foundation_organization_id,
        organization_id=foundation_organization_id,
        tenant_id=foundation_organization_id,
    )
    if (
        actor.audience != Audience.ADMIN
        or view.role != ScopedRole.FOUNDATION_ADMIN.value
        or view.organization_id != foundation_organization_id
        or scope is None
        or scope.kind is not OrganizationKind.FOUNDATION
        or not workflow.authorizer.authorize(actor, "finance.subscription_policy.manage", resource)
    ):
        raise JourneyError("finance_cbo_subscription_policy_access_denied", 403)
    if require_recent_mfa and not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    return scope


def _raise_policy_error(error: ValueError) -> NoReturn:
    status_by_code = {
        "finance_cbo_subscription_policy_not_found": 404,
        "finance_cbo_subscription_default_unavailable": 503,
        "finance_cbo_subscription_revision_conflict": 409,
        "finance_cbo_subscription_scope_changed": 409,
        "finance_cbo_subscription_effective_not_future": 422,
        "finance_cbo_subscription_policy_invalid": 422,
        "finance_clock_unavailable": 503,
    }
    code = str(error)
    raise JourneyError(
        code if code in status_by_code else "finance_cbo_subscription_policy_unavailable",
        status_by_code.get(code, 503),
    ) from None


@router.get(
    "/admin/finance/foundations/{foundation_organization_id}/cbo-subscription-policies",
    response_model=CboSubscriptionPolicyHistoryResponse,
)
def read_cbo_subscription_policy_history(
    foundation_organization_id: UUID, request: Request
) -> CboSubscriptionPolicyHistoryResponse | JSONResponse:
    def run(session: Session) -> CboSubscriptionPolicyHistoryResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> CboSubscriptionPolicyHistoryResponse:
            scope = _require_foundation_policy_scope(workflow, actor, foundation_organization_id)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            effective = get_effective_cbo_subscription_policy(
                session, foundation_organization_id=scope.organization_id, now=now
            )
            if effective is None:
                raise JourneyError("finance_cbo_subscription_default_unavailable", 503)
            rows = session.scalars(
                select(FinanceCboSubscriptionPolicy)
                .where(
                    (FinanceCboSubscriptionPolicy.foundation_organization_id.is_(None))
                    | (
                        FinanceCboSubscriptionPolicy.foundation_organization_id
                        == scope.organization_id
                    )
                )
                .order_by(
                    FinanceCboSubscriptionPolicy.foundation_organization_id,
                    FinanceCboSubscriptionPolicy.version.desc(),
                )
            )
            return CboSubscriptionPolicyHistoryResponse(
                effective_policy=_policy_view(effective),
                items=[_policy_view(row) for row in rows],
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/admin/finance/foundations/{foundation_organization_id}/cbo-subscription-policies/drafts",
    response_model=CboSubscriptionPolicyMutationResponse,
    status_code=201,
)
def create_cbo_subscription_policy_draft_route(
    foundation_organization_id: UUID,
    body: CboSubscriptionPolicyDraftRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> CboSubscriptionPolicyMutationResponse | JSONResponse:
    def run(session: Session) -> CboSubscriptionPolicyMutationResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def create() -> CboSubscriptionPolicyMutationResponse:
            scope = _require_foundation_policy_scope(
                workflow, actor, foundation_organization_id, require_recent_mfa=True
            )
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.cbo_subscription_policy.draft.create",
                    key=idempotency_key,
                    payload={
                        "foundation_organization_id": str(foundation_organization_id),
                        **body.model_dump(mode="json", exclude_none=True),
                    },
                    command=lambda current: StoredResult(
                        201,
                        _policy_view(
                            create_cbo_subscription_policy_draft(
                                session,
                                authority=workflow.organizations,
                                foundation_scope=scope,
                                expected_version=body.expected_version,
                                amount_minor=body.amount_minor,
                                period_months=body.period_months,
                                reminder_after_days=body.reminder_after_days,
                                escalation_after_days=body.escalation_after_days,
                                rationale=body.rationale,
                                effective_at=body.effective_at,
                                actor_id=actor.user_id,
                                request_id=workflow.request_id,
                            )
                        ).model_dump(mode="json"),
                    ),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_policy_error(error)
            return CboSubscriptionPolicyMutationResponse.model_validate(stored.body)

        return command(request, session, create)

    return execute(request, run)


@router.post(
    "/admin/finance/foundations/{foundation_organization_id}/cbo-subscription-policies/{policy_id}/publish",
    response_model=CboSubscriptionPolicyMutationResponse,
)
def publish_cbo_subscription_policy_route(
    foundation_organization_id: UUID,
    policy_id: UUID,
    body: CboSubscriptionPolicyPublishRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> CboSubscriptionPolicyMutationResponse | JSONResponse:
    def run(session: Session) -> CboSubscriptionPolicyMutationResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def publish() -> CboSubscriptionPolicyMutationResponse:
            _require_foundation_policy_scope(
                workflow, actor, foundation_organization_id, require_recent_mfa=True
            )
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.cbo_subscription_policy.publish",
                    key=idempotency_key,
                    payload={
                        "foundation_organization_id": str(foundation_organization_id),
                        "policy_id": str(policy_id),
                        **body.model_dump(mode="json"),
                    },
                    command=lambda current: StoredResult(
                        200,
                        _policy_view(
                            publish_cbo_subscription_policy(
                                session,
                                policy_id=policy_id,
                                foundation_organization_id=foundation_organization_id,
                                expected_version=body.expected_version,
                                actor_id=actor.user_id,
                                request_id=workflow.request_id,
                            )
                        ).model_dump(mode="json"),
                    ),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_policy_error(error)
            return CboSubscriptionPolicyMutationResponse.model_validate(stored.body)

        return command(request, session, publish)

    return execute(request, run)
