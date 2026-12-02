"""Platform Finance Admin controls for audited sandbox debit limit versions."""

from collections.abc import Callable
from datetime import datetime
from typing import Annotated, Literal, Self
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse
from pydantic import Field, JsonValue, StrictInt, field_validator, model_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _require_finance_policy_admin
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    active_debit_limit_policy,
    lock_debit_limit_policy_publication,
)
from uvse_api.domains.finance.policies.models import FinanceDebitLimitPolicy
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    prefix="/admin/finance/debit-limit-policies",
    tags=["Finance debit limits"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
PositiveMinor = Annotated[str, Field(strict=True, pattern=r"^[1-9][0-9]{0,18}$")]


class DebitCeilings(Contract):
    transaction_minor: PositiveMinor
    daily_minor: PositiveMinor
    monthly_minor: PositiveMinor

    @model_validator(mode="after")
    def ordered(self) -> Self:
        if not (
            int(self.transaction_minor)
            <= int(self.daily_minor)
            <= int(self.monthly_minor)
            <= MAX_MINOR_UNITS
        ):
            raise ValueError("Debit ceilings must be ordered and use supported minor units")
        return self


class DebitLimitPolicyDraft(Contract):
    expected_version: Annotated[StrictInt, Field(ge=0)]
    time_zone: Annotated[str, Field(strict=True, min_length=1, max_length=64)]
    member: DebitCeilings
    organization: DebitCeilings

    @field_validator("time_zone")
    @classmethod
    def named_time_zone(cls, value: str) -> str:
        try:
            ZoneInfo(value)
        except (ValueError, ZoneInfoNotFoundError):
            raise ValueError("Select an IANA business time zone") from None
        return value


class DebitLimitPolicyPublication(Contract):
    expected_version: Annotated[StrictInt, Field(ge=1)]


class DebitLimitPolicyView(Contract):
    policy_id: UUID
    version: int
    state: Literal["draft", "published"]
    time_zone: str
    member: DebitCeilings
    organization: DebitCeilings
    published_at: datetime | None


class DebitLimitPolicyHistory(Contract):
    active_policy: DebitLimitPolicyView | None
    items: list[DebitLimitPolicyView]


def _view(row: FinanceDebitLimitPolicy) -> DebitLimitPolicyView:
    return DebitLimitPolicyView(
        policy_id=row.id,
        version=row.version,
        state="published" if row.published_at else "draft",
        time_zone=row.time_zone,
        member=DebitCeilings(
            transaction_minor=str(row.member_transaction_minor),
            daily_minor=str(row.member_daily_minor),
            monthly_minor=str(row.member_monthly_minor),
        ),
        organization=DebitCeilings(
            transaction_minor=str(row.organization_transaction_minor),
            daily_minor=str(row.organization_daily_minor),
            monthly_minor=str(row.organization_monthly_minor),
        ),
        published_at=row.published_at,
    )


@router.get("", response_model=DebitLimitPolicyHistory)
def read_debit_limit_history(request: Request) -> DebitLimitPolicyHistory | JSONResponse:
    def run(session: Session) -> DebitLimitPolicyHistory | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> DebitLimitPolicyHistory:
            if not workflow.authorizer.authorize(
                actor, "finance.policy.manage", ResourceScope("finance_policy")
            ):
                raise JourneyError("finance_policy_access_denied", 403)
            active = active_debit_limit_policy(session)
            rows = session.scalars(
                select(FinanceDebitLimitPolicy)
                .order_by(FinanceDebitLimitPolicy.version.desc())
                .limit(50)
            )
            return DebitLimitPolicyHistory(
                active_policy=_view(active) if active is not None else None,
                items=[_view(row) for row in rows],
            )

        return command(request, session, read)

    return execute(request, run)


def _change_policy(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    *,
    key: str,
    operation: str,
    payload: dict[str, JsonValue],
    status: int,
    change: Callable[[], DebitLimitPolicyView],
) -> DebitLimitPolicyView:
    # Permission and step-up are required even when replaying a completed change.
    _require_finance_policy_admin(workflow, actor)
    if workflow.settings.environment == "production":
        raise JourneyError("finance_debit_limit_policy_unavailable", 503)
    try:
        stored = execute_once(
            workflow.session,
            principal_id=actor.user_id,
            operation=operation,
            key=key,
            payload=payload,
            command=lambda current: StoredResult(status, change().model_dump(mode="json")),
        )
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    return DebitLimitPolicyView.model_validate(stored.body)


@router.post("/drafts", response_model=DebitLimitPolicyView, status_code=201)
def draft_debit_limit_policy(
    body: DebitLimitPolicyDraft, request: Request, idempotency_key: IdempotencyKey
) -> DebitLimitPolicyView | JSONResponse:
    def run(session: Session) -> DebitLimitPolicyView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def draft() -> DebitLimitPolicyView:
            lock_debit_limit_policy_publication(session)
            latest_version = session.scalar(select(func.max(FinanceDebitLimitPolicy.version))) or 0
            if latest_version != body.expected_version:
                raise JourneyError("finance_policy_revision_conflict", 409)
            active = active_debit_limit_policy(session)
            if active is not None and body.time_zone != active.time_zone:
                raise JourneyError("finance_debit_limit_time_zone_locked", 409)
            policy_id = uuid4()
            version = latest_version + 1
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.policy.draft.created",
                resource_type="finance_policy",
                resource_id=policy_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "wallet_debit_limits", "version": version},
            )
            row = FinanceDebitLimitPolicy(
                id=policy_id,
                version=version,
                time_zone=body.time_zone,
                member_transaction_minor=int(body.member.transaction_minor),
                member_daily_minor=int(body.member.daily_minor),
                member_monthly_minor=int(body.member.monthly_minor),
                organization_transaction_minor=int(body.organization.transaction_minor),
                organization_daily_minor=int(body.organization.daily_minor),
                organization_monthly_minor=int(body.organization.monthly_minor),
                created_audit_id=audit.id,
            )
            session.add(row)
            session.flush()
            return _view(row)

        return command(
            request,
            session,
            lambda: _change_policy(
                workflow,
                actor,
                key=idempotency_key,
                operation="finance.debit_limits.draft.create",
                payload=body.model_dump(mode="json"),
                status=201,
                change=draft,
            ),
        )

    return execute(request, run)


@router.post("/{policy_id}/publish", response_model=DebitLimitPolicyView)
def publish_debit_limit_policy(
    policy_id: UUID,
    body: DebitLimitPolicyPublication,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> DebitLimitPolicyView | JSONResponse:
    def run(session: Session) -> DebitLimitPolicyView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def publish() -> DebitLimitPolicyView:
            lock_debit_limit_policy_publication(session)
            row = session.get(FinanceDebitLimitPolicy, policy_id)
            if row is None:
                raise JourneyError("finance_policy_unavailable", 404)
            latest_version = session.scalar(select(func.max(FinanceDebitLimitPolicy.version)))
            if (
                row.published_at is not None
                or row.version != body.expected_version
                or row.version != latest_version
            ):
                raise JourneyError("finance_policy_revision_conflict", 409)
            active = active_debit_limit_policy(session)
            if active is not None and row.time_zone != active.time_zone:
                raise JourneyError("finance_debit_limit_time_zone_locked", 409)
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.policy.published",
                resource_type="finance_policy",
                resource_id=policy_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "wallet_debit_limits", "version": row.version},
            )
            row.published_at = session.execute(select(func.clock_timestamp())).scalar_one()
            row.published_audit_id = audit.id
            session.flush()
            return _view(row)

        return command(
            request,
            session,
            lambda: _change_policy(
                workflow,
                actor,
                key=idempotency_key,
                operation="finance.debit_limits.publish",
                payload={"policy_id": str(policy_id), **body.model_dump(mode="json")},
                status=200,
                change=publish,
            ),
        )

    return execute(request, run)
