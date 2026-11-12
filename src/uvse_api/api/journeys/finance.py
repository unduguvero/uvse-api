"""Read-only audience and assignment scoped finance overview and statements."""

import hashlib
import json
from datetime import datetime, timedelta
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, StrictInt
from sqlalchemy import case, func, select, text
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.models import (
    FinanceApprovalPolicy,
    FinanceApprovalTier,
    FinanceFeePolicy,
    FinanceQuote,
)
from uvse_api.domains.finance.policies.service import (
    ApprovalTierValue,
    calculate_withdrawal_quote,
    required_source_approvals,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import (
    ensure_organization_wallet,
    ensure_personal_wallet,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.organizations.contracts import (
    MembershipSnapshot,
    OrganizationKind,
    OrganizationScope,
)
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Finance"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 422, 429, 503)},
)
_FINANCE_POLICY_LOCK = 438_170_112


class FinanceWalletView(Contract):
    wallet_id: UUID
    owner_kind: Literal["personal", "cbo", "group"]
    organization_id: UUID | None
    organization_name: str | None
    currency: Literal["KES"]
    posted_minor: Annotated[str, Field(pattern=r"^(0|[1-9][0-9]*)$")]
    held_minor: Annotated[str, Field(pattern=r"^(0|[1-9][0-9]*)$")]
    available_minor: Annotated[str, Field(pattern=r"^(0|[1-9][0-9]*)$")]
    version: int


class FinanceStatementItem(Contract):
    entry_id: UUID
    posted_at: datetime
    direction: Literal["debit", "credit"]
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]*$")]
    operation: str


class FinanceMetricsView(Contract):
    period_days: Literal[30] = 30
    inflow_minor: Annotated[str, Field(pattern=r"^(0|[1-9][0-9]*)$")]
    outflow_minor: Annotated[str, Field(pattern=r"^(0|[1-9][0-9]*)$")]


class FinanceOverviewResponse(Contract):
    wallet: FinanceWalletView
    metrics: FinanceMetricsView
    items: list[FinanceStatementItem]
    next_cursor: UUID | None


class FinanceQuoteRequest(Contract):
    operation: Literal["internal_transfer", "withdrawal"]
    source_wallet_id: UUID
    destination_wallet_id: UUID | None = None
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]


class FinanceQuoteResponse(Contract):
    quote_id: UUID
    operation: Literal["internal_transfer", "withdrawal"]
    currency: Literal["KES"] = "KES"
    source_wallet_id: UUID
    destination_wallet_id: UUID | None
    amount_minor: str
    platform_fee_minor: str
    provider_charge_minor: str
    total_debit_minor: str
    fee_policy_version: int
    approval_policy_version: int
    required_source_approvals: int
    snapshot_digest: str
    state: Literal["issued", "expired", "invalidated", "consumed"]
    created_at: datetime
    expires_at: datetime


class FinanceQuoteValidation(Contract):
    valid: bool
    reason: Literal["current", "expired", "policy_changed", "authorization_changed"]


class FinanceFeePolicyDraftRequest(Contract):
    expected_version: Annotated[StrictInt, Field(ge=1)]
    threshold_minor: Annotated[StrictInt, Field(ge=0, le=MAX_MINOR_UNITS)]
    rate_basis_points: Annotated[StrictInt, Field(ge=0, le=10_000)]


class FinanceApprovalTierInput(Contract):
    minimum_amount_minor: Annotated[StrictInt, Field(ge=0, le=MAX_MINOR_UNITS)]
    additional_approvals: Annotated[StrictInt, Field(ge=0, le=10)]


class FinanceApprovalTierView(Contract):
    minimum_amount_minor: str
    additional_approvals: int


class FinanceApprovalPolicyDraftRequest(Contract):
    expected_version: Annotated[StrictInt, Field(ge=1)]
    tiers: Annotated[list[FinanceApprovalTierInput], Field(min_length=1, max_length=32)]


class FinancePolicyPublishRequest(Contract):
    expected_version: Annotated[StrictInt, Field(ge=1)]


class FinancePolicyVersionResponse(Contract):
    policy_id: UUID
    policy_type: Literal["fee", "approval"]
    version: int
    state: Literal["draft", "published"]
    effective_at: datetime | None


class FinancePolicyHistoryItem(Contract):
    policy_id: UUID
    policy_type: Literal["fee", "approval"]
    version: int
    state: Literal["draft", "published", "retired"]
    effective_at: datetime | None
    threshold_minor: str | None = None
    rate_basis_points: int | None = None
    tiers: list[FinanceApprovalTierView] = Field(default_factory=list)


class FinancePolicyHistoryResponse(Contract):
    items: list[FinancePolicyHistoryItem]


def _overview(
    request: Request,
    response: Response,
    audience: Audience,
    cursor: UUID | None,
    limit: int,
    organization_id: UUID | None = None,
    search: str | None = None,
    direction: Literal["debit", "credit"] | None = None,
) -> FinanceOverviewResponse | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceOverviewResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(audience, business=True)
        workflow.budget("finance_read", str(actor.user_id), limit=60)

        def read() -> FinanceOverviewResponse:
            selected = workflow.session_view(actor)
            if audience == Audience.CLIENT:
                if selected.membership_id is None:
                    raise PermissionError("finance_wallet_scope_denied")
                wallet = session.scalar(
                    select(FinanceWallet).where(FinanceWallet.identity_id == actor.user_id)
                )
                if wallet is None:
                    wallet = ensure_personal_wallet(session, identity_id=actor.user_id)
                    append_audit(
                        session,
                        actor_type="user",
                        actor_id=actor.user_id,
                        action="finance.wallet.provisioned",
                        resource_type="finance_wallet",
                        resource_id=wallet.id,
                        request_id=workflow.request_id,
                        outcome="success",
                        details={"purpose": "personal"},
                    )
                owner_kind: Literal["personal", "cbo", "group"] = "personal"
                wallet_organization_id, organization_name = None, None
            else:
                target_id = organization_id or selected.organization_id
                if target_id is None:
                    raise PermissionError("finance_wallet_scope_denied")
                scope = workflow.organizations.scope(target_id, lock=True)
                if scope is None or scope.kind not in {
                    OrganizationKind.CBO,
                    OrganizationKind.GROUP,
                }:
                    raise PermissionError("finance_wallet_scope_denied")
                if not workflow.authorizer.authorize(
                    actor,
                    "organizations.read",
                    ResourceScope(
                        "organization",
                        resource_id=scope.organization_id,
                        organization_id=scope.organization_id,
                        tenant_id=scope.foundation_id,
                    ),
                ):
                    raise PermissionError("finance_wallet_scope_denied")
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
                owner_kind = "cbo" if scope.kind == OrganizationKind.CBO else "group"
                wallet_organization_id, organization_name = scope.organization_id, scope.name

            balance = session.get(FinanceWalletBalance, wallet.id)
            if balance is None:
                raise JourneyError("finance_wallet_balance_unavailable", 503)
            statement = (
                select(FinanceJournalEntry, FinanceJournalBatch)
                .join(
                    FinanceJournalBatch,
                    FinanceJournalBatch.id == FinanceJournalEntry.journal_batch_id,
                )
                .where(FinanceJournalEntry.account_id == wallet.ledger_account_id)
                .order_by(FinanceJournalBatch.posted_at.desc(), FinanceJournalEntry.id.desc())
            )
            if cursor is not None:
                cursor_row = session.execute(
                    select(FinanceJournalEntry, FinanceJournalBatch)
                    .join(
                        FinanceJournalBatch,
                        FinanceJournalBatch.id == FinanceJournalEntry.journal_batch_id,
                    )
                    .where(
                        FinanceJournalEntry.id == cursor,
                        FinanceJournalEntry.account_id == wallet.ledger_account_id,
                    )
                ).one_or_none()
                if cursor_row is None:
                    raise JourneyError("finance_cursor_invalid", 422)
                cursor_entry, cursor_batch = cursor_row
                statement = statement.where(
                    (FinanceJournalBatch.posted_at < cursor_batch.posted_at)
                    | (
                        (FinanceJournalBatch.posted_at == cursor_batch.posted_at)
                        & (FinanceJournalEntry.id < cursor_entry.id)
                    )
                )
            if search:
                escaped = search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                statement = statement.where(
                    FinanceJournalBatch.source_type.ilike(f"%{escaped}%", escape="\\")
                )
            if direction is not None:
                statement = statement.where(FinanceJournalEntry.direction == direction)
            rows = session.execute(statement.limit(limit + 1)).all()
            has_more = len(rows) > limit
            rows = rows[:limit]
            observed_at = session.scalar(select(func.clock_timestamp()))
            if observed_at is None:
                raise JourneyError("finance_clock_unavailable", 503)
            period_start = observed_at - timedelta(days=30)
            metrics = session.execute(
                select(
                    func.coalesce(
                        func.sum(
                            case(
                                (
                                    FinanceJournalEntry.direction == "credit",
                                    FinanceJournalEntry.amount_minor,
                                ),
                                else_=0,
                            )
                        ),
                        0,
                    ),
                    func.coalesce(
                        func.sum(
                            case(
                                (
                                    FinanceJournalEntry.direction == "debit",
                                    FinanceJournalEntry.amount_minor,
                                ),
                                else_=0,
                            )
                        ),
                        0,
                    ),
                )
                .join(
                    FinanceJournalBatch,
                    FinanceJournalBatch.id == FinanceJournalEntry.journal_batch_id,
                )
                .where(
                    FinanceJournalEntry.account_id == wallet.ledger_account_id,
                    FinanceJournalBatch.posted_at >= period_start,
                )
            ).one()
            return FinanceOverviewResponse(
                wallet=FinanceWalletView(
                    wallet_id=wallet.id,
                    owner_kind=owner_kind,
                    organization_id=wallet_organization_id,
                    organization_name=organization_name,
                    currency="KES",
                    posted_minor=str(balance.posted_minor),
                    held_minor=str(balance.held_minor),
                    available_minor=str(balance.posted_minor - balance.held_minor),
                    version=balance.version,
                ),
                metrics=FinanceMetricsView(
                    inflow_minor=str(metrics[0]), outflow_minor=str(metrics[1])
                ),
                items=[
                    FinanceStatementItem(
                        entry_id=entry.id,
                        posted_at=batch.posted_at,
                        direction="debit" if entry.direction == "debit" else "credit",
                        amount_minor=str(entry.amount_minor),
                        operation=batch.source_type,
                    )
                    for entry, batch in rows
                ],
                next_cursor=rows[-1][0].id if has_more and rows else None,
            )

        return command(request, session, read)

    return execute(request, run)


def _quote_view(row: FinanceQuote) -> FinanceQuoteResponse:
    return FinanceQuoteResponse(
        quote_id=row.id,
        operation=cast(Literal["internal_transfer", "withdrawal"], row.operation),
        source_wallet_id=row.source_wallet_id,
        destination_wallet_id=row.destination_wallet_id,
        amount_minor=str(row.amount_minor),
        platform_fee_minor=str(row.platform_fee_minor),
        provider_charge_minor=str(row.provider_charge_minor),
        total_debit_minor=str(row.total_debit_minor),
        fee_policy_version=row.fee_policy_version,
        approval_policy_version=row.approval_policy_version,
        required_source_approvals=row.required_source_approvals,
        snapshot_digest=row.snapshot_digest,
        state=cast(Literal["issued", "expired", "invalidated", "consumed"], row.state),
        created_at=row.created_at,
        expires_at=row.expires_at,
    )


def _active_policies(
    session: Session, *, now: datetime
) -> tuple[FinanceFeePolicy, FinanceApprovalPolicy]:
    session.execute(
        text("SELECT pg_advisory_xact_lock_shared(:key)"), {"key": _FINANCE_POLICY_LOCK}
    )
    fee = session.scalar(
        select(FinanceFeePolicy)
        .where(
            FinanceFeePolicy.policy_key == "kes.withdrawal.platform",
            FinanceFeePolicy.state == "published",
            FinanceFeePolicy.effective_at <= now,
        )
        .order_by(FinanceFeePolicy.version.desc())
        .limit(1)
    )
    approvals = session.scalar(
        select(FinanceApprovalPolicy)
        .where(
            FinanceApprovalPolicy.policy_key == "finance.organization.source_approval",
            FinanceApprovalPolicy.state == "published",
            FinanceApprovalPolicy.effective_at <= now,
        )
        .order_by(FinanceApprovalPolicy.version.desc())
        .limit(1)
    )
    if fee is None or approvals is None:
        raise JourneyError("finance_policy_unavailable", 503)
    return fee, approvals


def _selected_member_scope(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, now: datetime
) -> MembershipSnapshot:
    view = workflow.session_view(actor)
    if view.membership_id is None:
        raise JourneyError("finance_wallet_scope_denied", 403)
    membership = workflow.organizations.membership(view.membership_id, actor.user_id, now=now)
    if membership is None:
        raise JourneyError("finance_wallet_scope_denied", 403)
    return membership


def _authorize_quote_source(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    source: FinanceWallet,
    membership: MembershipSnapshot,
    now: datetime,
) -> OrganizationScope | None:
    user_id = actor.user_id
    if source.state != "active":
        raise JourneyError("finance_wallet_unavailable", 409)
    if source.identity_id is not None:
        if source.identity_id != user_id or source.organization_id is not None:
            raise JourneyError("finance_wallet_scope_denied", 403)
        action = "finance.quote.personal.create"
        scope_id = membership.scope.organization_id
        resource = ResourceScope(
            "membership",
            resource_id=membership.id,
            organization_id=scope_id,
            tenant_id=membership.scope.foundation_id,
        )
        if not workflow.authorizer.authorize(actor, action, resource):
            raise JourneyError("finance_wallet_scope_denied", 403)
        return None

    organization_id = source.organization_id
    if organization_id is None or organization_id not in {
        membership.cbo_id,
        membership.group_id,
    }:
        raise JourneyError("finance_wallet_scope_denied", 403)
    scope = workflow.organizations.scope(organization_id, lock=True)
    if scope is None or scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}:
        raise JourneyError("finance_wallet_scope_denied", 403)
    appointment = workflow.organizations.executive_appointment(
        membership.id, user_id, organization_id, now=now, lock=True
    )
    if appointment is None:
        raise JourneyError("finance_executive_required", 403)
    resource = ResourceScope(
        "membership",
        resource_id=membership.id,
        organization_id=scope.organization_id,
        tenant_id=scope.foundation_id,
    )
    if not workflow.authorizer.authorize(actor, "finance.quote.organization.create", resource):
        raise JourneyError("finance_wallet_scope_denied", 403)
    return scope


def _quote_command(
    session: Session,
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    body: FinanceQuoteRequest,
) -> FinanceQuote:
    now = session.scalar(select(func.clock_timestamp()))
    if now is None:
        raise JourneyError("finance_clock_unavailable", 503)
    try:
        amount = int(body.amount_minor)
    except ValueError:
        raise JourneyError("finance_amount_invalid", 422) from None
    if not 1 <= amount <= MAX_MINOR_UNITS:
        raise JourneyError("finance_amount_invalid", 422)
    if (body.operation == "withdrawal") != (body.destination_wallet_id is None):
        raise JourneyError("finance_destination_invalid", 422)

    membership = _selected_member_scope(workflow, actor, now)
    source = session.scalar(
        select(FinanceWallet)
        .where(FinanceWallet.id == body.source_wallet_id)
        .with_for_update(read=True)
    )
    if source is None:
        raise JourneyError("finance_wallet_unavailable", 404)
    source_scope = _authorize_quote_source(workflow, actor, source, membership, now)
    destination: FinanceWallet | None = None
    if body.destination_wallet_id is not None:
        destination = session.scalar(
            select(FinanceWallet)
            .where(FinanceWallet.id == body.destination_wallet_id)
            .with_for_update(read=True)
        )
        if (
            destination is None
            or destination.state != "active"
            or destination.organization_id is None
        ):
            raise JourneyError("finance_destination_invalid", 422)
        if destination.id == source.id:
            raise JourneyError("finance_destination_invalid", 422)
        destination_scope = workflow.organizations.scope(destination.organization_id, lock=True)
        if destination_scope is None or destination_scope.kind not in {
            OrganizationKind.CBO,
            OrganizationKind.GROUP,
        }:
            raise JourneyError("finance_destination_invalid", 422)
        source_is_personal_to_membership = (
            source.identity_id == actor.user_id
            and destination_scope.organization_id in {membership.cbo_id, membership.group_id}
        )
        source_is_group_to_cbo = (
            source_scope is not None
            and source_scope.kind == OrganizationKind.GROUP
            and destination_scope.organization_id == membership.cbo_id
        )
        source_is_cbo_to_group = (
            source_scope is not None
            and source_scope.kind == OrganizationKind.CBO
            and destination_scope.organization_id == membership.group_id
        )
        if not (
            source_is_personal_to_membership or source_is_group_to_cbo or source_is_cbo_to_group
        ):
            raise JourneyError("finance_destination_invalid", 422)

    fee_policy, approval_policy = _active_policies(session, now=now)
    if body.operation == "withdrawal":
        fee = calculate_withdrawal_quote(
            amount,
            threshold_minor=fee_policy.threshold_minor,
            rate_basis_points=fee_policy.rate_basis_points,
        )
        fee_minor, provider_minor, total = (
            fee.platform_fee_minor,
            fee.provider_charge_minor,
            fee.total_debit_minor,
        )
        if source.identity_id is not None:
            approvals = 0
        else:
            if source_scope is None:
                raise JourneyError("finance_withdrawal_wallet_invalid", 422)
            tiers = tuple(
                ApprovalTierValue(row.minimum_amount_minor, row.additional_approvals)
                for row in session.scalars(
                    select(FinanceApprovalTier)
                    .where(FinanceApprovalTier.policy_id == approval_policy.id)
                    .order_by(FinanceApprovalTier.minimum_amount_minor)
                )
            )
            approvals = required_source_approvals(amount, tiers)
    else:
        if destination is None:
            raise JourneyError("finance_transfer_wallet_invalid", 422)
        if source.identity_id is not None:
            approvals = 0
        else:
            tiers = tuple(
                ApprovalTierValue(row.minimum_amount_minor, row.additional_approvals)
                for row in session.scalars(
                    select(FinanceApprovalTier)
                    .where(FinanceApprovalTier.policy_id == approval_policy.id)
                    .order_by(FinanceApprovalTier.minimum_amount_minor)
                )
            )
            approvals = required_source_approvals(amount, tiers)
        fee_minor, provider_minor, total = 0, 0, amount

    stable = {
        "operation": body.operation,
        "source_wallet_id": str(source.id),
        "destination_wallet_id": str(destination.id) if destination else None,
        "amount_minor": amount,
        "platform_fee_minor": fee_minor,
        "provider_charge_minor": provider_minor,
        "total_debit_minor": total,
        "fee_policy_id": str(fee_policy.id),
        "fee_policy_version": fee_policy.version,
        "approval_policy_id": str(approval_policy.id),
        "approval_policy_version": approval_policy.version,
        "required_source_approvals": approvals,
    }
    digest = hashlib.sha256(
        json.dumps(stable, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    quote_id = uuid4()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="finance.quote.created",
        resource_type="finance_quote",
        resource_id=quote_id,
        request_id=workflow.request_id,
        outcome="success",
        details={"purpose": "finance_quote", "version": fee_policy.version},
    )
    row = FinanceQuote(
        id=quote_id,
        actor_id=actor.user_id,
        source_wallet_id=source.id,
        destination_wallet_id=destination.id if destination else None,
        operation=body.operation,
        amount_minor=amount,
        platform_fee_minor=fee_minor,
        provider_charge_minor=provider_minor,
        total_debit_minor=total,
        fee_policy_id=fee_policy.id,
        approval_policy_id=approval_policy.id,
        fee_policy_version=fee_policy.version,
        approval_policy_version=approval_policy.version,
        required_source_approvals=approvals,
        snapshot_digest=digest,
        audit_record_id=audit.id,
        expires_at=now + timedelta(minutes=5),
    )
    session.add(row)
    session.flush()
    return row


def _invalidate_quote(
    session: Session,
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    row: FinanceQuote,
    *,
    state: Literal["expired", "invalidated"],
    reason: Literal["expired", "policy_changed", "authorization_changed"],
) -> None:
    append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="finance.quote.invalidated",
        resource_type="finance_quote",
        resource_id=row.id,
        request_id=workflow.request_id,
        outcome="success",
        details={"state": state, "reason_code": reason},
    )
    row.state = state
    row.invalidation_reason = reason


def _invalidate_outstanding_quotes(
    session: Session,
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    *,
    now: datetime,
) -> None:
    rows = session.scalars(
        select(FinanceQuote)
        .where(FinanceQuote.state == "issued", FinanceQuote.expires_at > now)
        .order_by(FinanceQuote.id)
        .with_for_update()
    )
    for row in rows:
        _invalidate_quote(
            session,
            workflow,
            actor,
            row,
            state="invalidated",
            reason="policy_changed",
        )


@router.post("/client/finance/quotes", response_model=FinanceQuoteResponse, status_code=201)
def create_client_finance_quote(
    body: FinanceQuoteRequest,
    request: Request,
    response: Response,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> FinanceQuoteResponse | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceQuoteResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_quote_create", str(actor.user_id), limit=10)

        def create() -> FinanceQuoteResponse:
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.quote.create",
                    key=idempotency_key,
                    payload=body.model_dump(mode="json"),
                    command=lambda current: StoredResult(
                        201,
                        _quote_view(_quote_command(current, workflow, actor, body)).model_dump(
                            mode="json"
                        ),
                    ),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return FinanceQuoteResponse.model_validate(stored.body)

        return command(request, session, create)

    return execute(request, run)


@router.get("/client/finance/quotes/{quote_id}", response_model=FinanceQuoteResponse)
def read_client_finance_quote(
    quote_id: UUID,
    request: Request,
    response: Response,
) -> FinanceQuoteResponse | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceQuoteResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_quote_read", str(actor.user_id), limit=30)

        def read() -> FinanceQuoteResponse:
            row = session.scalar(
                select(FinanceQuote).where(
                    FinanceQuote.id == quote_id, FinanceQuote.actor_id == actor.user_id
                )
            )
            if row is None:
                raise JourneyError("finance_quote_unavailable", 404)
            return _quote_view(row)

        return command(request, session, read)

    return execute(request, run)


@router.post("/client/finance/quotes/{quote_id}/validate", response_model=FinanceQuoteValidation)
def validate_client_finance_quote(
    quote_id: UUID,
    request: Request,
    response: Response,
) -> FinanceQuoteValidation | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceQuoteValidation | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_quote_validate", str(actor.user_id), limit=20)

        def validate() -> FinanceQuoteValidation:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            fee, approvals = _active_policies(session, now=now)
            row = session.scalar(
                select(FinanceQuote)
                .where(FinanceQuote.id == quote_id, FinanceQuote.actor_id == actor.user_id)
                .with_for_update()
            )
            if row is None:
                raise JourneyError("finance_quote_unavailable", 404)
            if row.state != "issued":
                return FinanceQuoteValidation(
                    valid=False,
                    reason=cast(
                        Literal["expired", "policy_changed", "authorization_changed"],
                        row.invalidation_reason or "expired",
                    ),
                )
            if row.expires_at <= now:
                _invalidate_quote(
                    session,
                    workflow,
                    actor,
                    row,
                    state="expired",
                    reason="expired",
                )
                return FinanceQuoteValidation(valid=False, reason="expired")
            if fee.id != row.fee_policy_id or approvals.id != row.approval_policy_id:
                _invalidate_quote(
                    session,
                    workflow,
                    actor,
                    row,
                    state="invalidated",
                    reason="policy_changed",
                )
                return FinanceQuoteValidation(valid=False, reason="policy_changed")
            try:
                membership = _selected_member_scope(workflow, actor, now)
                source = session.scalar(
                    select(FinanceWallet).where(FinanceWallet.id == row.source_wallet_id)
                )
                if source is None:
                    raise JourneyError("finance_wallet_unavailable", 404)
                _authorize_quote_source(workflow, actor, source, membership, now)
            except JourneyError as error:
                if error.status not in {403, 404, 409}:
                    raise
                _invalidate_quote(
                    session,
                    workflow,
                    actor,
                    row,
                    state="invalidated",
                    reason="authorization_changed",
                )
                return FinanceQuoteValidation(valid=False, reason="authorization_changed")
            return FinanceQuoteValidation(valid=True, reason="current")

        return command(request, session, validate)

    return execute(request, run)


def _require_finance_policy_admin(workflow: CompletionWorkflow, actor: AuthenticatedActor) -> None:
    resource = ResourceScope("finance_policy")
    if not workflow.authorizer.authorize(actor, "finance.policy.manage", resource):
        raise JourneyError("finance_policy_access_denied", 403)
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)


@router.get("/admin/finance/policies", response_model=FinancePolicyHistoryResponse)
def read_finance_policy_history(request: Request) -> FinancePolicyHistoryResponse | JSONResponse:
    def run(session: Session) -> FinancePolicyHistoryResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> FinancePolicyHistoryResponse:
            if not workflow.authorizer.authorize(
                actor, "finance.policy.manage", ResourceScope("finance_policy")
            ):
                raise JourneyError("finance_policy_access_denied", 403)
            fees = session.scalars(
                select(FinanceFeePolicy)
                .where(FinanceFeePolicy.policy_key == "kes.withdrawal.platform")
                .order_by(FinanceFeePolicy.version.desc())
                .limit(50)
            )
            approvals = session.scalars(
                select(FinanceApprovalPolicy)
                .where(FinanceApprovalPolicy.policy_key == "finance.organization.source_approval")
                .order_by(FinanceApprovalPolicy.version.desc())
                .limit(50)
            )
            items = [
                FinancePolicyHistoryItem(
                    policy_id=row.id,
                    policy_type="fee",
                    version=row.version,
                    state=cast(Literal["draft", "published", "retired"], row.state),
                    effective_at=row.effective_at,
                    threshold_minor=str(row.threshold_minor),
                    rate_basis_points=row.rate_basis_points,
                )
                for row in fees
            ]
            for row in approvals:
                tiers = session.scalars(
                    select(FinanceApprovalTier)
                    .where(FinanceApprovalTier.policy_id == row.id)
                    .order_by(FinanceApprovalTier.minimum_amount_minor)
                )
                items.append(
                    FinancePolicyHistoryItem(
                        policy_id=row.id,
                        policy_type="approval",
                        version=row.version,
                        state=cast(Literal["draft", "published", "retired"], row.state),
                        effective_at=row.effective_at,
                        tiers=[
                            FinanceApprovalTierView(
                                minimum_amount_minor=str(tier.minimum_amount_minor),
                                additional_approvals=tier.additional_approvals,
                            )
                            for tier in tiers
                        ],
                    )
                )
            return FinancePolicyHistoryResponse(items=items)

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/admin/finance/policies/fee/drafts",
    response_model=FinancePolicyVersionResponse,
    status_code=201,
)
def create_finance_fee_policy_draft(
    body: FinanceFeePolicyDraftRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> FinancePolicyVersionResponse | JSONResponse:
    def run(session: Session) -> FinancePolicyVersionResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def create_policy() -> FinancePolicyVersionResponse:
            _require_finance_policy_admin(workflow, actor)
            session.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": _FINANCE_POLICY_LOCK}
            )
            latest = session.scalar(
                select(FinanceFeePolicy)
                .where(FinanceFeePolicy.policy_key == "kes.withdrawal.platform")
                .order_by(FinanceFeePolicy.version.desc())
                .limit(1)
                .with_for_update()
            )
            if latest is None:
                raise JourneyError("finance_policy_unavailable", 503)
            if latest.version != body.expected_version:
                raise JourneyError("finance_policy_revision_conflict", 409)
            policy_id = uuid4()
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.policy.draft.created",
                resource_type="finance_policy",
                resource_id=policy_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "withdrawal_fee", "version": latest.version + 1},
            )
            row = FinanceFeePolicy(
                id=policy_id,
                policy_key="kes.withdrawal.platform",
                version=latest.version + 1,
                state="draft",
                threshold_minor=body.threshold_minor,
                rate_basis_points=body.rate_basis_points,
                provider_charge_minor=0,
                fee_basis="full_payout",
                rounding="half_up",
                created_by=actor.user_id,
                created_audit_record_id=audit.id,
            )
            session.add(row)
            session.flush()
            return FinancePolicyVersionResponse(
                policy_id=row.id,
                policy_type="fee",
                version=row.version,
                state="draft",
                effective_at=None,
            )

        def create() -> FinancePolicyVersionResponse:
            _require_finance_policy_admin(workflow, actor)
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.policy.fee.draft.create",
                    key=idempotency_key,
                    payload=body.model_dump(mode="json"),
                    command=lambda current: StoredResult(
                        201, create_policy().model_dump(mode="json")
                    ),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return FinancePolicyVersionResponse.model_validate(stored.body)

        return command(request, session, create)

    return execute(request, run)


@router.post(
    "/admin/finance/policies/approval/drafts",
    response_model=FinancePolicyVersionResponse,
    status_code=201,
)
def create_finance_approval_policy_draft(
    body: FinanceApprovalPolicyDraftRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> FinancePolicyVersionResponse | JSONResponse:
    def run(session: Session) -> FinancePolicyVersionResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def create_policy() -> FinancePolicyVersionResponse:
            _require_finance_policy_admin(workflow, actor)
            session.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": _FINANCE_POLICY_LOCK}
            )
            tiers = tuple(
                ApprovalTierValue(item.minimum_amount_minor, item.additional_approvals)
                for item in body.tiers
            )
            try:
                required_source_approvals(1, tiers)
            except ValueError:
                raise JourneyError("finance_approval_tiers_invalid", 422) from None
            latest = session.scalar(
                select(FinanceApprovalPolicy)
                .where(FinanceApprovalPolicy.policy_key == "finance.organization.source_approval")
                .order_by(FinanceApprovalPolicy.version.desc())
                .limit(1)
                .with_for_update()
            )
            if latest is None:
                raise JourneyError("finance_policy_unavailable", 503)
            if latest.version != body.expected_version:
                raise JourneyError("finance_policy_revision_conflict", 409)
            policy_id = uuid4()
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.policy.draft.created",
                resource_type="finance_policy",
                resource_id=policy_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "source_approvals", "version": latest.version + 1},
            )
            row = FinanceApprovalPolicy(
                id=policy_id,
                policy_key="finance.organization.source_approval",
                version=latest.version + 1,
                state="draft",
                created_by=actor.user_id,
                created_audit_record_id=audit.id,
            )
            session.add(row)
            session.flush()
            session.add_all(
                FinanceApprovalTier(
                    policy_id=row.id,
                    minimum_amount_minor=tier.minimum_amount_minor,
                    additional_approvals=tier.additional_approvals,
                )
                for tier in tiers
            )
            session.flush()
            return FinancePolicyVersionResponse(
                policy_id=row.id,
                policy_type="approval",
                version=row.version,
                state="draft",
                effective_at=None,
            )

        def create() -> FinancePolicyVersionResponse:
            _require_finance_policy_admin(workflow, actor)
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.policy.approval.draft.create",
                    key=idempotency_key,
                    payload=body.model_dump(mode="json"),
                    command=lambda current: StoredResult(
                        201, create_policy().model_dump(mode="json")
                    ),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return FinancePolicyVersionResponse.model_validate(stored.body)

        return command(request, session, create)

    return execute(request, run)


@router.post(
    "/admin/finance/policies/{policy_type}/{policy_id}/publish",
    response_model=FinancePolicyVersionResponse,
)
def publish_finance_policy(
    policy_type: Literal["fee", "approval"],
    policy_id: UUID,
    body: FinancePolicyPublishRequest,
    request: Request,
    idempotency_key: Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)],
) -> FinancePolicyVersionResponse | JSONResponse:
    def run(session: Session) -> FinancePolicyVersionResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def publish_policy() -> FinancePolicyVersionResponse:
            _require_finance_policy_admin(workflow, actor)
            session.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": _FINANCE_POLICY_LOCK}
            )
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            row: FinanceFeePolicy | FinanceApprovalPolicy | None
            if policy_type == "fee":
                row = session.scalar(
                    select(FinanceFeePolicy)
                    .where(FinanceFeePolicy.id == policy_id)
                    .with_for_update()
                )
                policy_name = "withdrawal_fee"
            else:
                row = session.scalar(
                    select(FinanceApprovalPolicy)
                    .where(FinanceApprovalPolicy.id == policy_id)
                    .with_for_update()
                )
                policy_name = "source_approvals"
            if row is None:
                raise JourneyError("finance_policy_unavailable", 404)
            if row.state != "draft":
                raise JourneyError("finance_policy_revision_conflict", 409)
            if row.version != body.expected_version:
                raise JourneyError("finance_policy_revision_conflict", 409)
            if policy_type == "approval":
                tiers = tuple(
                    ApprovalTierValue(item.minimum_amount_minor, item.additional_approvals)
                    for item in session.scalars(
                        select(FinanceApprovalTier)
                        .where(FinanceApprovalTier.policy_id == policy_id)
                        .order_by(FinanceApprovalTier.minimum_amount_minor)
                    )
                )
                try:
                    required_source_approvals(1, tiers)
                except ValueError:
                    raise JourneyError("finance_approval_tiers_invalid", 422) from None
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.policy.published",
                resource_type="finance_policy",
                resource_id=row.id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": policy_name, "version": row.version},
            )
            row.state = "published"
            row.published_at = now
            row.effective_at = now
            row.published_audit_record_id = audit.id
            session.flush()
            _invalidate_outstanding_quotes(session, workflow, actor, now=now)
            return FinancePolicyVersionResponse(
                policy_id=row.id,
                policy_type=policy_type,
                version=row.version,
                state="published",
                effective_at=now,
            )

        def publish() -> FinancePolicyVersionResponse:
            _require_finance_policy_admin(workflow, actor)
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.policy.publish",
                    key=idempotency_key,
                    payload={
                        "policy_type": policy_type,
                        "policy_id": str(policy_id),
                        **body.model_dump(mode="json"),
                    },
                    command=lambda current: StoredResult(
                        200, publish_policy().model_dump(mode="json")
                    ),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return FinancePolicyVersionResponse.model_validate(stored.body)

        return command(request, session, publish)

    return execute(request, run)


@router.get("/client/finance", response_model=FinanceOverviewResponse)
def read_client_finance(
    request: Request,
    response: Response,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    search: Annotated[str | None, Query(min_length=1, max_length=64)] = None,
    direction: Literal["debit", "credit"] | None = None,
) -> FinanceOverviewResponse | JSONResponse:
    return _overview(
        request, response, Audience.CLIENT, cursor, limit, search=search, direction=direction
    )


@router.get("/admin/finance", response_model=FinanceOverviewResponse)
def read_admin_finance(
    request: Request,
    response: Response,
    organization_id: UUID | None = None,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    search: Annotated[str | None, Query(min_length=1, max_length=64)] = None,
    direction: Literal["debit", "credit"] | None = None,
) -> FinanceOverviewResponse | JSONResponse:
    return _overview(
        request,
        response,
        Audience.ADMIN,
        cursor,
        limit,
        organization_id,
        search,
        direction,
    )
