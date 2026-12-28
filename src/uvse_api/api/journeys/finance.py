"""Read-only audience and assignment scoped finance overview and statements."""

import csv
import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from io import StringIO
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, Field, StrictInt, model_validator
from sqlalchemy import case, func, or_, select, text, true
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
    FinanceQuoteAllocation,
)
from uvse_api.domains.finance.policies.service import (
    ApprovalTierValue,
    calculate_withdrawal_quote,
    required_source_approvals,
)
from uvse_api.domains.finance.transfers.allocation import (
    allocate_by_amounts,
    allocate_by_basis_points,
)
from uvse_api.domains.finance.wallets.destinations import active_withdrawal_destination
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import (
    ensure_organization_wallet,
    ensure_personal_wallet,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.organizations.contracts import (
    MembershipSnapshot,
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
    tags=["Finance"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 422, 429, 503)},
)
_FINANCE_POLICY_LOCK = 438_170_112
MAX_APPROVAL_TTL_SECONDS = 2_147_483_647
_WALLET_EXPORT_LIMIT = 1000
_WALLET_EXPORT_PERIOD = timedelta(days=31)
_WALLET_OPERATION = re.compile(r"[a-z0-9_][a-z0-9_.-]{0,79}")


class FinanceWalletView(Contract):
    wallet_id: UUID
    account_number: str
    owner_kind: Literal["personal", "foundation", "branch", "cbo", "group"]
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


class FinanceTransferAllocationInput(Contract):
    destination_wallet_id: UUID | None = None
    destination_member_id: UUID | None = None
    amount_minor: Annotated[StrictInt, Field(ge=1, le=MAX_MINOR_UNITS)] | None = None
    basis_points: Annotated[StrictInt, Field(ge=1, le=10_000)] | None = None

    @model_validator(mode="after")
    def validate_destination_and_share(self) -> "FinanceTransferAllocationInput":
        if (self.destination_wallet_id is None) == (self.destination_member_id is None):
            raise ValueError("finance_destination_invalid")
        if (self.amount_minor is None) == (self.basis_points is None):
            raise ValueError("finance_transfer_allocation_value_invalid")
        return self


class FinanceQuoteRequest(Contract):
    operation: Literal["internal_transfer", "withdrawal"]
    source_wallet_id: UUID
    destination_wallet_id: UUID | None = None
    destination_member_id: UUID | None = None
    allocations: (
        Annotated[list[FinanceTransferAllocationInput], Field(min_length=2, max_length=100)] | None
    ) = None
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]
    recipient_phone: Annotated[str, Field(pattern=r"^\+254[17][0-9]{8}$", max_length=13)] | None = (
        None
    )

    @model_validator(mode="after")
    def validate_recipient(self) -> "FinanceQuoteRequest":
        if (self.operation == "withdrawal") != (self.recipient_phone is not None):
            raise ValueError("finance_withdrawal_recipient_required")
        if self.operation == "withdrawal" and (
            self.destination_wallet_id is not None
            or self.destination_member_id is not None
            or self.allocations is not None
        ):
            raise ValueError("finance_destination_invalid")
        if self.operation == "internal_transfer":
            destination_count = sum(
                (
                    self.destination_wallet_id is not None,
                    self.destination_member_id is not None,
                    self.allocations is not None,
                )
            )
            if destination_count != 1:
                raise ValueError("finance_destination_invalid")
        return self


class FinanceQuoteResponse(Contract):
    quote_id: UUID
    operation: Literal["internal_transfer", "withdrawal"]
    currency: Literal["KES"] = "KES"
    source_wallet_id: UUID
    destination_wallet_id: UUID | None
    destination_account_number: str | None = None
    allocations: list["FinanceQuoteAllocationView"] = Field(default_factory=list)
    recipient_preview: str | None = None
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


class FinanceQuoteAllocationView(Contract):
    destination_wallet_id: UUID
    account_number: str
    amount_minor: str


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
    approval_ttl_seconds: Annotated[StrictInt, Field(ge=1, le=MAX_APPROVAL_TTL_SECONDS)] = 259_200


class FinancePolicyPublishRequest(Contract):
    expected_version: Annotated[StrictInt, Field(ge=1)]


class FinancePolicyVersionResponse(Contract):
    policy_id: UUID
    policy_type: Literal["fee", "approval"]
    version: int
    state: Literal["draft", "published"]
    effective_at: datetime | None
    approval_ttl_seconds: int | None = None


class FinancePolicyHistoryItem(Contract):
    policy_id: UUID
    policy_type: Literal["fee", "approval"]
    version: int
    state: Literal["draft", "published", "retired"]
    effective_at: datetime | None
    threshold_minor: str | None = None
    rate_basis_points: int | None = None
    approval_ttl_seconds: int | None = None
    tiers: list[FinanceApprovalTierView] = Field(default_factory=list)


class FinancePolicyHistoryResponse(Contract):
    items: list[FinancePolicyHistoryItem]


@router.get(
    "/client/finance/wallet/statement.csv",
    response_class=Response,
    responses={200: {"content": {"text/csv": {"schema": {"type": "string"}}}}},
)
def export_client_wallet_statement(
    request: Request, start: AwareDatetime, end: AwareDatetime
) -> Response:
    """Download the selected Client's own posted wallet statement for a UTC time range."""

    def run(session: Session) -> Response:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_wallet_statement_export", str(actor.user_id), limit=12)

        def read() -> Response:
            if workflow.session_view(actor).membership_id is None:
                raise PermissionError("finance_wallet_scope_denied")
            try:
                period_start = start.astimezone(UTC)
                period_end = end.astimezone(UTC)
            except (OverflowError, ValueError):
                raise JourneyError("finance_wallet_statement_period_invalid", 422) from None
            if not timedelta(0) < period_end - period_start <= _WALLET_EXPORT_PERIOD:
                raise JourneyError("finance_wallet_statement_period_invalid", 422)
            observed_at: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
            if period_end > observed_at:
                raise JourneyError("finance_wallet_statement_period_invalid", 422)
            wallet = session.scalar(
                select(FinanceWallet).where(
                    FinanceWallet.identity_id == actor.user_id,
                    FinanceWallet.purpose == "personal",
                    FinanceWallet.currency == "KES",
                )
            )
            if wallet is None:
                raise JourneyError("finance_wallet_unavailable", 404)

            ledger = (
                select(
                    FinanceJournalEntry.id.label("entry_id"),
                    FinanceJournalEntry.direction,
                    FinanceJournalEntry.amount_minor,
                    FinanceJournalBatch.posted_at,
                    FinanceJournalBatch.source_type.label("operation"),
                )
                .join(
                    FinanceJournalBatch,
                    FinanceJournalBatch.id == FinanceJournalEntry.journal_batch_id,
                )
                .where(
                    FinanceJournalEntry.account_id == wallet.ledger_account_id,
                    FinanceJournalBatch.posted_at < period_end,
                )
                .cte("wallet_statement_ledger")
            )
            opening = (
                select(
                    func.coalesce(
                        func.sum(
                            case(
                                (ledger.c.direction == "credit", ledger.c.amount_minor),
                                else_=-ledger.c.amount_minor,
                            )
                        ),
                        0,
                    ).label("amount_minor")
                )
                .where(ledger.c.posted_at < period_start)
                .cte("wallet_statement_opening")
            )
            period = (
                select(ledger)
                .where(ledger.c.posted_at >= period_start)
                .order_by(ledger.c.posted_at, ledger.c.entry_id)
                .limit(_WALLET_EXPORT_LIMIT + 1)
                .cte("wallet_statement_period")
            )
            rows = session.execute(
                select(
                    opening.c.amount_minor.label("opening_minor"),
                    period.c.entry_id,
                    period.c.posted_at,
                    period.c.direction,
                    period.c.amount_minor,
                    period.c.operation,
                )
                .select_from(opening)
                .outerjoin(period, true())
                .order_by(period.c.posted_at, period.c.entry_id)
            ).all()
            if len(rows) > _WALLET_EXPORT_LIMIT:
                raise JourneyError("finance_wallet_statement_too_many_entries", 422)

            output = StringIO(newline="")
            writer = csv.writer(output)
            writer.writerow(
                (
                    "record_type",
                    "entry_id",
                    "posted_at_utc",
                    "direction",
                    "amount_minor",
                    "currency",
                    "operation",
                )
            )
            balance = int(rows[0].opening_minor)
            writer.writerow(("opening", "", period_start.isoformat(), "", balance, "KES", ""))
            entry_count = 0
            for row in rows:
                if row.entry_id is None:
                    continue
                amount = int(row.amount_minor)
                balance += amount if row.direction == "credit" else -amount
                writer.writerow(
                    (
                        "entry",
                        row.entry_id,
                        row.posted_at.astimezone(UTC).isoformat(),
                        row.direction,
                        amount,
                        "KES",
                        row.operation if _WALLET_OPERATION.fullmatch(row.operation) else "other",
                    )
                )
                entry_count += 1
            writer.writerow(("closing", "", period_end.isoformat(), "", balance, "KES", ""))
            append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.wallet.statement_exported",
                resource_type="finance_wallet",
                resource_id=wallet.id,
                request_id=workflow.request_id,
                outcome="success",
                details={"count": entry_count},
            )
            return Response(
                output.getvalue(),
                media_type="text/csv",
                headers={
                    "Cache-Control": "no-store",
                    "Content-Disposition": 'attachment; filename="wallet-statement.csv"',
                    "Pragma": "no-cache",
                    "X-Content-Type-Options": "nosniff",
                },
            )

        return command(request, session, read)

    return execute(request, run)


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
                owner_kind: Literal["personal", "foundation", "branch", "cbo", "group"] = "personal"
                wallet_organization_id, organization_name = None, None
            else:
                target_id = organization_id or selected.organization_id
                if target_id is None:
                    raise PermissionError("finance_wallet_scope_denied")
                scope = workflow.organizations.scope(target_id, lock=True)
                if scope is None or scope.kind not in {
                    OrganizationKind.FOUNDATION,
                    OrganizationKind.BRANCH,
                    OrganizationKind.CBO,
                    OrganizationKind.GROUP,
                }:
                    raise PermissionError("finance_wallet_scope_denied")
                if scope.kind == OrganizationKind.FOUNDATION and (
                    selected.role != ScopedRole.FOUNDATION_ADMIN.value
                    or selected.organization_id != scope.organization_id
                ):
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
                owner_kind = scope.kind.value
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
                    account_number=wallet.account_number,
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


def _quote_view(session: Session, row: FinanceQuote) -> FinanceQuoteResponse:
    allocations = list(
        session.scalars(
            select(FinanceQuoteAllocation)
            .where(FinanceQuoteAllocation.quote_id == row.id)
            .order_by(FinanceQuoteAllocation.leg_number)
        )
    )
    allocation_wallets = {
        wallet.id: wallet
        for wallet in session.scalars(
            select(FinanceWallet).where(
                FinanceWallet.id.in_(
                    [allocation.destination_wallet_id for allocation in allocations]
                )
            )
        )
    }
    destination_wallet = (
        session.get(FinanceWallet, row.destination_wallet_id)
        if row.destination_wallet_id is not None
        else None
    )
    return FinanceQuoteResponse(
        quote_id=row.id,
        operation=cast(Literal["internal_transfer", "withdrawal"], row.operation),
        source_wallet_id=row.source_wallet_id,
        destination_wallet_id=row.destination_wallet_id,
        destination_account_number=(
            destination_wallet.account_number if destination_wallet is not None else None
        ),
        allocations=[
            FinanceQuoteAllocationView(
                destination_wallet_id=leg.destination_wallet_id,
                account_number=allocation_wallets[leg.destination_wallet_id].account_number,
                amount_minor=str(leg.amount_minor),
            )
            for leg in allocations
        ],
        recipient_preview=(
            f"••••••{row.recipient_last_four}" if row.recipient_last_four is not None else None
        ),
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
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    now: datetime,
    *,
    lock: bool = False,
) -> MembershipSnapshot:
    view = workflow.session_view(actor)
    if view.membership_id is None:
        raise JourneyError("finance_wallet_scope_denied", 403)
    membership = workflow.organizations.membership(
        view.membership_id,
        actor.user_id,
        now=now,
        lock=lock,
    )
    if membership is None:
        raise JourneyError("finance_wallet_scope_denied", 403)
    return membership


def _active_membership_in_foundation(
    workflow: CompletionWorkflow,
    user_id: UUID,
    foundation_id: UUID,
    now: datetime,
    *,
    lock: bool = False,
) -> MembershipSnapshot | None:
    statement = (
        select(Membership.id)
        .where(
            Membership.user_id == user_id,
            Membership.state == "active",
            Membership.starts_at <= now,
            or_(Membership.expires_at.is_(None), Membership.expires_at > now),
        )
        .order_by(Membership.id)
    )
    if lock:
        statement = statement.with_for_update(read=True)
    for membership_id in workflow.session.scalars(statement):
        candidate = workflow.organizations.membership(membership_id, user_id, now=now, lock=lock)
        if candidate is None:
            continue
        scope = workflow.organizations.scope(candidate.scope.organization_id, lock=lock)
        if (
            scope is not None
            and scope.foundation_id == foundation_id
            and candidate.cbo_id in scope.ancestry
        ):
            return MembershipSnapshot(
                candidate.id,
                candidate.user_id,
                candidate.cbo_id,
                candidate.group_id,
                scope,
            )
    return None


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


def _require_verified_withdrawal_destination(
    workflow: CompletionWorkflow, quote: FinanceQuote
) -> None:
    if quote.operation != "withdrawal":
        return
    if (
        workflow.settings.environment == "production"
        or quote.withdrawal_destination_id is None
        or quote.recipient_ciphertext is None
        or quote.recipient_digest is None
    ):
        raise JourneyError("finance_withdrawal_destination_unverified", 409)
    context = f"finance.quote.recipient:{quote.id}"
    protector = workflow.protector
    try:
        phone = protector.open(quote.recipient_ciphertext, context)
    except ValueError:
        raise JourneyError("finance_withdrawal_destination_unverified", 409) from None
    if protector.digest(phone, context) != quote.recipient_digest or (
        active_withdrawal_destination(
            workflow.session,
            protector,
            wallet_id=quote.source_wallet_id,
            phone=phone,
            destination_id=quote.withdrawal_destination_id,
        )
        is None
    ):
        raise JourneyError("finance_withdrawal_destination_unverified", 409)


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
    if body.allocations is not None:
        return _quote_allocations_command(session, workflow, actor, body, amount, now)
    if body.operation == "withdrawal" and (
        body.destination_wallet_id is not None or body.destination_member_id is not None
    ):
        raise JourneyError("finance_destination_invalid", 422)
    if body.operation == "internal_transfer" and (
        (body.destination_wallet_id is None) == (body.destination_member_id is None)
    ):
        raise JourneyError("finance_destination_invalid", 422)

    membership = _selected_member_scope(workflow, actor, now, lock=True)
    source = session.scalar(
        select(FinanceWallet)
        .where(FinanceWallet.id == body.source_wallet_id)
        .with_for_update(read=True)
    )
    if source is None:
        raise JourneyError("finance_wallet_unavailable", 404)
    source_scope = _authorize_quote_source(workflow, actor, source, membership, now)
    destination: FinanceWallet | None = None
    destination_membership: Membership | MembershipSnapshot | None = None
    source_is_organization_to_member = False
    if body.destination_member_id is not None:
        if body.destination_member_id == actor.user_id:
            raise JourneyError("finance_destination_invalid", 422)
        if source.identity_id == actor.user_id:
            destination_membership = _active_membership_in_foundation(
                workflow, body.destination_member_id, membership.scope.foundation_id, now, lock=True
            )
        else:
            destination_membership = session.scalar(
                select(Membership)
                .where(
                    Membership.user_id == body.destination_member_id,
                    Membership.cbo_id == membership.cbo_id,
                    Membership.state == "active",
                    Membership.starts_at <= now,
                    or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                )
                .order_by(Membership.id)
                .limit(1)
                .with_for_update(read=True)
            )
        recipient = session.get(Identity, body.destination_member_id)
        profile = session.get(Profile, body.destination_member_id)
        if (
            destination_membership is None
            or recipient is None
            or recipient.status != "active"
            or profile is None
        ):
            raise JourneyError("finance_destination_invalid", 422)
        destination = session.scalar(
            select(FinanceWallet)
            .where(FinanceWallet.identity_id == body.destination_member_id)
            .with_for_update(read=True)
        )
        if destination is None:
            destination = ensure_personal_wallet(session, identity_id=body.destination_member_id)
            append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.wallet.provisioned",
                resource_type="finance_wallet",
                resource_id=destination.id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "recipient_personal"},
            )
        source_is_organization_to_member = source_scope is not None and (
            (
                source_scope.kind == OrganizationKind.GROUP
                and source_scope.organization_id == destination_membership.group_id
            )
            or (
                source_scope.kind == OrganizationKind.CBO
                and source_scope.organization_id == destination_membership.cbo_id
            )
        )
    elif body.destination_wallet_id is not None:
        destination = session.scalar(
            select(FinanceWallet)
            .where(FinanceWallet.id == body.destination_wallet_id)
            .with_for_update(read=True)
        )
        if destination is None or destination.state != "active":
            raise JourneyError("finance_destination_invalid", 422)
        if destination.id == source.id:
            raise JourneyError("finance_destination_invalid", 422)
        if destination.identity_id is not None:
            if source.identity_id == actor.user_id:
                destination_membership = _active_membership_in_foundation(
                    workflow,
                    destination.identity_id,
                    membership.scope.foundation_id,
                    now,
                    lock=True,
                )
            else:
                destination_membership = session.scalar(
                    select(Membership)
                    .where(
                        Membership.user_id == destination.identity_id,
                        Membership.cbo_id == membership.cbo_id,
                        Membership.state == "active",
                        Membership.starts_at <= now,
                        or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                    )
                    .order_by(Membership.id)
                    .limit(1)
                    .with_for_update(read=True)
                )
            recipient = session.get(Identity, destination.identity_id)
            if (
                destination_membership is None
                or recipient is None
                or recipient.status != "active"
                or session.get(Profile, destination.identity_id) is None
            ):
                raise JourneyError("finance_destination_invalid", 422)
            source_is_member_to_member = source.identity_id == actor.user_id
            source_is_organization_to_member = source_scope is not None and (
                source_scope.kind == OrganizationKind.GROUP
                and source_scope.organization_id == destination_membership.group_id
                or source_scope.kind == OrganizationKind.CBO
                and source_scope.organization_id == destination_membership.cbo_id
            )
            if not (source_is_member_to_member or source_is_organization_to_member):
                raise JourneyError("finance_destination_invalid", 422)
        else:
            if destination.organization_id is None:
                raise JourneyError("finance_destination_invalid", 422)
            destination_scope = workflow.organizations.scope(destination.organization_id, lock=True)
            if destination_scope is None or destination_scope.kind not in {
                OrganizationKind.BRANCH,
                OrganizationKind.CBO,
                OrganizationKind.GROUP,
            }:
                raise JourneyError("finance_destination_invalid", 422)
            if destination_scope.foundation_id != membership.scope.foundation_id:
                raise JourneyError("finance_destination_invalid", 422)
            source_is_personal_to_membership = source.identity_id == actor.user_id and (
                destination_scope.foundation_id == membership.scope.foundation_id
                and destination_scope.kind
                in {
                    OrganizationKind.BRANCH,
                    OrganizationKind.CBO,
                    OrganizationKind.GROUP,
                }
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
            source_is_related_organization = (
                source_scope is not None
                and destination_scope.foundation_id == source_scope.foundation_id
                and (
                    source_scope.organization_id in destination_scope.ancestry
                    or destination_scope.organization_id in source_scope.ancestry
                )
                and source_scope.organization_id != destination_scope.organization_id
            )
            if not (
                source_is_personal_to_membership
                or source_is_group_to_cbo
                or source_is_cbo_to_group
                or source_is_related_organization
            ):
                raise JourneyError("finance_destination_invalid", 422)
    if destination is not None and destination.identity_id is not None:
        source_is_member_to_member = source.identity_id == actor.user_id and isinstance(
            destination_membership, MembershipSnapshot
        )
        if not (source_is_member_to_member or source_is_organization_to_member):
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

    quote_id = uuid4()
    recipient_ciphertext: str | None = None
    recipient_digest: str | None = None
    recipient_last_four: str | None = None
    withdrawal_destination_id: UUID | None = None
    if body.operation == "withdrawal":
        if body.recipient_phone is None:
            raise JourneyError("finance_withdrawal_recipient_required", 422)
        if workflow.settings.environment == "production":
            raise JourneyError("finance_withdrawal_destination_unverified", 409)
        protector = workflow.protector
        verification = active_withdrawal_destination(
            session, protector, wallet_id=source.id, phone=body.recipient_phone
        )
        if verification is None:
            raise JourneyError("finance_withdrawal_destination_unverified", 409)
        withdrawal_destination_id = verification.id
        context = f"finance.quote.recipient:{quote_id}"
        recipient_ciphertext = protector.seal(body.recipient_phone, context)
        recipient_digest = protector.digest(body.recipient_phone, context)
        recipient_last_four = body.recipient_phone[-4:]

    stable = {
        "operation": body.operation,
        "source_wallet_id": str(source.id),
        "destination_wallet_id": str(destination.id) if destination else None,
        "recipient_digest": recipient_digest,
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
    if withdrawal_destination_id is not None:
        stable["withdrawal_destination_id"] = str(withdrawal_destination_id)
    digest = hashlib.sha256(
        json.dumps(stable, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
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
        withdrawal_destination_id=withdrawal_destination_id,
        recipient_ciphertext=recipient_ciphertext,
        recipient_digest=recipient_digest,
        recipient_last_four=recipient_last_four,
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
    if body.operation == "internal_transfer" and destination is not None:
        session.add(
            FinanceQuoteAllocation(
                quote_id=row.id,
                destination_wallet_id=destination.id,
                leg_number=0,
                amount_minor=amount,
            )
        )
        session.flush()
    return row


def _quote_allocations_command(
    session: Session,
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    body: FinanceQuoteRequest,
    amount: int,
    now: datetime,
) -> FinanceQuote:
    allocations = body.allocations
    if allocations is None:
        raise JourneyError("finance_transfer_allocations_invalid", 422)
    by_amount = all(item.amount_minor is not None for item in allocations)
    by_basis_points = all(item.basis_points is not None for item in allocations)
    if not (by_amount or by_basis_points):
        raise JourneyError("finance_transfer_allocation_value_invalid", 422)
    values = tuple(
        (
            str(item.destination_member_id or item.destination_wallet_id),
            cast(int, item.amount_minor if by_amount else item.basis_points),
        )
        for item in allocations
    )
    try:
        amounts = (
            allocate_by_amounts(amount, values)
            if by_amount
            else allocate_by_basis_points(amount, values)
        )
    except ValueError as exc:
        raise JourneyError(str(exc), 422) from None

    membership = _selected_member_scope(workflow, actor, now, lock=True)
    source = session.scalar(
        select(FinanceWallet)
        .where(FinanceWallet.id == body.source_wallet_id)
        .with_for_update(read=True)
    )
    if source is None or source.state != "active":
        raise JourneyError("finance_wallet_unavailable", 404)
    source_scope = _authorize_quote_source(workflow, actor, source, membership, now)
    quote_legs: list[tuple[FinanceWallet, int]] = []
    for item, leg_amount in zip(allocations, amounts, strict=True):
        destination_membership: Membership | MembershipSnapshot | None = None
        destination_scope: OrganizationScope | None = None
        if item.destination_member_id is not None:
            member_id = item.destination_member_id
            if member_id == actor.user_id:
                raise JourneyError("finance_destination_invalid", 422)
            if source.identity_id == actor.user_id:
                destination_membership = _active_membership_in_foundation(
                    workflow, member_id, membership.scope.foundation_id, now, lock=True
                )
            else:
                destination_membership = session.scalar(
                    select(Membership)
                    .where(
                        Membership.user_id == member_id,
                        Membership.cbo_id == membership.cbo_id,
                        Membership.state == "active",
                        Membership.starts_at <= now,
                        or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                    )
                    .order_by(Membership.id)
                    .limit(1)
                    .with_for_update(read=True)
                )
            recipient = session.get(Identity, member_id)
            if (
                destination_membership is None
                or recipient is None
                or recipient.status != "active"
                or session.get(Profile, member_id) is None
            ):
                raise JourneyError("finance_destination_invalid", 422)
            destination = session.scalar(
                select(FinanceWallet)
                .where(FinanceWallet.identity_id == member_id)
                .with_for_update(read=True)
            )
            if destination is None:
                destination = ensure_personal_wallet(session, identity_id=member_id)
                append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.wallet.provisioned",
                    resource_type="finance_wallet",
                    resource_id=destination.id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"purpose": "recipient_personal"},
                )
            if source.identity_id is not None:
                allowed = source.identity_id == actor.user_id
            else:
                allowed = source_scope is not None and (
                    (
                        source_scope.kind == OrganizationKind.GROUP
                        and source_scope.organization_id == destination_membership.group_id
                    )
                    or (
                        source_scope.kind == OrganizationKind.CBO
                        and source_scope.organization_id == destination_membership.cbo_id
                    )
                )
            if not allowed:
                raise JourneyError("finance_destination_invalid", 422)
        else:
            if item.destination_wallet_id is None:
                raise JourneyError("finance_destination_invalid", 422)
            destination = session.scalar(
                select(FinanceWallet)
                .where(FinanceWallet.id == item.destination_wallet_id)
                .with_for_update(read=True)
            )
            if destination is None or destination.state != "active" or destination.id == source.id:
                raise JourneyError("finance_destination_invalid", 422)
            if destination.identity_id is not None:
                if source.identity_id == actor.user_id:
                    destination_membership = _active_membership_in_foundation(
                        workflow,
                        destination.identity_id,
                        membership.scope.foundation_id,
                        now,
                        lock=True,
                    )
                else:
                    destination_membership = session.scalar(
                        select(Membership)
                        .where(
                            Membership.user_id == destination.identity_id,
                            Membership.cbo_id == membership.cbo_id,
                            Membership.state == "active",
                            Membership.starts_at <= now,
                            or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                        )
                        .order_by(Membership.id)
                        .limit(1)
                        .with_for_update(read=True)
                    )
                recipient = session.get(Identity, destination.identity_id)
                if (
                    destination_membership is None
                    or recipient is None
                    or recipient.status != "active"
                    or session.get(Profile, destination.identity_id) is None
                ):
                    raise JourneyError("finance_destination_invalid", 422)
                if source.identity_id is not None:
                    allowed = source.identity_id == actor.user_id
                else:
                    allowed = source_scope is not None and (
                        (
                            source_scope.kind == OrganizationKind.GROUP
                            and source_scope.organization_id == destination_membership.group_id
                        )
                        or (
                            source_scope.kind == OrganizationKind.CBO
                            and source_scope.organization_id == destination_membership.cbo_id
                        )
                    )
            else:
                if destination.organization_id is None:
                    raise JourneyError("finance_destination_invalid", 422)
                destination_scope = workflow.organizations.scope(
                    destination.organization_id, lock=True
                )
                if (
                    destination_scope is None
                    or destination_scope.kind
                    not in {
                        OrganizationKind.BRANCH,
                        OrganizationKind.CBO,
                        OrganizationKind.GROUP,
                    }
                    or destination_scope.foundation_id != membership.scope.foundation_id
                ):
                    raise JourneyError("finance_destination_invalid", 422)
                if source.identity_id is not None:
                    allowed = (
                        destination_scope.foundation_id == membership.scope.foundation_id
                        and destination_scope.kind
                        in {
                            OrganizationKind.BRANCH,
                            OrganizationKind.CBO,
                            OrganizationKind.GROUP,
                        }
                    )
                else:
                    allowed = source_scope is not None and (
                        source_scope.organization_id in destination_scope.ancestry
                        or destination_scope.organization_id in source_scope.ancestry
                    )
            if not allowed:
                raise JourneyError("finance_destination_invalid", 422)
        quote_legs.append((destination, leg_amount))

    if len({wallet.id for wallet, _ in quote_legs}) != len(quote_legs):
        raise JourneyError("finance_transfer_allocation_key_invalid", 422)
    fee_policy, approval_policy = _active_policies(session, now=now)
    if source.identity_id is not None:
        required_approvals = 0
    else:
        tiers = tuple(
            ApprovalTierValue(tier.minimum_amount_minor, tier.additional_approvals)
            for tier in session.scalars(
                select(FinanceApprovalTier)
                .where(FinanceApprovalTier.policy_id == approval_policy.id)
                .order_by(FinanceApprovalTier.minimum_amount_minor)
            )
        )
        required_approvals = required_source_approvals(amount, tiers)
    quote_id = uuid4()
    legs_digest = [
        {"wallet_id": str(wallet.id), "amount_minor": leg_amount}
        for wallet, leg_amount in quote_legs
    ]
    stable = {
        "operation": "internal_transfer",
        "source_wallet_id": str(source.id),
        "allocations": legs_digest,
        "amount_minor": amount,
        "platform_fee_minor": 0,
        "provider_charge_minor": 0,
        "total_debit_minor": amount,
        "fee_policy_id": str(fee_policy.id),
        "fee_policy_version": fee_policy.version,
        "approval_policy_id": str(approval_policy.id),
        "approval_policy_version": approval_policy.version,
        "required_source_approvals": required_approvals,
    }
    digest = hashlib.sha256(
        json.dumps(stable, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="finance.quote.created",
        resource_type="finance_quote",
        resource_id=quote_id,
        request_id=workflow.request_id,
        outcome="success",
        details={"purpose": "finance_quote", "count": len(quote_legs)},
    )
    row = FinanceQuote(
        id=quote_id,
        actor_id=actor.user_id,
        source_wallet_id=source.id,
        destination_wallet_id=quote_legs[0][0].id,
        operation="internal_transfer",
        amount_minor=amount,
        platform_fee_minor=0,
        provider_charge_minor=0,
        total_debit_minor=amount,
        fee_policy_id=fee_policy.id,
        approval_policy_id=approval_policy.id,
        fee_policy_version=fee_policy.version,
        approval_policy_version=approval_policy.version,
        required_source_approvals=required_approvals,
        snapshot_digest=digest,
        audit_record_id=audit.id,
        expires_at=now + timedelta(minutes=5),
    )
    session.add(row)
    session.flush()
    session.add_all(
        FinanceQuoteAllocation(
            quote_id=row.id,
            destination_wallet_id=wallet.id,
            leg_number=index,
            amount_minor=leg_amount,
        )
        for index, (wallet, leg_amount) in enumerate(quote_legs)
    )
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
                        _quote_view(
                            current, _quote_command(current, workflow, actor, body)
                        ).model_dump(mode="json"),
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
            return _quote_view(session, row)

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
                membership = _selected_member_scope(workflow, actor, now, lock=True)
                source = session.scalar(
                    select(FinanceWallet).where(FinanceWallet.id == row.source_wallet_id)
                )
                if source is None:
                    raise JourneyError("finance_wallet_unavailable", 404)
                _authorize_quote_source(workflow, actor, source, membership, now)
                _require_verified_withdrawal_destination(workflow, row)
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
                        approval_ttl_seconds=row.approval_ttl_seconds,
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
                approval_ttl_seconds=body.approval_ttl_seconds,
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
                approval_ttl_seconds=row.approval_ttl_seconds,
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
                approval_ttl_seconds=(
                    row.approval_ttl_seconds if isinstance(row, FinanceApprovalPolicy) else None
                ),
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
