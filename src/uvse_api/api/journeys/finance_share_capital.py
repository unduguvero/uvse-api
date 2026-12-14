"""Member share-capital position reads and direct purchases."""

from datetime import datetime
from typing import Annotated, NoReturn
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr, StrictInt, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_restrictions import member_eligibility_for_membership
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.share_capital.models import SHARE_UNIT_PRICE_MINOR
from uvse_api.domains.finance.share_capital.service import (
    ShareCapitalPosition,
    purchase_share_capital,
    read_member_share_capital,
    read_member_share_capital_history,
    read_share_capital_aggregate,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience, ResourceScope
from uvse_api.domains.organizations.contracts import (
    MembershipSnapshot,
    OrganizationKind,
    ScopedRole,
)
from uvse_api.domains.organizations.models import Membership
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Finance share capital"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
MAX_PURCHASABLE_UNITS = MAX_MINOR_UNITS // SHARE_UNIT_PRICE_MINOR


class ShareCapitalPurchaseRequest(Contract):
    units: Annotated[StrictInt, Field(ge=1, le=MAX_PURCHASABLE_UNITS)]
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]

    @field_validator("wallet_pin")
    @classmethod
    def pin_is_ascii_digits(cls, value: SecretStr) -> SecretStr:
        pin = value.get_secret_value()
        if not pin.isascii() or not pin.isdigit():
            raise ValueError("wallet_pin_invalid")
        return value


class ShareCapitalPositionView(Contract):
    branch_organization_id: UUID
    unit_price_minor: str
    total_capital_minor: str
    owned_share_units: int
    residual_minor: str


class ShareCapitalPurchaseView(ShareCapitalPositionView):
    purchase_id: UUID
    purchased_units: int
    amount_minor: str
    created_at: datetime


class ShareCapitalOrganizationAggregateView(Contract):
    organization_id: UUID
    organization_kind: OrganizationKind
    total_capital_minor: str
    contributor_count: int


class ShareCapitalBranchAggregateView(ShareCapitalOrganizationAggregateView):
    organization_kind: OrganizationKind = OrganizationKind.BRANCH
    owned_share_units: int
    residual_minor: str


class ShareCapitalHistoryView(Contract):
    items: list[ShareCapitalPositionView]


def _branch_id(workflow: RequestWorkflow, membership: MembershipSnapshot) -> UUID:
    scope = workflow.organizations.scope(membership.cbo_id, lock=True)
    if scope is None or scope.kind != OrganizationKind.CBO or len(scope.ancestry) < 2:
        raise JourneyError("finance_share_capital_scope_unavailable", 503)
    branch_id = scope.ancestry[1]
    branch = workflow.organizations.scope(branch_id, lock=True)
    if (
        branch is None
        or branch.kind != OrganizationKind.BRANCH
        or branch.foundation_id != scope.foundation_id
        or branch_id not in membership.scope.ancestry
    ):
        raise JourneyError("finance_share_capital_scope_unavailable", 503)
    return branch_id


def _position_view(branch_id: UUID, position: ShareCapitalPosition) -> ShareCapitalPositionView:
    return ShareCapitalPositionView(
        branch_organization_id=branch_id,
        unit_price_minor=str(SHARE_UNIT_PRICE_MINOR),
        total_capital_minor=str(position.total_capital_minor),
        owned_share_units=position.owned_share_units,
        residual_minor=str(position.residual_minor),
    )


def _raise_purchase_error(error: ValueError) -> NoReturn:
    status_by_code = {
        "finance_insufficient_available_funds": 422,
        "finance_wallet_unavailable": 409,
        "finance_share_capital_reconciliation_required": 503,
        "finance_share_capital_sandbox_unavailable": 503,
        "finance_debit_limit_policy_unavailable": 503,
        "finance_debit_transaction_limit_exceeded": 409,
        "finance_debit_daily_limit_exceeded": 409,
        "finance_debit_monthly_limit_exceeded": 409,
    }
    code = str(error)
    if code not in status_by_code:
        raise JourneyError("finance_share_capital_state_unavailable", 503) from None
    raise JourneyError(code, status_by_code[code]) from None


@router.get("/client/finance/share-capital", response_model=ShareCapitalPositionView)
def read_client_share_capital(
    request: Request, response: Response
) -> ShareCapitalPositionView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> ShareCapitalPositionView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_share_capital_read", str(actor.user_id), limit=30)

        def read() -> ShareCapitalPositionView:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership = _selected_member_scope(workflow, actor, now)
            branch_id = _branch_id(workflow, membership)
            try:
                position = read_member_share_capital(
                    session, branch_organization_id=branch_id, member_identity_id=actor.user_id
                )
            except ValueError as error:
                _raise_purchase_error(error)
            return _position_view(branch_id, position)

        return command(request, session, read)

    return execute(request, run)


@router.get("/client/finance/share-capital/history", response_model=ShareCapitalHistoryView)
def read_client_share_capital_history(
    request: Request, response: Response
) -> ShareCapitalHistoryView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> ShareCapitalHistoryView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_share_capital_history", str(actor.user_id), limit=20)

        def read() -> ShareCapitalHistoryView:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            # Historical personal holdings survive membership termination; this read is identity-bound.
            try:
                positions = read_member_share_capital_history(
                    session, member_identity_id=actor.user_id
                )
            except ValueError as error:
                _raise_purchase_error(error)
            return ShareCapitalHistoryView(
                items=[
                    _position_view(item.branch_organization_id, item.position) for item in positions
                ]
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(
    "/admin/finance/share-capital",
    response_model=ShareCapitalOrganizationAggregateView | ShareCapitalBranchAggregateView,
)
def read_admin_share_capital_aggregate(
    request: Request,
    response: Response,
    organization_id: Annotated[UUID, Query()],
) -> ShareCapitalOrganizationAggregateView | ShareCapitalBranchAggregateView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> ShareCapitalOrganizationAggregateView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_share_capital_aggregate_read", str(actor.user_id), limit=30)

        def read() -> ShareCapitalOrganizationAggregateView:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            selected = workflow.session_view(actor)
            scope = workflow.organizations.scope(organization_id, lock=True)
            if scope is None or scope.kind not in {
                OrganizationKind.BRANCH,
                OrganizationKind.CBO,
                OrganizationKind.GROUP,
            }:
                raise JourneyError("finance_share_capital_scope_unavailable", 404)
            expected_role = {
                OrganizationKind.BRANCH: ScopedRole.BRANCH_ADMIN,
                OrganizationKind.CBO: ScopedRole.CBO_ADMIN,
                OrganizationKind.GROUP: ScopedRole.GROUP_LEADER,
            }[scope.kind]
            assignment = (
                workflow.organizations.assignment(
                    selected.assignment_id, actor.user_id, now=now, lock=True
                )
                if selected.assignment_id is not None
                else None
            )
            if (
                selected.role != expected_role.value
                or selected.organization_id != organization_id
                or assignment is None
                or assignment.role is not expected_role
                or assignment.scope.organization_id != organization_id
            ):
                raise JourneyError("finance_share_capital_access_denied", 403)
            if not workflow.authorizer.authorize(
                actor,
                "finance.contribution.read",
                ResourceScope(
                    "organization",
                    resource_id=organization_id,
                    organization_id=organization_id,
                    tenant_id=scope.foundation_id,
                ),
            ):
                raise JourneyError("finance_share_capital_access_denied", 403)
            membership_ids: tuple[UUID, ...] | None = None
            if scope.kind is OrganizationKind.CBO:
                membership_ids = tuple(
                    session.scalars(
                        select(Membership.id).where(Membership.cbo_id == organization_id)
                    )
                )
            elif scope.kind is OrganizationKind.GROUP:
                membership_ids = tuple(
                    session.scalars(
                        select(Membership.id).where(Membership.group_id == organization_id)
                    )
                )
            try:
                aggregate = read_share_capital_aggregate(
                    session,
                    organization_id=organization_id,
                    organization_kind=scope.kind,
                    direct_membership_ids=membership_ids,
                )
            except ValueError as error:
                _raise_purchase_error(error)
            if aggregate.organization_kind is OrganizationKind.BRANCH:
                if aggregate.owned_share_units is None or aggregate.residual_minor is None:
                    raise JourneyError("finance_share_capital_state_unavailable", 503)
                return ShareCapitalBranchAggregateView(
                    organization_id=aggregate.organization_id,
                    organization_kind=aggregate.organization_kind,
                    total_capital_minor=str(aggregate.total_capital_minor),
                    contributor_count=aggregate.contributor_count,
                    owned_share_units=aggregate.owned_share_units,
                    residual_minor=str(aggregate.residual_minor),
                )
            return ShareCapitalOrganizationAggregateView(
                organization_id=aggregate.organization_id,
                organization_kind=aggregate.organization_kind,
                total_capital_minor=str(aggregate.total_capital_minor),
                contributor_count=aggregate.contributor_count,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/client/finance/share-capital/purchases",
    response_model=ShareCapitalPurchaseView,
    status_code=201,
)
def purchase_client_share_capital(
    body: ShareCapitalPurchaseRequest,
    request: Request,
    response: Response,
    idempotency_key: IdempotencyKey,
) -> ShareCapitalPurchaseView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> ShareCapitalPurchaseView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        settings = workflow.settings
        if settings.environment != "test" and not is_local_sandbox(settings):
            raise JourneyError("finance_share_capital_sandbox_unavailable", 503)
        workflow.budget("finance_share_capital_purchase", str(actor.user_id), limit=5)

        def purchase() -> ShareCapitalPurchaseView | JSONResponse:
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            if not workflow.pin.verify(
                actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
            ):
                return error_response(request, JourneyError("wallet_pin_invalid", 422))
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership = _selected_member_scope(workflow, actor, now, lock=True)
            branch_id = _branch_id(workflow, membership)
            wallet_id = session.scalar(
                select(FinanceWallet.id).where(
                    FinanceWallet.identity_id == actor.user_id,
                    FinanceWallet.purpose == "personal",
                    FinanceWallet.state == "active",
                    FinanceWallet.currency == "KES",
                )
            )
            if wallet_id is None:
                raise JourneyError("finance_wallet_unavailable", 409)

            def persist(_current: Session) -> StoredResult:
                eligibility = member_eligibility_for_membership(
                    workflow, membership, now=now, lock=True
                )
                if eligibility.status.restricted:
                    raise JourneyError(
                        "finance_member_restricted",
                        403,
                        blockers=list(eligibility.status.pending_requirements),
                    )
                try:
                    result = purchase_share_capital(
                        session,
                        membership=membership,
                        branch_organization_id=branch_id,
                        source_wallet_id=wallet_id,
                        units=body.units,
                        environment=settings.environment,
                        actor_identity_id=actor.user_id,
                        request_id=workflow.request_id,
                    )
                    position = read_member_share_capital(
                        session,
                        branch_organization_id=branch_id,
                        member_identity_id=actor.user_id,
                    )
                except ValueError as error:
                    _raise_purchase_error(error)
                response_body = ShareCapitalPurchaseView(
                    **_position_view(branch_id, position).model_dump(),
                    purchase_id=result.id,
                    purchased_units=result.units,
                    amount_minor=str(result.amount_minor),
                    created_at=result.created_at,
                )
                return StoredResult(201, response_body.model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.share_capital.purchase:{membership.id}",
                    key=idempotency_key,
                    payload={"units": body.units, "branch_organization_id": str(branch_id)},
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return ShareCapitalPurchaseView.model_validate(stored.body)

        return command(request, session, purchase)

    return execute(request, run)
