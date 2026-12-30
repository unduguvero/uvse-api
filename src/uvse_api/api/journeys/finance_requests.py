"""Internal KES transfers with atomic holds, scoped source approvals and posting."""

import hashlib
import json
import re
from datetime import datetime, timedelta
from secrets import token_urlsafe
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr, StrictBool, field_validator, model_validator
from sqlalchemy import func, literal, or_, select, tuple_
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import (
    FinanceTransferAllocationInput,
    _active_membership_in_foundation,
    _active_policies,
    _authorize_quote_source,
    _require_verified_withdrawal_destination,
    _selected_member_scope,
)
from uvse_api.api.journeys.finance_request_expiry import (
    expire_due_withdrawals,
    lock_never_dispatched_withdrawal,
)
from uvse_api.api.journeys.finance_restrictions import selected_member_eligibility
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.core.config import get_settings
from uvse_api.domains.audit.contracts import append_audit, get_audit_reference
from uvse_api.domains.finance.contributions.models import (
    ContributionObligation,
    ContributionPayment,
    ContributionSubscription,
)
from uvse_api.domains.finance.contributions.service import remaining_amount_minor
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import consume_hold, create_hold, release_hold
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.policies.models import (
    FinanceApprovalPolicy,
    FinanceQuote,
    FinanceQuoteAllocation,
)
from uvse_api.domains.finance.requests.emergency_review_models import FinanceEmergencyReview
from uvse_api.domains.finance.requests.models import (
    FinanceApprovalDecision,
    FinancePayoutIntent,
    FinanceRequest,
    FinanceRequestAllocation,
    FinanceStatusQuery,
)
from uvse_api.domains.finance.transfers.allocation import (
    allocate_by_amounts,
    allocate_by_basis_points,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.finance.wallets.service import (
    ensure_organization_wallet,
    ensure_personal_wallet,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.service import MfaService
from uvse_api.domains.iam.persons.models import IdentityPersonBinding
from uvse_api.domains.iam.persons.service import SqlPersonLinkAuthority
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.wallet_pin.service import PinService
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.contracts import (
    AssignmentSnapshot,
    ExecutiveAppointmentSnapshot,
    MembershipSnapshot,
    OrganizationKind,
    OrganizationScope,
    ScopedRole,
)
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.integrations.payments.providers import configured_daraja_sandbox_provider

router = APIRouter(
    tags=["Finance requests"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
RequestKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
FINANCE_STATUS_QUERY_MINIMUM_AGE = timedelta(minutes=2)


class FinanceRequestCreate(Contract):
    quote_id: UUID
    contribution_obligation_id: UUID | None = None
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
    operation: Literal["internal_transfer", "withdrawal"]
    source_wallet_id: UUID
    destination_wallet_id: UUID | None
    destination_account_number: str | None = None
    allocations: list["FinanceRequestAllocationView"] = Field(default_factory=list)
    source_organization_id: UUID | None
    amount_minor: str
    platform_fee_minor: str
    total_debit_minor: str
    state: Literal[
        "pending_approval",
        "approved",
        "processing",
        "needs_reconciliation",
        "posted",
        "failed",
        "rejected",
        "cancelled",
        "expired",
    ]
    required_approvals: int
    completed_approvals: int
    approval_policy_version: int
    justification: str | None
    journal_batch_id: UUID | None
    created_at: datetime
    expires_at: datetime
    settled_at: datetime | None
    revision: int | None = None


class FinanceRequestAllocationView(Contract):
    destination_wallet_id: UUID
    account_number: str
    amount_minor: str


class FinanceRequestPage(Contract):
    items: list[FinanceRequestView]
    next_cursor: UUID | None


class FinanceAdminRequestView(FinanceRequestView):
    emergency_priority: bool


class FinanceAdminRequestPage(Contract):
    items: list[FinanceAdminRequestView]
    next_cursor: Annotated[
        str | None,
        Field(
            description="Pass this unchanged. Restart from the first page on finance_request_cursor_stale."
        ),
    ]


class FinanceTransferDestination(Contract):
    wallet_id: UUID
    account_number: str
    organization_id: UUID
    organization_kind: Literal["branch", "cbo", "group"]
    organization_name: str
    can_initiate: bool


class FinanceTransferDestinations(Contract):
    items: list[FinanceTransferDestination]


class BranchOrganizationDestination(Contract):
    wallet_id: UUID
    account_number: str
    organization_id: UUID
    organization_kind: Literal["cbo", "group"]
    organization_name: str


class BranchFinanceTransferCreate(Contract):
    source_wallet_id: UUID
    destination_wallet_id: UUID | None = None
    destination_member_id: UUID | None = None
    allocations: Annotated[
        list[FinanceTransferAllocationInput] | None, Field(min_length=2, max_length=100)
    ] = None
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,14}$")]
    justification: Annotated[str | None, Field(max_length=240)] = None

    @model_validator(mode="after")
    def validate_destinations(self) -> "BranchFinanceTransferCreate":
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


class FinanceRecipient(Contract):
    member_id: UUID
    display_name: str
    group_id: UUID | None


class FinanceRecipientPage(Contract):
    items: list[FinanceRecipient]
    next_cursor: UUID | None


class FinanceRecipientLookupRequest(Contract):
    source_wallet_id: UUID
    identifier: Annotated[str, Field(min_length=3, max_length=254)]


class FinanceRecipientLookupItem(Contract):
    wallet_id: UUID | None
    member_id: UUID | None
    account_number: str | None
    currency: Literal["KES"] | None = None
    display_name: str
    username: str | None
    owner_kind: Literal["personal", "branch", "cbo", "group"]
    group_id: UUID | None = None
    organization_id: UUID | None = None
    organization_name: str | None = None


class FinanceRecipientLookupResponse(Contract):
    items: list[FinanceRecipientLookupItem]


class BranchTransferDestinations(Contract):
    organizations: list[BranchOrganizationDestination]
    members: list[FinanceRecipient]
    next_member_cursor: UUID | None


class FinanceDecisionView(Contract):
    request: FinanceRequestView
    completed_approvals: int


class FinanceReconciliationItem(Contract):
    request: FinanceRequestView
    provider_state: str
    provider_code: str | None
    latest_query_state: str | None
    latest_query_at: datetime | None
    query_pending: bool


class FinanceReconciliationPage(Contract):
    items: list[FinanceReconciliationItem]


class FinanceStatusQueryRequest(Contract):
    organization_id: UUID


class FinanceStatusQueryView(Contract):
    query_id: UUID
    request_id: UUID
    state: Literal[
        "queued",
        "dispatching",
        "processing",
        "result_received",
        "needs_reconciliation",
        "failed",
    ]
    created_at: datetime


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
    allocations = list(
        session.scalars(
            select(FinanceRequestAllocation)
            .where(FinanceRequestAllocation.request_id == row.id)
            .order_by(FinanceRequestAllocation.leg_number)
        )
    )
    destination_wallet = (
        session.get(FinanceWallet, row.destination_wallet_id)
        if row.destination_wallet_id is not None
        else None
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
        operation=cast(Literal["internal_transfer", "withdrawal"], row.operation),
        source_wallet_id=row.source_wallet_id,
        destination_wallet_id=row.destination_wallet_id,
        destination_account_number=(
            destination_wallet.account_number if destination_wallet is not None else None
        ),
        allocations=[
            FinanceRequestAllocationView(
                destination_wallet_id=leg.destination_wallet_id,
                account_number=allocation_wallets[leg.destination_wallet_id].account_number,
                amount_minor=str(leg.amount_minor),
            )
            for leg in allocations
        ],
        source_organization_id=row.source_organization_id,
        amount_minor=str(row.amount_minor),
        platform_fee_minor=str(row.platform_fee_minor),
        total_debit_minor=str(row.total_debit_minor),
        state=cast(
            Literal[
                "pending_approval",
                "approved",
                "processing",
                "needs_reconciliation",
                "posted",
                "failed",
                "rejected",
                "cancelled",
                "expired",
            ],
            row.state,
        ),
        required_approvals=row.required_approvals,
        completed_approvals=count,
        approval_policy_version=row.approval_policy_version,
        justification=row.justification,
        journal_batch_id=row.journal_batch_id,
        created_at=row.created_at,
        expires_at=row.expires_at,
        settled_at=row.settled_at,
        revision=row.revision,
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
        audience=Audience(row.requester_audience),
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
            notice_kind=(
                "finance.withdrawal.approval_requested"
                if row.operation == "withdrawal"
                else "finance.transfer.approval_requested"
            ),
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
        FinanceRequest.operation == "internal_transfer",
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
        _notify_requester(
            workflow,
            row,
            notice_kind="finance.transfer.expired",
            audit_id=audit.id,
        )
        expired += 1
    if expired < limit:
        expired += expire_due_withdrawals(
            workflow.session,
            workflow.protector,
            now=now,
            limit=limit - expired,
            requester_id=requester_id,
            organization_id=organization_id,
            audit_request_id=workflow.request_id,
        )
    return expired


def _debit_policy_id(
    workflow: RequestWorkflow, source: FinanceWallet, total_minor: int
) -> UUID | None:
    try:
        return authorize_wallet_debit(
            workflow.session,
            source=source,
            total_debit_minor=total_minor,
            environment=workflow.settings.environment,
        )
    except ValueError as error:
        code = str(error)
        if code == "finance_debit_limit_policy_unavailable":
            raise JourneyError(code, 503) from None
        if code in {
            "finance_debit_transaction_limit_exceeded",
            "finance_debit_daily_limit_exceeded",
            "finance_debit_monthly_limit_exceeded",
        }:
            raise JourneyError(code, 409) from None
        raise


def _revalidate_quote(
    workflow: RequestWorkflow, actor: AuthenticatedActor, quote: FinanceQuote, now: datetime
) -> tuple[
    FinanceWallet,
    FinanceWallet | None,
    OrganizationScope | None,
    ExecutiveAppointmentSnapshot | None,
]:
    if quote.state != "issued" or quote.expires_at <= now:
        raise JourneyError("finance_quote_unavailable", 409)
    fee_policy, approval_policy = _active_policies(workflow.session, now=now)
    if fee_policy.id != quote.fee_policy_id or approval_policy.id != quote.approval_policy_id:
        raise JourneyError("finance_quote_stale", 409)
    membership = _selected_member_scope(workflow, actor, now, lock=True)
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
    if source is None:
        raise JourneyError("finance_wallet_unavailable", 409)
    scope = _authorize_quote_source(workflow, actor, source, membership, now)
    destination_membership: Membership | MembershipSnapshot | None = None
    if quote.operation == "withdrawal":
        if (
            destination is not None
            or quote.recipient_ciphertext is None
            or quote.recipient_digest is None
            or quote.recipient_last_four is None
        ):
            raise JourneyError("finance_withdrawal_recipient_invalid", 409)
        _require_verified_withdrawal_destination(workflow, quote)
        destination_scope = None
    else:
        if destination is None or destination.state != "active":
            raise JourneyError("finance_destination_invalid", 409)
        destination_scope = None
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
                destination_membership = workflow.session.scalar(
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
            recipient = workflow.session.get(Identity, destination.identity_id)
            if (
                destination_membership is None
                or recipient is None
                or recipient.status != "active"
                or workflow.session.get(Profile, destination.identity_id) is None
            ):
                raise JourneyError("finance_destination_invalid", 409)
        else:
            destination_scope = (
                workflow.organizations.scope(destination.organization_id, lock=True)
                if destination.organization_id
                else None
            )
            if destination_scope is None or destination_scope.kind not in {
                OrganizationKind.BRANCH,
                OrganizationKind.CBO,
                OrganizationKind.GROUP,
            }:
                raise JourneyError("finance_destination_invalid", 409)
    if source.identity_id is not None:
        valid_personal_destination = (
            isinstance(destination_membership, MembershipSnapshot)
            and destination_membership.scope.foundation_id == membership.scope.foundation_id
        ) or (
            destination_scope is not None
            and destination_scope.foundation_id == membership.scope.foundation_id
            and destination_scope.kind
            in {OrganizationKind.BRANCH, OrganizationKind.CBO, OrganizationKind.GROUP}
        )
        if source.identity_id != actor.user_id or (
            quote.operation == "internal_transfer" and not valid_personal_destination
        ):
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
        if destination_membership is not None and scope is not None:
            permitted = (
                scope.kind == OrganizationKind.GROUP
                and scope.organization_id == destination_membership.group_id
            ) or (
                scope.kind == OrganizationKind.CBO
                and scope.organization_id == destination_membership.cbo_id
            )
            if not permitted:
                raise JourneyError("finance_destination_invalid", 409)
        if destination_scope is not None and scope is not None:
            if (
                destination_scope.foundation_id != scope.foundation_id
                or scope.organization_id not in destination_scope.ancestry
                and destination_scope.organization_id not in scope.ancestry
            ):
                raise JourneyError("finance_destination_invalid", 409)
    if quote.operation == "internal_transfer":
        quote_legs = list(
            workflow.session.scalars(
                select(FinanceQuoteAllocation)
                .where(FinanceQuoteAllocation.quote_id == quote.id)
                .order_by(FinanceQuoteAllocation.leg_number)
            )
        )
        if not quote_legs and destination is not None:
            quote_legs = [
                FinanceQuoteAllocation(
                    quote_id=quote.id,
                    destination_wallet_id=destination.id,
                    leg_number=0,
                    amount_minor=quote.amount_minor,
                )
            ]
        if (
            not quote_legs
            or sum(leg.amount_minor for leg in quote_legs) != quote.amount_minor
            or len({leg.destination_wallet_id for leg in quote_legs}) != len(quote_legs)
        ):
            raise JourneyError("finance_quote_stale", 409)
        for leg in quote_legs:
            leg_wallet = workflow.session.scalar(
                select(FinanceWallet)
                .where(FinanceWallet.id == leg.destination_wallet_id)
                .with_for_update(read=True)
            )
            if leg_wallet is None or leg_wallet.state != "active":
                raise JourneyError("finance_destination_invalid", 409)
            if leg_wallet.identity_id is not None:
                leg_member: Membership | MembershipSnapshot | None
                if source.identity_id == actor.user_id:
                    leg_member = _active_membership_in_foundation(
                        workflow,
                        leg_wallet.identity_id,
                        membership.scope.foundation_id,
                        now,
                        lock=True,
                    )
                else:
                    leg_member = workflow.session.scalar(
                        select(Membership)
                        .where(
                            Membership.user_id == leg_wallet.identity_id,
                            Membership.cbo_id == membership.cbo_id,
                            Membership.state == "active",
                            Membership.starts_at <= now,
                            or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                        )
                        .order_by(Membership.id)
                        .limit(1)
                    )
                recipient = workflow.session.get(Identity, leg_wallet.identity_id)
                if (
                    leg_wallet.identity_id == actor.user_id
                    or leg_member is None
                    or recipient is None
                    or recipient.status != "active"
                    or workflow.session.get(Profile, leg_wallet.identity_id) is None
                ):
                    raise JourneyError("finance_destination_invalid", 409)
                if source.identity_id is None and (
                    scope is None
                    or not (
                        (
                            scope.kind == OrganizationKind.GROUP
                            and scope.organization_id == leg_member.group_id
                        )
                        or (
                            scope.kind == OrganizationKind.CBO
                            and scope.organization_id == leg_member.cbo_id
                        )
                    )
                ):
                    raise JourneyError("finance_destination_invalid", 409)
            else:
                leg_scope = (
                    workflow.organizations.scope(leg_wallet.organization_id, lock=True)
                    if leg_wallet.organization_id
                    else None
                )
                if (
                    leg_scope is None
                    or leg_scope.kind
                    not in {OrganizationKind.BRANCH, OrganizationKind.CBO, OrganizationKind.GROUP}
                    or leg_scope.foundation_id != membership.scope.foundation_id
                ):
                    raise JourneyError("finance_destination_invalid", 409)
                if source.identity_id is not None:
                    allowed = leg_scope.foundation_id == membership.scope.foundation_id and (
                        leg_scope.kind
                        in {OrganizationKind.BRANCH, OrganizationKind.CBO, OrganizationKind.GROUP}
                    )
                else:
                    allowed = scope is not None and (
                        scope.organization_id in leg_scope.ancestry
                        or leg_scope.organization_id in scope.ancestry
                    )
                if not allowed:
                    raise JourneyError("finance_destination_invalid", 409)
    return source, destination, scope, appointment


def _capture_member_transfer_posting(session: Session, transfer_id: UUID, session_id: UUID) -> None:
    try:
        session.execute(
            select(func.uvse_finance_capture_member_transfer_posting(transfer_id, session_id))
        )
    except OperationalError as error:
        if getattr(error.orig, "sqlstate", None) == "55P03":
            raise JourneyError("finance_transfer_participant_busy", 409) from None
        raise


def _post_internal_transfer(
    workflow: RequestWorkflow,
    row: FinanceRequest,
    *,
    actor_id: UUID,
    request_id: UUID,
    now: datetime,
    source_client_session_id: UUID | None = None,
) -> UUID:
    legs = list(
        workflow.session.scalars(
            select(FinanceRequestAllocation)
            .where(FinanceRequestAllocation.request_id == row.id)
            .order_by(FinanceRequestAllocation.leg_number)
        )
    )
    if not legs and row.destination_wallet_id is not None:
        legs = [
            FinanceRequestAllocation(
                request_id=row.id,
                destination_wallet_id=row.destination_wallet_id,
                leg_number=0,
                amount_minor=row.amount_minor,
            )
        ]
    if not legs or sum(leg.amount_minor for leg in legs) != row.amount_minor:
        raise JourneyError("finance_transfer_destination_invalid", 409)
    destination_ids = {leg.destination_wallet_id for leg in legs}
    wallets = {
        wallet.id: wallet
        for wallet in workflow.session.scalars(
            select(FinanceWallet)
            .where(FinanceWallet.id.in_({row.source_wallet_id, *destination_ids}))
            .order_by(FinanceWallet.id)
            .with_for_update()
        )
    }
    source = wallets.get(row.source_wallet_id)
    destinations = [wallets.get(leg.destination_wallet_id) for leg in legs]
    if (
        source is None
        or source.state != "active"
        or any(wallet is None or wallet.state != "active" for wallet in destinations)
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
            *(
                JournalLine(
                    wallets[leg.destination_wallet_id].ledger_account_id,
                    "credit",
                    leg.amount_minor,
                )
                for leg in legs
            ),
        ),
    )
    row.state = "posted"
    row.journal_batch_id = batch_id
    row.settled_audit_id = audit.id
    row.settled_at = now
    row.revision += 1
    workflow.session.flush()
    if source_client_session_id is not None:
        _capture_member_transfer_posting(workflow.session, row.id, source_client_session_id)
    notified_ids: set[UUID] = set()
    for destination in destinations:
        if destination is not None and destination.identity_id is not None:
            if destination.identity_id in notified_ids:
                continue
            _notify(
                workflow,
                recipient_id=destination.identity_id,
                audience=Audience.CLIENT,
                notice_kind="finance.transfer.posted",
                row=row,
                audit_id=audit.id,
            )
            notified_ids.add(destination.identity_id)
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
            if quote is None or quote.operation not in {"internal_transfer", "withdrawal"}:
                raise JourneyError("finance_quote_unavailable", 404)
            lock_wallet_debit_admission(session, quote.source_wallet_id)
            now = session.execute(select(func.clock_timestamp())).scalar_one()
            source, destination, scope, appointment = _revalidate_quote(workflow, actor, quote, now)
            approval_policy = session.get(FinanceApprovalPolicy, quote.approval_policy_id)
            if approval_policy is None or approval_policy.version != quote.approval_policy_version:
                raise JourneyError("finance_policy_unavailable", 503)
            contribution_obligation: ContributionObligation | None = None
            contribution_remaining_minor: int | None = None
            if body.contribution_obligation_id is not None:
                session_view = workflow.session_view(actor)
                membership_id = session_view.membership_id
                membership = (
                    workflow.organizations.membership(
                        membership_id,
                        actor.user_id,
                        now=now,
                    )
                    if membership_id is not None
                    else None
                )
                contribution_obligation = session.scalar(
                    select(ContributionObligation)
                    .where(ContributionObligation.id == body.contribution_obligation_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if (
                    quote.operation != "internal_transfer"
                    or source.identity_id != actor.user_id
                    or destination is None
                    or membership is None
                    or contribution_obligation is None
                    or contribution_obligation.state != "open"
                    or contribution_obligation.organization_id != destination.organization_id
                    or contribution_obligation.organization_id
                    not in {
                        membership.cbo_id,
                        membership.group_id,
                    }
                ):
                    raise JourneyError("finance_contribution_unavailable", 409)
                contribution_allocations = list(
                    session.scalars(
                        select(FinanceQuoteAllocation)
                        .where(FinanceQuoteAllocation.quote_id == quote.id)
                        .order_by(FinanceQuoteAllocation.leg_number)
                    )
                )
                if contribution_allocations and (
                    len(contribution_allocations) != 1
                    or contribution_allocations[0].destination_wallet_id != destination.id
                    or contribution_allocations[0].amount_minor != quote.amount_minor
                ):
                    raise JourneyError("finance_contribution_split_not_allowed", 409)
                paid_minor = int(
                    session.scalar(
                        select(func.coalesce(func.sum(ContributionPayment.amount_minor), 0)).where(
                            ContributionPayment.obligation_id == contribution_obligation.id
                        )
                    )
                    or 0
                )
                try:
                    contribution_remaining_minor = remaining_amount_minor(
                        target_minor=contribution_obligation.target_minor,
                        paid_minor=paid_minor,
                    )
                except ValueError:
                    raise JourneyError("finance_contribution_state_invalid", 503) from None
                if quote.amount_minor > contribution_remaining_minor:
                    raise JourneyError("finance_contribution_amount_exceeds_remaining", 409)
                subscription_count = session.scalar(
                    select(func.count())
                    .select_from(ContributionSubscription)
                    .where(ContributionSubscription.obligation_id == contribution_obligation.id)
                )
                if contribution_obligation.enrollment_required or subscription_count:
                    subscription = session.scalar(
                        select(ContributionSubscription)
                        .where(
                            ContributionSubscription.obligation_id == contribution_obligation.id,
                            ContributionSubscription.member_id == actor.user_id,
                        )
                        .with_for_update()
                        .execution_options(populate_existing=True)
                    )
                    if (
                        subscription is None
                        or subscription.state != "active"
                        or subscription.assigned_amount_minor is None
                    ):
                        raise JourneyError("finance_contribution_subscription_required", 409)
                    member_paid_minor = int(
                        session.scalar(
                            select(
                                func.coalesce(func.sum(ContributionPayment.amount_minor), 0)
                            ).where(
                                ContributionPayment.obligation_id == contribution_obligation.id,
                                ContributionPayment.payer_id == actor.user_id,
                            )
                        )
                        or 0
                    )
                    member_remaining_minor = max(
                        0, subscription.assigned_amount_minor - member_paid_minor
                    )
                    if quote.amount_minor > member_remaining_minor:
                        raise JourneyError(
                            "finance_contribution_member_amount_exceeds_remaining", 409
                        )
            if source.identity_id == actor.user_id:
                eligibility = selected_member_eligibility(
                    workflow, actor, now=now, lock=True
                ).status
                if eligibility.restricted:
                    commitment_audit = (
                        get_audit_reference(session, contribution_obligation.created_audit_id)
                        if contribution_obligation is not None
                        else None
                    )
                    existing_commitment = (
                        contribution_obligation is not None
                        and commitment_audit is not None
                        and commitment_audit.action == "finance.contribution.obligation.created"
                        and commitment_audit.resource_type == "finance_contribution_obligation"
                        and commitment_audit.resource_id == contribution_obligation.id
                        and commitment_audit.scope_id == contribution_obligation.organization_id
                        and commitment_audit.outcome == "success"
                        and eligibility.effective_at is not None
                        and commitment_audit.occurred_at < eligibility.effective_at
                    )
                    if not existing_commitment:
                        raise JourneyError(
                            "finance_member_restricted",
                            403,
                            blockers=list(eligibility.pending_requirements),
                        )
            if quote.operation == "internal_transfer":
                if (
                    destination is None
                    or quote.platform_fee_minor != 0
                    or quote.total_debit_minor != quote.amount_minor
                ):
                    raise JourneyError("finance_quote_stale", 409)
            else:
                provider = configured_daraja_sandbox_provider(workflow.settings)
                if provider is None:
                    raise JourneyError("finance_provider_unavailable", 503)
                if (
                    quote.amount_minor % 100
                    or quote.amount_minor > provider.config.maximum_amount_minor
                ):
                    raise JourneyError("finance_provider_amount_unsupported", 422)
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
                eligible_keys = _eligible_distinct_approver_person_keys(
                    workflow.person_links, actor.user_id, approvers
                )
                requester_person_key = workflow.person_links.person_key(actor.user_id)
                if len(eligible_keys) < quote.required_source_approvals:
                    raise JourneyError("finance_approval_unavailable", 409)
                if requester_person_key in eligible_keys:
                    raise JourneyError("finance_approval_unavailable", 409)
            limit_policy_id = _debit_policy_id(workflow, source, quote.total_debit_minor)
            request_id = uuid4()
            source_id = scope.organization_id if scope else None
            is_withdrawal = quote.operation == "withdrawal"
            initial_state = (
                "approved"
                if is_withdrawal and quote.required_source_approvals == 0
                else "pending_approval"
            )
            action = (
                "finance.withdrawal.requested" if is_withdrawal else "finance.transfer.requested"
            )
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action=action,
                resource_type="finance_request",
                resource_id=request_id,
                scope_id=source_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": quote.operation},
            )
            requester_person_key = workflow.person_links.person_key(actor.user_id)
            row = FinanceRequest(
                id=request_id,
                quote_id=quote.id,
                operation=quote.operation,
                source_wallet_id=source.id,
                destination_wallet_id=destination.id if destination is not None else None,
                currency="KES",
                source_organization_id=source_id,
                source_kind=scope.kind.value if scope else None,
                requester_id=actor.user_id,
                requester_appointment_id=appointment.id if appointment else None,
                requester_person_key=requester_person_key,
                amount_minor=quote.amount_minor,
                platform_fee_minor=quote.platform_fee_minor,
                total_debit_minor=quote.total_debit_minor,
                approval_policy_id=quote.approval_policy_id,
                approval_policy_version=quote.approval_policy_version,
                debit_limit_policy_id=limit_policy_id,
                required_approvals=quote.required_source_approvals,
                snapshot_digest=quote.snapshot_digest,
                justification=body.justification.strip()
                if body.justification and body.justification.strip()
                else None,
                state=initial_state,
                expires_at=now + timedelta(seconds=approval_policy.approval_ttl_seconds),
                created_audit_id=audit.id,
                created_at=now,
                settled_at=None,
                revision=1,
            )
            session.add(row)
            session.flush()
            if quote.operation == "internal_transfer":
                quote_legs = list(
                    session.scalars(
                        select(FinanceQuoteAllocation)
                        .where(FinanceQuoteAllocation.quote_id == quote.id)
                        .order_by(FinanceQuoteAllocation.leg_number)
                    )
                )
                if not quote_legs and destination is not None:
                    quote_legs = [
                        FinanceQuoteAllocation(
                            quote_id=quote.id,
                            destination_wallet_id=destination.id,
                            leg_number=0,
                            amount_minor=quote.amount_minor,
                        )
                    ]
                if (
                    not quote_legs
                    or sum(leg.amount_minor for leg in quote_legs) != quote.amount_minor
                ):
                    raise JourneyError("finance_quote_stale", 409)
                session.add_all(
                    FinanceRequestAllocation(
                        request_id=row.id,
                        destination_wallet_id=leg.destination_wallet_id,
                        leg_number=leg.leg_number,
                        amount_minor=leg.amount_minor,
                    )
                    for leg in quote_legs
                )
                session.flush()
            if is_withdrawal:
                if quote.recipient_ciphertext is None or quote.recipient_digest is None:
                    raise JourneyError("finance_withdrawal_recipient_invalid", 409)
                quote_context = f"finance.quote.recipient:{quote.id}"
                recipient_phone = workflow.protector.open(quote.recipient_ciphertext, quote_context)
                if (
                    workflow.protector.digest(recipient_phone, quote_context)
                    != quote.recipient_digest
                ):
                    raise JourneyError("finance_withdrawal_recipient_invalid", 409)
                callback_token = token_urlsafe(32)
                recipient_context = f"finance.payout.recipient:{request_id}"
                callback_context = f"finance.payout.callback:{request_id}"
                payout_intent = FinancePayoutIntent(
                    request_id=request_id,
                    provider_key="mpesa_daraja_b2c",
                    state="ready",
                    recipient_ciphertext=workflow.protector.seal(
                        recipient_phone, recipient_context
                    ),
                    recipient_digest=workflow.protector.digest(recipient_phone, recipient_context),
                    callback_token_ciphertext=workflow.protector.seal(
                        callback_token, callback_context
                    ),
                    callback_token_digest=workflow.protector.digest(
                        callback_token, "finance.payout.callback"
                    ),
                    dispatch_attempts=0,
                    created_audit_id=audit.id,
                    revision=1,
                )
                session.add(payout_intent)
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
            if is_withdrawal:
                notice_kind = "finance.withdrawal.request_submitted"
                _notify_requester(workflow, row, notice_kind=notice_kind, audit_id=audit.id)
                if scope is not None:
                    _notify_source_approvers(
                        workflow, row, scope, audit_id=audit.id, assignments=approvers
                    )
            elif scope is None:
                if destination is None:
                    raise JourneyError("finance_transfer_destination_invalid", 409)
                posted_audit = _post_internal_transfer(
                    workflow,
                    row,
                    actor_id=actor.user_id,
                    request_id=workflow.request_id,
                    now=now,
                    source_client_session_id=actor.session_id,
                )
                if contribution_obligation is not None:
                    if row.journal_batch_id is None or destination is None:
                        raise JourneyError("finance_contribution_settlement_unavailable", 503)
                    payment_id = uuid4()
                    payment_audit = append_audit(
                        session,
                        actor_type="user",
                        actor_id=actor.user_id,
                        action="finance.contribution.payment.posted",
                        resource_type="finance_contribution_payment",
                        resource_id=payment_id,
                        scope_id=contribution_obligation.organization_id,
                        request_id=workflow.request_id,
                        outcome="success",
                        details={"purpose": "contribution", "state": "posted"},
                    )
                    session.add(
                        ContributionPayment(
                            id=payment_id,
                            obligation_id=contribution_obligation.id,
                            request_id=row.id,
                            payer_id=actor.user_id,
                            amount_minor=row.amount_minor,
                            currency="KES",
                            journal_batch_id=row.journal_batch_id,
                            audit_record_id=payment_audit.id,
                        )
                    )
                    payment_event = NotificationEvent(
                        event_id=payment_audit.id,
                        recipient_id=actor.user_id,
                        audience=Audience.CLIENT,
                        notice_kind="finance.contribution.paid",
                        resource_type="finance_contribution_payment",
                        resource_id=payment_id,
                        organization_id=contribution_obligation.organization_id,
                    )
                    NotificationInboxService(session).enqueue(
                        payment_event, audit_record_id=payment_audit.id
                    )
                    identity = session.get(Identity, actor.user_id, populate_existing=True)
                    if identity is None:
                        raise JourneyError("finance_notification_recipient_unavailable", 503)
                    workflow.request_email_queue.enqueue_event_email(
                        recipient=identity.email,
                        event=payment_event,
                        audit_record_id=payment_audit.id,
                    )
                    contribution_obligation.version += 1
                    if (
                        contribution_remaining_minor is not None
                        and row.amount_minor == contribution_remaining_minor
                    ):
                        contribution_obligation.state = "closed"
                    session.flush()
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
            .execution_options(populate_existing=True)
        )
        if replay_quote is None:
            raise JourneyError("finance_quote_unavailable", 404)
        if replay_quote.state != "issued":
            prior_request = session.scalar(
                select(FinanceRequest).where(
                    FinanceRequest.quote_id == replay_quote.id,
                    FinanceRequest.requester_id == actor.user_id,
                )
            )
            if prior_request is None:
                raise JourneyError("finance_quote_unavailable", 409)
            membership = _selected_member_scope(workflow, actor, now, lock=True)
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
                operation=f"finance.{replay_quote.operation}.create",
                key=key,
                payload={
                    "quote_id": str(body.quote_id),
                    "contribution_obligation_id": (
                        str(body.contribution_obligation_id)
                        if body.contribution_obligation_id is not None
                        else None
                    ),
                    "justification": body.justification,
                },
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
            organization_ids = [
                organization_id
                for organization_id in membership.scope.ancestry
                if organization_id not in {membership.scope.foundation_id}
            ]
            organization_ids.extend([membership.cbo_id])
            if membership.group_id is not None:
                organization_ids.append(membership.group_id)
            organization_ids = list(dict.fromkeys(organization_ids))
            items: list[FinanceTransferDestination] = []
            for organization_id in organization_ids:
                scope = workflow.organizations.scope(organization_id, lock=True)
                if scope is None or scope.kind not in {
                    OrganizationKind.BRANCH,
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
                items.append(
                    FinanceTransferDestination(
                        wallet_id=wallet.id,
                        account_number=wallet.account_number,
                        organization_id=scope.organization_id,
                        organization_kind=cast(Literal["branch", "cbo", "group"], scope.kind.value),
                        organization_name=scope.name,
                        can_initiate=workflow.organizations.executive_appointment(
                            membership.id,
                            actor.user_id,
                            scope.organization_id,
                            now=now,
                        )
                        is not None,
                    )
                )
            return FinanceTransferDestinations(items=items)

        return command(request, session, read)

    return execute(request, run)


@router.get(
    "/admin/finance/branch-transfer-destinations",
    response_model=BranchTransferDestinations,
)
def list_branch_transfer_destinations(
    request: Request,
    response: Response,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> BranchTransferDestinations | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> BranchTransferDestinations | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_destination_read", str(actor.user_id), limit=30)

        def read() -> BranchTransferDestinations:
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
            if assignment is None or assignment.role != ScopedRole.BRANCH_ADMIN:
                raise JourneyError("finance_branch_transfer_denied", 403)
            branch_scope = assignment.scope
            if not workflow.authorizer.authorize(
                actor,
                "finance.branch.transfer",
                ResourceScope(
                    "finance_request",
                    organization_id=branch_scope.organization_id,
                    tenant_id=branch_scope.foundation_id,
                ),
            ):
                raise JourneyError("finance_branch_transfer_denied", 403)

            organization_destinations: list[BranchOrganizationDestination] = []
            for organization in session.scalars(
                select(Organization)
                .where(Organization.state == "active", Organization.kind.in_(("cbo", "group")))
                .order_by(Organization.id)
            ):
                scope = workflow.organizations.scope(organization.id, lock=True)
                if scope is None or branch_scope.organization_id not in scope.ancestry:
                    continue
                wallet = session.scalar(
                    select(FinanceWallet).where(
                        FinanceWallet.organization_id == scope.organization_id,
                        FinanceWallet.purpose == "general",
                        FinanceWallet.state == "active",
                    )
                )
                if wallet is None:
                    continue
                organization_destinations.append(
                    BranchOrganizationDestination(
                        wallet_id=wallet.id,
                        account_number=wallet.account_number,
                        organization_id=scope.organization_id,
                        organization_kind=cast(Literal["cbo", "group"], scope.kind.value),
                        organization_name=scope.name,
                    )
                )

            member_statement = (
                select(Membership, Profile, Identity)
                .join(Profile, Profile.user_id == Membership.user_id)
                .join(Identity, Identity.id == Membership.user_id)
                .where(
                    Membership.state == "active",
                    Membership.starts_at <= now,
                    or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                    Identity.status == "active",
                )
                .order_by(Membership.user_id, Membership.id)
            )
            if cursor is not None:
                member_statement = member_statement.where(Membership.user_id > cursor)
            members: list[FinanceRecipient] = []
            rows = session.execute(member_statement.limit(limit + 1)).all()
            has_more = len(rows) > limit
            for membership, profile, _identity in rows[:limit]:
                scope = workflow.organizations.scope(membership.group_id or membership.cbo_id)
                if scope is None or branch_scope.organization_id not in scope.ancestry:
                    continue
                members.append(
                    FinanceRecipient(
                        member_id=membership.user_id,
                        display_name=" ".join(
                            part
                            for part in (profile.first_name, profile.middle_name, profile.last_name)
                            if part
                        ),
                        group_id=membership.group_id,
                    )
                )
            next_cursor = rows[limit - 1][0].user_id if has_more and len(rows) >= limit else None
            return BranchTransferDestinations(
                organizations=organization_destinations,
                members=members,
                next_member_cursor=next_cursor,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/admin/finance/branch-transfers",
    response_model=FinanceRequestView,
    status_code=201,
)
def create_branch_finance_transfer(
    body: BranchFinanceTransferCreate,
    request: Request,
    response: Response,
    key: RequestKey,
) -> FinanceRequestView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceRequestView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_request_create", str(actor.user_id), limit=5)

        def create_authorized() -> FinanceRequestView:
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
            if assignment is None or assignment.role != ScopedRole.BRANCH_ADMIN:
                raise JourneyError("finance_branch_transfer_denied", 403)
            branch_scope = assignment.scope
            resource = ResourceScope(
                "finance_request",
                organization_id=branch_scope.organization_id,
                tenant_id=branch_scope.foundation_id,
            )
            if not workflow.authorizer.authorize(actor, "finance.branch.transfer", resource):
                raise JourneyError("finance_branch_transfer_denied", 403)
            amount = int(body.amount_minor)
            if amount > MAX_MINOR_UNITS:
                raise JourneyError("finance_amount_invalid", 422)
            source = session.scalar(
                select(FinanceWallet)
                .where(FinanceWallet.id == body.source_wallet_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            source_organization_id = source.organization_id if source is not None else None
            if (
                source is None
                or source.state != "active"
                or source.identity_id is not None
                or source.purpose != "general"
                or source_organization_id is None
                or source_organization_id != branch_scope.organization_id
            ):
                raise JourneyError("finance_branch_source_unavailable", 403)
            scope = workflow.organizations.scope(source_organization_id, lock=True)
            if scope is None or scope.kind != OrganizationKind.BRANCH:
                raise JourneyError("finance_branch_source_unavailable", 403)

            allocations = body.allocations
            amounts: tuple[int, ...]
            if allocations is None:
                one = FinanceTransferAllocationInput(
                    destination_wallet_id=body.destination_wallet_id,
                    destination_member_id=body.destination_member_id,
                    amount_minor=amount,
                )
                allocation_rows: list[FinanceTransferAllocationInput] = [one]
                amounts = (amount,)
            else:
                allocation_rows = allocations
                by_amount = all(item.amount_minor is not None for item in allocations)
                by_basis_points = all(item.basis_points is not None for item in allocations)
                if not (by_amount or by_basis_points):
                    raise JourneyError("finance_transfer_allocation_value_invalid", 422)
                allocation_values = tuple(
                    (
                        str(item.destination_member_id or item.destination_wallet_id),
                        cast(int, item.amount_minor if by_amount else item.basis_points),
                    )
                    for item in allocations
                )
                try:
                    amounts = (
                        allocate_by_amounts(amount, allocation_values)
                        if by_amount
                        else allocate_by_basis_points(amount, allocation_values)
                    )
                except ValueError as exc:
                    raise JourneyError(str(exc), 422) from None

            destinations: list[tuple[FinanceWallet, int]] = []
            for item, leg_amount in zip(allocation_rows, amounts, strict=True):
                if item.destination_wallet_id is not None:
                    destination = session.scalar(
                        select(FinanceWallet)
                        .where(FinanceWallet.id == item.destination_wallet_id)
                        .with_for_update(read=True)
                    )
                    if (
                        destination is None
                        or destination.state != "active"
                        or destination.id == source.id
                    ):
                        raise JourneyError("finance_destination_invalid", 409)
                    if destination.identity_id is not None:
                        recipient = session.scalar(
                            select(Identity)
                            .where(
                                Identity.id == destination.identity_id,
                                Identity.status == "active",
                            )
                            .with_for_update(read=True)
                        )
                        profile = session.get(Profile, destination.identity_id)
                        memberships = list(
                            session.scalars(
                                select(Membership)
                                .where(
                                    Membership.user_id == destination.identity_id,
                                    Membership.state == "active",
                                    Membership.starts_at <= now,
                                    or_(
                                        Membership.expires_at.is_(None), Membership.expires_at > now
                                    ),
                                )
                                .order_by(Membership.id)
                                .with_for_update(read=True)
                            )
                        )
                        member_scope = None
                        for member in memberships:
                            candidate_scope = workflow.organizations.scope(
                                member.group_id or member.cbo_id, lock=True
                            )
                            if (
                                candidate_scope is not None
                                and branch_scope.organization_id in candidate_scope.ancestry
                            ):
                                member_scope = candidate_scope
                                break
                        if recipient is None or profile is None or member_scope is None:
                            raise JourneyError("finance_destination_invalid", 409)
                    else:
                        if destination.organization_id is None:
                            raise JourneyError("finance_destination_invalid", 409)
                        destination_scope = workflow.organizations.scope(
                            destination.organization_id, lock=True
                        )
                        if (
                            destination_scope is None
                            or destination_scope.kind
                            not in {OrganizationKind.CBO, OrganizationKind.GROUP}
                            or branch_scope.organization_id not in destination_scope.ancestry
                        ):
                            raise JourneyError("finance_destination_invalid", 409)
                else:
                    member_id = item.destination_member_id
                    if member_id is None or member_id == actor.user_id:
                        raise JourneyError("finance_destination_invalid", 409)
                    membership = session.scalar(
                        select(Membership)
                        .where(
                            Membership.user_id == member_id,
                            Membership.state == "active",
                            Membership.starts_at <= now,
                            or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                        )
                        .order_by(Membership.id)
                        .limit(1)
                        .with_for_update(read=True)
                    )
                    identity = session.scalar(
                        select(Identity)
                        .where(Identity.id == member_id, Identity.status == "active")
                        .with_for_update(read=True)
                    )
                    profile = session.get(Profile, member_id)
                    if membership is None or identity is None or profile is None:
                        raise JourneyError("finance_destination_invalid", 409)
                    member_scope = workflow.organizations.scope(
                        membership.group_id or membership.cbo_id, lock=True
                    )
                    if (
                        member_scope is None
                        or branch_scope.organization_id not in member_scope.ancestry
                    ):
                        raise JourneyError("finance_destination_invalid", 409)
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
                            scope_id=membership.cbo_id,
                            request_id=workflow.request_id,
                            outcome="success",
                            details={"purpose": "branch_transfer_recipient"},
                        )
                destinations.append((destination, leg_amount))
            if len({wallet.id for wallet, _ in destinations}) != len(destinations):
                raise JourneyError("finance_transfer_allocation_key_invalid", 422)

            limit_policy_id = _debit_policy_id(workflow, source, amount)
            fee_policy, approval_policy = _active_policies(session, now=now)
            if fee_policy is None or approval_policy is None:
                raise JourneyError("finance_policy_unavailable", 503)
            legs_digest = [
                {"wallet_id": str(wallet.id), "amount_minor": leg_amount}
                for wallet, leg_amount in destinations
            ]
            snapshot = {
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
                "required_source_approvals": 0,
                "requester_audience": Audience.ADMIN.value,
                "requester_assignment_id": str(assignment.id),
            }
            digest = hashlib.sha256(
                json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()
            quote_id = uuid4()
            quote_audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.quote.created",
                resource_type="finance_quote",
                resource_id=quote_id,
                scope_id=branch_scope.organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "branch_transfer_quote", "count": len(destinations)},
            )
            quote = FinanceQuote(
                id=quote_id,
                actor_id=actor.user_id,
                source_wallet_id=source.id,
                destination_wallet_id=destinations[0][0].id,
                operation="internal_transfer",
                amount_minor=amount,
                platform_fee_minor=0,
                provider_charge_minor=0,
                total_debit_minor=amount,
                fee_policy_id=fee_policy.id,
                approval_policy_id=approval_policy.id,
                fee_policy_version=fee_policy.version,
                approval_policy_version=approval_policy.version,
                required_source_approvals=0,
                snapshot_digest=digest,
                audit_record_id=quote_audit.id,
                expires_at=now + timedelta(minutes=5),
            )
            session.add(quote)
            session.flush()
            session.add_all(
                FinanceQuoteAllocation(
                    quote_id=quote.id,
                    destination_wallet_id=wallet.id,
                    leg_number=index,
                    amount_minor=leg_amount,
                )
                for index, (wallet, leg_amount) in enumerate(destinations)
            )
            session.flush()

            request_id = uuid4()
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.transfer.requested",
                resource_type="finance_request",
                resource_id=request_id,
                scope_id=branch_scope.organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "branch_internal_transfer"},
            )
            row = FinanceRequest(
                id=request_id,
                quote_id=quote.id,
                operation="internal_transfer",
                source_wallet_id=source.id,
                destination_wallet_id=destinations[0][0].id,
                source_organization_id=branch_scope.organization_id,
                source_kind=OrganizationKind.BRANCH.value,
                requester_id=actor.user_id,
                requester_audience=Audience.ADMIN.value,
                requester_assignment_id=assignment.id,
                requester_person_key=workflow.person_links.person_key(actor.user_id),
                amount_minor=amount,
                platform_fee_minor=0,
                total_debit_minor=amount,
                approval_policy_id=approval_policy.id,
                approval_policy_version=approval_policy.version,
                debit_limit_policy_id=limit_policy_id,
                required_approvals=0,
                snapshot_digest=digest,
                justification=body.justification.strip()
                if body.justification and body.justification.strip()
                else None,
                state="pending_approval",
                expires_at=now + timedelta(seconds=approval_policy.approval_ttl_seconds),
                created_audit_id=audit.id,
                created_at=now,
                revision=1,
            )
            session.add(row)
            session.flush()
            session.add_all(
                FinanceRequestAllocation(
                    request_id=row.id,
                    destination_wallet_id=wallet.id,
                    leg_number=index,
                    amount_minor=leg_amount,
                )
                for index, (wallet, leg_amount) in enumerate(destinations)
            )
            session.flush()
            create_hold(
                session,
                wallet_id=source.id,
                source_type="finance.request",
                source_id=row.id,
                amount_minor=amount,
                expires_at=row.expires_at,
            )
            quote.state = "consumed"
            session.flush()
            posted_audit = _post_internal_transfer(
                workflow, row, actor_id=actor.user_id, request_id=workflow.request_id, now=now
            )
            _notify_requester(
                workflow, row, notice_kind="finance.transfer.posted", audit_id=posted_audit
            )
            return _view(session, row)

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
        if assignment is None or assignment.role != ScopedRole.BRANCH_ADMIN:
            raise JourneyError("finance_branch_transfer_denied", 403)
        source = session.scalar(
            select(FinanceWallet)
            .where(FinanceWallet.id == body.source_wallet_id)
            .with_for_update(read=True)
        )
        if (
            source is None
            or source.state != "active"
            or source.identity_id is not None
            or source.purpose != "general"
            or source.organization_id != assignment.scope.organization_id
        ):
            raise JourneyError("finance_branch_source_unavailable", 403)
        if not workflow.mfa.require_recent(actor):
            raise JourneyError("mfa_recent_proof_required", 403)
        payload = body.model_dump(mode="json")
        try:
            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="finance.branch_transfer.create",
                key=key,
                payload=payload,
                command=lambda _current: StoredResult(
                    201, create_authorized().model_dump(mode="json")
                ),
            )
        except IdempotencyConflict:
            raise JourneyError("idempotency_payload_conflict", 409) from None
        return FinanceRequestView.model_validate(stored.body)

    return execute(request, run)


@router.get("/client/finance/recipients", response_model=FinanceRecipientPage)
def list_client_finance_recipients(
    request: Request,
    response: Response,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 25,
) -> FinanceRecipientPage | JSONResponse:
    """List active same-CBO Client recipients without exposing contact details."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceRecipientPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_recipient_read", str(actor.user_id), limit=30)

        def read() -> FinanceRecipientPage:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership = _selected_member_scope(workflow, actor, now)
            statement = (
                select(
                    Membership.user_id,
                    Membership.group_id,
                    Profile.first_name,
                    Profile.middle_name,
                    Profile.last_name,
                )
                .join(Profile, Profile.user_id == Membership.user_id)
                .join(Identity, Identity.id == Membership.user_id)
                .where(
                    Membership.cbo_id == membership.cbo_id,
                    Membership.state == "active",
                    Membership.starts_at <= now,
                    or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                    Membership.user_id != actor.user_id,
                    Identity.status == "active",
                )
            )
            if cursor is not None:
                statement = statement.where(Membership.user_id > cursor)
            rows = list(session.execute(statement.order_by(Membership.user_id).limit(limit + 1)))
            has_more = len(rows) > limit
            rows = rows[:limit]
            return FinanceRecipientPage(
                items=[
                    FinanceRecipient(
                        member_id=row.user_id,
                        display_name=" ".join(
                            part
                            for part in (row.first_name, row.middle_name, row.last_name)
                            if part
                        ),
                        group_id=row.group_id,
                    )
                    for row in rows
                ],
                next_cursor=rows[-1].user_id if has_more and rows else None,
            )

        return command(request, session, read)

    return execute(request, run)


def _recipient_lookup_keys(value: str) -> tuple[tuple[str, str], ...] | None:
    normalized = value.strip()
    if not normalized or any(ord(char) < 32 for char in normalized):
        return None
    compact_account = re.sub(r"[-\s]", "", normalized)
    if re.fullmatch(r"[A-Za-z0-9]{16}", compact_account):
        canonical = "-".join(
            compact_account[index : index + 4].upper() for index in range(0, 16, 4)
        )
        keys = [("account_number", canonical)]
        if "-" not in normalized and not any(char.isspace() for char in normalized):
            username = normalized.removeprefix("@").lower()
            if re.fullmatch(r"[a-z][a-z0-9_]{2,31}", username):
                keys.append(("username", username))
        return tuple(keys)
    if "@" in normalized:
        return (("email", normalized.lower()),) if len(normalized) <= 254 else None
    username = normalized.removeprefix("@").lower()
    if re.fullmatch(r"[a-z][a-z0-9_]{2,31}", username):
        return (("username", username),)
    return None


def _linked_identity_ids(session: Session, identity_id: UUID) -> tuple[UUID, ...]:
    person_id = session.scalar(
        select(IdentityPersonBinding.person_id).where(
            IdentityPersonBinding.identity_id == identity_id
        )
    )
    if person_id is None:
        return (identity_id,)
    linked = tuple(
        session.scalars(
            select(IdentityPersonBinding.identity_id)
            .join(Identity, Identity.id == IdentityPersonBinding.identity_id)
            .where(
                IdentityPersonBinding.person_id == person_id,
                Identity.status == "active",
            )
            .order_by(IdentityPersonBinding.identity_id)
        )
    )
    return linked or (identity_id,)


def _eligible_distinct_approver_person_keys(
    person_links: SqlPersonLinkAuthority,
    requester_id: UUID,
    approvers: tuple[AssignmentSnapshot, ...],
) -> set[UUID]:
    """Count eligible approval humans after excluding current and historical links."""
    approver_ids = tuple(sorted({assignment.user_id for assignment in approvers}))
    person_links.lock_identities((requester_id, *approver_ids))
    requester_person_key = person_links.person_key(requester_id)
    eligible_ids: list[UUID] = []
    eligible_keys: set[UUID] = set()
    for approver_id in approver_ids:
        if approver_id == requester_id:
            continue
        if person_links.person_key(approver_id) == requester_person_key:
            continue
        if person_links.shared_person(
            requester_id, approver_id
        ) is not None or person_links.ever_shared_person(requester_id, approver_id):
            continue
        if any(
            person_links.shared_person(approver_id, other_id) is not None
            or person_links.ever_shared_person(approver_id, other_id)
            for other_id in eligible_ids
        ):
            continue
        eligible_ids.append(approver_id)
        eligible_keys.add(person_links.person_key(approver_id))
    return eligible_keys


@router.post("/finance/recipients/lookup", response_model=FinanceRecipientLookupResponse)
def lookup_finance_recipients(
    body: FinanceRecipientLookupRequest,
    request: Request,
    response: Response,
    audience: Audience,
) -> FinanceRecipientLookupResponse | JSONResponse:
    """Resolve one exact identifier to active transfer destinations in the actor's scope."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceRecipientLookupResponse | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(audience, business=True)
        workflow.budget("finance_recipient_lookup", str(actor.user_id), limit=30)

        def read() -> FinanceRecipientLookupResponse:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            source = session.scalar(
                select(FinanceWallet)
                .where(FinanceWallet.id == body.source_wallet_id)
                .with_for_update(read=True)
            )
            if source is None or source.state != "active":
                raise JourneyError("finance_wallet_unavailable", 404)

            member_scope = None
            source_scope = None
            branch_scope = None
            if audience == Audience.CLIENT:
                member_scope = _selected_member_scope(workflow, actor, now)
                source_scope = _authorize_quote_source(workflow, actor, source, member_scope, now)
            else:
                selected = workflow.session_view(actor)
                assignment = (
                    workflow.organizations.assignment(
                        selected.assignment_id, actor.user_id, now=now, lock=True
                    )
                    if selected.assignment_id
                    else None
                )
                if assignment is None or assignment.role != ScopedRole.BRANCH_ADMIN:
                    raise JourneyError("finance_branch_transfer_denied", 403)
                branch_scope = assignment.scope
                resource = ResourceScope(
                    "finance_request",
                    organization_id=branch_scope.organization_id,
                    tenant_id=branch_scope.foundation_id,
                )
                if not workflow.authorizer.authorize(actor, "finance.branch.transfer", resource):
                    raise JourneyError("finance_branch_transfer_denied", 403)
                if (
                    source.identity_id is not None
                    or source.organization_id != branch_scope.organization_id
                    or source.purpose != "general"
                ):
                    raise JourneyError("finance_branch_source_unavailable", 403)
                source_scope = workflow.organizations.scope(branch_scope.organization_id, lock=True)
                if source_scope is None or source_scope.kind != OrganizationKind.BRANCH:
                    raise JourneyError("finance_branch_source_unavailable", 403)

            search_keys = _recipient_lookup_keys(body.identifier)
            if search_keys is None:
                return FinanceRecipientLookupResponse(items=[])
            items: list[FinanceRecipientLookupItem] = []
            seen_wallets: set[UUID] = set()
            seen_members_without_wallet: set[UUID] = set()
            for kind, value in search_keys:
                direct_wallet: FinanceWallet | None = None
                if kind == "account_number":
                    direct_wallet = session.scalar(
                        select(FinanceWallet).where(
                            FinanceWallet.account_number == value,
                            FinanceWallet.state == "active",
                        )
                    )
                    if direct_wallet is None:
                        continue
                    if direct_wallet.organization_id is not None:
                        destination_scope = workflow.organizations.scope(
                            direct_wallet.organization_id, lock=True
                        )
                        permitted = False
                        if destination_scope is not None and audience == Audience.ADMIN:
                            permitted = (
                                destination_scope.kind
                                in {OrganizationKind.CBO, OrganizationKind.GROUP}
                                and branch_scope is not None
                                and branch_scope.organization_id in destination_scope.ancestry
                            )
                        elif destination_scope is not None and member_scope is not None:
                            if source.identity_id == actor.user_id:
                                permitted = (
                                    destination_scope.foundation_id
                                    == member_scope.scope.foundation_id
                                    and destination_scope.kind
                                    in {
                                        OrganizationKind.BRANCH,
                                        OrganizationKind.CBO,
                                        OrganizationKind.GROUP,
                                    }
                                )
                            elif source_scope is not None:
                                permitted = (
                                    destination_scope.foundation_id == source_scope.foundation_id
                                    and (
                                        source_scope.organization_id in destination_scope.ancestry
                                        or destination_scope.organization_id
                                        in source_scope.ancestry
                                    )
                                    and destination_scope.organization_id
                                    != source_scope.organization_id
                                )
                        if permitted and destination_scope is not None:
                            seen_wallets.add(direct_wallet.id)
                            items.append(
                                FinanceRecipientLookupItem(
                                    wallet_id=direct_wallet.id,
                                    member_id=None,
                                    account_number=direct_wallet.account_number,
                                    currency=cast(Literal["KES"], direct_wallet.currency),
                                    display_name=destination_scope.name,
                                    username=None,
                                    owner_kind=cast(
                                        Literal["personal", "branch", "cbo", "group"],
                                        destination_scope.kind.value,
                                    ),
                                    organization_id=destination_scope.organization_id,
                                    organization_name=destination_scope.name,
                                )
                            )
                        continue
                    if direct_wallet.identity_id is None:
                        continue
                    identity_id = direct_wallet.identity_id
                else:
                    identity = session.scalar(
                        select(Identity).where(
                            Identity.email == value
                            if kind == "email"
                            else Identity.username == value
                        )
                    )
                    if identity is None or identity.status != "active":
                        continue
                    identity_id = identity.id

                identity_ids = _linked_identity_ids(session, identity_id)
                for target_id in identity_ids:
                    if target_id == actor.user_id:
                        continue
                    target = session.get(Identity, target_id)
                    profile = session.get(Profile, target_id)
                    if target is None or target.status != "active" or profile is None:
                        continue
                    memberships = list(
                        session.scalars(
                            select(Membership)
                            .where(
                                Membership.user_id == target_id,
                                Membership.state == "active",
                                Membership.starts_at <= now,
                                or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                            )
                            .order_by(Membership.id)
                        )
                    )
                    eligible_membership: Membership | MembershipSnapshot | None = None
                    if (
                        audience == Audience.CLIENT
                        and member_scope is not None
                        and source.identity_id == actor.user_id
                    ):
                        eligible_membership = _active_membership_in_foundation(
                            workflow,
                            target_id,
                            member_scope.scope.foundation_id,
                            now,
                        )
                    for candidate_membership in memberships:
                        if eligible_membership is not None:
                            break
                        if audience == Audience.CLIENT and member_scope is not None:
                            if source.identity_id == actor.user_id:
                                continue
                            if candidate_membership.cbo_id != member_scope.cbo_id:
                                continue
                            if source_scope is not None and (
                                (
                                    source_scope.kind == OrganizationKind.GROUP
                                    and source_scope.organization_id
                                    == candidate_membership.group_id
                                )
                                or (
                                    source_scope.kind == OrganizationKind.CBO
                                    and source_scope.organization_id == candidate_membership.cbo_id
                                )
                            ):
                                eligible_membership = candidate_membership
                                break
                        elif audience == Audience.ADMIN and branch_scope is not None:
                            member_scope_candidate = workflow.organizations.scope(
                                candidate_membership.group_id or candidate_membership.cbo_id
                            )
                            if (
                                member_scope_candidate is not None
                                and branch_scope.organization_id in member_scope_candidate.ancestry
                            ):
                                eligible_membership = candidate_membership
                                break
                    if eligible_membership is None:
                        continue
                    display_name = " ".join(
                        part
                        for part in (profile.first_name, profile.middle_name, profile.last_name)
                        if part
                    )
                    wallets = list(
                        session.scalars(
                            select(FinanceWallet)
                            .where(
                                FinanceWallet.identity_id == target_id,
                                FinanceWallet.state == "active",
                            )
                            .order_by(FinanceWallet.id)
                        )
                    )
                    if not wallets and direct_wallet is None:
                        if target_id not in seen_members_without_wallet:
                            items.append(
                                FinanceRecipientLookupItem(
                                    wallet_id=None,
                                    member_id=target_id,
                                    account_number=None,
                                    currency=None,
                                    display_name=display_name,
                                    username=target.username,
                                    owner_kind="personal",
                                    group_id=eligible_membership.group_id,
                                )
                            )
                            seen_members_without_wallet.add(target_id)
                        continue
                    for wallet in wallets:
                        if wallet.id in seen_wallets:
                            continue
                        seen_wallets.add(wallet.id)
                        items.append(
                            FinanceRecipientLookupItem(
                                wallet_id=wallet.id,
                                member_id=target_id,
                                account_number=wallet.account_number,
                                currency=cast(Literal["KES"], wallet.currency),
                                display_name=display_name,
                                username=target.username,
                                owner_kind="personal",
                                group_id=eligible_membership.group_id,
                            )
                        )
            return FinanceRecipientLookupResponse(items=items)

        return command(request, session, read)

    return execute(request, run)


def _admin_request_cursor(value: str) -> tuple[UUID, bool | None]:
    rank, separator, marker = value.partition(".")
    try:
        if not separator:
            return UUID(value), None
        if rank in {"0", "1"}:
            return UUID(marker), rank == "1"
    except ValueError:
        pass
    raise JourneyError("finance_request_cursor_invalid", 422)


@router.get("/admin/finance/requests", response_model=FinanceAdminRequestPage)
def list_admin_finance_requests(
    request: Request,
    response: Response,
    organization_id: UUID,
    cursor: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> FinanceAdminRequestPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceAdminRequestPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_request_read", str(actor.user_id), limit=30)

        def read() -> FinanceAdminRequestPage | JSONResponse:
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
            marker_id, marker_priority = (
                _admin_request_cursor(cursor) if cursor is not None else (None, None)
            )
            _expire_pending_requests(workflow, now=now, organization_id=organization_id)
            queue_now = session.execute(select(func.clock_timestamp())).scalar_one()
            sandbox = workflow.settings.environment == "test" or is_local_sandbox(workflow.settings)
            priority = (
                func.uvse_finance_emergency_priority(FinanceRequest.id, queue_now)
                if sandbox
                else literal(False)
            )
            pending = (
                FinanceRequest.state == "pending_approval",
                FinanceRequest.expires_at > queue_now,
            )
            query = select(FinanceRequest, priority).where(
                FinanceRequest.source_organization_id == organization_id, *pending
            )
            if marker_id is not None:
                # Older UUIDs did not carry rank. Only an unambiguous ordinary marker can
                # continue in the sandbox queue using that format.
                ambiguous_legacy_rank = (
                    select(FinanceEmergencyReview.request_id)
                    .where(
                        FinanceEmergencyReview.request_id == FinanceRequest.id,
                        FinanceEmergencyReview.decision == "approved",
                    )
                    .exists()
                    if sandbox and marker_priority is None
                    else literal(False)
                )
                marker = session.execute(
                    select(
                        FinanceRequest.created_at, priority, ambiguous_legacy_rank, *pending
                    ).where(
                        FinanceRequest.id == marker_id,
                        FinanceRequest.source_organization_id == organization_id,
                    )
                ).one_or_none()
                if marker is None:
                    raise JourneyError("finance_request_unavailable", 404)
                created_at, is_prioritized, ambiguous_rank, is_pending, is_unexpired = marker
                if (
                    not is_pending
                    or not is_unexpired
                    or bool(ambiguous_rank)
                    or bool(is_prioritized) != bool(marker_priority)
                ):
                    # Preserve any ordinary expirations already processed in this transaction.
                    return error_response(
                        request, JourneyError("finance_request_cursor_stale", 409)
                    )
                query = query.where(
                    FinanceRequest.id != marker_id,
                    tuple_(priority, FinanceRequest.created_at, FinanceRequest.id)
                    < tuple_(bool(marker_priority), created_at, marker_id),
                )
            rows = session.execute(
                query.order_by(
                    priority.desc(), FinanceRequest.created_at.desc(), FinanceRequest.id.desc()
                ).limit(limit + 1)
            ).all()
            next_cursor = None
            if len(rows) > limit:
                boundary, boundary_priority = rows[limit - 1]
                # All sandbox markers have the same format regardless of private case history.
                next_cursor = (
                    f"{int(bool(boundary_priority))}.{boundary.id}" if sandbox else str(boundary.id)
                )
            return FinanceAdminRequestPage(
                items=[
                    FinanceAdminRequestView(
                        **_view(session, row).model_dump(),
                        emergency_priority=bool(emergency_priority),
                    )
                    for row, emergency_priority in rows[:limit]
                ],
                next_cursor=next_cursor,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get("/admin/finance/reconciliation", response_model=FinanceReconciliationPage)
def list_admin_finance_reconciliation(
    request: Request,
    response: Response,
    organization_id: UUID,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> FinanceReconciliationPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceReconciliationPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_reconciliation_read", str(actor.user_id), limit=30)

        def read() -> FinanceReconciliationPage:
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
                actor, "finance.organization.reconciliation.read", resource
            ):
                raise JourneyError("finance_request_access_denied", 403)
            rows = list(
                session.scalars(
                    select(FinanceRequest)
                    .join(
                        FinancePayoutIntent,
                        FinancePayoutIntent.request_id == FinanceRequest.id,
                    )
                    .where(
                        FinanceRequest.operation == "withdrawal",
                        FinanceRequest.source_organization_id == organization_id,
                        or_(
                            FinanceRequest.state == "needs_reconciliation",
                            FinancePayoutIntent.state == "needs_reconciliation",
                        ),
                    )
                    .order_by(FinanceRequest.created_at.desc(), FinanceRequest.id.desc())
                    .limit(limit)
                )
            )
            if not rows:
                return FinanceReconciliationPage(items=[])
            intent_rows = list(
                session.scalars(
                    select(FinancePayoutIntent).where(
                        FinancePayoutIntent.request_id.in_([row.id for row in rows])
                    )
                )
            )
            intents = {intent.request_id: intent for intent in intent_rows}
            query_rows = list(
                session.scalars(
                    select(FinanceStatusQuery)
                    .where(
                        FinanceStatusQuery.payout_intent_id.in_([item.id for item in intent_rows])
                    )
                    .order_by(FinanceStatusQuery.created_at.desc(), FinanceStatusQuery.id.desc())
                )
            )
            latest_by_intent: dict[UUID, FinanceStatusQuery] = {}
            for query in query_rows:
                latest_by_intent.setdefault(query.payout_intent_id, query)
            items: list[FinanceReconciliationItem] = []
            for row in rows:
                intent = intents.get(row.id)
                if intent is None:
                    continue
                latest = latest_by_intent.get(intent.id)
                items.append(
                    FinanceReconciliationItem(
                        request=_view(session, row),
                        provider_state=intent.state,
                        provider_code=intent.failure_code,
                        latest_query_state=latest.state if latest else None,
                        latest_query_at=latest.created_at if latest else None,
                        query_pending=latest is not None
                        and latest.state in {"queued", "dispatching", "processing"},
                    )
                )
            return FinanceReconciliationPage(items=items)

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/client/finance/withdrawals/{request_id}/status-query",
    response_model=FinanceStatusQueryView,
    status_code=202,
)
def request_client_finance_status_query(
    request_id: UUID,
    request: Request,
    response: Response,
    key: RequestKey,
) -> FinanceStatusQueryView | JSONResponse:
    """Let a member reconcile only their own delayed personal-wallet withdrawal."""
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceStatusQueryView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_reconciliation_query", str(actor.user_id), limit=3)
        if not workflow.mfa.require_recent(actor):
            raise JourneyError("mfa_recent_proof_required", 403)

        def create_query() -> FinanceStatusQueryView:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            row = session.scalar(
                select(FinanceRequest)
                .where(
                    FinanceRequest.id == request_id,
                    FinanceRequest.requester_id == actor.user_id,
                    FinanceRequest.requester_audience == Audience.CLIENT.value,
                    FinanceRequest.operation == "withdrawal",
                    FinanceRequest.source_organization_id.is_(None),
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if row is None:
                raise JourneyError("finance_request_unavailable", 404)
            intent = session.scalar(
                select(FinancePayoutIntent)
                .where(FinancePayoutIntent.request_id == row.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if (
                intent is None
                or intent.state not in {"processing", "needs_reconciliation"}
                or row.state not in {"processing", "needs_reconciliation"}
                or intent.originator_conversation_id is None
            ):
                raise JourneyError("finance_status_query_unavailable", 409)
            if intent.state == "processing" and (
                intent.dispatch_started_at is None
                or now - intent.dispatch_started_at < FINANCE_STATUS_QUERY_MINIMUM_AGE
            ):
                raise JourneyError("finance_status_query_not_due", 409)
            active = session.scalar(
                select(FinanceStatusQuery).where(
                    FinanceStatusQuery.payout_intent_id == intent.id,
                    FinanceStatusQuery.state.in_(("queued", "dispatching", "processing")),
                )
            )
            if active is not None:
                return FinanceStatusQueryView(
                    query_id=active.id,
                    request_id=row.id,
                    state=cast(
                        Literal[
                            "queued",
                            "dispatching",
                            "processing",
                            "result_received",
                            "needs_reconciliation",
                            "failed",
                        ],
                        active.state,
                    ),
                    created_at=active.created_at,
                )
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.withdrawal.status_query_requested",
                resource_type="finance_request",
                resource_id=row.id,
                scope_id=None,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "mpesa_withdrawal_status_query", "state": "queued"},
            )
            query = FinanceStatusQuery(
                payout_intent_id=intent.id,
                initiated_by=actor.user_id,
                original_conversation_id=intent.originator_conversation_id,
                state="queued",
                dispatch_attempts=0,
                requested_audit_id=audit.id,
                created_at=now,
                revision=1,
            )
            session.add(query)
            session.flush()
            return FinanceStatusQueryView(
                query_id=query.id,
                request_id=row.id,
                state="queued",
                created_at=query.created_at,
            )

        try:
            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="finance.withdrawal.status_query.request",
                key=key,
                payload={"request_id": str(request_id)},
                command=lambda current: StoredResult(202, create_query().model_dump(mode="json")),
            )
        except IdempotencyConflict:
            raise JourneyError("idempotency_payload_conflict", 409) from None
        return FinanceStatusQueryView.model_validate(stored.body)

    return execute(request, run)


@router.post(
    "/admin/finance/reconciliation/{request_id}/status-query",
    response_model=FinanceStatusQueryView,
    status_code=202,
)
def request_admin_finance_status_query(
    request_id: UUID,
    body: FinanceStatusQueryRequest,
    request: Request,
    response: Response,
    key: RequestKey,
) -> FinanceStatusQueryView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceStatusQueryView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_reconciliation_query", str(actor.user_id), limit=3)
        if not workflow.mfa.require_recent(actor):
            raise JourneyError("mfa_recent_proof_required", 403)

        def create_query() -> FinanceStatusQueryView:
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
                or assignment.scope.organization_id != body.organization_id
                or assignment.role not in {ScopedRole.GROUP_LEADER, ScopedRole.CBO_ADMIN}
            ):
                raise JourneyError("finance_request_access_denied", 403)
            resource = ResourceScope(
                "finance_request",
                organization_id=body.organization_id,
                tenant_id=assignment.scope.foundation_id,
            )
            if not workflow.authorizer.authorize(
                actor, "finance.organization.reconciliation.query", resource
            ):
                raise JourneyError("finance_request_access_denied", 403)
            row = session.scalar(
                select(FinanceRequest)
                .where(
                    FinanceRequest.id == request_id,
                    FinanceRequest.operation == "withdrawal",
                    FinanceRequest.source_organization_id == body.organization_id,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if row is None:
                raise JourneyError("finance_request_unavailable", 404)
            intent = session.scalar(
                select(FinancePayoutIntent)
                .where(FinancePayoutIntent.request_id == row.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if (
                intent is None
                or intent.state != "needs_reconciliation"
                or intent.originator_conversation_id is None
                or row.state not in {"needs_reconciliation", "posted"}
            ):
                raise JourneyError("finance_status_query_unavailable", 409)
            active = session.scalar(
                select(FinanceStatusQuery).where(
                    FinanceStatusQuery.payout_intent_id == intent.id,
                    FinanceStatusQuery.state.in_(("queued", "dispatching", "processing")),
                )
            )
            if active is not None:
                return FinanceStatusQueryView(
                    query_id=active.id,
                    request_id=row.id,
                    state=cast(
                        Literal[
                            "queued",
                            "dispatching",
                            "processing",
                            "result_received",
                            "needs_reconciliation",
                            "failed",
                        ],
                        active.state,
                    ),
                    created_at=active.created_at,
                )
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.withdrawal.status_query_requested",
                resource_type="finance_request",
                resource_id=row.id,
                scope_id=body.organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"purpose": "mpesa_withdrawal_status_query", "state": "queued"},
            )
            query = FinanceStatusQuery(
                payout_intent_id=intent.id,
                initiated_by=actor.user_id,
                original_conversation_id=intent.originator_conversation_id,
                state="queued",
                dispatch_attempts=0,
                requested_audit_id=audit.id,
                created_at=now,
                revision=1,
            )
            session.add(query)
            session.flush()
            return FinanceStatusQueryView(
                query_id=query.id,
                request_id=row.id,
                state="queued",
                created_at=query.created_at,
            )

        try:
            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="finance.withdrawal.status_query.request",
                key=key,
                payload={
                    "request_id": str(request_id),
                    "organization_id": str(body.organization_id),
                },
                command=lambda current: StoredResult(202, create_query().model_dump(mode="json")),
            )
        except IdempotencyConflict:
            raise JourneyError("idempotency_payload_conflict", 409) from None
        return FinanceStatusQueryView.model_validate(stored.body)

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
            now = session.execute(select(func.clock_timestamp())).scalar_one()
            if row.expires_at <= now:
                if row.operation == "withdrawal":
                    expired = expire_due_withdrawals(
                        session,
                        workflow.protector,
                        now=now,
                        limit=1,
                        withdrawal_id=row.id,
                        audit_request_id=workflow.request_id,
                        audit_actor_id=actor.user_id,
                    )
                    if not expired:
                        raise JourneyError("finance_request_not_pending", 409)
                    return FinanceDecisionView(request=_view(session, row), completed_approvals=0)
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
                    workflow,
                    row,
                    notice_kind="finance.transfer.expired",
                    audit_id=audit.id,
                )
                return FinanceDecisionView(request=_view(session, row), completed_approvals=0)
            if not body.approve and not (body.reason and body.reason.strip()):
                raise JourneyError("finance_decision_reason_required", 422)
            prior_decisions = session.scalars(
                select(FinanceApprovalDecision)
                .where(FinanceApprovalDecision.request_id == row.id)
                .order_by(FinanceApprovalDecision.approver_id)
            ).all()
            workflow.person_links.lock_identities(
                (
                    actor.user_id,
                    row.requester_id,
                    *(decision.approver_id for decision in prior_decisions),
                )
            )
            if (
                actor.user_id == row.requester_id
                or workflow.person_links.shared_person(actor.user_id, row.requester_id) is not None
                or workflow.person_links.ever_shared_person(actor.user_id, row.requester_id)
            ):
                raise JourneyError("finance_request_self_approval_denied", 403)
            person_key = workflow.person_links.person_key(actor.user_id)
            if person_key == row.requester_person_key:
                raise JourneyError("finance_request_self_approval_denied", 403)
            if any(
                decision.approver_id == actor.user_id
                or decision.approver_person_key == str(person_key)
                or workflow.person_links.shared_person(actor.user_id, decision.approver_id)
                is not None
                or workflow.person_links.ever_shared_person(actor.user_id, decision.approver_id)
                for decision in prior_decisions
            ):
                raise JourneyError("finance_request_duplicate_approver", 409)
            withdrawal_custody = None
            if not body.approve and row.operation == "withdrawal":
                withdrawal_custody = lock_never_dispatched_withdrawal(session, row)
                if withdrawal_custody is None:
                    raise JourneyError("finance_request_not_pending", 409)
            decision = "approved" if body.approve else "rejected"
            operation_label = "withdrawal" if row.operation == "withdrawal" else "transfer"
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action=f"finance.{operation_label}.{decision}",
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
                if withdrawal_custody is not None:
                    intent, hold = withdrawal_custody
                    if not release_hold(session, hold_id=hold.id):
                        raise JourneyError("finance_request_not_pending", 409)
                    intent.state = "cancelled"
                    intent.settled_audit_id = audit.id
                    intent.revision += 1
                else:
                    transfer_hold = session.scalar(
                        select(FinanceHold).where(
                            FinanceHold.source_type == "finance.request",
                            FinanceHold.source_id == row.id,
                        )
                    )
                    if transfer_hold is not None:
                        release_hold(session, hold_id=transfer_hold.id)
                session.flush()
                _notify_requester(
                    workflow,
                    row,
                    notice_kind=f"finance.{operation_label}.rejected",
                    audit_id=audit.id,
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
                    if row.operation == "withdrawal":
                        row.state = "approved"
                        row.revision += 1
                        session.flush()
                        _notify_requester(
                            workflow,
                            row,
                            notice_kind="finance.withdrawal.approved",
                            audit_id=audit.id,
                        )
                    else:
                        posted_audit = _post_internal_transfer(
                            workflow,
                            row,
                            actor_id=actor.user_id,
                            request_id=workflow.request_id,
                            now=now,
                        )
                        _notify_requester(
                            workflow,
                            row,
                            notice_kind="finance.transfer.posted",
                            audit_id=posted_audit,
                        )
                else:
                    row.revision += 1
                    session.flush()
                    _notify_requester(
                        workflow,
                        row,
                        notice_kind=(
                            "finance.withdrawal.more_approvals_required"
                            if row.operation == "withdrawal"
                            else "finance.transfer.approved"
                        ),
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
            withdrawal_custody = None
            if row.operation == "withdrawal":
                if row.state not in {"approved", "pending_approval"}:
                    raise JourneyError("finance_request_not_cancellable", 409)
                withdrawal_custody = lock_never_dispatched_withdrawal(session, row)
                if withdrawal_custody is None:
                    raise JourneyError("finance_request_not_cancellable", 409)
            elif row.state != "pending_approval":
                raise JourneyError("finance_request_not_cancellable", 409)
            operation_label = "withdrawal" if row.operation == "withdrawal" else "transfer"
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action=f"finance.{operation_label}.cancelled",
                resource_type="finance_request",
                resource_id=row.id,
                scope_id=row.source_organization_id,
                request_id=workflow.request_id,
                outcome="success",
            )
            if withdrawal_custody is not None:
                intent, hold = withdrawal_custody
                if not release_hold(session, hold_id=hold.id):
                    raise JourneyError("finance_request_not_cancellable", 409)
                intent.state = "cancelled"
                intent.settled_audit_id = audit.id
                intent.revision += 1
            else:
                transfer_hold = session.scalar(
                    select(FinanceHold).where(
                        FinanceHold.source_type == "finance.request",
                        FinanceHold.source_id == row.id,
                    )
                )
                if transfer_hold is not None:
                    release_hold(session, hold_id=transfer_hold.id)
            row.state = "cancelled"
            row.settled_audit_id = audit.id
            row.revision += 1
            session.flush()
            _notify_requester(
                workflow,
                row,
                notice_kind=f"finance.{operation_label}.cancelled",
                audit_id=audit.id,
            )
            return _view(session, row)

        try:
            stored = execute_once(
                session,
                principal_id=actor.user_id,
                operation="finance.request.cancel",
                key=key,
                payload={"request_id": str(request_id)},
                command=lambda current: StoredResult(200, cancel().model_dump(mode="json")),
            )
        except IdempotencyConflict:
            raise JourneyError("idempotency_payload_conflict", 409) from None
        return FinanceRequestView.model_validate(stored.body)

    return execute(request, run)
