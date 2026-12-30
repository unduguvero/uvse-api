"""Governed transfers between an organization’s general wallet and collective savings."""

from collections import defaultdict
from datetime import datetime, timedelta
from hashlib import sha256
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import select, text, tuple_
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _FINANCE_POLICY_LOCK, _selected_member_scope
from uvse_api.api.journeys.finance_organization_savings_funding import _now, _scope
from uvse_api.api.journeys.finance_organization_savings_notices import (
    notify_savings_party,
    notify_savings_requester,
    notify_savings_termination,
)
from uvse_api.api.journeys.finance_personal_savings import (
    IdempotencyKey,
    PersonalSavingsMovementRequest,
)
from uvse_api.api.journeys.finance_requests import (
    FinanceDecisionRequest,
    RequestWorkflow,
    _eligible_distinct_approver_person_keys,
)
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import consume_hold, create_hold
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_debit_limit_policy_admission,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.policies.models import FinanceApprovalPolicy, FinanceApprovalTier
from uvse_api.domains.finance.policies.service import ApprovalTierValue, required_source_approvals
from uvse_api.domains.finance.savings.organization_wallet_funding import (
    FUNDING_RESOURCE,
    organization_withdrawal_capacity,
    terminate_wallet_funding,
)
from uvse_api.domains.finance.savings.organization_wallet_funding_models import (
    ORGANIZATION_SAVINGS_FUNDING_HOLD,
    ORGANIZATION_SAVINGS_FUNDING_SOURCE,
    ORGANIZATION_SAVINGS_WITHDRAWAL_SOURCE,
    OrganizationSavingsWalletMovement,
    OrganizationSavingsWalletMovementDecision,
)
from uvse_api.domains.finance.savings.service import (
    ensure_organization_savings_account,
    read_organization_savings_statement,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import (
    AssignmentSnapshot,
    ExecutiveAppointmentSnapshot,
    OrganizationKind,
    OrganizationScope,
    ScopedRole,
)
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    tags=["Collective savings wallet transfers"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)
_PATH = "/finance/organization-savings/{organization_id}/{movement}-requests"
_CLIENT = "/client" + _PATH
_ADMIN = "/admin" + _PATH
type SavingsMovement = Literal["funding", "withdrawal"]
type FundingState = Literal["pending", "posted", "declined", "cancelled", "expired"]


class FundingDecision(FinanceDecisionRequest):
    terms_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class FundingView(Contract):
    request_id: UUID
    organization_id: UUID
    amount_minor: str
    currency: Literal["KES"] = "KES"
    state: FundingState
    movement: SavingsMovement
    terms_sha256: str
    required_approvals: int
    completed_approvals: int
    expires_at: datetime
    journal_batch_id: UUID | None
    posted_at: datetime | None


class FundingQueue(Contract):
    items: list[FundingView]
    next_after: UUID | None


def _actor(workflow: RequestWorkflow, audience: Audience) -> AuthenticatedActor:
    actor = workflow.actor(audience, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_org_savings_wallet_funding_unavailable", 503)
    workflow.budget("finance_org_savings_wallet_funding", str(actor.user_id), limit=25)
    return actor


def _refresh_actor(workflow: RequestWorkflow, actor: AuthenticatedActor) -> None:
    if workflow.actor(actor.audience, business=True) != actor:
        raise JourneyError("authentication_required", 401)


def _scoped_role(scope: OrganizationScope) -> ScopedRole:
    return ScopedRole.GROUP_LEADER if scope.kind == OrganizationKind.GROUP else ScopedRole.CBO_ADMIN


def _scope_for(workflow: RequestWorkflow, organization_id: UUID) -> OrganizationScope:
    scope = workflow.organizations.scope(organization_id, lock=True)
    if scope is None or scope.kind not in {OrganizationKind.GROUP, OrganizationKind.CBO}:
        raise JourneyError("finance_organization_savings_not_found", 404)
    return scope


def _mfa(workflow: RequestWorkflow, actor: AuthenticatedActor) -> None:
    _refresh_actor(workflow, actor)
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)


def _reviewer(
    workflow: RequestWorkflow, actor: AuthenticatedActor, organization_id: UUID, *, lock: bool
) -> AssignmentSnapshot:
    assignment_id = (
        workflow.session_view(actor).assignment_id
        if lock
        else workflow.session.scalar(
            select(IdentitySession.assignment_id).where(
                IdentitySession.id == actor.session_id, IdentitySession.user_id == actor.user_id
            )
        )
    )
    assignment = (
        workflow.organizations.assignment(
            assignment_id, actor.user_id, now=_now(workflow.session), lock=lock
        )
        if assignment_id is not None
        else None
    )
    if (
        assignment is None
        or assignment.scope.organization_id != organization_id
        or assignment.scope.kind not in {OrganizationKind.GROUP, OrganizationKind.CBO}
        or assignment.role is not _scoped_role(assignment.scope)
    ):
        raise JourneyError("finance_org_savings_funding_review_denied", 403)
    if lock:
        if not workflow.authorizer.authorize(
            actor,
            "finance.organization.request.approve",
            ResourceScope(
                "finance_request",
                organization_id=organization_id,
                tenant_id=assignment.scope.foundation_id,
            ),
        ):
            raise JourneyError("finance_org_savings_funding_review_denied", 403)
        _mfa(workflow, actor)
    return assignment


def _executive(
    workflow: RequestWorkflow, actor: AuthenticatedActor, scope: OrganizationScope
) -> ExecutiveAppointmentSnapshot:
    now = _now(workflow.session)
    membership = _selected_member_scope(workflow, actor, now, lock=True)
    if _scope(membership, scope.organization_id) != scope.kind.value:
        raise JourneyError("finance_organization_savings_not_found", 404)
    appointment = workflow.organizations.executive_appointment(
        membership.id, actor.user_id, scope.organization_id, now=now, lock=True
    )
    if appointment is None or not workflow.authorizer.authorize(
        actor,
        "finance.quote.organization.create",
        ResourceScope(
            "membership",
            resource_id=membership.id,
            organization_id=scope.organization_id,
            tenant_id=scope.foundation_id,
        ),
    ):
        raise JourneyError("finance_executive_required", 403)
    return appointment


def _policy(session: Session, amount: int) -> tuple[FinanceApprovalPolicy, int]:
    if not session.scalar(
        text("SELECT pg_try_advisory_xact_lock_shared(:key)"), {"key": _FINANCE_POLICY_LOCK}
    ):
        raise JourneyError("finance_org_savings_policy_busy", 409)
    policy = session.scalar(
        select(FinanceApprovalPolicy)
        .where(
            FinanceApprovalPolicy.policy_key == "finance.organization.source_approval",
            FinanceApprovalPolicy.state == "published",
            FinanceApprovalPolicy.effective_at <= _now(session),
        )
        .order_by(FinanceApprovalPolicy.version.desc())
        .limit(1)
    )
    if policy is None:
        raise JourneyError("finance_policy_unavailable", 503)
    tiers = tuple(
        ApprovalTierValue(tier.minimum_amount_minor, tier.additional_approvals)
        for tier in session.scalars(
            select(FinanceApprovalTier)
            .where(FinanceApprovalTier.policy_id == policy.id)
            .order_by(FinanceApprovalTier.minimum_amount_minor)
        )
    )
    return policy, required_source_approvals(amount, tiers)


def _wallet(
    session: Session, scope: OrganizationScope, *, expected_id: UUID | None = None
) -> FinanceWallet:
    predicate = (
        FinanceWallet.organization_id == scope.organization_id,
        FinanceWallet.organization_kind == scope.kind.value,
        FinanceWallet.identity_id.is_(None),
        FinanceWallet.purpose == "general",
        FinanceWallet.currency == "KES",
        FinanceWallet.state == "active",
    )
    wallet_id = session.scalar(select(FinanceWallet.id).where(*predicate))
    if wallet_id is None or (expected_id is not None and wallet_id != expected_id):
        raise JourneyError("finance_org_savings_source_wallet_unavailable", 409)
    # General finance quotes hold this admission lock before acquiring identity
    # and policy locks. A contended savings command must release its locks and retry.
    if not lock_wallet_debit_admission(session, wallet_id, wait=False):
        raise JourneyError("finance_org_savings_wallet_busy", 409)
    wallet = session.scalar(
        select(FinanceWallet)
        .where(FinanceWallet.id == wallet_id, *predicate)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    source = (
        session.get(FinanceAccount, wallet.ledger_account_id, populate_existing=True)
        if wallet
        else None
    )
    if (
        wallet is None
        or source is None
        or source.code != f"wallet:organization:{scope.organization_id}:general"
        or (source.account_type, source.normal_side, source.currency, source.state)
        != ("liability", "credit", "KES", "active")
    ):
        raise JourneyError("finance_org_savings_source_wallet_unavailable", 409)
    return wallet


def _debit_admission(
    workflow: RequestWorkflow, source: FinanceWallet, amount: int, *, except_id: UUID | None = None
) -> UUID | None:
    lock_debit_limit_policy_admission(workflow.session)
    try:
        return authorize_wallet_debit(
            workflow.session,
            source=source,
            total_debit_minor=amount,
            environment=workflow.settings.environment,
            admitted_at=_now(workflow.session),
            exclude_savings_funding_id=except_id,
        )
    except ValueError as error:
        code = str(error)
        if code.startswith("finance_debit_"):
            raise JourneyError(code, 503 if code.endswith("unavailable") else 409) from error
        raise


def _decisions(
    session: Session, request_id: UUID
) -> list[OrganizationSavingsWalletMovementDecision]:
    decision = OrganizationSavingsWalletMovementDecision
    return list(
        session.scalars(
            select(decision).where(decision.request_id == request_id).order_by(decision.id)
        )
    )


def _view(
    row: OrganizationSavingsWalletMovement,
    decisions: list[OrganizationSavingsWalletMovementDecision],
) -> FundingView:
    return FundingView(
        request_id=row.id,
        organization_id=row.organization_id,
        amount_minor=str(row.amount_minor),
        state=cast(FundingState, row.state),
        movement=cast(SavingsMovement, row.movement),
        terms_sha256=row.terms_sha256,
        required_approvals=row.required_approvals,
        completed_approvals=sum(decision.decision == "approved" for decision in decisions),
        expires_at=row.expires_at,
        journal_batch_id=row.journal_id,
        posted_at=row.finalized_at if row.state == "posted" else None,
    )


def _request(
    session: Session,
    organization_id: UUID,
    request_id: UUID,
    movement: SavingsMovement,
    *,
    lock: bool,
) -> OrganizationSavingsWalletMovement:
    row = session.get(
        OrganizationSavingsWalletMovement, request_id, with_for_update=lock, populate_existing=True
    )
    if row is None or row.organization_id != organization_id or row.movement != movement:
        raise JourneyError("finance_org_savings_funding_not_found", 404)
    return row


def _hash(row: OrganizationSavingsWalletMovement) -> str:
    return sha256(
        "\0".join(
            str(part)
            for part in (
                "uvse.org.savings.wallet-funding.v1",
                row.id,
                row.organization_id,
                row.organization_kind,
                row.movement,
                row.wallet_id,
                row.wallet_ledger_id,
                row.savings_account_id,
                row.savings_ledger_id,
                row.requester_id,
                row.membership_id,
                row.appointment_id,
                row.amount_minor,
                row.approval_policy_id,
                row.debit_limit_policy_id or "",
                row.required_approvals,
                row.hold_id or "",
            )
        ).encode("ascii")
    ).hexdigest()


@router.post(_CLIENT, response_model=FundingView, status_code=201)
def request_organization_wallet_funding(
    organization_id: UUID,
    movement: SavingsMovement,
    body: PersonalSavingsMovementRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> FundingView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> FundingView | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def operate() -> FundingView | JSONResponse:
            actor = _actor(workflow, Audience.CLIENT)
            scope_hint = workflow.organizations.scope(organization_id)
            if scope_hint is None or scope_hint.kind not in {
                OrganizationKind.GROUP,
                OrganizationKind.CBO,
            }:
                raise JourneyError("finance_organization_savings_not_found", 404)
            # Acquire all potential reviewing identities in the same order before
            # the selected session/MFA helpers lock the requester individually.
            available = workflow.organizations.assignments_for_scope(
                organization_id, _scoped_role(scope_hint), now=_now(session)
            )
            workflow.person_links.lock_identities(
                {actor.user_id, *(grant.user_id for grant in available)}
            )
            _mfa(workflow, actor)
            scope = _scope_for(workflow, organization_id)
            appointment = _executive(workflow, actor, scope)
            if not workflow.pin.verify(
                actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
            ):
                return error_response(request, JourneyError("wallet_pin_invalid", 422))

            def persist(current: Session) -> StoredResult:
                policy, required = _policy(current, body.amount_minor)
                approvers = workflow.organizations.assignments_for_scope(
                    organization_id, _scoped_role(scope), now=_now(current), lock=True
                )
                if not {grant.user_id for grant in approvers} <= {
                    grant.user_id for grant in available
                }:
                    raise JourneyError("finance_approval_unavailable", 409)
                if (
                    len(
                        _eligible_distinct_approver_person_keys(
                            workflow.person_links, actor.user_id, approvers
                        )
                    )
                    < required
                ):
                    raise JourneyError("finance_approval_unavailable", 409)
                source = _wallet(current, scope)
                destination = ensure_organization_savings_account(
                    current,
                    authority=workflow.organizations,
                    organization_id=organization_id,
                )
                limit_policy = None
                if movement == "funding":
                    _require_credit_capacity(current, scope, body.amount_minor)
                    limit_policy = _debit_admission(workflow, source, body.amount_minor)
                else:
                    _lock_transfer_ledgers(
                        current, source.ledger_account_id, destination.ledger_account_id
                    )
                    _require_withdrawal_capacity(current, destination.id, body.amount_minor)
                _mfa(workflow, actor)
                if _executive(workflow, actor, scope) != appointment:
                    raise JourneyError("finance_executive_required", 403)
                row_id = uuid4()
                now = _now(current)
                expires = now + timedelta(seconds=policy.approval_ttl_seconds)
                hold_id = None
                if movement == "funding":
                    try:
                        hold = create_hold(
                            current,
                            wallet_id=source.id,
                            source_type=ORGANIZATION_SAVINGS_FUNDING_HOLD,
                            source_id=row_id,
                            amount_minor=body.amount_minor,
                            expires_at=expires,
                        )
                    except ValueError as error:
                        code = str(error)
                        raise JourneyError(
                            code
                            if code == "finance_insufficient_available_funds"
                            else "finance_org_savings_funding_hold_unavailable",
                            409,
                        ) from error
                    hold_id = hold.id
                row = OrganizationSavingsWalletMovement(
                    id=row_id,
                    organization_id=organization_id,
                    organization_kind=scope.kind.value,
                    movement=movement,
                    wallet_id=source.id,
                    wallet_ledger_id=source.ledger_account_id,
                    savings_account_id=destination.id,
                    savings_ledger_id=destination.ledger_account_id,
                    requester_id=actor.user_id,
                    membership_id=appointment.membership_id,
                    appointment_id=appointment.id,
                    amount_minor=body.amount_minor,
                    approval_policy_id=policy.id,
                    debit_limit_policy_id=limit_policy,
                    required_approvals=required,
                    created_at=now,
                    expires_at=expires,
                    hold_id=hold_id,
                    state="pending",
                )
                row.terms_sha256 = _hash(row)
                audit = append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.savings.organization.wallet_movement_requested",
                    resource_type=FUNDING_RESOURCE,
                    resource_id=row_id,
                    scope_id=organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={
                        "terms_sha256": f"sha256:{row.terms_sha256}",
                        "amount_minor": row.amount_minor,
                        "purpose": movement,
                        "state": "pending",
                    },
                )
                row.request_audit_id = audit.id
                current.add(row)
                current.flush()
                enqueue(
                    current,
                    audit=audit,
                    event_type=audit.action,
                    resource_type=FUNDING_RESOURCE,
                    resource_id=row_id,
                )
                notify_savings_requester(
                    current,
                    row,
                    audit_id=audit.id,
                    notice_kind="finance.transfer.request_submitted",
                )
                conflicts = GroupDecisionConflicts(workflow.person_links, (actor.user_id,))
                for reviewer_id in {grant.user_id for grant in approvers}:
                    if not conflicts.interested(reviewer_id):
                        notify_savings_party(
                            current,
                            audit_id=audit.id,
                            organization_id=organization_id,
                            recipient_id=reviewer_id,
                            audience=Audience.ADMIN,
                            notice_kind="finance.transfer.approval_requested",
                            resource_type=FUNDING_RESOURCE,
                            resource_id=row_id,
                        )
                return StoredResult(201, _view(row, []).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.savings.organization.wallet_movement.request",
                    key=key,
                    payload={
                        "organization_id": str(organization_id),
                        "appointment_id": str(appointment.id),
                        "movement": movement,
                        "amount_minor": body.amount_minor,
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            _refresh_actor(workflow, actor)
            if _executive(workflow, actor, scope) != appointment:
                raise JourneyError("finance_executive_required", 403)
            _mfa(workflow, actor)
            result = FundingView.model_validate(stored.body)
            return _view(
                _request(session, organization_id, result.request_id, movement, lock=False),
                _decisions(session, result.request_id),
            )

        return command(request, session, operate)

    return execute(request, run)


def _require_credit_capacity(session: Session, scope: OrganizationScope, amount: int) -> None:
    try:
        balance = read_organization_savings_statement(session, scope=scope, before=None, limit=1)
    except ValueError as error:
        raise JourneyError("finance_organization_savings_reconciliation_required", 409) from error
    if balance.state != "active" or balance.posted_minor > MAX_MINOR_UNITS - amount:
        raise JourneyError("finance_organization_savings_limit_exceeded", 409)


def _requester_current(
    workflow: RequestWorkflow,
    scope: OrganizationScope,
    row: OrganizationSavingsWalletMovement,
) -> bool:
    now = _now(workflow.session)
    member = workflow.organizations.membership(
        row.membership_id, row.requester_id, now=now, lock=True
    )
    appointment = workflow.organizations.executive_appointment(
        row.membership_id,
        row.requester_id,
        row.organization_id,
        now=now,
        lock=True,
    )
    return (
        member is not None
        and (member.group_id if scope.kind == OrganizationKind.GROUP else member.cbo_id)
        == row.organization_id
        and appointment is not None
        and appointment.id == row.appointment_id
    )


def _active_prior_decisions(
    workflow: RequestWorkflow,
    row: OrganizationSavingsWalletMovement,
    choices: list[OrganizationSavingsWalletMovementDecision],
    scope: OrganizationScope,
) -> None:
    now = _now(workflow.session)
    conflicts = GroupDecisionConflicts(workflow.person_links, (row.requester_id,))
    accepted: list[UUID] = []
    for choice in choices:
        grant = workflow.organizations.assignment(
            choice.assignment_id, choice.reviewer_id, now=now, lock=True
        )
        if (
            choice.decision != "approved"
            or grant is None
            or grant.scope != scope
            or grant.role is not _scoped_role(scope)
            or conflicts.interested(choice.reviewer_id)
            or any(conflicts.same_person(choice.reviewer_id, other) for other in accepted)
        ):
            raise JourneyError("finance_org_savings_funding_review_stale", 409)
        accepted.append(choice.reviewer_id)


def _lock_transfer_ledgers(session: Session, wallet_ledger: UUID, savings_ledger: UUID) -> None:
    list(
        session.scalars(
            select(FinanceAccount.id)
            .where(FinanceAccount.id.in_((wallet_ledger, savings_ledger)))
            .order_by(FinanceAccount.id)
            .with_for_update()
        )
    )


def _require_withdrawal_capacity(
    session: Session,
    account_id: UUID,
    amount: int,
    *,
    except_id: UUID | None = None,
) -> None:
    try:
        available = organization_withdrawal_capacity(session, account_id, except_id=except_id)
    except ValueError as error:
        raise JourneyError("finance_organization_savings_reconciliation_required", 409) from error
    if available < amount:
        raise JourneyError("finance_organization_savings_unencumbered_balance_required", 409)


def _post_wallet_movement(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    scope: OrganizationScope,
    row: OrganizationSavingsWalletMovement,
    choices: list[OrganizationSavingsWalletMovementDecision],
) -> None:
    session = workflow.session
    source = _wallet(session, scope, expected_id=row.wallet_id)
    destination = ensure_organization_savings_account(
        session,
        authority=workflow.organizations,
        organization_id=row.organization_id,
    )
    if (source.ledger_account_id, destination.id, destination.ledger_account_id) != (
        row.wallet_ledger_id,
        row.savings_account_id,
        row.savings_ledger_id,
    ):
        raise JourneyError("finance_organization_savings_reconciliation_required", 409)
    _lock_transfer_ledgers(session, row.wallet_ledger_id, row.savings_ledger_id)
    funding = row.movement == "funding"
    if funding:
        _require_credit_capacity(session, scope, row.amount_minor)
        if (
            _debit_admission(workflow, source, row.amount_minor, except_id=row.id)
            != row.debit_limit_policy_id
        ):
            raise JourneyError("finance_org_savings_funding_policy_changed", 409)
    else:
        _require_withdrawal_capacity(session, destination.id, row.amount_minor, except_id=row.id)
    _active_prior_decisions(workflow, row, choices, scope)
    if not _requester_current(workflow, scope, row):
        raise JourneyError("finance_org_savings_funding_requester_stale", 409)
    _mfa(workflow, actor)
    now = _now(session)
    if now >= row.expires_at:
        raise JourneyError("finance_org_savings_funding_expired", 409)
    journal_source = (
        ORGANIZATION_SAVINGS_FUNDING_SOURCE if funding else ORGANIZATION_SAVINGS_WITHDRAWAL_SOURCE
    )
    debit, credit = (
        (row.wallet_ledger_id, row.savings_ledger_id)
        if funding
        else (row.savings_ledger_id, row.wallet_ledger_id)
    )
    if funding:
        hold = session.get(FinanceHold, row.hold_id, populate_existing=True)
        if (
            hold is None
            or hold.wallet_id != source.id
            or hold.amount_minor != row.amount_minor
            or hold.source_id != row.id
            or hold.source_type != ORGANIZATION_SAVINGS_FUNDING_HOLD
            or hold.state != "active"
            or hold.expires_at != row.expires_at
            or not consume_hold(session, hold_id=hold.id)
        ):
            raise JourneyError("finance_org_savings_funding_hold_unavailable", 409)
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action=journal_source,
        resource_type=FUNDING_RESOURCE,
        resource_id=row.id,
        scope_id=row.organization_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "terms_sha256": f"sha256:{row.terms_sha256}",
            "amount_minor": row.amount_minor,
            "state": "posted",
        },
    )
    journal = post_journal(
        session,
        source_type=journal_source,
        source_id=row.id,
        audit_record_id=audit.id,
        posted_at=now,
        lines=(
            JournalLine(debit, "debit", row.amount_minor),
            JournalLine(credit, "credit", row.amount_minor),
        ),
    )
    _mfa(workflow, actor)
    if _now(session) >= row.expires_at:
        raise JourneyError("finance_org_savings_funding_expired", 409)
    row.state, row.journal_id, row.final_audit_id, row.finalized_at = (
        "posted",
        journal,
        audit.id,
        now,
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type=FUNDING_RESOURCE,
        resource_id=row.id,
    )
    notify_savings_requester(session, row, audit_id=audit.id, notice_kind="finance.transfer.posted")


@router.post(f"{_ADMIN}/{{funding_id}}/decisions", response_model=FundingView)
def review_organization_wallet_funding(
    organization_id: UUID,
    movement: SavingsMovement,
    funding_id: UUID,
    body: FundingDecision,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> FundingView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> FundingView | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def operate() -> FundingView:
            actor = _actor(workflow, Audience.ADMIN)
            hint = _reviewer(workflow, actor, organization_id, lock=False)
            row = _request(session, organization_id, funding_id, movement, lock=True)
            choices = _decisions(session, row.id)
            workflow.person_links.lock_identities(
                {actor.user_id, row.requester_id, *(d.reviewer_id for d in choices)}
            )
            _refresh_actor(workflow, actor)
            reviewer = _reviewer(workflow, actor, organization_id, lock=True)
            if reviewer != hint:
                raise JourneyError("finance_org_savings_funding_review_denied", 403)
            conflicts = GroupDecisionConflicts(workflow.person_links, (row.requester_id,))
            if conflicts.interested(actor.user_id):
                raise JourneyError("finance_request_self_approval_denied", 403)
            if row.terms_sha256 != body.terms_sha256:
                raise JourneyError("finance_org_savings_funding_terms_changed", 409)
            reason = body.reason.strip() if body.reason else None
            if not body.approve and not reason:
                raise JourneyError("finance_decision_reason_required", 422)

            def persist(current: Session) -> StoredResult:
                if row.state != "pending":
                    raise JourneyError("finance_org_savings_funding_not_pending", 409)
                now = _now(current)
                if now >= row.expires_at:
                    terminate_wallet_funding(
                        current, row, state="expired", request_id=workflow.request_id
                    )
                    notify_savings_termination(current, row)
                    return StoredResult(200, _view(row, choices).model_dump(mode="json"))
                if any(
                    conflicts.same_person(actor.user_id, other.reviewer_id) for other in choices
                ):
                    raise JourneyError("finance_request_duplicate_approver", 409)
                if body.approve:
                    active_policy, required = _policy(current, row.amount_minor)
                    if (
                        active_policy.id != row.approval_policy_id
                        or required != row.required_approvals
                    ):
                        raise JourneyError("finance_org_savings_funding_policy_changed", 409)
                    if not _requester_current(workflow, reviewer.scope, row):
                        raise JourneyError("finance_org_savings_funding_requester_stale", 409)
                    _active_prior_decisions(workflow, row, choices, reviewer.scope)
                state = "approved" if body.approve else "declined"
                audit = append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.savings.organization.wallet_movement_reviewed",
                    resource_type=FUNDING_RESOURCE,
                    resource_id=row.id,
                    scope_id=row.organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={
                        "terms_sha256": f"sha256:{row.terms_sha256}",
                        "assignment_id": str(reviewer.id),
                        "state": state,
                    },
                )
                decision = OrganizationSavingsWalletMovementDecision(
                    id=uuid4(),
                    request_id=row.id,
                    reviewer_id=actor.user_id,
                    assignment_id=reviewer.id,
                    decision=state,
                    reason=reason,
                    audit_id=audit.id,
                    decided_at=_now(current),
                )
                current.add(decision)
                current.flush()
                reviewed = [*choices, decision]
                if not body.approve:
                    terminate_wallet_funding(
                        current,
                        row,
                        state="declined",
                        request_id=workflow.request_id,
                        actor_id=actor.user_id,
                    )
                    notify_savings_termination(current, row)
                elif len(reviewed) == row.required_approvals:
                    _post_wallet_movement(workflow, actor, reviewer.scope, row, reviewed)
                enqueue(
                    current,
                    audit=audit,
                    event_type=audit.action,
                    resource_type=FUNDING_RESOURCE,
                    resource_id=row.id,
                )
                return StoredResult(200, _view(row, reviewed).model_dump(mode="json"))

            try:
                execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.savings.organization.wallet_movement.review",
                    key=key,
                    payload={
                        "request_id": str(funding_id),
                        "assignment_id": str(reviewer.id),
                        "terms_sha256": body.terms_sha256,
                        "approve": body.approve,
                        "reason": reason,
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            _refresh_actor(workflow, actor)
            if _reviewer(workflow, actor, organization_id, lock=True) != reviewer:
                raise JourneyError("finance_org_savings_funding_review_denied", 403)
            return _view(row, _decisions(session, row.id))

        return command(request, session, operate)

    return execute(request, run)


@router.get(_ADMIN, response_model=FundingQueue)
def list_organization_wallet_funding(
    organization_id: UUID,
    movement: SavingsMovement,
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> FundingQueue | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> FundingQueue | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def read() -> FundingQueue:
            actor = _actor(workflow, Audience.ADMIN)
            reviewer = _reviewer(workflow, actor, organization_id, lock=True)
            model = OrganizationSavingsWalletMovement
            statement = (
                select(model)
                .where(model.organization_id == organization_id, model.movement == movement)
                .order_by(model.id)
                .limit(limit + 1)
            )
            if after is not None:
                statement = statement.where(model.id > after)
            rows = list(session.scalars(statement))
            items = [_view(row, _decisions(session, row.id)) for row in rows[:limit]]
            _refresh_actor(workflow, actor)
            if _reviewer(workflow, actor, organization_id, lock=True) != reviewer:
                raise JourneyError("finance_org_savings_funding_review_denied", 403)
            return FundingQueue(
                items=items,
                next_after=rows[limit - 1].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(_CLIENT, response_model=FundingQueue)
def list_own_organization_wallet_funding(
    organization_id: UUID,
    movement: SavingsMovement,
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> FundingQueue | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> FundingQueue | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def read() -> FundingQueue:
            actor = _actor(workflow, Audience.CLIENT)
            member = _selected_member_scope(workflow, actor, _now(session), lock=True)
            kind = _scope(member, organization_id)
            model = OrganizationSavingsWalletMovement
            statement = select(model).where(
                model.organization_id == organization_id,
                model.organization_kind == kind,
                model.movement == movement,
                model.requester_id == actor.user_id,
                model.membership_id == member.id,
            )
            if after is not None:
                anchor = session.scalar(statement.where(model.id == after))
                if anchor is None:
                    raise JourneyError("finance_org_savings_funding_cursor_invalid", 422)
                statement = statement.where(
                    tuple_(model.created_at, model.id) < (anchor.created_at, anchor.id)
                )
            rows = list(
                session.scalars(
                    statement.order_by(model.created_at.desc(), model.id.desc()).limit(limit + 1)
                )
            )
            page = rows[:limit]
            decisions: defaultdict[UUID, list[OrganizationSavingsWalletMovementDecision]] = (
                defaultdict(list)
            )
            if page:
                decision = OrganizationSavingsWalletMovementDecision
                for item in session.scalars(
                    select(decision).where(decision.request_id.in_([row.id for row in page]))
                ):
                    decisions[item.request_id].append(item)
            _refresh_actor(workflow, actor)
            current_member = _selected_member_scope(workflow, actor, _now(session), lock=True)
            if current_member != member or _scope(current_member, organization_id) != kind:
                raise JourneyError("finance_org_savings_funding_not_found", 404)
            return FundingQueue(
                items=[_view(row, decisions[row.id]) for row in page],
                next_after=rows[limit - 1].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(f"{_CLIENT}/{{funding_id}}", response_model=FundingView)
@router.post(f"{_CLIENT}/{{funding_id}}/cancel", response_model=FundingView)
def read_or_cancel_own_wallet_funding(
    organization_id: UUID,
    movement: SavingsMovement,
    funding_id: UUID,
    request: Request,
    response: Response,
) -> FundingView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> FundingView | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def operate() -> FundingView:
            actor = _actor(workflow, Audience.CLIENT)
            writing = request.method == "POST"
            row = _request(session, organization_id, funding_id, movement, lock=writing)
            _refresh_actor(workflow, actor)
            if row.requester_id != actor.user_id:
                raise JourneyError("finance_org_savings_funding_not_found", 404)
            if writing:
                _mfa(workflow, actor)
            member = _selected_member_scope(workflow, actor, _now(session), lock=True)
            if (
                member.id != row.membership_id
                or _scope(member, organization_id) != row.organization_kind
            ):
                raise JourneyError("finance_org_savings_funding_not_found", 404)
            if writing and row.state == "pending":
                terminate_wallet_funding(
                    session,
                    row,
                    state="expired" if _now(session) >= row.expires_at else "cancelled",
                    request_id=workflow.request_id,
                    actor_id=actor.user_id,
                )
                notify_savings_termination(session, row)
            receipt = _view(row, _decisions(session, row.id))
            _refresh_actor(workflow, actor)
            if writing:
                current_member = _selected_member_scope(workflow, actor, _now(session), lock=True)
                if (
                    current_member.id != member.id
                    or _scope(current_member, organization_id) != row.organization_kind
                ):
                    raise JourneyError("finance_org_savings_funding_not_found", 404)
                _mfa(workflow, actor)
            return receipt

        return command(request, session, operate)

    return execute(request, run)
