"""Configure and independently fund a dedicated Grow matching budget in the sandbox."""

from datetime import datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime
from sqlalchemy import ColumnElement, func, select, text
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _FINANCE_POLICY_LOCK, _active_policies
from uvse_api.api.journeys.finance_grow_matching import (
    Digest,
    IdempotencyKey,
    PositiveMoney,
    _actor,
    _digest,
    _lock_matching_identities,
    _program,
    _require_live_actor,
    _selected_assignment,
    _version,
)
from uvse_api.api.journeys.finance_grow_program_catalogue import (
    _catalogue_now,
    _require_program_admin_scope,
)
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import consume_hold, create_hold, release_hold
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_debit_limit_policy_admission,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.policies.models import FinanceApprovalPolicy, FinanceApprovalTier
from uvse_api.domains.finance.policies.service import ApprovalTierValue, required_source_approvals
from uvse_api.domains.finance.programs.matching_budget_models import (
    GROW_MATCHING_BUDGET_FUNDING_SOURCE,
    GrowMatchingBudget,
    GrowMatchingBudgetDecision,
    GrowMatchingBudgetIntent,
    GrowMatchingBudgetPosting,
)
from uvse_api.domains.finance.programs.models import FinanceGrowProgram
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.organizations.contracts import AssignmentSnapshot
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    prefix="/admin/grow/programs/{program_id}/versions/{version_id}/matching-budget",
    tags=["Grow matching budgets"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)
_HOLD_SOURCE = "finance.grow.matching.budget_funding"


class MatchingBudgetRequest(Contract):
    ceiling_minor: PositiveMoney


class MatchingBudgetView(Contract):
    budget_id: UUID
    terms_sha256: Digest
    sponsorship_organization_id: UUID
    currency: Literal["KES"] = "KES"
    ceiling_minor: str
    funded_minor: str
    reserved_funding_minor: str


class MatchingBudgetFundingRequest(Contract):
    terms_sha256: Digest
    amount_minor: PositiveMoney


class MatchingBudgetFundingDecisionRequest(Contract):
    request_sha256: Digest
    decision: Literal["approved", "declined"]


class MatchingBudgetIntentView(Contract):
    intent_id: UUID
    request_sha256: Digest
    amount_minor: str
    state: Literal["pending", "funded", "declined", "expired"]
    approvals_required: int
    approvals_recorded: int
    expires_at: AwareDatetime
    journal_batch_id: UUID | None = None


def _budget(
    workflow: CompletionWorkflow, program_id: UUID, version_id: UUID
) -> GrowMatchingBudget | None:
    return workflow.session.scalar(
        select(GrowMatchingBudget)
        .where(
            GrowMatchingBudget.program_id == program_id, GrowMatchingBudget.version_id == version_id
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def _require_sponsor(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, program: FinanceGrowProgram
) -> AssignmentSnapshot:
    scoped = _require_program_admin_scope(workflow, actor, program)
    grant = _selected_assignment(workflow, actor)
    if scoped != grant.scope:
        raise JourneyError("grow_matching_sponsor_authority_denied", 403)
    return grant


def _totals(session: Session, budget_id: UUID) -> tuple[int, int]:
    funded, reserved = session.execute(
        select(
            func.coalesce(
                func.sum(GrowMatchingBudgetIntent.amount_minor).filter(
                    GrowMatchingBudgetPosting.intent_id.is_not(None)
                ),
                0,
            ),
            func.coalesce(
                func.sum(GrowMatchingBudgetIntent.amount_minor).filter(
                    FinanceHold.state == "active"
                ),
                0,
            ),
        )
        .select_from(GrowMatchingBudgetIntent)
        .join(FinanceHold, FinanceHold.id == GrowMatchingBudgetIntent.hold_id)
        .outerjoin(
            GrowMatchingBudgetPosting,
            GrowMatchingBudgetPosting.intent_id == GrowMatchingBudgetIntent.id,
        )
        .where(GrowMatchingBudgetIntent.budget_id == budget_id)
    ).one()
    return int(funded), int(reserved)


def _capacity_ledger_code(budget_id: UUID) -> str:
    return f"finance:grow:matching:budget:{budget_id}"


def _budget_view(session: Session, budget: GrowMatchingBudget) -> MatchingBudgetView:
    funded, reserved = _totals(session, budget.id)
    return MatchingBudgetView(
        budget_id=budget.id,
        terms_sha256=budget.terms_sha256,
        sponsorship_organization_id=budget.sponsor_id,
        ceiling_minor=str(budget.ceiling_minor),
        funded_minor=str(funded),
        reserved_funding_minor=str(reserved),
    )


def _intent_view(session: Session, record: GrowMatchingBudgetIntent) -> MatchingBudgetIntentView:
    choices = list(
        session.scalars(
            select(GrowMatchingBudgetDecision.decision).where(
                GrowMatchingBudgetDecision.intent_id == record.id
            )
        )
    )
    posted = session.get(GrowMatchingBudgetPosting, record.id)
    hold = session.get_one(FinanceHold, record.hold_id, populate_existing=True)
    state: Literal["pending", "funded", "declined", "expired"]
    if posted is not None:
        state = "funded"
    elif "declined" in choices:
        state = "declined"
    elif hold.state == "expired":
        state = "expired"
    else:
        state = "pending"
    return MatchingBudgetIntentView(
        intent_id=record.id,
        request_sha256=record.request_sha256,
        amount_minor=str(record.amount_minor),
        state=state,
        approvals_required=record.approvals_required,
        approvals_recorded=choices.count("approved"),
        expires_at=record.expires_at,
        journal_batch_id=posted.journal_batch_id if posted is not None else None,
    )


def _approval_policy(
    session: Session, *, at: datetime, amount: int
) -> tuple[FinanceApprovalPolicy, int]:
    _, policy = _active_policies(session, now=at)
    tiers = tuple(
        ApprovalTierValue(tier.minimum_amount_minor, tier.additional_approvals)
        for tier in session.scalars(
            select(FinanceApprovalTier)
            .where(FinanceApprovalTier.policy_id == policy.id)
            .order_by(FinanceApprovalTier.minimum_amount_minor)
        )
    )
    return policy, required_source_approvals(amount, tiers)


def _admission_clock(workflow: CompletionWorkflow) -> datetime:
    session = workflow.session
    lock_debit_limit_policy_admission(session)
    session.execute(
        text("SELECT pg_advisory_xact_lock_shared(:key)"), {"key": _FINANCE_POLICY_LOCK}
    )
    return _catalogue_now(workflow)


def expire_matching_budget_intent(
    session: Session, budget: GrowMatchingBudget, intent: GrowMatchingBudgetIntent
) -> bool:
    if not release_hold(session, hold_id=intent.hold_id, state="expired"):
        return False
    append_audit(
        session,
        actor_type="system",
        action="finance.grow.matching.budget_funding_expired",
        resource_type="finance_grow_matching_budget_intent",
        resource_id=intent.id,
        scope_id=budget.sponsor_id,
        request_id=uuid4(),
        outcome="success",
        details={"state": "expired", "terms_sha256": f"sha256:{intent.request_sha256}"},
    )
    return True


def _wallet(session: Session, budget: GrowMatchingBudget, *, require_active: bool) -> FinanceWallet:
    scope: tuple[ColumnElement[bool], ...] = (
        FinanceWallet.organization_id == budget.sponsor_id,
        FinanceWallet.organization_kind == budget.sponsor_kind,
        FinanceWallet.identity_id.is_(None),
        FinanceWallet.purpose == "general",
        FinanceWallet.currency == "KES",
    )
    if require_active:
        scope = (*scope, FinanceWallet.state == "active")
    wallet_id = session.scalar(select(FinanceWallet.id).where(*scope))
    if wallet_id is None:
        raise JourneyError("grow_matching_sponsor_wallet_unavailable", 409)
    lock_wallet_debit_admission(session, wallet_id)
    wallet = session.scalar(
        select(FinanceWallet)
        .where(FinanceWallet.id == wallet_id, *scope)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if wallet is None:
        raise JourneyError("grow_matching_sponsor_wallet_unavailable", 409)
    return wallet


def _ledger_chart(
    session: Session, budget: GrowMatchingBudget, wallet: FinanceWallet, *, require_active: bool
) -> None:
    ids = (budget.ledger_account_id, wallet.ledger_account_id)
    rows = {
        row.id: row
        for row in session.scalars(
            select(FinanceAccount)
            .where(FinanceAccount.id.in_(ids))
            .order_by(FinanceAccount.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    }
    expected = {
        budget.ledger_account_id: _capacity_ledger_code(budget.id),
        wallet.ledger_account_id: f"wallet:organization:{budget.sponsor_id}:general",
    }
    if (
        len(rows) != 2
        or any(
            account.code != expected[account.id]
            or account.account_type != "liability"
            or account.normal_side != "credit"
            or account.currency != "KES"
            or (require_active and account.state != "active")
            for account in rows.values()
        )
        or session.scalar(
            select(FinanceWallet.id).where(
                FinanceWallet.ledger_account_id == budget.ledger_account_id
            )
        )
    ):
        raise JourneyError("grow_matching_budget_reconciliation_required", 409)


def _funding_admission(
    workflow: CompletionWorkflow, budget: GrowMatchingBudget, *, require_active: bool = True
) -> tuple[FinanceWallet, datetime]:
    session = workflow.session
    wallet = _wallet(session, budget, require_active=require_active)
    _ledger_chart(session, budget, wallet, require_active=require_active)
    return wallet, _admission_clock(workflow)


def _funding_error(error: ValueError) -> JourneyError:
    code = str(error)
    if code in {
        "finance_insufficient_available_funds",
        "finance_debit_transaction_limit_exceeded",
        "finance_debit_daily_limit_exceeded",
        "finance_debit_monthly_limit_exceeded",
        "finance_wallet_unavailable",
    }:
        return JourneyError(code, 409)
    return JourneyError("grow_matching_budget_unavailable", 503)


@router.put("", response_model=MatchingBudgetView)
def open_matching_budget(
    program_id: UUID,
    version_id: UUID,
    body: MatchingBudgetRequest,
    request: Request,
    response: Response,
) -> MatchingBudgetView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingBudgetView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def open_budget() -> MatchingBudgetView:
            actor = _actor(workflow, Audience.ADMIN)
            program = _program(session, program_id)
            _lock_matching_identities(session, actor.user_id)
            version = _version(session, program_id, version_id)
            grant = _require_sponsor(workflow, actor, program)
            if version.budget_minor is not None and body.ceiling_minor > version.budget_minor:
                raise JourneyError("grow_matching_sponsor_budget_exceeded", 409)
            existing = _budget(workflow, program_id, version_id)
            if existing is not None:
                if _require_sponsor(workflow, actor, program) != grant:
                    raise JourneyError("grow_matching_sponsor_authority_denied", 403)
                if existing.ceiling_minor != body.ceiling_minor:
                    raise JourneyError("grow_matching_budget_terms_immutable", 409)
                return _budget_view(session, existing)
            budget_id = uuid4()
            ledger_id = ensure_account(
                session,
                code=_capacity_ledger_code(budget_id),
                name="Restricted Grow matching grant budget",
                account_type="liability",
                normal_side="credit",
            )
            if _require_sponsor(workflow, actor, program) != grant:
                raise JourneyError("grow_matching_sponsor_authority_denied", 403)
            digest = _digest(
                "uvse.grow.matching.budget.v1",
                str(program_id),
                str(version_id),
                str(program.publisher_organization_id),
                "sponsor_general_wallet",
                str(body.ceiling_minor),
            )
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.grow.matching.budget_opened",
                resource_type="finance_grow_matching_budget",
                resource_id=budget_id,
                scope_id=grant.scope.organization_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"terms_sha256": f"sha256:{digest}", "assignment_id": str(grant.id)},
            )
            budget = GrowMatchingBudget(
                id=budget_id,
                program_id=program_id,
                version_id=version_id,
                sponsor_id=grant.scope.organization_id,
                sponsor_kind=grant.scope.kind.value,
                ledger_account_id=ledger_id,
                ceiling_minor=body.ceiling_minor,
                terms_sha256=digest,
                opened_by=actor.user_id,
                opened_assignment_id=grant.id,
                opened_at=_catalogue_now(workflow),
                audit_id=audit.id,
            )
            session.add(budget)
            session.flush()
            return _budget_view(session, budget)

        return command(request, session, open_budget)

    return execute(request, run)


@router.post("/funding", response_model=MatchingBudgetIntentView, status_code=201)
def request_matching_budget_funding(
    program_id: UUID,
    version_id: UUID,
    body: MatchingBudgetFundingRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> MatchingBudgetIntentView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingBudgetIntentView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def request_funding() -> MatchingBudgetIntentView:
            actor = _actor(workflow, Audience.ADMIN)
            program = _program(session, program_id)
            _lock_matching_identities(session, actor.user_id)
            budget = _budget(workflow, program_id, version_id)
            if budget is None:
                raise JourneyError("grow_matching_budget_not_found", 404)
            grant = _require_sponsor(workflow, actor, program)
            if body.terms_sha256 != budget.terms_sha256:
                raise JourneyError("grow_matching_budget_revision_conflict", 409)

            def persist(current: Session) -> StoredResult:
                funded, held = _totals(current, budget.id)
                if funded + held + body.amount_minor > budget.ceiling_minor:
                    raise JourneyError("grow_matching_sponsor_budget_exceeded", 409)
                wallet, now = _funding_admission(workflow, budget)
                policy, required = _approval_policy(current, at=now, amount=body.amount_minor)
                debit_policy = authorize_wallet_debit(
                    current,
                    source=wallet,
                    total_debit_minor=body.amount_minor,
                    environment=workflow.settings.environment,
                    admitted_at=now,
                )
                intent_id = uuid4()
                expiry = now + timedelta(seconds=policy.approval_ttl_seconds)
                hold = create_hold(
                    current,
                    wallet_id=wallet.id,
                    source_type=_HOLD_SOURCE,
                    source_id=intent_id,
                    amount_minor=body.amount_minor,
                    expires_at=expiry,
                )
                if _require_sponsor(workflow, actor, program) != grant:
                    raise JourneyError("grow_matching_sponsor_authority_denied", 403)
                digest = _digest(
                    "uvse.grow.matching.funding.v1",
                    str(budget.id),
                    budget.terms_sha256,
                    str(wallet.id),
                    str(hold.id),
                    str(policy.id),
                    str(required),
                    str(body.amount_minor),
                )
                details: dict[str, str | int | bool | None] = {
                    "terms_sha256": f"sha256:{digest}",
                    "assignment_id": str(grant.id),
                    "amount_minor": body.amount_minor,
                    "source_wallet_id": str(wallet.id),
                }
                if debit_policy is not None:
                    details["debit_limit_policy_id"] = str(debit_policy)
                audit = append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.grow.matching.budget_funding_requested",
                    resource_type="finance_grow_matching_budget_intent",
                    resource_id=intent_id,
                    scope_id=budget.sponsor_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details=details,
                )
                intent = GrowMatchingBudgetIntent(
                    id=intent_id,
                    budget_id=budget.id,
                    source_wallet_id=wallet.id,
                    hold_id=hold.id,
                    approval_policy_id=policy.id,
                    approvals_required=required,
                    amount_minor=body.amount_minor,
                    request_sha256=digest,
                    requester_id=actor.user_id,
                    requester_assignment_id=grant.id,
                    requested_at=now,
                    expires_at=expiry,
                    audit_id=audit.id,
                )
                current.add(intent)
                current.flush()
                return StoredResult(201, _intent_view(current, intent).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.grow.matching.fund_budget:{budget.id}",
                    key=key,
                    payload={
                        "terms_sha256": budget.terms_sha256,
                        "amount_minor": body.amount_minor,
                        "requester_assignment_id": str(grant.id),
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                raise _funding_error(error) from None
            if _require_sponsor(workflow, actor, program) != grant:
                raise JourneyError("grow_matching_sponsor_authority_denied", 403)
            return MatchingBudgetIntentView.model_validate(stored.body)

        return command(request, session, request_funding)

    return execute(request, run)


def _require_live_quorum(
    workflow: CompletionWorkflow,
    budget: GrowMatchingBudget,
    intent: GrowMatchingBudgetIntent,
    choices: list[GrowMatchingBudgetDecision],
) -> None:
    now = _catalogue_now(workflow)
    actors = [intent.requester_id]
    records = [(intent.requester_id, intent.requester_assignment_id)]
    for choice in choices:
        conflicts = GroupDecisionConflicts(workflow.person_links, actors)
        if choice.decision != "approved" or conflicts.interested(choice.reviewer_id):
            raise JourneyError("grow_matching_budget_approval_stale", 409)
        actors.append(choice.reviewer_id)
        records.append((choice.reviewer_id, choice.reviewer_assignment_id))
    for actor, record in records:
        grant = workflow.organizations.assignment(record, actor, now=now, lock=True)
        if (
            grant is None
            or grant.scope.organization_id != budget.sponsor_id
            or grant.role.value != f"{budget.sponsor_kind}_admin"
        ):
            raise JourneyError("grow_matching_budget_approval_stale", 409)


def _post_budget_funding(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    grant: AssignmentSnapshot,
    program: FinanceGrowProgram,
    budget: GrowMatchingBudget,
    intent: GrowMatchingBudgetIntent,
    choices: list[GrowMatchingBudgetDecision],
    *,
    wallet: FinanceWallet,
) -> None:
    session = workflow.session
    now = _catalogue_now(workflow)
    policy, required = _approval_policy(session, at=now, amount=intent.amount_minor)
    if policy.id != intent.approval_policy_id or required != intent.approvals_required:
        raise JourneyError("grow_matching_budget_approval_stale", 409)
    _require_live_quorum(workflow, budget, intent, choices)
    hold = session.get_one(
        FinanceHold, intent.hold_id, populate_existing=True, with_for_update=True
    )
    if (
        hold.state != "active"
        or hold.wallet_id != wallet.id
        or hold.source_id != intent.id
        or hold.source_type != _HOLD_SOURCE
        or hold.amount_minor != intent.amount_minor
        or now >= intent.expires_at
        or hold.expires_at != intent.expires_at
    ):
        raise JourneyError("grow_matching_budget_funding_unavailable", 409)
    if not consume_hold(session, hold_id=hold.id):
        raise JourneyError("grow_matching_budget_funding_unavailable", 409)
    debit_policy = authorize_wallet_debit(
        session,
        source=wallet,
        total_debit_minor=intent.amount_minor,
        environment=workflow.settings.environment,
        admitted_at=now,
    )
    _require_live_actor(workflow, actor)
    if (
        _require_sponsor(workflow, actor, program) != grant
        or _catalogue_now(workflow) >= intent.expires_at
    ):
        raise JourneyError("grow_matching_sponsor_authority_denied", 403)
    details: dict[str, str | int | bool | None] = {
        "terms_sha256": f"sha256:{intent.request_sha256}",
        "assignment_id": str(grant.id),
        "amount_minor": intent.amount_minor,
        "source_wallet_id": str(wallet.id),
    }
    if debit_policy is not None:
        details["debit_limit_policy_id"] = str(debit_policy)
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="finance.grow.matching.budget_funded",
        resource_type="finance_grow_matching_budget_intent",
        resource_id=intent.id,
        scope_id=budget.sponsor_id,
        request_id=workflow.request_id,
        outcome="success",
        details=details,
    )
    journal_id = post_journal(
        session,
        source_type=GROW_MATCHING_BUDGET_FUNDING_SOURCE,
        source_id=intent.id,
        audit_record_id=audit.id,
        posted_at=now,
        lines=(
            JournalLine(wallet.ledger_account_id, "debit", intent.amount_minor),
            JournalLine(budget.ledger_account_id, "credit", intent.amount_minor),
        ),
    )
    session.add(
        GrowMatchingBudgetPosting(
            intent_id=intent.id,
            journal_batch_id=journal_id,
            audit_id=audit.id,
            verified_at=now,
        )
    )
    session.flush()


@router.put("/funding/{intent_id}/decision", response_model=MatchingBudgetIntentView)
def decide_matching_budget_funding(
    program_id: UUID,
    version_id: UUID,
    intent_id: UUID,
    body: MatchingBudgetFundingDecisionRequest,
    request: Request,
    response: Response,
) -> MatchingBudgetIntentView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingBudgetIntentView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def review() -> MatchingBudgetIntentView:
            actor = _actor(workflow, Audience.ADMIN)
            program = _program(session, program_id)
            budget = _budget(workflow, program_id, version_id)
            intent = session.get(GrowMatchingBudgetIntent, intent_id, with_for_update=True)
            if budget is None or intent is None or intent.budget_id != budget.id:
                raise JourneyError("grow_matching_budget_funding_not_found", 404)
            choices = list(
                session.scalars(
                    select(GrowMatchingBudgetDecision).where(
                        GrowMatchingBudgetDecision.intent_id == intent.id
                    )
                )
            )
            interested = (
                intent.requester_id,
                *(choice.reviewer_id for choice in choices if choice.reviewer_id != actor.user_id),
            )
            _lock_matching_identities(session, *interested, actor.user_id)
            grant = _require_sponsor(workflow, actor, program)
            if GroupDecisionConflicts(workflow.person_links, interested).interested(actor.user_id):
                raise JourneyError("grow_matching_budget_independent_approval_required", 403)
            if body.request_sha256 != intent.request_sha256:
                raise JourneyError("grow_matching_budget_revision_conflict", 409)
            existing = next(
                (choice for choice in choices if choice.reviewer_id == actor.user_id), None
            )
            if existing is not None:
                if (
                    existing.decision != body.decision
                    or existing.reviewer_assignment_id != grant.id
                ):
                    raise JourneyError("grow_matching_budget_decision_already_recorded", 409)
                return _intent_view(session, intent)
            previous = _intent_view(session, intent)
            if previous.state != "pending":
                raise JourneyError("grow_matching_budget_funding_unavailable", 409)
            now = _catalogue_now(workflow)
            if now >= intent.expires_at:
                expire_matching_budget_intent(session, budget, intent)
                return _intent_view(session, intent)
            declining = body.decision == "declined"
            final_approval = not declining and len(choices) + 1 == intent.approvals_required
            locked_wallet = None
            if declining or final_approval:
                # The approval trigger reads finance policy. Hold the wallet,
                # chart and debit-policy locks before inserting the decision.
                locked_wallet, now = _funding_admission(
                    workflow, budget, require_active=not declining
                )
                if locked_wallet.id != intent.source_wallet_id:
                    raise JourneyError("grow_matching_sponsor_wallet_unavailable", 409)
                _require_live_actor(workflow, actor)
                if _require_sponsor(workflow, actor, program) != grant:
                    raise JourneyError("grow_matching_sponsor_authority_denied", 403)
                if now >= intent.expires_at:
                    expire_matching_budget_intent(session, budget, intent)
                    return _intent_view(session, intent)
            if body.decision == "approved":
                _require_live_quorum(workflow, budget, intent, choices)
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.grow.matching.budget_funding_decided",
                resource_type="finance_grow_matching_budget_intent",
                resource_id=intent.id,
                scope_id=budget.sponsor_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "terms_sha256": f"sha256:{intent.request_sha256}",
                    "state": body.decision,
                    "assignment_id": str(grant.id),
                },
            )
            choice = GrowMatchingBudgetDecision(
                id=uuid4(),
                intent_id=intent.id,
                reviewer_id=actor.user_id,
                reviewer_assignment_id=grant.id,
                decision=body.decision,
                request_sha256=body.request_sha256,
                decided_at=now,
                audit_id=audit.id,
            )
            session.add(choice)
            session.flush()
            if declining:
                if not release_hold(session, hold_id=intent.hold_id):
                    raise JourneyError("grow_matching_budget_funding_unavailable", 409)
            elif final_approval:
                assert locked_wallet is not None
                try:
                    _post_budget_funding(
                        workflow,
                        actor,
                        grant,
                        program,
                        budget,
                        intent,
                        [*choices, choice],
                        wallet=locked_wallet,
                    )
                except ValueError as error:
                    raise _funding_error(error) from None
            _require_live_actor(workflow, actor)
            if _require_sponsor(workflow, actor, program) != grant:
                raise JourneyError("grow_matching_sponsor_authority_denied", 403)
            return _intent_view(session, intent)

        return command(request, session, review)

    return execute(request, run)


@router.get("", response_model=MatchingBudgetView)
def read_matching_budget(
    program_id: UUID, version_id: UUID, request: Request, response: Response
) -> MatchingBudgetView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingBudgetView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> MatchingBudgetView:
            actor = _actor(workflow, Audience.ADMIN)
            program = _program(session, program_id)
            _lock_matching_identities(session, actor.user_id)
            budget = _budget(workflow, program_id, version_id)
            _require_sponsor(workflow, actor, program)
            if budget is None:
                raise JourneyError("grow_matching_budget_not_found", 404)
            return _budget_view(session, budget)

        return command(request, session, read)

    return execute(request, run)


@router.get("/funding/{intent_id}", response_model=MatchingBudgetIntentView)
def read_matching_budget_funding(
    program_id: UUID, version_id: UUID, intent_id: UUID, request: Request, response: Response
) -> MatchingBudgetIntentView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingBudgetIntentView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> MatchingBudgetIntentView:
            actor = _actor(workflow, Audience.ADMIN)
            program = _program(session, program_id)
            _lock_matching_identities(session, actor.user_id)
            budget = _budget(workflow, program_id, version_id)
            _require_sponsor(workflow, actor, program)
            intent = session.get(GrowMatchingBudgetIntent, intent_id)
            if budget is None or intent is None or intent.budget_id != budget.id:
                raise JourneyError("grow_matching_budget_funding_not_found", 404)
            return _intent_view(session, intent)

        return command(request, session, read)

    return execute(request, run)
