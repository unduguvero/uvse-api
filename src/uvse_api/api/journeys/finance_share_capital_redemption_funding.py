"""Fund and settle one exact sandbox redemption from its legal issuer's wallet."""

from datetime import datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import Field, StrictBool
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_grow_matching_budgets import _admission_clock, _approval_policy
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_restrictions import member_eligibility_for_membership
from uvse_api.api.journeys.finance_share_capital_evidence_storage import (
    CaseDocumentRef,
    CaseEvidenceScope,
    require_bound_material,
    require_review_delivery,
)
from uvse_api.api.journeys.finance_share_capital_issuer_terms import Digest, _selected_custody
from uvse_api.api.journeys.finance_share_capital_redemption import (
    _ADMIN,
    IdempotencyKey,
    _actor,
    _clock,
    _known_conflicts,
    _once,
    _quote,
    _require_admin_scope,
    _require_bound_custody,
)
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import consume_hold, create_hold, release_hold
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.share_capital.policy_models import FinanceShareCapitalIssuerTerms
from uvse_api.domains.finance.share_capital.redemption import redemption_decisions, redemption_state
from uvse_api.domains.finance.share_capital.redemption_funding_models import (
    CAPITAL_REDEMPTION_FUNDING_HOLD,
    CAPITAL_REDEMPTION_FUNDING_RESOURCE,
    CAPITAL_REDEMPTION_PAYMENT_SOURCE,
    CAPITAL_REDEMPTION_RESERVE_PREFIX,
    CAPITAL_REDEMPTION_RESERVE_SOURCE,
    FinanceCapitalRedemptionFunding,
    FinanceCapitalRedemptionFundingVote,
    FinanceCapitalRedemptionPosting,
)
from uvse_api.domains.finance.share_capital.redemption_models import (
    CAPITAL_REDEMPTION_RESOURCE,
    FinanceShareCapitalRedemptionQuote,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.organizations.contracts import AssignmentSnapshot, ScopedRole
from uvse_api.infrastructure.idempotency.service import StoredResult

router = APIRouter(
    tags=["Sandbox share redemption issuer funding"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
_PATH = _ADMIN + "/{quote_id}/funding"
LockedState = Literal[
    "awaiting_branch", "awaiting_foundation", "approved", "settled", "rejected", "expired"
]
Side = Literal["branch", "foundation"]


class FundingRequest(Contract):
    quote_sha256: Digest
    funding_evidence_id: UUID
    funding_evidence_sha256: Digest
    reserve_floor_minor: Annotated[str, Field(pattern=r"^(0|[1-9][0-9]{0,18})$")]


class FundingReview(Contract):
    request_sha256: Digest
    decision: Literal["approved", "rejected"]
    confirm_reserves_and_obligations: StrictBool


class FundingSettlementRequest(Contract):
    request_sha256: Digest


class FundingSummary(Contract):
    quote_id: UUID
    request_sha256: Digest
    currency: Literal["KES"] = "KES"
    amount_minor: str
    reserve_floor_minor: str
    expires_at: datetime
    state: LockedState
    funding_batch_id: UUID | None = None
    settlement_batch_id: UUID | None = None


class FundingView(FundingSummary):
    funding_evidence_id: UUID
    funding_evidence_sha256: Digest


def _votes(session: Session, quote_id: UUID) -> dict[Side, FinanceCapitalRedemptionFundingVote]:
    return {
        row.side: row
        for row in session.scalars(
            select(FinanceCapitalRedemptionFundingVote).where(
                FinanceCapitalRedemptionFundingVote.quote_id == quote_id
            )
        )
    }


def _state(
    session: Session,
    intent: FinanceCapitalRedemptionFunding,
    votes: dict[Side, FinanceCapitalRedemptionFundingVote],
) -> LockedState:
    if session.get(FinanceCapitalRedemptionPosting, intent.quote_id) is not None:
        return "settled"
    if any(vote.decision == "rejected" for vote in votes.values()):
        return "rejected"
    if intent.expires_at <= _clock(session):
        return "expired"
    if "foundation" in votes:
        return "approved"
    return "awaiting_foundation" if "branch" in votes else "awaiting_branch"


def _intent(session: Session, quote_id: UUID) -> FinanceCapitalRedemptionFunding:
    row = session.get(FinanceCapitalRedemptionFunding, quote_id)
    if row is None:
        raise JourneyError("capital_redemption_funding_unavailable", 404)
    return row


def _summary(session: Session, intent: FinanceCapitalRedemptionFunding) -> FundingSummary:
    payment = session.get(FinanceCapitalRedemptionPosting, intent.quote_id)
    return FundingSummary(
        quote_id=intent.quote_id,
        request_sha256=intent.request_sha256,
        amount_minor=str(intent.amount_minor),
        reserve_floor_minor=str(intent.reserve_floor_minor),
        expires_at=intent.expires_at,
        state=_state(session, intent, _votes(session, intent.quote_id)),
        funding_batch_id=payment.fund_journal_id if payment else None,
        settlement_batch_id=payment.settlement_journal_id if payment else None,
    )


def _view(session: Session, intent: FinanceCapitalRedemptionFunding) -> FundingView:
    return FundingView(
        **_summary(session, intent).model_dump(),
        funding_evidence_id=intent.evidence_id,
        funding_evidence_sha256=intent.evidence_sha256,
    )


def _lock_case(
    workflow: RequestWorkflow,
    quote: FinanceShareCapitalRedemptionQuote,
    actor: AuthenticatedActor,
) -> tuple[FinanceShareCapitalIssuerTerms, FinanceCapitalRedemptionFunding | None]:
    session = workflow.session
    session.execute(select(func.uvse_capital_redemption_lock(quote.issuer_terms_id)))
    intent = session.get(FinanceCapitalRedemptionFunding, quote.id)
    identities = {
        quote.holder_id,
        actor.user_id,
        *(vote.actor_id for vote in redemption_decisions(session, quote.id).values()),
    }
    if intent is not None:
        identities.add(intent.requester_id)
        identities.update(vote.reviewer_id for vote in _votes(session, quote.id).values())
    workflow.person_links.lock_identities(identities)
    session.get_one(FinanceShareCapitalRedemptionQuote, quote.id, with_for_update=True)
    return session.get_one(FinanceShareCapitalIssuerTerms, quote.issuer_terms_id), intent


def _distinct(session: Session, actor: AuthenticatedActor, *identities: UUID) -> None:
    for other in identities:
        if (
            session.scalar(select(func.uvse_finance_group_same_person(actor.user_id, other)))
            is not False
        ):
            raise JourneyError("capital_redemption_independent_reviewer_required", 403)


def _require_wallet(session: Session, issuer_id: UUID) -> FinanceWallet:
    wallet = session.scalar(
        select(FinanceWallet).where(
            FinanceWallet.organization_id == issuer_id,
            FinanceWallet.identity_id.is_(None),
            FinanceWallet.purpose == "general",
            FinanceWallet.currency == "KES",
            FinanceWallet.state == "active",
        )
    )
    if wallet is None:
        raise JourneyError("capital_redemption_issuer_wallet_unavailable", 409)
    if not lock_wallet_debit_admission(session, wallet.id, wait=False):
        raise JourneyError("capital_redemption_busy", 409, retry_after=1)
    return wallet


def _locked_balances(
    session: Session, wallet_ids: tuple[UUID, ...], account_ids: tuple[UUID, ...]
) -> dict[UUID, FinanceWalletBalance]:
    accounts = session.scalars(
        select(FinanceAccount)
        .where(FinanceAccount.id.in_(account_ids))
        .order_by(FinanceAccount.id)
        .with_for_update(nowait=True)
        .execution_options(populate_existing=True)
    ).all()
    wallets = session.scalars(
        select(FinanceWallet)
        .where(FinanceWallet.id.in_(wallet_ids))
        .order_by(FinanceWallet.id)
        .with_for_update(nowait=True)
        .execution_options(populate_existing=True)
    ).all()
    if (
        len(accounts) != len(account_ids)
        or len(wallets) != len(wallet_ids)
        or any(
            account.state != "active"
            or account.currency != "KES"
            or account.account_type != "liability"
            or account.normal_side != "credit"
            for account in accounts
        )
        or any(wallet.state != "active" or wallet.currency != "KES" for wallet in wallets)
    ):
        raise JourneyError("capital_redemption_custody_unavailable", 409)
    rows = {
        row.wallet_id: row
        for row in session.scalars(
            select(FinanceWalletBalance)
            .where(FinanceWalletBalance.wallet_id.in_(wallet_ids))
            .order_by(FinanceWalletBalance.wallet_id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    }
    if len(rows) != len(wallet_ids):
        raise JourneyError("capital_redemption_custody_unavailable", 409)
    for wallet_id in wallet_ids:
        if (
            session.scalar(select(func.uvse_capital_redemption_wallet_proven(wallet_id)))
            is not True
        ):
            raise JourneyError("capital_redemption_wallet_reconciliation_required", 409)
    return rows


def _error(error: DBAPIError) -> None:
    diagnostic = getattr(error.orig, "diag", None)
    if getattr(diagnostic, "constraint_name", None) in {
        "capital_redemption_funding_proof",
        "capital_redemption_posting_proof",
        "capital_redemption_reserve_proof",
        "capital_redemption_funding_hold_proof",
        "capital_case_evidence_proof",
    }:
        raise JourneyError("capital_redemption_funding_evidence_changed", 409) from None
    _known_conflicts(error)


def _funding_record(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    authority: AssignmentSnapshot,
    quote: FinanceShareCapitalRedemptionQuote,
    terms: FinanceShareCapitalIssuerTerms,
    body: FundingRequest,
) -> StoredResult:
    session = workflow.session
    now = _clock(session)
    if (
        redemption_state(quote, redemption_decisions(session, quote.id), now) != "funding_pending"
        or session.scalar(select(func.uvse_capital_redemption_lots_valid(quote.id, now)))
        is not True
        or session.get(FinanceCapitalRedemptionFunding, quote.id) is not None
        or quote.net_minor > MAX_MINOR_UNITS // 2
    ):
        raise JourneyError("capital_redemption_funding_unavailable", 409)
    if session.scalar(select(func.uvse_succession_redemption_clear(quote.id))) is not True:
        raise JourneyError("capital_redemption_asset_unavailable", 409)
    require_bound_material(
        workflow,
        CaseEvidenceScope.for_terms(quote.id, terms, quote.custody_foundation_id),
        (
            CaseDocumentRef(
                "redemption_funding", body.funding_evidence_id, body.funding_evidence_sha256
            ),
        ),
        actor.user_id,
        authority.id,
    )
    floor = int(body.reserve_floor_minor)
    if floor > MAX_MINOR_UNITS:
        raise JourneyError("capital_redemption_funding_floor_invalid", 422)
    wallet = _require_wallet(session, terms.issuer_id)
    reserve_id = ensure_account(
        session,
        code=f"{CAPITAL_REDEMPTION_RESERVE_PREFIX}{quote.id}",
        name="Dedicated issuer share redemption reserve",
        account_type="liability",
        normal_side="credit",
    )
    position = _locked_balances(session, (wallet.id,), (reserve_id, wallet.ledger_account_id))[
        wallet.id
    ]
    if position.posted_minor - position.held_minor < quote.net_minor + floor:
        raise JourneyError("capital_redemption_issuer_unencumbered_funds_required", 409)
    now = _admission_clock(workflow)
    policy, required = _approval_policy(session, at=now, amount=quote.net_minor)
    if required > 2:
        raise JourneyError("capital_redemption_funding_additional_authority_required", 409)
    debit_policy = authorize_wallet_debit(
        session,
        source=wallet,
        total_debit_minor=quote.net_minor,
        environment=workflow.settings.environment,
        admitted_at=now,
    )
    expires = min(quote.expires_at, now + timedelta(seconds=policy.approval_ttl_seconds))
    hold = create_hold(
        session,
        wallet_id=wallet.id,
        source_type=CAPITAL_REDEMPTION_FUNDING_HOLD,
        source_id=quote.id,
        amount_minor=quote.net_minor,
        expires_at=expires,
    )
    digest = session.scalar(
        select(
            func.uvse_capital_redemption_funding_digest(
                quote.id,
                wallet.id,
                reserve_id,
                hold.id,
                policy.id,
                floor,
                body.funding_evidence_id,
                body.funding_evidence_sha256,
                expires,
            )
        )
    )
    if not isinstance(digest, str):
        raise JourneyError("capital_redemption_funding_evidence_unavailable", 409)
    details: dict[str, str | int | bool | None] = {
        "terms_sha256": f"sha256:{digest}",
        "assignment_id": str(authority.id),
        "source_wallet_id": str(wallet.id),
        "amount_minor": quote.net_minor,
    }
    if debit_policy is not None:
        details["debit_limit_policy_id"] = str(debit_policy)
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="finance.share_capital.redemption_funding_requested",
        resource_type=CAPITAL_REDEMPTION_FUNDING_RESOURCE,
        resource_id=quote.id,
        scope_id=quote.branch_id,
        request_id=workflow.request_id,
        outcome="success",
        details=details,
    )
    session.add(
        FinanceCapitalRedemptionFunding(
            quote_id=quote.id,
            source_wallet_id=wallet.id,
            reserve_ledger_id=reserve_id,
            hold_id=hold.id,
            approval_policy_id=policy.id,
            amount_minor=quote.net_minor,
            reserve_floor_minor=floor,
            evidence_id=body.funding_evidence_id,
            evidence_sha256=body.funding_evidence_sha256,
            request_sha256=digest,
            requester_id=actor.user_id,
            requester_assignment_id=authority.id,
            requester_session_id=actor.session_id,
            audit_id=audit.id,
            requested_at=now,
            expires_at=expires,
        )
    )
    session.flush()
    session.execute(
        text(
            "SET CONSTRAINTS capital_redemption_funding_hold_proof, estate_redemption_funding_fence IMMEDIATE"
        )
    )
    return StoredResult(201, {"quote_id": str(quote.id)})


@router.get(_PATH, response_model=FundingSummary)
def read_redemption_funding(
    branch_id: UUID, quote_id: UUID, request: Request
) -> FundingSummary | JSONResponse:
    def run(session: Session) -> FundingSummary | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)

        def read() -> FundingSummary:
            foundation_id, _ = _selected_custody(
                workflow, actor, branch_id=branch_id, role=None, lock_for_change=False
            )
            quote = _quote(session, quote_id, branch_id=branch_id)
            _require_bound_custody(quote, foundation_id)
            return _summary(session, _intent(session, quote.id))

        return command(request, session, read)

    return execute(request, run)


@router.post(_PATH, response_model=FundingView, status_code=201)
def request_redemption_funding(
    branch_id: UUID,
    quote_id: UUID,
    body: FundingRequest,
    key: IdempotencyKey,
    request: Request,
) -> FundingView | JSONResponse:
    def run(session: Session) -> FundingView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)

        def prepare() -> FundingView:
            quote = _quote(session, quote_id, branch_id=branch_id)
            terms = session.get_one(FinanceShareCapitalIssuerTerms, quote.issuer_terms_id)
            expected = (
                ScopedRole.BRANCH_ADMIN
                if terms.issuer_id == branch_id
                else ScopedRole.FOUNDATION_ADMIN
            )
            _require_admin_scope(workflow, actor, branch_id, expected)
            try:
                _lock_case(workflow, quote, actor)
                foundation_id, authority = _selected_custody(
                    workflow, actor, branch_id=branch_id, role=expected, lock_for_change=True
                )
                _require_bound_custody(quote, foundation_id)
                _distinct(session, actor, quote.holder_id)
                if (
                    authority.scope.organization_id != terms.issuer_id
                    or body.quote_sha256 != quote.quote_sha256
                ):
                    raise JourneyError("capital_redemption_funding_unavailable", 409)
                result = _once(
                    workflow,
                    actor,
                    operation="finance.share_capital.redemption_funding.request",
                    key=key,
                    payload={"quote_id": str(quote.id), **body.model_dump(mode="json")},
                    save=lambda _: _funding_record(workflow, actor, authority, quote, terms, body),
                )
            except DBAPIError as error:
                _error(error)
                raise
            except ValueError as error:
                if str(error).startswith(
                    ("finance_debit_", "finance_hold_", "finance_wallet_", "finance_insufficient_")
                ):
                    raise JourneyError(str(error), 409) from None
                raise
            return _view(session, _intent(session, result))

        return command(request, session, prepare)

    return execute(request, run)


@router.post(_PATH + "/review/{side}", response_model=FundingView)
def review_redemption_funding(
    branch_id: UUID,
    quote_id: UUID,
    side: Side,
    body: FundingReview,
    key: IdempotencyKey,
    request: Request,
) -> FundingView | JSONResponse:
    def run(session: Session) -> FundingView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)

        def review() -> FundingView:
            expected = ScopedRole.BRANCH_ADMIN if side == "branch" else ScopedRole.FOUNDATION_ADMIN
            _require_admin_scope(workflow, actor, branch_id, expected)
            quote = _quote(session, quote_id, branch_id=branch_id)
            try:
                terms, intent = _lock_case(workflow, quote, actor)
                if intent is None:
                    raise JourneyError("capital_redemption_funding_unavailable", 404)
                foundation_id, authority = _selected_custody(
                    workflow,
                    actor,
                    branch_id=branch_id,
                    role=expected,
                    lock_for_change=True,
                )
                _require_bound_custody(quote, foundation_id)
                votes = _votes(session, quote.id)
                earlier = votes.get("branch")
                _distinct(
                    session,
                    actor,
                    quote.holder_id,
                    intent.requester_id,
                    *((earlier.reviewer_id,) if side == "foundation" and earlier else ()),
                )
                if body.request_sha256 != intent.request_sha256 or (
                    body.decision == "approved" and not body.confirm_reserves_and_obligations
                ):
                    raise JourneyError(
                        "capital_redemption_funding_exact_confirmation_required", 409
                    )

                def save(current: Session) -> StoredResult:
                    state = "awaiting_branch" if side == "branch" else "awaiting_foundation"
                    if _state(current, intent, votes) != state:
                        raise JourneyError("capital_redemption_funding_review_unavailable", 409)
                    if body.decision == "approved":
                        refs = (
                            CaseDocumentRef(
                                "redemption_funding", intent.evidence_id, intent.evidence_sha256
                            ),
                        )
                        require_bound_material(
                            workflow,
                            CaseEvidenceScope.for_terms(quote.id, terms, foundation_id),
                            refs,
                            intent.requester_id,
                            intent.requester_assignment_id,
                        )
                        require_review_delivery(
                            current, refs, actor.user_id, authority.id, actor.session_id
                        )
                    audit = append_audit(
                        current,
                        actor_type="user",
                        actor_id=actor.user_id,
                        action=(
                            "finance.share_capital.redemption_funding_approved"
                            if body.decision == "approved"
                            else "finance.share_capital.redemption_funding_rejected"
                        ),
                        resource_type=CAPITAL_REDEMPTION_FUNDING_RESOURCE,
                        resource_id=quote.id,
                        scope_id=quote.branch_id,
                        request_id=workflow.request_id,
                        outcome="success",
                        details={
                            "terms_sha256": f"sha256:{intent.request_sha256}",
                            "assignment_id": str(authority.id),
                        },
                    )
                    current.add(
                        FinanceCapitalRedemptionFundingVote(
                            quote_id=quote.id,
                            side=side,
                            decision=body.decision,
                            request_sha256=intent.request_sha256,
                            reviewer_id=actor.user_id,
                            assignment_id=authority.id,
                            session_id=actor.session_id,
                            audit_id=audit.id,
                            decided_at=_clock(current),
                        )
                    )
                    current.flush()
                    if body.decision == "rejected" and not release_hold(
                        current, hold_id=intent.hold_id
                    ):
                        raise JourneyError("capital_redemption_funding_hold_unavailable", 409)
                    current.execute(
                        text("SET CONSTRAINTS capital_redemption_funding_hold_proof IMMEDIATE")
                    )
                    return StoredResult(200, {"quote_id": str(quote.id)})

                result = _once(
                    workflow,
                    actor,
                    operation=f"finance.share_capital.redemption_funding.review.{side}",
                    key=key,
                    payload={"quote_id": str(quote.id), **body.model_dump(mode="json")},
                    save=save,
                )
            except DBAPIError as error:
                _error(error)
                raise
            return _view(session, _intent(session, result))

        return command(request, session, review)

    return execute(request, run)


def _require_existing_eligible_redemption(
    workflow: RequestWorkflow,
    quote: FinanceShareCapitalRedemptionQuote,
    now: datetime,
) -> None:
    membership = workflow.organizations.membership(
        quote.membership_id, quote.holder_id, now=now, lock=True
    )
    scope = workflow.organizations.scope(quote.branch_id, lock=True)
    if membership is None or scope is None or membership.scope.foundation_id != scope.foundation_id:
        raise JourneyError("capital_redemption_holder_review_required", 409)
    state = member_eligibility_for_membership(workflow, membership, now=None, lock=True).status
    if state.restricted:
        authorization = redemption_decisions(workflow.session, quote.id).get("foundation")
        if (
            state.effective_at is None
            or authorization is None
            or authorization.decided_at >= state.effective_at
        ):
            raise JourneyError("capital_redemption_holder_review_required", 409)


def _reserve_balance(session: Session, reserve_id: UUID) -> int:
    return int(
        session.execute(
            text("""
        SELECT coalesce(sum(CASE direction WHEN 'credit' THEN amount_minor ELSE -amount_minor END), 0)
        FROM uvse_finance_journal_entry WHERE account_id = :reserve
    """),
            {"reserve": reserve_id},
        ).scalar_one()
    )


def _post(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    grant: AssignmentSnapshot,
    quote: FinanceShareCapitalRedemptionQuote,
    terms: FinanceShareCapitalIssuerTerms,
    intent: FinanceCapitalRedemptionFunding,
) -> StoredResult:
    session = workflow.session
    now = _clock(session)
    funding_votes = _votes(session, quote.id)
    confirming = funding_votes.get("foundation")
    if (
        _state(session, intent, funding_votes) != "approved"
        or confirming is None
        or confirming.reviewer_id != actor.user_id
        or confirming.assignment_id != grant.id
        or session.scalar(select(func.uvse_capital_redemption_authorized(quote.id, now)))
        is not True
        or session.scalar(select(func.uvse_capital_redemption_lots_valid(quote.id, now)))
        is not True
    ):
        raise JourneyError("capital_redemption_settlement_unavailable", 409)
    if session.scalar(select(func.uvse_succession_redemption_clear(quote.id))) is not True:
        raise JourneyError("capital_redemption_asset_unavailable", 409)
    refs = (CaseDocumentRef("redemption_funding", intent.evidence_id, intent.evidence_sha256),)
    require_bound_material(
        workflow,
        CaseEvidenceScope.for_terms(quote.id, terms, quote.custody_foundation_id),
        refs,
        intent.requester_id,
        intent.requester_assignment_id,
    )
    for vote in funding_votes.values():
        require_review_delivery(
            session, refs, vote.reviewer_id, vote.assignment_id, vote.session_id
        )
    _require_existing_eligible_redemption(workflow, quote, now)
    issuer = _require_wallet(session, terms.issuer_id)
    holder = session.get(FinanceWallet, quote.wallet_id, populate_existing=True)
    capital_id = session.scalar(
        select(FinanceAccount.id).where(
            FinanceAccount.code == f"finance:mgr:share:{quote.branch_id}:{quote.holder_id}"
        )
    )
    if (
        issuer.id != intent.source_wallet_id
        or holder is None
        or capital_id is None
        or holder.identity_id != quote.holder_id
        or holder.organization_id is not None
        or holder.purpose != "personal"
        or holder.currency != "KES"
        or session.scalar(
            select(FinanceAccount.code).where(FinanceAccount.id == holder.ledger_account_id)
        )
        != f"wallet:identity:{quote.holder_id}:personal"
        or session.scalar(
            text("""
                SELECT uvse_capital_redemption_custody(funding)
                FROM uvse_finance_capital_redemption_funding funding WHERE funding.quote_id = :quote_id
            """),
            {"quote_id": quote.id},
        )
        is not True
    ):
        raise JourneyError("capital_redemption_custody_unavailable", 409)
    balances = _locked_balances(
        session,
        (issuer.id, holder.id),
        (issuer.ledger_account_id, holder.ledger_account_id, intent.reserve_ledger_id, capital_id),
    )
    hold = session.get_one(
        FinanceHold, intent.hold_id, with_for_update=True, populate_existing=True
    )
    if (
        hold.state != "active"
        or hold.wallet_id != issuer.id
        or hold.source_type != CAPITAL_REDEMPTION_FUNDING_HOLD
        or hold.source_id != quote.id
        or hold.amount_minor != intent.amount_minor
        or hold.expires_at != intent.expires_at
        or balances[issuer.id].posted_minor - balances[issuer.id].held_minor
        < intent.reserve_floor_minor
        or balances[holder.id].posted_minor + intent.amount_minor > MAX_MINOR_UNITS
        or _reserve_balance(session, intent.reserve_ledger_id) != 0
    ):
        raise JourneyError("capital_redemption_reserve_unavailable", 409)
    issuer_before, held_before = balances[issuer.id].posted_minor, balances[issuer.id].held_minor
    now = _admission_clock(workflow)
    policy, required = _approval_policy(session, at=now, amount=intent.amount_minor)
    if policy.id != intent.approval_policy_id or required > 2 or now >= intent.expires_at:
        raise JourneyError("capital_redemption_funding_approval_stale", 409)
    if not consume_hold(session, hold_id=hold.id):
        raise JourneyError("capital_redemption_funding_hold_unavailable", 409)
    debit_policy = authorize_wallet_debit(
        session,
        source=issuer,
        total_debit_minor=intent.amount_minor,
        environment=workflow.settings.environment,
        admitted_at=now,
    )
    if workflow.actor(Audience.ADMIN, business=True) != actor or not workflow.mfa.require_recent(
        actor
    ):
        raise JourneyError("mfa_recent_proof_required", 403)
    fund_details: dict[str, str | int | bool | None] = {
        "terms_sha256": f"sha256:{intent.request_sha256}",
        "amount_minor": intent.amount_minor,
        "source_wallet_id": str(issuer.id),
        "assignment_id": str(grant.id),
    }
    if debit_policy is not None:
        fund_details["debit_limit_policy_id"] = str(debit_policy)
    funds = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="finance.share_capital.redemption_reserve_funded",
        resource_type=CAPITAL_REDEMPTION_FUNDING_RESOURCE,
        resource_id=quote.id,
        scope_id=quote.branch_id,
        request_id=workflow.request_id,
        outcome="success",
        details=fund_details,
    )
    funding_batch = post_journal(
        session,
        source_type=CAPITAL_REDEMPTION_RESERVE_SOURCE,
        source_id=quote.id,
        audit_record_id=funds.id,
        posted_at=_clock(session),
        lines=(
            JournalLine(issuer.ledger_account_id, "debit", intent.amount_minor),
            JournalLine(intent.reserve_ledger_id, "credit", intent.amount_minor),
        ),
    )
    if _reserve_balance(session, intent.reserve_ledger_id) != intent.amount_minor:
        raise JourneyError("capital_redemption_reserve_unavailable", 409)
    settlement = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="finance.share_capital.redemption_settled",
        resource_type=CAPITAL_REDEMPTION_RESOURCE,
        resource_id=quote.id,
        scope_id=quote.branch_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "terms_sha256": f"sha256:{quote.quote_sha256}",
            "assignment_id": str(grant.id),
            "units": quote.units,
            "amount_minor": quote.net_minor,
        },
    )
    posted_at = _clock(session)
    settlement_batch = post_journal(
        session,
        source_type=CAPITAL_REDEMPTION_PAYMENT_SOURCE,
        source_id=quote.id,
        audit_record_id=settlement.id,
        posted_at=posted_at,
        lines=(
            JournalLine(capital_id, "debit", quote.net_minor),
            JournalLine(issuer.ledger_account_id, "credit", quote.net_minor),
            JournalLine(intent.reserve_ledger_id, "debit", quote.net_minor),
            JournalLine(holder.ledger_account_id, "credit", quote.net_minor),
        ),
    )
    session.add(
        FinanceCapitalRedemptionPosting(
            quote_id=quote.id,
            amount_minor=quote.net_minor,
            issuer_posted_before=issuer_before,
            issuer_held_before=held_before,
            funding_actor_id=actor.user_id,
            funding_assignment_id=grant.id,
            funding_session_id=actor.session_id,
            debit_limit_policy_id=debit_policy,
            fund_audit_id=funds.id,
            settlement_audit_id=settlement.id,
            fund_journal_id=funding_batch,
            settlement_journal_id=settlement_batch,
            posted_at=posted_at,
        )
    )
    session.flush()
    session.execute(
        text(
            "SET CONSTRAINTS capital_redemption_posting_proof, capital_redemption_batch_proof, "
            "capital_redemption_reserve_proof, capital_redemption_funding_hold_proof, "
            "estate_redemption_payment_fence IMMEDIATE"
        )
    )
    return StoredResult(200, {"quote_id": str(quote.id)})


@router.post(_PATH + "/settle", response_model=FundingView)
def settle_capital_redemption(
    branch_id: UUID,
    quote_id: UUID,
    body: FundingSettlementRequest,
    key: IdempotencyKey,
    request: Request,
) -> FundingView | JSONResponse:
    def run(session: Session) -> FundingView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)

        def settle() -> FundingView:
            _require_admin_scope(workflow, actor, branch_id, ScopedRole.FOUNDATION_ADMIN)
            quote = _quote(session, quote_id, branch_id=branch_id)
            try:
                terms, intent = _lock_case(workflow, quote, actor)
                if intent is None:
                    raise JourneyError("capital_redemption_funding_unavailable", 404)
                foundation_id, grant = _selected_custody(
                    workflow,
                    actor,
                    branch_id=branch_id,
                    role=ScopedRole.FOUNDATION_ADMIN,
                    lock_for_change=True,
                )
                _require_bound_custody(quote, foundation_id)
                if body.request_sha256 != intent.request_sha256:
                    raise JourneyError(
                        "capital_redemption_funding_exact_confirmation_required", 409
                    )
                result = _once(
                    workflow,
                    actor,
                    operation="finance.share_capital.redemption_funding.settle",
                    key=key,
                    payload={"quote_id": str(quote_id), "request_sha256": body.request_sha256},
                    save=lambda _: _post(workflow, actor, grant, quote, terms, intent),
                )
            except DBAPIError as error:
                _error(error)
                raise
            except ValueError as error:
                if str(error).startswith(
                    ("finance_debit_", "finance_hold_", "finance_wallet_", "finance_insufficient_")
                ):
                    raise JourneyError(str(error), 409) from None
                raise
            return _view(session, _intent(session, result))

        return command(request, session, settle)

    return execute(request, run)
