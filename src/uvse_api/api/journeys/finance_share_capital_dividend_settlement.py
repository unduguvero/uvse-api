"""Approve exact issuer funding and pay confirmed private dividend entitlements."""

from datetime import datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import case, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _FINANCE_POLICY_LOCK
from uvse_api.api.journeys.finance_grow_matching_budgets import _approval_policy
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.finance_share_capital_dividend_preview import (
    DividendPreviewRequest,
    build_gross_preview,
)
from uvse_api.api.journeys.finance_share_capital_evidence_storage import (
    CaseEvidenceScope,
    require_bound_material,
    require_review_delivery,
    stored_dividend_refs,
)
from uvse_api.api.journeys.finance_share_capital_issuer_terms import (
    Digest,
    _actor,
    _now,
    _same_person,
    _selected_custody,
)
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_debit_limit_policy_admission,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.share_capital.dividend_models import (
    CAPITAL_DIVIDEND_RESOURCE,
    FinanceShareCapitalDividendDeclaration,
    FinanceShareCapitalDividendEntitlement,
)
from uvse_api.domains.finance.share_capital.dividend_settlement_models import (
    CAPITAL_DIVIDEND_FUNDED,
    CAPITAL_DIVIDEND_FUNDING_SOURCE,
    CAPITAL_DIVIDEND_PAID,
    CAPITAL_DIVIDEND_PAYMENT_RESOURCE,
    CAPITAL_DIVIDEND_PAYOUT_SOURCE,
    FinanceShareCapitalDividendFunding,
    FinanceShareCapitalDividendPayment,
)
from uvse_api.domains.finance.share_capital.policy_models import FinanceShareCapitalIssuerTerms
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.organizations.contracts import AssignmentSnapshot, ScopedRole

router = APIRouter(
    tags=["Sandbox share capital dividend settlement"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
_PATH = "/admin/finance/share-capital/issuers/{branch_id}/dividends/declarations/{declaration_id}"
_CONSTRAINTS = {
    "capital_dividend_settlement_proof",
    "capital_dividend_funding_proof",
    "capital_dividend_payment_proof",
    "capital_dividend_batch_proof",
    "capital_dividend_entry_proof",
    "capital_case_evidence_proof",
}


class FundingApproval(Contract):
    declaration_sha256: Digest


class DividendFundingView(Contract):
    declaration_id: UUID
    declaration_sha256: Digest
    source_wallet_id: UUID
    funded_minor: str
    posted_at: datetime


class DividendPaymentView(Contract):
    entitlement_id: UUID
    declaration_id: UUID
    gross_minor: str
    withholding_minor: str
    net_minor: str
    paid_at: datetime


class DividendPaymentPage(Contract):
    items: list[DividendPaymentView]
    next_after: UUID | None


_RECEIPT_PAGE_SIZE = 50


def _draft(
    session: Session, branch_id: UUID, declaration_id: UUID
) -> tuple[FinanceShareCapitalDividendDeclaration, FinanceShareCapitalIssuerTerms]:
    row = session.execute(
        select(FinanceShareCapitalDividendDeclaration, FinanceShareCapitalIssuerTerms)
        .join(
            FinanceShareCapitalIssuerTerms,
            FinanceShareCapitalIssuerTerms.id
            == FinanceShareCapitalDividendDeclaration.issuer_terms_id,
        )
        .where(
            FinanceShareCapitalDividendDeclaration.id == declaration_id,
            FinanceShareCapitalIssuerTerms.custody_branch_id == branch_id,
            func.uvse_capital_dividend_custody_current(FinanceShareCapitalIssuerTerms.id),
        )
    ).one_or_none()
    if row is None:
        raise JourneyError("capital_dividend_declaration_unavailable", 404)
    return row[0], row[1]


def _funding_view(funding: FinanceShareCapitalDividendFunding) -> DividendFundingView:
    return DividendFundingView(
        declaration_id=funding.declaration_id,
        declaration_sha256=funding.declaration_sha256,
        source_wallet_id=funding.source_wallet_id,
        funded_minor=str(funding.gross_minor),
        posted_at=funding.posted_at,
    )


def _payment_view(payment: FinanceShareCapitalDividendPayment) -> DividendPaymentView:
    return DividendPaymentView(
        entitlement_id=payment.entitlement_id,
        declaration_id=payment.declaration_id,
        gross_minor=str(payment.gross_minor),
        withholding_minor=str(payment.withholding_minor),
        net_minor=str(payment.net_minor),
        paid_at=payment.posted_at,
    )


def _lock_accounts(session: Session, *account_ids: UUID) -> None:
    accounts = session.scalars(
        select(FinanceAccount)
        .where(FinanceAccount.id.in_(account_ids))
        .order_by(FinanceAccount.id)
        .with_for_update(nowait=True)
        .execution_options(populate_existing=True)
    ).all()
    if len(accounts) != len(set(account_ids)) or any(
        row.state != "active"
        or row.currency != "KES"
        or row.account_type != "liability"
        or row.normal_side != "credit"
        for row in accounts
    ):
        raise JourneyError("capital_dividend_custody_unavailable", 409)


def _balance(session: Session, account_id: UUID) -> int:
    amount = session.scalar(
        select(
            func.coalesce(
                func.sum(
                    case(
                        (
                            FinanceJournalEntry.direction == "credit",
                            FinanceJournalEntry.amount_minor,
                        ),
                        else_=-FinanceJournalEntry.amount_minor,
                    )
                ),
                0,
            )
        ).where(FinanceJournalEntry.account_id == account_id)
    )
    return int(amount or 0)


def _posting_error(error: DBAPIError) -> JourneyError:
    if getattr(error.orig, "sqlstate", None) in {"55P03", "40P01", "40001"}:
        return JourneyError("capital_dividend_posting_busy", 409, retry_after=1)
    constraint = getattr(getattr(error.orig, "diag", None), "constraint_name", None)
    if constraint == "succession_capital_asset_held":
        return JourneyError("capital_dividend_payment_held", 409)
    if constraint in _CONSTRAINTS:
        return JourneyError("capital_dividend_posting_unproved", 409)
    raise error


def _fund(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    assignment: AssignmentSnapshot,
    row: FinanceShareCapitalDividendDeclaration,
    terms: FinanceShareCapitalIssuerTerms,
) -> FinanceShareCapitalDividendFunding:
    session = workflow.session
    if _now(session) >= row.payment_expires_at:
        raise JourneyError("capital_dividend_payment_window_elapsed", 409)
    preview = build_gross_preview(
        session,
        terms,
        DividendPreviewRequest(
            declaration_id=row.id,
            issuer_terms_id=terms.id,
            record_at=row.record_at,
            gross_budget_minor=str(row.gross_budget_minor),
        ),
    )
    if (
        preview.snapshot_sha256 != row.snapshot_sha256
        or session.scalar(select(func.uvse_capital_dividend_recorded_schedule(row.id)))
        != row.declaration_sha256
    ):
        raise JourneyError("capital_dividend_snapshot_changed", 409)
    people = (actor.user_id, row.drafted_by, *(entry.member_id for entry in preview.items))
    workflow.person_links.lock_identities(people)
    if _same_person(workflow, actor.user_id, row.drafted_by) or any(
        _same_person(workflow, actor.user_id, entry.member_id)
        or _same_person(workflow, row.drafted_by, entry.member_id)
        for entry in preview.items
    ):
        raise JourneyError("capital_dividend_independent_approval_required", 403)
    maker = workflow.organizations.assignment(
        row.draft_assignment_id, row.drafted_by, now=_now(session), lock=True
    )
    if (
        maker is None
        or maker.role is not ScopedRole.BRANCH_ADMIN
        or maker.scope.organization_id != terms.custody_branch_id
    ):
        raise JourneyError("capital_dividend_maker_authority_changed", 409)
    refs = stored_dividend_refs(row)
    require_bound_material(
        workflow,
        CaseEvidenceScope.for_terms(row.id, terms, assignment.scope.organization_id),
        refs,
        row.drafted_by,
        row.draft_assignment_id,
    )
    require_review_delivery(session, refs, actor.user_id, assignment.id, actor.session_id)
    if not lock_debit_limit_policy_admission(
        session, wait=False
    ) or not lock_wallet_debit_admission(session, row.source_wallet_id, wait=False):
        raise JourneyError("capital_dividend_posting_busy", 409, retry_after=1)
    if not session.scalar(
        text("SELECT pg_try_advisory_xact_lock_shared(:key)"), {"key": _FINANCE_POLICY_LOCK}
    ):
        raise JourneyError("capital_dividend_posting_busy", 409, retry_after=1)
    source = session.get(FinanceWallet, row.source_wallet_id)
    if source is None:
        raise JourneyError("capital_dividend_issuer_wallet_required", 409)
    payable_id = ensure_account(
        session,
        code=f"finance:capital:dividend:payable:{row.id}",
        name="Dedicated dividend payable",
        account_type="liability",
        normal_side="credit",
    )
    _lock_accounts(session, source.ledger_account_id, payable_id)
    source = session.get(
        FinanceWallet,
        row.source_wallet_id,
        with_for_update={"nowait": True},
        populate_existing=True,
    )
    balance = session.get(
        FinanceWalletBalance,
        row.source_wallet_id,
        with_for_update={"nowait": True},
        populate_existing=True,
    )
    if (
        source is None
        or balance is None
        or source.organization_id != terms.issuer_id
        or source.identity_id is not None
        or source.purpose != "general"
        or source.currency != "KES"
        or source.state != "active"
    ):
        raise JourneyError("capital_dividend_issuer_wallet_required", 409)
    posted, held = balance.posted_minor, balance.held_minor
    active_holds = session.scalar(
        select(func.coalesce(func.sum(FinanceHold.amount_minor), 0)).where(
            FinanceHold.wallet_id == source.id, FinanceHold.state == "active"
        )
    )
    if (
        held != active_holds
        or posted != _balance(session, source.ledger_account_id)
        or _balance(session, payable_id) != 0
    ):
        raise JourneyError("capital_dividend_custody_unavailable", 409)
    if posted - held - row.gross_budget_minor < row.issuer_reserve_floor_minor:
        raise JourneyError("capital_dividend_unencumbered_funds_required", 409)
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    posted_at = _now(session)
    approval_policy, approvals = _approval_policy(
        session, at=posted_at, amount=row.gross_budget_minor
    )
    if approvals > 1:
        raise JourneyError("capital_dividend_additional_authority_required", 409)
    if posted_at >= row.drafted_at + timedelta(seconds=approval_policy.approval_ttl_seconds):
        raise JourneyError("capital_dividend_funding_approval_elapsed", 409)
    try:
        policy_id = authorize_wallet_debit(
            session,
            source=source,
            total_debit_minor=row.gross_budget_minor,
            environment=workflow.settings.environment,
            admitted_at=posted_at,
        )
    except ValueError as error:
        raise JourneyError(str(error), 409) from error
    evidence: dict[str, str | int | bool | None] = {
        "terms_sha256": f"sha256:{row.declaration_sha256}",
        "amount_minor": row.gross_budget_minor,
        "approval_policy_id": str(approval_policy.id),
        "version": approval_policy.version,
    }
    if policy_id is not None:
        evidence["debit_limit_policy_id"] = str(policy_id)
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action=CAPITAL_DIVIDEND_FUNDED,
        resource_type=CAPITAL_DIVIDEND_RESOURCE,
        resource_id=row.id,
        scope_id=terms.custody_branch_id,
        request_id=workflow.request_id,
        outcome="success",
        details=evidence,
    )
    journal_id = post_journal(
        session,
        source_type=CAPITAL_DIVIDEND_FUNDING_SOURCE,
        source_id=row.id,
        audit_record_id=audit.id,
        posted_at=posted_at,
        lines=(
            JournalLine(source.ledger_account_id, "debit", row.gross_budget_minor),
            JournalLine(payable_id, "credit", row.gross_budget_minor),
        ),
    )
    funding = FinanceShareCapitalDividendFunding(
        declaration_id=row.id,
        declaration_sha256=row.declaration_sha256,
        source_wallet_id=source.id,
        source_ledger_id=source.ledger_account_id,
        payable_ledger_id=payable_id,
        gross_minor=row.gross_budget_minor,
        source_posted_minor=posted,
        source_held_minor=held,
        reserve_floor_minor=row.issuer_reserve_floor_minor,
        debit_policy_id=policy_id,
        approval_policy_id=approval_policy.id,
        approved_by=actor.user_id,
        assignment_id=assignment.id,
        session_id=actor.session_id,
        journal_batch_id=journal_id,
        audit_id=audit.id,
        posted_at=posted_at,
    )
    session.add(funding)
    session.flush()
    session.execute(
        text("""
        SET CONSTRAINTS capital_dividend_funding_proof, capital_dividend_batch_proof,
            capital_dividend_entry_proof IMMEDIATE
    """)
    )
    return funding


@router.post(f"{_PATH}/approve-funding", response_model=DividendFundingView)
def approve_dividend_funding(
    branch_id: UUID,
    declaration_id: UUID,
    body: FundingApproval,
    request: Request,
    response: Response,
) -> DividendFundingView | JSONResponse:
    def run(session: Session) -> DividendFundingView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def approve() -> DividendFundingView:
            try:
                _, assignment = _selected_custody(
                    workflow,
                    actor,
                    branch_id=branch_id,
                    role=ScopedRole.FOUNDATION_ADMIN,
                    lock_for_change=True,
                )
                draft, terms = _draft(session, branch_id, declaration_id)
                if draft.declaration_sha256 != body.declaration_sha256:
                    raise JourneyError("capital_dividend_declaration_changed", 409)
                existing = session.get(FinanceShareCapitalDividendFunding, declaration_id)
                if existing is not None:
                    if (
                        existing.approved_by != actor.user_id
                        or existing.assignment_id != assignment.id
                    ):
                        raise JourneyError("capital_dividend_already_funded", 409)
                    return _funding_view(existing)
                return _funding_view(_fund(workflow, actor, assignment, draft, terms))
            except DBAPIError as error:
                raise _posting_error(error) from error

        return command(request, session, approve)

    return execute(request, run)


def _pay(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    assignment: AssignmentSnapshot,
    draft: FinanceShareCapitalDividendDeclaration,
    terms: FinanceShareCapitalIssuerTerms,
    funding: FinanceShareCapitalDividendFunding,
    due: FinanceShareCapitalDividendEntitlement,
) -> FinanceShareCapitalDividendPayment:
    session = workflow.session
    if due.gross_minor <= 0 or _now(session) >= draft.payment_expires_at:
        raise JourneyError("capital_dividend_entitlement_not_payable", 409)
    if session.scalar(select(func.uvse_succession_dividend_clear(due.id))) is not True:
        raise JourneyError("capital_dividend_payment_held", 409)
    refs = stored_dividend_refs(draft)
    require_bound_material(
        workflow,
        CaseEvidenceScope.for_terms(draft.id, terms, assignment.scope.organization_id),
        refs,
        draft.drafted_by,
        draft.draft_assignment_id,
    )
    require_review_delivery(
        session, refs, funding.approved_by, funding.assignment_id, funding.session_id
    )
    workflow.person_links.lock_identities((actor.user_id, due.member_id))
    if _same_person(workflow, actor.user_id, due.member_id):
        raise JourneyError("capital_dividend_independent_approval_required", 403)
    wallet = session.scalar(
        select(FinanceWallet).where(
            FinanceWallet.identity_id == due.member_id,
            FinanceWallet.purpose == "personal",
            FinanceWallet.currency == "KES",
            FinanceWallet.organization_id.is_(None),
        )
    )
    if wallet is None:
        raise JourneyError("capital_dividend_destination_unavailable", 409)
    payable_id = funding.payable_ledger_id
    accounts = [payable_id, wallet.ledger_account_id]
    tax_id = None
    if due.withholding_minor:
        tax_id = ensure_account(
            session,
            code=f"finance:capital:dividend:withholding:{terms.issuer_id}",
            name="Dividend withholding payable",
            account_type="liability",
            normal_side="credit",
        )
        accounts.append(tax_id)
    _lock_accounts(session, *accounts)
    destination = session.get(
        FinanceWallet, wallet.id, with_for_update={"nowait": True}, populate_existing=True
    )
    position = session.get(
        FinanceWalletBalance, wallet.id, with_for_update={"nowait": True}, populate_existing=True
    )
    net = due.gross_minor - due.withholding_minor
    if (
        destination is None
        or position is None
        or destination.state != "active"
        or destination.identity_id != due.member_id
        or destination.ledger_account_id != wallet.ledger_account_id
        or position.posted_minor + net > MAX_MINOR_UNITS
    ):
        raise JourneyError("capital_dividend_destination_unavailable", 409)
    if (
        session.scalar(select(func.uvse_capital_dividend_funding_proven(funding.declaration_id)))
        is not True
        or _balance(session, payable_id) < due.gross_minor
    ):
        raise JourneyError("capital_dividend_custody_unavailable", 409)
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    posted_at = _now(session)
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action=CAPITAL_DIVIDEND_PAID,
        resource_type=CAPITAL_DIVIDEND_PAYMENT_RESOURCE,
        resource_id=due.id,
        scope_id=terms.custody_branch_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "terms_sha256": f"sha256:{draft.declaration_sha256}",
            "amount_minor": due.gross_minor,
        },
    )
    lines = [JournalLine(payable_id, "debit", due.gross_minor)]
    if net:
        lines.append(JournalLine(destination.ledger_account_id, "credit", net))
    if tax_id is not None:
        lines.append(JournalLine(tax_id, "credit", due.withholding_minor))
    journal_id = post_journal(
        session,
        source_type=CAPITAL_DIVIDEND_PAYOUT_SOURCE,
        source_id=due.id,
        audit_record_id=audit.id,
        lines=tuple(lines),
        posted_at=posted_at,
    )
    payment = FinanceShareCapitalDividendPayment(
        entitlement_id=due.id,
        declaration_id=draft.id,
        payable_ledger_id=payable_id,
        destination_wallet_id=destination.id,
        destination_ledger_id=destination.ledger_account_id,
        withholding_ledger_id=tax_id,
        gross_minor=due.gross_minor,
        withholding_minor=due.withholding_minor,
        net_minor=net,
        posted_by=actor.user_id,
        assignment_id=assignment.id,
        session_id=actor.session_id,
        journal_batch_id=journal_id,
        audit_id=audit.id,
        posted_at=posted_at,
    )
    session.add(payment)
    session.flush()
    session.execute(
        text("""
        SET CONSTRAINTS capital_dividend_payment_proof, capital_dividend_batch_proof,
            capital_dividend_entry_proof, estate_dividend_payment_fence IMMEDIATE
    """)
    )
    return payment


@router.post(f"{_PATH}/entitlements/{{entitlement_id}}/pay", response_model=DividendPaymentView)
def pay_dividend(
    branch_id: UUID,
    declaration_id: UUID,
    entitlement_id: UUID,
    body: FundingApproval,
    request: Request,
    response: Response,
) -> DividendPaymentView | JSONResponse:
    def run(session: Session) -> DividendPaymentView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def pay() -> DividendPaymentView:
            try:
                _, assignment = _selected_custody(
                    workflow,
                    actor,
                    branch_id=branch_id,
                    role=ScopedRole.FOUNDATION_ADMIN,
                    lock_for_change=True,
                )
                draft, terms = _draft(session, branch_id, declaration_id)
                if draft.declaration_sha256 != body.declaration_sha256:
                    raise JourneyError("capital_dividend_declaration_changed", 409)
                funding = session.get(FinanceShareCapitalDividendFunding, declaration_id)
                due = session.get(FinanceShareCapitalDividendEntitlement, entitlement_id)
                if funding is None or due is None or due.declaration_id != declaration_id:
                    raise JourneyError("capital_dividend_entitlement_unavailable", 404)
                previous = session.get(FinanceShareCapitalDividendPayment, entitlement_id)
                if previous is not None:
                    return _payment_view(previous)
                return _payment_view(_pay(workflow, actor, assignment, draft, terms, funding, due))
            except DBAPIError as error:
                raise _posting_error(error) from error

        return command(request, session, pay)

    return execute(request, run)


@router.get(
    "/client/finance/share-capital/dividends/receipts",
    response_model=DividendPaymentPage,
)
def list_own_dividend_payments(
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = _RECEIPT_PAGE_SIZE,
) -> DividendPaymentPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> DividendPaymentPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
            raise JourneyError("capital_issuer_terms_sandbox_required", 503)
        workflow.budget("capital_dividend_receipts", str(actor.user_id), limit=30)

        def read() -> DividendPaymentPage:
            filters = [FinanceShareCapitalDividendEntitlement.member_id == actor.user_id]
            if after is not None:
                filters.append(FinanceShareCapitalDividendEntitlement.id > after)
            rows = session.execute(
                select(FinanceShareCapitalDividendPayment, FinanceShareCapitalDividendEntitlement)
                .join(
                    FinanceShareCapitalDividendEntitlement,
                    FinanceShareCapitalDividendEntitlement.id
                    == FinanceShareCapitalDividendPayment.entitlement_id,
                )
                .where(*filters)
                .order_by(FinanceShareCapitalDividendEntitlement.id)
                .limit(limit + 1)
            ).all()
            has_more = len(rows) > limit
            items = rows[:limit]
            return DividendPaymentPage(
                items=[_payment_view(payment) for payment, _entitlement in items],
                next_after=items[-1][1].id if has_more else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(
    "/client/finance/share-capital/dividends/{entitlement_id}/receipt",
    response_model=DividendPaymentView,
)
def read_own_dividend_payment(
    entitlement_id: UUID, request: Request, response: Response
) -> DividendPaymentView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> DividendPaymentView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
            raise JourneyError("capital_issuer_terms_sandbox_required", 503)
        workflow.budget("capital_dividend_receipt", str(actor.user_id), limit=30)

        def read() -> DividendPaymentView:
            payment = session.scalar(
                select(FinanceShareCapitalDividendPayment)
                .join(FinanceShareCapitalDividendEntitlement)
                .where(
                    FinanceShareCapitalDividendPayment.entitlement_id == entitlement_id,
                    FinanceShareCapitalDividendEntitlement.member_id == actor.user_id,
                )
            )
            if payment is None:
                raise JourneyError("capital_dividend_entitlement_unavailable", 404)
            return _payment_view(payment)

        return command(request, session, read)

    return execute(request, run)
