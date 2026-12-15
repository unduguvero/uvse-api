"""Preview the gross class allocation from documented paid-up holdings."""

import hashlib
import json
from collections import Counter
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID, uuid5

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime
from sqlalchemy import func, select
from sqlalchemy.orm import Session, aliased

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_share_capital_issuer_terms import (
    Digest,
    PositiveMinor,
    _actor,
    _now,
    _selected_custody,
)
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.share_capital.dividend_allocation import allocate_gross_dividend_minor
from uvse_api.domains.finance.share_capital.holding_models import (
    FinanceShareCapitalIssuance,
    FinanceShareCapitalIssuanceConfirmation,
)
from uvse_api.domains.finance.share_capital.models import FinanceShareCapitalPurchase
from uvse_api.domains.finance.share_capital.policy_models import (
    FinanceShareCapitalIssuerApproval,
    FinanceShareCapitalIssuerTerms,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.organizations.contracts import ScopedRole

router = APIRouter(
    tags=["Sandbox share capital dividends"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)


class DividendPreviewRequest(Contract):
    declaration_id: UUID
    issuer_terms_id: UUID
    record_at: AwareDatetime
    gross_budget_minor: PositiveMinor


class GrossDividendEntitlement(Contract):
    entitlement_id: UUID
    member_id: UUID
    paid_up_units: int
    gross_minor: str


class DividendPreview(Contract):
    declaration_id: UUID
    issuer_terms_id: UUID
    record_at: AwareDatetime
    gross_budget_minor: str
    snapshot_sha256: Digest
    items: list[GrossDividendEntitlement]


class DividendDeclarationOption(Contract):
    issuer_terms_id: UUID
    issuer_id: UUID
    class_code: str
    effective_at: datetime
    source_wallet_id: UUID


class DividendDeclarationOptionsPage(Contract):
    items: list[DividendDeclarationOption]
    next_after: UUID | None


@router.get(
    "/admin/finance/share-capital/issuers/{branch_id}/dividends/options",
    response_model=DividendDeclarationOptionsPage,
)
def list_dividend_declaration_options(
    branch_id: UUID,
    request: Request,
    response: Response,
    record_at: AwareDatetime,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> DividendDeclarationOptionsPage | JSONResponse:
    def run(session: Session) -> DividendDeclarationOptionsPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def read() -> DividendDeclarationOptionsPage:
            _selected_custody(
                workflow,
                actor,
                branch_id=branch_id,
                role=ScopedRole.BRANCH_ADMIN,
                lock_for_change=False,
            )
            if record_at > _now(session):
                raise JourneyError("capital_dividend_record_date_in_future", 409)
            terms = FinanceShareCapitalIssuerTerms
            approval = FinanceShareCapitalIssuerApproval
            newer = aliased(terms)
            newer_approval = aliased(approval)
            query = (
                select(terms, FinanceWallet.id)
                .join(approval, approval.terms_id == terms.id)
                .join(FinanceWallet, FinanceWallet.organization_id == terms.issuer_id)
                .where(
                    terms.custody_branch_id == branch_id,
                    terms.dividends_eligible,
                    terms.issuer_classification != "unverified",
                    terms.effective_at <= record_at,
                    approval.approved_at <= record_at,
                    func.uvse_capital_dividend_custody_current(terms.id),
                    func.uvse_capital_dividend_single_custody(terms.id, record_at),
                    FinanceWallet.identity_id.is_(None),
                    FinanceWallet.purpose == "general",
                    FinanceWallet.currency == "KES",
                    FinanceWallet.state == "active",
                    ~select(newer.id)
                    .join(newer_approval, newer_approval.terms_id == newer.id)
                    .where(
                        newer.custody_branch_id == branch_id,
                        newer.class_code == terms.class_code,
                        newer.version > terms.version,
                        newer.effective_at <= record_at,
                        newer_approval.approved_at <= record_at,
                    )
                    .exists(),
                )
            )
            if after is not None:
                if session.execute(query.where(terms.id == after)).first() is None:
                    raise JourneyError("capital_dividend_options_cursor_unavailable", 422)
                query = query.where(terms.id > after)
            rows = session.execute(query.order_by(terms.id).limit(limit + 1)).all()
            return DividendDeclarationOptionsPage(
                items=[
                    DividendDeclarationOption(
                        issuer_terms_id=row.id,
                        issuer_id=row.issuer_id,
                        class_code=row.class_code,
                        effective_at=row.effective_at,
                        source_wallet_id=wallet_id,
                    )
                    for row, wallet_id in rows[:limit]
                ],
                next_after=rows[limit - 1][0].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


def _terms_at_record_date(
    session: Session, branch_id: UUID, body: DividendPreviewRequest
) -> FinanceShareCapitalIssuerTerms:
    policy = FinanceShareCapitalIssuerTerms
    approval = FinanceShareCapitalIssuerApproval
    terms = session.get(policy, body.issuer_terms_id)
    if (
        terms is None
        or terms.custody_branch_id != branch_id
        or session.scalar(select(func.uvse_capital_dividend_custody_current(terms.id))) is not True
    ):
        raise JourneyError("capital_dividend_class_unavailable", 404)
    if body.record_at > _now(session):
        raise JourneyError("capital_dividend_record_date_in_future", 409)
    current = session.scalar(
        select(policy.id)
        .join(approval, approval.terms_id == policy.id)
        .where(
            policy.custody_branch_id == branch_id,
            policy.class_code == terms.class_code,
            policy.effective_at <= body.record_at,
            approval.approved_at <= body.record_at,
        )
        .order_by(policy.version.desc())
        .limit(1)
    )
    if (
        current != terms.id
        or terms.issuer_classification == "unverified"
        or not terms.dividends_eligible
    ):
        raise JourneyError("capital_dividend_class_not_eligible", 409)
    return terms


def _paid_up_ownership(
    session: Session, terms: FinanceShareCapitalIssuerTerms, body: DividendPreviewRequest
) -> tuple[dict[UUID, int], dict[UUID, UUID]]:
    purchase = FinanceShareCapitalPurchase
    issue = FinanceShareCapitalIssuance
    confirmation = FinanceShareCapitalIssuanceConfirmation
    original_terms = aliased(FinanceShareCapitalIssuerTerms)
    exact_proof = func.uvse_capital_issuance_digest(
        issue.purchase_id,
        issue.proposal_revision,
        issue.issuer_terms_id,
        issue.register_evidence_id,
        issue.register_evidence_sha256,
        issue.issued_at,
        confirmation.confirmed_at,
    )
    rows = session.execute(
        select(
            purchase.member_identity_id,
            purchase.units,
            func.uvse_capital_redeemed_units(purchase.id, body.record_at),
            issue.terms_sha256,
            confirmation.terms_sha256,
            exact_proof,
        )
        .join(issue, issue.purchase_id == purchase.id)
        .join(confirmation)
        .join(original_terms, original_terms.id == issue.issuer_terms_id)
        .where(
            purchase.branch_organization_id == terms.custody_branch_id,
            original_terms.issuer_id == terms.issuer_id,
            original_terms.class_code == terms.class_code,
            issue.issued_at <= body.record_at,
            confirmation.confirmed_at <= body.record_at,
        )
    )
    units: Counter[UUID] = Counter()
    for member_id, paid_up_units, retired_units, proposal_hash, approval_hash, proved_hash in rows:
        if (
            proposal_hash != approval_hash
            or approval_hash != proved_hash
            or retired_units is None
            or not 0 <= retired_units <= paid_up_units
        ):
            raise JourneyError("capital_dividend_entitlement_unproved", 409)
        if paid_up_units > retired_units:
            units[member_id] += paid_up_units - retired_units

    members = {uuid5(body.declaration_id, str(member_id)): member_id for member_id in units}
    return {
        entitlement_id: units[member_id] for entitlement_id, member_id in members.items()
    }, members


def build_gross_preview(
    session: Session, terms: FinanceShareCapitalIssuerTerms, body: DividendPreviewRequest
) -> DividendPreview:
    budget = int(body.gross_budget_minor)
    if budget > MAX_MINOR_UNITS:
        raise JourneyError("capital_dividend_budget_invalid", 422)
    if (
        session.scalar(select(func.uvse_capital_dividend_single_custody(terms.id, body.record_at)))
        is not True
    ):
        raise JourneyError("capital_dividend_cross_branch_register_required", 409)
    weights, members = _paid_up_ownership(session, terms, body)
    if not weights:
        raise JourneyError("capital_dividend_no_eligible_holdings", 409)
    amounts = allocate_gross_dividend_minor(budget, weights)
    items = [
        GrossDividendEntitlement(
            entitlement_id=entitlement_id,
            member_id=members[entitlement_id],
            paid_up_units=weights[entitlement_id],
            gross_minor=str(amounts[entitlement_id]),
        )
        for entitlement_id in sorted(weights)
    ]
    snapshot = [
        "uvse.share_capital.dividend.gross_preview.v1",
        str(body.declaration_id),
        str(terms.id),
        terms.terms_sha256,
        body.record_at.astimezone(UTC).isoformat(),
        body.gross_budget_minor,
        [item.model_dump(mode="json") for item in items],
    ]
    digest = hashlib.sha256(
        json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    return DividendPreview(
        declaration_id=body.declaration_id,
        issuer_terms_id=terms.id,
        record_at=body.record_at,
        gross_budget_minor=body.gross_budget_minor,
        snapshot_sha256=digest,
        items=items,
    )


@router.post(
    "/admin/finance/share-capital/issuers/{branch_id}/dividends/preview",
    response_model=DividendPreview,
)
def preview_dividend(
    branch_id: UUID, body: DividendPreviewRequest, request: Request, response: Response
) -> DividendPreview | JSONResponse:
    def run(session: Session) -> DividendPreview | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def read() -> DividendPreview:
            _selected_custody(
                workflow, actor, branch_id=branch_id, role=None, lock_for_change=False
            )
            terms = _terms_at_record_date(session, branch_id, body)
            preview = build_gross_preview(session, terms, body)
            append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.share_capital.dividend_preview_read",
                resource_type="share_capital_dividend_preview",
                resource_id=body.declaration_id,
                scope_id=branch_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "terms_sha256": f"sha256:{preview.snapshot_sha256}",
                    "count": len(preview.items),
                    "amount_minor": int(preview.gross_budget_minor),
                },
            )
            return preview

        return command(request, session, read)

    return execute(request, run)
