"""Retain a scoped dividend proposal and exact eligible-holder schedule."""

from datetime import date, datetime
from typing import Annotated
from uuid import UUID
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, Field, model_validator
from sqlalchemy import func, literal, select, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_share_capital_dividend_preview import (
    DividendPreviewRequest,
    _terms_at_record_date,
    build_gross_preview,
)
from uvse_api.api.journeys.finance_share_capital_issuer_terms import (
    Digest,
    IdempotencyKey,
    PositiveMinor,
    _actor,
    _now,
    _same_person,
    _selected_custody,
)
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.share_capital.dividend_models import (
    CAPITAL_DIVIDEND_DRAFTED,
    CAPITAL_DIVIDEND_RESOURCE,
    FinanceShareCapitalDividendDeclaration,
    FinanceShareCapitalDividendEntitlement,
)
from uvse_api.domains.finance.share_capital.policy_models import FinanceShareCapitalIssuerTerms
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.organizations.contracts import ScopedRole
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    prefix="/admin/finance/share-capital/issuers/{branch_id}/dividends/declarations",
    tags=["Sandbox share capital dividends"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
Minor = Annotated[str, Field(pattern=r"^(0|[1-9][0-9]{0,18})$")]
_CALENDAR = ZoneInfo("Africa/Nairobi")


class DividendDraftRequest(DividendPreviewRequest):
    snapshot_sha256: Digest
    source_wallet_id: UUID
    period_starts_on: date
    period_ends_on: date
    payment_expires_at: AwareDatetime
    accounts_evidence_id: UUID
    accounts_sha256: Digest
    resolution_evidence_id: UUID
    resolution_sha256: Digest
    withholding_evidence_id: UUID
    withholding_sha256: Digest
    distributable_surplus_minor: PositiveMinor
    issuer_reserve_floor_minor: Minor
    withholding_by_entitlement: dict[UUID, Minor]

    @model_validator(mode="after")
    def validate_period_and_budget(self) -> "DividendDraftRequest":
        if (
            self.period_starts_on > self.period_ends_on
            or self.period_ends_on > self.record_at.astimezone(_CALENDAR).date()
            or self.record_at >= self.payment_expires_at
        ):
            raise ValueError("capital_dividend_dates_invalid")
        if (
            not int(self.gross_budget_minor)
            <= int(self.distributable_surplus_minor)
            <= MAX_MINOR_UNITS
            or int(self.issuer_reserve_floor_minor) > MAX_MINOR_UNITS
        ):
            raise ValueError("capital_dividend_budget_invalid")
        return self


class DividendDraftView(Contract):
    declaration_id: UUID
    issuer_id: UUID
    issuer_terms_id: UUID
    source_wallet_id: UUID
    declaration_sha256: Digest
    snapshot_sha256: Digest
    gross_budget_minor: str
    total_withholding_minor: str
    entitled_members: int
    drafted_at: datetime


def _view(
    row: FinanceShareCapitalDividendDeclaration, *, issuer_id: UUID, count: int, withheld: int
) -> DividendDraftView:
    return DividendDraftView(
        declaration_id=row.id,
        issuer_id=issuer_id,
        issuer_terms_id=row.issuer_terms_id,
        source_wallet_id=row.source_wallet_id,
        declaration_sha256=row.declaration_sha256,
        snapshot_sha256=row.snapshot_sha256,
        gross_budget_minor=str(row.gross_budget_minor),
        total_withholding_minor=str(withheld),
        entitled_members=count,
        drafted_at=row.drafted_at,
    )


def _entitlements(
    workflow: RequestWorkflow,
    body: DividendDraftRequest,
    terms: FinanceShareCapitalIssuerTerms,
    drafter_id: UUID,
) -> list[FinanceShareCapitalDividendEntitlement]:
    preview = build_gross_preview(workflow.session, terms, body)
    if body.snapshot_sha256 != preview.snapshot_sha256 or set(body.withholding_by_entitlement) != {
        row.entitlement_id for row in preview.items
    }:
        raise JourneyError("capital_dividend_snapshot_changed", 409)
    workflow.person_links.lock_identities((drafter_id, *(row.member_id for row in preview.items)))
    if any(_same_person(workflow, drafter_id, row.member_id) for row in preview.items):
        raise JourneyError("capital_dividend_independent_drafter_required", 403)
    entitlements = [
        FinanceShareCapitalDividendEntitlement(
            id=row.entitlement_id,
            declaration_id=body.declaration_id,
            member_id=row.member_id,
            paid_up_units=row.paid_up_units,
            gross_minor=int(row.gross_minor),
            withholding_minor=int(body.withholding_by_entitlement[row.entitlement_id]),
        )
        for row in preview.items
    ]
    if any(row.withholding_minor > row.gross_minor for row in entitlements):
        raise JourneyError("capital_dividend_withholding_invalid", 422)
    return entitlements


def _declaration_digest(
    session: Session,
    body: DividendDraftRequest,
    schedule: list[FinanceShareCapitalDividendEntitlement],
) -> str:
    schedule_json = literal(
        [
            [
                str(row.id),
                str(row.member_id),
                row.paid_up_units,
                row.gross_minor,
                row.withholding_minor,
            ]
            for row in schedule
        ],
        type_=JSONB,
    )
    digest = session.scalar(
        select(
            func.uvse_capital_dividend_declaration_digest(
                body.declaration_id,
                body.issuer_terms_id,
                body.source_wallet_id,
                body.period_starts_on,
                body.period_ends_on,
                body.record_at,
                body.payment_expires_at,
                body.accounts_evidence_id,
                body.accounts_sha256,
                body.resolution_evidence_id,
                body.resolution_sha256,
                body.withholding_evidence_id,
                body.withholding_sha256,
                int(body.distributable_surplus_minor),
                int(body.issuer_reserve_floor_minor),
                int(body.gross_budget_minor),
                body.snapshot_sha256,
                schedule_json,
            )
        )
    )
    if not isinstance(digest, str):
        raise JourneyError("capital_dividend_digest_unavailable", 503)
    return digest


@router.post("", response_model=DividendDraftView, status_code=201)
def draft_dividend(
    branch_id: UUID,
    body: DividendDraftRequest,
    request: Request,
    response: Response,
    key: IdempotencyKey,
) -> DividendDraftView | JSONResponse:
    def run(session: Session) -> DividendDraftView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def draft() -> DividendDraftView:
            _, assignment = _selected_custody(
                workflow,
                actor,
                branch_id=branch_id,
                role=ScopedRole.BRANCH_ADMIN,
                lock_for_change=True,
            )
            terms = _terms_at_record_date(session, branch_id, body)

            def persist(_current: Session) -> StoredResult:
                if (
                    session.get(FinanceShareCapitalDividendDeclaration, body.declaration_id)
                    is not None
                ):
                    raise JourneyError("capital_dividend_declaration_exists", 409)
                wallet = session.get(FinanceWallet, body.source_wallet_id)
                if (
                    wallet is None
                    or wallet.organization_id != terms.issuer_id
                    or wallet.identity_id is not None
                    or wallet.purpose != "general"
                    or wallet.currency != "KES"
                    or wallet.state != "active"
                ):
                    raise JourneyError("capital_dividend_issuer_wallet_required", 409)
                schedule = _entitlements(workflow, body, terms, actor.user_id)
                drafted_at = _now(session)
                if body.payment_expires_at <= drafted_at:
                    raise JourneyError("capital_dividend_payment_window_elapsed", 409)
                digest = _declaration_digest(session, body, schedule)
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action=CAPITAL_DIVIDEND_DRAFTED,
                    resource_type=CAPITAL_DIVIDEND_RESOURCE,
                    resource_id=body.declaration_id,
                    scope_id=branch_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={
                        "terms_sha256": f"sha256:{digest}",
                        "count": len(schedule),
                        "state": "draft",
                    },
                )
                declaration = FinanceShareCapitalDividendDeclaration(
                    id=body.declaration_id,
                    issuer_terms_id=terms.id,
                    source_wallet_id=wallet.id,
                    period_starts_on=body.period_starts_on,
                    period_ends_on=body.period_ends_on,
                    record_at=body.record_at,
                    payment_expires_at=body.payment_expires_at,
                    accounts_evidence_id=body.accounts_evidence_id,
                    accounts_sha256=body.accounts_sha256,
                    resolution_evidence_id=body.resolution_evidence_id,
                    resolution_sha256=body.resolution_sha256,
                    withholding_evidence_id=body.withholding_evidence_id,
                    withholding_sha256=body.withholding_sha256,
                    distributable_surplus_minor=int(body.distributable_surplus_minor),
                    issuer_reserve_floor_minor=int(body.issuer_reserve_floor_minor),
                    gross_budget_minor=int(body.gross_budget_minor),
                    snapshot_sha256=body.snapshot_sha256,
                    declaration_sha256=digest,
                    drafted_by=actor.user_id,
                    draft_assignment_id=assignment.id,
                    draft_audit_id=audit.id,
                    drafted_at=drafted_at,
                )
                session.add(declaration)
                session.flush()
                session.add_all(schedule)
                session.flush()
                session.execute(
                    text("""
                    SET CONSTRAINTS share_capital_dividend_declaration_proof,
                        share_capital_dividend_entitlement_proof IMMEDIATE
                """)
                )
                view = _view(
                    declaration,
                    issuer_id=terms.issuer_id,
                    count=len(schedule),
                    withheld=sum(row.withholding_minor for row in schedule),
                )
                return StoredResult(201, view.model_dump(mode="json"))

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.capital_dividend.draft",
                    key=key,
                    payload={"branch_id": str(branch_id), **body.model_dump(mode="json")},
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return DividendDraftView.model_validate(result.body)

        return command(request, session, draft)

    return execute(request, run)


@router.get("/{declaration_id}", response_model=DividendDraftView)
def read_dividend_draft(
    branch_id: UUID, declaration_id: UUID, request: Request, response: Response
) -> DividendDraftView | JSONResponse:
    def run(session: Session) -> DividendDraftView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def read() -> DividendDraftView:
            _selected_custody(
                workflow, actor, branch_id=branch_id, role=None, lock_for_change=False
            )
            declaration, terms = session.execute(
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
            ).one_or_none() or (None, None)
            if declaration is None or terms is None:
                raise JourneyError("capital_dividend_declaration_unavailable", 404)
            entitlement = FinanceShareCapitalDividendEntitlement
            count, withheld = session.execute(
                select(
                    func.count(), func.coalesce(func.sum(entitlement.withholding_minor), 0)
                ).where(entitlement.declaration_id == declaration_id)
            ).one()
            return _view(
                declaration, issuer_id=terms.issuer_id, count=int(count), withheld=int(withheld)
            )

        return command(request, session, read)

    return execute(request, run)
