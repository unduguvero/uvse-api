"""Bind a member's exact fully paid purchase to its issued share class."""

from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, Field, StrictInt
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.finance_share_capital_issuer_terms import (
    Digest,
    TermsApprovalRequest,
    _actor,
    _now,
    _same_person,
    _selected_custody,
)
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.share_capital.holding_models import (
    CAPITAL_ISSUANCE_CONFIRMED,
    CAPITAL_ISSUANCE_PROPOSED,
    CAPITAL_ISSUANCE_RESOURCE,
    FinanceShareCapitalIssuance,
    FinanceShareCapitalIssuanceConfirmation,
)
from uvse_api.domains.finance.share_capital.models import FinanceShareCapitalPurchase
from uvse_api.domains.finance.share_capital.policy_models import FinanceShareCapitalIssuerTerms
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.organizations.contracts import ScopedRole

router = APIRouter(
    tags=["Sandbox share capital issuance"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
_ADMIN_PATH = "/admin/finance/share-capital/issuers/{branch_id}/issuances/{purchase_id}"


class IssuanceRequest(Contract):
    expected_revision: Annotated[StrictInt, Field(ge=0, lt=2**31 - 1)]
    issuer_terms_id: UUID
    register_evidence_id: UUID
    register_evidence_sha256: Digest
    issued_at: AwareDatetime


class IssuanceView(Contract):
    purchase_id: UUID
    proposal_revision: int
    issuer_id: UUID
    custody_branch_id: UUID
    issuer_terms_id: UUID
    class_code: str
    issued_at: datetime
    issued_units: int
    paid_up_minor: str
    terms_sha256: Digest
    state: Literal["proposed", "confirmed"]


class IssuanceHistory(Contract):
    items: list[IssuanceView]
    next_after: UUID | None


@dataclass(frozen=True, slots=True)
class IssuanceSource:
    purchase: FinanceShareCapitalPurchase
    policy: FinanceShareCapitalIssuerTerms


def _source(
    session: Session, *, branch_id: UUID, purchase_id: UUID, policy_id: UUID
) -> IssuanceSource:
    purchase = session.get(FinanceShareCapitalPurchase, purchase_id)
    policy = session.get(FinanceShareCapitalIssuerTerms, policy_id)
    if (
        purchase is None
        or policy is None
        or purchase.branch_organization_id != branch_id
        or policy.custody_branch_id != branch_id
    ):
        raise JourneyError("capital_issuance_unavailable", 404)
    return IssuanceSource(purchase, policy)


def _digest(
    session: Session,
    *,
    source: IssuanceSource,
    proposal_revision: int,
    evidence_id: UUID,
    evidence_sha: str,
    issued_at: datetime,
    checked_at: datetime,
) -> str:
    digest = session.scalar(
        select(
            func.uvse_capital_issuance_digest(
                source.purchase.id,
                proposal_revision,
                source.policy.id,
                evidence_id,
                evidence_sha,
                issued_at,
                checked_at,
            )
        )
    )
    if not isinstance(digest, str):
        raise JourneyError("capital_issuance_evidence_unproved", 409)
    return digest


def _record(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    source: IssuanceSource,
    *,
    digest: str,
    confirmed: bool,
) -> UUID:
    audit = append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor.user_id,
        action=CAPITAL_ISSUANCE_CONFIRMED if confirmed else CAPITAL_ISSUANCE_PROPOSED,
        resource_type=CAPITAL_ISSUANCE_RESOURCE,
        resource_id=source.purchase.id,
        scope_id=source.policy.custody_branch_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "terms_sha256": f"sha256:{digest}",
            "state": "confirmed" if confirmed else "proposed",
        },
    )
    return audit.id


def _view(
    source: IssuanceSource, issuance: FinanceShareCapitalIssuance, *, confirmed: bool
) -> IssuanceView:
    return IssuanceView(
        purchase_id=source.purchase.id,
        proposal_revision=issuance.proposal_revision,
        issuer_id=source.policy.issuer_id,
        custody_branch_id=source.policy.custody_branch_id,
        issuer_terms_id=source.policy.id,
        class_code=source.policy.class_code,
        issued_at=issuance.issued_at,
        issued_units=source.purchase.units,
        paid_up_minor=str(source.purchase.amount_minor),
        terms_sha256=issuance.terms_sha256,
        state="confirmed" if confirmed else "proposed",
    )


def _latest_proposal(session: Session, purchase_id: UUID) -> FinanceShareCapitalIssuance | None:
    return session.scalar(
        select(FinanceShareCapitalIssuance)
        .where(FinanceShareCapitalIssuance.purchase_id == purchase_id)
        .order_by(FinanceShareCapitalIssuance.proposal_revision.desc())
        .limit(1)
    )


@router.post(_ADMIN_PATH, response_model=IssuanceView, status_code=201)
def propose_share_issuance(
    branch_id: UUID, purchase_id: UUID, body: IssuanceRequest, request: Request, response: Response
) -> IssuanceView | JSONResponse:
    def run(session: Session) -> IssuanceView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def propose() -> IssuanceView:
            _, assignment = _selected_custody(
                workflow,
                actor,
                branch_id=branch_id,
                role=ScopedRole.BRANCH_ADMIN,
                lock_for_change=True,
            )
            source = _source(
                session,
                branch_id=branch_id,
                purchase_id=purchase_id,
                policy_id=body.issuer_terms_id,
            )
            workflow.person_links.lock_identities(
                (actor.user_id, source.purchase.member_identity_id)
            )
            if _same_person(workflow, actor.user_id, source.purchase.member_identity_id):
                raise JourneyError("capital_issuance_independent_review_required", 403)
            existing = _latest_proposal(session, purchase_id)
            confirmed = session.get(FinanceShareCapitalIssuanceConfirmation, purchase_id)
            if (
                existing is not None
                and existing.proposed_by == actor.user_id
                and existing.proposer_assignment_id == assignment.id
                and existing.issuer_terms_id == body.issuer_terms_id
                and existing.issued_at == body.issued_at
                and existing.register_evidence_id == body.register_evidence_id
                and existing.register_evidence_sha256 == body.register_evidence_sha256
                and existing.proposal_revision == body.expected_revision + 1
            ):
                return _view(source, existing, confirmed=confirmed is not None)
            if confirmed is not None or body.expected_revision != (
                existing.proposal_revision if existing else 0
            ):
                raise JourneyError("capital_issuance_proposal_conflict", 409)
            proposal_revision = body.expected_revision + 1
            proposed_at = _now(session)
            digest = _digest(
                session,
                source=source,
                proposal_revision=proposal_revision,
                evidence_id=body.register_evidence_id,
                evidence_sha=body.register_evidence_sha256,
                issued_at=body.issued_at,
                checked_at=proposed_at,
            )
            issuance = FinanceShareCapitalIssuance(
                purchase_id=purchase_id,
                proposal_revision=proposal_revision,
                issuer_terms_id=body.issuer_terms_id,
                register_evidence_id=body.register_evidence_id,
                register_evidence_sha256=body.register_evidence_sha256,
                terms_sha256=digest,
                issued_at=body.issued_at,
                proposed_by=actor.user_id,
                proposer_assignment_id=assignment.id,
                proposal_audit_id=_record(workflow, actor, source, digest=digest, confirmed=False),
                proposed_at=proposed_at,
            )
            session.add(issuance)
            session.flush()
            return _view(source, issuance, confirmed=False)

        return command(request, session, propose)

    return execute(request, run)


@router.get(_ADMIN_PATH, response_model=IssuanceView)
def read_share_issuance(
    branch_id: UUID, purchase_id: UUID, request: Request, response: Response
) -> IssuanceView | JSONResponse:
    def run(session: Session) -> IssuanceView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def read() -> IssuanceView:
            _selected_custody(
                workflow, actor, branch_id=branch_id, role=None, lock_for_change=False
            )
            issuance = _latest_proposal(session, purchase_id)
            if issuance is None:
                raise JourneyError("capital_issuance_unavailable", 404)
            source = _source(
                session,
                branch_id=branch_id,
                purchase_id=purchase_id,
                policy_id=issuance.issuer_terms_id,
            )
            return _view(
                source,
                issuance,
                confirmed=session.get(FinanceShareCapitalIssuanceConfirmation, purchase_id)
                is not None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(f"{_ADMIN_PATH}/confirm", response_model=IssuanceView)
def confirm_share_issuance(
    branch_id: UUID,
    purchase_id: UUID,
    body: TermsApprovalRequest,
    request: Request,
    response: Response,
) -> IssuanceView | JSONResponse:
    def run(session: Session) -> IssuanceView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def confirm() -> IssuanceView:
            _, assignment = _selected_custody(
                workflow,
                actor,
                branch_id=branch_id,
                role=ScopedRole.FOUNDATION_ADMIN,
                lock_for_change=True,
            )
            issuance = _latest_proposal(session, purchase_id)
            if issuance is None:
                raise JourneyError("capital_issuance_unavailable", 404)
            source = _source(
                session,
                branch_id=branch_id,
                purchase_id=purchase_id,
                policy_id=issuance.issuer_terms_id,
            )
            if body.terms_sha256 != issuance.terms_sha256:
                raise JourneyError("capital_issuance_terms_changed", 409)
            holder = source.purchase.member_identity_id
            workflow.person_links.lock_identities((actor.user_id, issuance.proposed_by, holder))
            if (
                _same_person(workflow, actor.user_id, holder)
                or _same_person(workflow, actor.user_id, issuance.proposed_by)
                or _same_person(workflow, issuance.proposed_by, holder)
            ):
                raise JourneyError("capital_issuance_independent_review_required", 403)
            existing = session.get(FinanceShareCapitalIssuanceConfirmation, purchase_id)
            if existing is not None:
                if (
                    existing.confirmed_by != actor.user_id
                    or existing.assignment_id != assignment.id
                ):
                    raise JourneyError("capital_issuance_decision_exists", 409)
                return _view(source, issuance, confirmed=True)
            confirmed_at = _now(session)
            if (
                _digest(
                    session,
                    source=source,
                    proposal_revision=issuance.proposal_revision,
                    evidence_id=issuance.register_evidence_id,
                    evidence_sha=issuance.register_evidence_sha256,
                    issued_at=issuance.issued_at,
                    checked_at=confirmed_at,
                )
                != issuance.terms_sha256
            ):
                raise JourneyError("capital_issuance_terms_changed", 409)
            proposer = workflow.organizations.assignment(
                issuance.proposer_assignment_id, issuance.proposed_by, now=confirmed_at, lock=True
            )
            if (
                proposer is None
                or proposer.role is not ScopedRole.BRANCH_ADMIN
                or proposer.scope.organization_id != branch_id
            ):
                raise JourneyError("capital_issuance_maker_authority_changed", 409)
            session.add(
                FinanceShareCapitalIssuanceConfirmation(
                    purchase_id=purchase_id,
                    proposal_revision=issuance.proposal_revision,
                    confirmed_by=actor.user_id,
                    assignment_id=assignment.id,
                    terms_sha256=issuance.terms_sha256,
                    confirmed_at=confirmed_at,
                    confirmation_audit_id=_record(
                        workflow, actor, source, digest=issuance.terms_sha256, confirmed=True
                    ),
                )
            )
            session.flush()
            return _view(source, issuance, confirmed=True)

        return command(request, session, confirm)

    return execute(request, run)


@router.get("/client/finance/share-capital/issuances", response_model=IssuanceHistory)
def list_own_share_issuances(
    request: Request,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    after: UUID | None = None,
) -> IssuanceHistory | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> IssuanceHistory | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
            raise JourneyError("capital_issuer_terms_sandbox_required", 503)
        workflow.budget("capital_share_issuance_history", str(actor.user_id), limit=20)

        def read() -> IssuanceHistory:
            query = (
                select(
                    FinanceShareCapitalPurchase,
                    FinanceShareCapitalIssuerTerms,
                    FinanceShareCapitalIssuance,
                )
                .join(
                    FinanceShareCapitalIssuance,
                    FinanceShareCapitalIssuance.purchase_id == FinanceShareCapitalPurchase.id,
                )
                .join(FinanceShareCapitalIssuanceConfirmation)
                .join(
                    FinanceShareCapitalIssuerTerms,
                    FinanceShareCapitalIssuerTerms.id
                    == FinanceShareCapitalIssuance.issuer_terms_id,
                )
                .where(FinanceShareCapitalPurchase.member_identity_id == actor.user_id)
                .order_by(FinanceShareCapitalIssuance.purchase_id)
                .limit(limit + 1)
            )
            if after is not None:
                query = query.where(FinanceShareCapitalIssuance.purchase_id > after)
            rows = session.execute(query).all()
            items = [
                _view(IssuanceSource(purchase, terms), issuance, confirmed=True)
                for purchase, terms, issuance in rows[:limit]
            ]
            return IssuanceHistory(
                items=items, next_after=items[-1].purchase_id if len(rows) > limit else None
            )

        return command(request, session, read)

    return execute(request, run)
