"""Draft and approve exact synthetic share-class terms under scoped authority."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, Field, StrictBool, StrictInt, model_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.share_capital.models import SHARE_UNIT_PRICE_MINOR
from uvse_api.domains.finance.share_capital.policy_models import (
    CAPITAL_POLICY_APPROVAL_ACTION,
    CAPITAL_POLICY_DRAFT_ACTION,
    CAPITAL_POLICY_DRAFT_RESOURCE,
    FinanceShareCapitalIssuerApproval,
    FinanceShareCapitalIssuerTerms,
    IssuerClassification,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.organizations.contracts import (
    AssignmentSnapshot,
    OrganizationKind,
    ScopedRole,
)
from uvse_api.domains.organizations.models import Organization
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    prefix="/admin/finance/share-capital/issuers/{branch_id}/terms",
    tags=["Sandbox share capital issuer terms"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
PositiveMinor = Annotated[str, Field(pattern=r"^[1-9][0-9]{0,18}$")]
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
_MAX_SHARE_UNITS = MAX_MINOR_UNITS // SHARE_UNIT_PRICE_MINOR


class IssuerTermsRequest(Contract):
    issuer_id: UUID
    class_code: Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{1,31}$")]
    expected_version: Annotated[StrictInt, Field(ge=0, lt=2**31 - 1)]
    issuer_classification: IssuerClassification
    legal_document_id: UUID
    legal_document_sha256: Digest
    issued_from: AwareDatetime
    effective_at: AwareDatetime
    redemption_price_minor: PositiveMinor | None = None
    annual_redemption_units: Annotated[StrictInt, Field(gt=0, le=_MAX_SHARE_UNITS)] | None = None
    minimum_retained_units: Annotated[StrictInt, Field(ge=0, le=_MAX_SHARE_UNITS)] = 0
    dividends_eligible: StrictBool

    @model_validator(mode="after")
    def validate_authorized_redemption(self) -> "IssuerTermsRequest":
        if self.issued_from > self.effective_at:
            raise ValueError("capital_issuer_date_order")
        if self.issuer_classification == "unverified" and self.dividends_eligible:
            raise ValueError("capital_issuer_classification_required")
        if (
            self.issuer_classification != "documented_redeemable"
            and self.redemption_price_minor is not None
        ):
            raise ValueError("capital_issuer_redemption_unavailable")
        if self.redemption_price_minor is None:
            if self.annual_redemption_units is not None or self.minimum_retained_units:
                raise ValueError("capital_redemption_limits_require_terms")
        elif (
            self.annual_redemption_units is None
            or int(self.redemption_price_minor) * self.annual_redemption_units > MAX_MINOR_UNITS
        ):
            raise ValueError("capital_redemption_limits_invalid")
        return self


class TermsApprovalRequest(Contract):
    terms_sha256: Digest


class IssuerTermsView(Contract):
    terms_id: UUID
    custody_branch_id: UUID
    issuer_id: UUID
    class_code: str
    version: int
    issuer_classification: IssuerClassification
    legal_document_id: UUID
    legal_document_sha256: Digest
    terms_sha256: Digest
    issued_from: datetime
    effective_at: datetime
    unit_price_minor: str
    redemption_price_minor: str | None
    annual_redemption_units: int | None
    minimum_retained_units: int
    dividends_eligible: bool
    state: Literal["draft", "approved"]


def _now(session: Session) -> datetime:
    result: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return result


def _actor(workflow: RequestWorkflow, response: Response) -> AuthenticatedActor:
    response.headers["Cache-Control"] = "no-store"
    actor = workflow.actor(Audience.ADMIN, business=True)
    settings = workflow.settings
    if settings.environment != "test" and not is_local_sandbox(settings):
        raise JourneyError("capital_issuer_terms_sandbox_required", 503)
    workflow.budget("capital_issuer_terms", str(actor.user_id), limit=30)
    return actor


def _selected_custody(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    *,
    branch_id: UUID,
    role: ScopedRole | None,
    lock_for_change: bool,
) -> tuple[UUID, AssignmentSnapshot]:
    session = workflow.session
    prospective = workflow.organizations.scope(branch_id)
    selected = workflow.session_view(actor)
    if (
        prospective is None
        or prospective.kind is not OrganizationKind.BRANCH
        or (role is not None and selected.role != role.value)
        or (selected.role, selected.organization_id)
        not in {
            (ScopedRole.BRANCH_ADMIN.value, branch_id),
            (ScopedRole.FOUNDATION_ADMIN.value, prospective.foundation_id),
        }
    ):
        raise JourneyError("capital_issuer_terms_unavailable", 404)
    if lock_for_change and not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    branch = session.get(
        Organization,
        branch_id,
        with_for_update=True if lock_for_change else None,
        populate_existing=True,
    )
    scope = workflow.organizations.scope(branch_id, lock=True)
    assignment = (
        workflow.organizations.assignment(
            selected.assignment_id, actor.user_id, now=_now(session), lock=True
        )
        if selected.assignment_id is not None
        else None
    )
    if (
        branch is None
        or branch.state != "active"
        or scope is None
        or scope.kind is not OrganizationKind.BRANCH
        or assignment is None
        or (role is not None and assignment.role is not role)
        or (assignment.role, assignment.scope.organization_id)
        not in {
            (ScopedRole.BRANCH_ADMIN, branch_id),
            (ScopedRole.FOUNDATION_ADMIN, scope.foundation_id),
        }
        or not workflow.authorizer.authorize(
            actor,
            "finance.contribution.manage",
            ResourceScope(
                "organization",
                resource_id=branch_id,
                organization_id=branch_id,
                tenant_id=scope.foundation_id,
            ),
        )
    ):
        raise JourneyError("capital_issuer_terms_unavailable", 404)
    if workflow.actor(Audience.ADMIN, business=True) != actor:
        raise JourneyError("authentication_required", 401)
    if lock_for_change and not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    return scope.foundation_id, assignment


def _view(terms: FinanceShareCapitalIssuerTerms, *, approved: bool) -> IssuerTermsView:
    return IssuerTermsView(
        terms_id=terms.id,
        custody_branch_id=terms.custody_branch_id,
        issuer_id=terms.issuer_id,
        class_code=terms.class_code,
        version=terms.version,
        issuer_classification=terms.issuer_classification,
        legal_document_id=terms.legal_document_id,
        legal_document_sha256=terms.legal_document_sha256,
        terms_sha256=terms.terms_sha256,
        issued_from=terms.issued_from,
        effective_at=terms.effective_at,
        unit_price_minor=str(terms.unit_price_minor),
        redemption_price_minor=(
            str(terms.redemption_price_minor) if terms.redemption_price_minor is not None else None
        ),
        annual_redemption_units=terms.annual_redemption_units,
        minimum_retained_units=terms.minimum_retained_units,
        dividends_eligible=terms.dividends_eligible,
        state="approved" if approved else "draft",
    )


def _same_person(workflow: RequestWorkflow, first_id: UUID, second_id: UUID) -> bool:
    links = workflow.person_links
    return links.shared_person(first_id, second_id) is not None or links.ever_shared_person(
        first_id, second_id
    )


def _record(
    workflow: RequestWorkflow,
    *,
    branch_id: UUID,
    actor: AuthenticatedActor,
    terms_id: UUID,
    terms_sha256: str,
    approved: bool,
) -> UUID:
    audit = append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor.user_id,
        action=CAPITAL_POLICY_APPROVAL_ACTION if approved else CAPITAL_POLICY_DRAFT_ACTION,
        resource_type=CAPITAL_POLICY_DRAFT_RESOURCE,
        resource_id=terms_id,
        scope_id=branch_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "terms_sha256": f"sha256:{terms_sha256}",
            "state": "approved" if approved else "draft",
        },
    )
    return audit.id


@router.post("", response_model=IssuerTermsView, status_code=201)
def draft_capital_issuer_terms(
    branch_id: UUID,
    body: IssuerTermsRequest,
    request: Request,
    response: Response,
    key: IdempotencyKey,
) -> IssuerTermsView | JSONResponse:
    def run(session: Session) -> IssuerTermsView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def draft() -> IssuerTermsView:
            foundation_id, assignment = _selected_custody(
                workflow,
                actor,
                branch_id=branch_id,
                role=ScopedRole.BRANCH_ADMIN,
                lock_for_change=True,
            )
            if body.issuer_id not in {branch_id, foundation_id}:
                raise JourneyError("capital_issuer_terms_unavailable", 404)

            def persist(_current: Session) -> StoredResult:
                version = session.scalar(
                    select(
                        func.coalesce(func.max(FinanceShareCapitalIssuerTerms.version), 0)
                    ).where(
                        FinanceShareCapitalIssuerTerms.custody_branch_id == branch_id,
                        FinanceShareCapitalIssuerTerms.class_code == body.class_code,
                    )
                )
                if version != body.expected_version:
                    raise JourneyError("capital_issuer_revision_conflict", 409)
                recorded_at = _now(session)
                if body.effective_at <= recorded_at:
                    raise JourneyError("capital_issuer_effective_time_elapsed", 409)
                other_issuer = session.scalar(
                    select(FinanceShareCapitalIssuerTerms.id)
                    .where(
                        FinanceShareCapitalIssuerTerms.custody_branch_id == branch_id,
                        FinanceShareCapitalIssuerTerms.class_code == body.class_code,
                        FinanceShareCapitalIssuerTerms.issuer_id != body.issuer_id,
                    )
                    .limit(1)
                )
                if other_issuer is not None:
                    raise JourneyError("capital_issuer_identity_locked", 409)
                price = (
                    int(body.redemption_price_minor)
                    if body.redemption_price_minor is not None
                    else None
                )
                terms_id = uuid4()
                digest = session.scalar(
                    select(
                        func.uvse_share_capital_issuer_terms_digest(
                            body.issuer_id,
                            branch_id,
                            body.class_code,
                            body.expected_version + 1,
                            body.issuer_classification,
                            body.legal_document_id,
                            body.legal_document_sha256,
                            body.issued_from,
                            body.effective_at,
                            SHARE_UNIT_PRICE_MINOR,
                            price,
                            body.annual_redemption_units,
                            body.minimum_retained_units,
                            body.dividends_eligible,
                        )
                    )
                )
                if not isinstance(digest, str):
                    raise JourneyError("capital_issuer_digest_unavailable", 503)
                terms = FinanceShareCapitalIssuerTerms(
                    id=terms_id,
                    issuer_id=body.issuer_id,
                    custody_branch_id=branch_id,
                    class_code=body.class_code,
                    version=body.expected_version + 1,
                    issuer_classification=body.issuer_classification,
                    legal_document_id=body.legal_document_id,
                    legal_document_sha256=body.legal_document_sha256,
                    terms_sha256=digest,
                    issued_from=body.issued_from,
                    effective_at=body.effective_at,
                    unit_price_minor=SHARE_UNIT_PRICE_MINOR,
                    redemption_price_minor=price,
                    annual_redemption_units=body.annual_redemption_units,
                    minimum_retained_units=body.minimum_retained_units,
                    dividends_eligible=body.dividends_eligible,
                    recorded_by=actor.user_id,
                    recorded_assignment_id=assignment.id,
                    recorded_audit_id=_record(
                        workflow,
                        branch_id=branch_id,
                        actor=actor,
                        terms_id=terms_id,
                        terms_sha256=digest,
                        approved=False,
                    ),
                    recorded_at=recorded_at,
                )
                session.add(terms)
                session.flush()
                return StoredResult(201, _view(terms, approved=False).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.capital_issuer_terms.draft",
                    key=key,
                    payload={"branch_id": str(branch_id), **body.model_dump(mode="json")},
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return IssuerTermsView.model_validate(stored.body)

        return command(request, session, draft)

    return execute(request, run)


@router.get("/{terms_id}", response_model=IssuerTermsView)
def read_capital_issuer_terms(
    branch_id: UUID, terms_id: UUID, request: Request, response: Response
) -> IssuerTermsView | JSONResponse:
    def run(session: Session) -> IssuerTermsView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def read() -> IssuerTermsView:
            _selected_custody(
                workflow, actor, branch_id=branch_id, role=None, lock_for_change=False
            )
            terms = session.get(FinanceShareCapitalIssuerTerms, terms_id)
            if terms is None or terms.custody_branch_id != branch_id:
                raise JourneyError("capital_issuer_terms_unavailable", 404)
            return _view(
                terms, approved=session.get(FinanceShareCapitalIssuerApproval, terms_id) is not None
            )

        return command(request, session, read)

    return execute(request, run)


@router.post("/{terms_id}/approve", response_model=IssuerTermsView)
def approve_capital_issuer_terms(
    branch_id: UUID,
    terms_id: UUID,
    body: TermsApprovalRequest,
    request: Request,
    response: Response,
) -> IssuerTermsView | JSONResponse:
    def run(session: Session) -> IssuerTermsView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def approve() -> IssuerTermsView:
            _, assignment = _selected_custody(
                workflow,
                actor,
                branch_id=branch_id,
                role=ScopedRole.FOUNDATION_ADMIN,
                lock_for_change=True,
            )
            terms = session.get(FinanceShareCapitalIssuerTerms, terms_id)
            if terms is None or terms.custody_branch_id != branch_id:
                raise JourneyError("capital_issuer_terms_unavailable", 404)
            if terms.terms_sha256 != body.terms_sha256:
                raise JourneyError("capital_issuer_terms_changed", 409)
            workflow.person_links.lock_identities((terms.recorded_by, actor.user_id))
            if _same_person(workflow, terms.recorded_by, actor.user_id):
                raise JourneyError("capital_issuer_independent_approval_required", 403)
            previous = session.get(FinanceShareCapitalIssuerApproval, terms_id)
            if previous is not None:
                if previous.approved_by != actor.user_id or previous.assignment_id != assignment.id:
                    raise JourneyError("capital_issuer_decided", 409)
                return _view(terms, approved=True)
            approved_at = _now(session)
            maker = workflow.organizations.assignment(
                terms.recorded_assignment_id, terms.recorded_by, now=approved_at, lock=True
            )
            if (
                maker is None
                or maker.role is not ScopedRole.BRANCH_ADMIN
                or maker.scope.organization_id != branch_id
            ):
                raise JourneyError("capital_issuer_maker_authority_changed", 409)
            if (
                approved_at > terms.effective_at
                or session.scalar(
                    select(FinanceShareCapitalIssuerTerms.id)
                    .where(
                        FinanceShareCapitalIssuerTerms.custody_branch_id == branch_id,
                        FinanceShareCapitalIssuerTerms.class_code == terms.class_code,
                        FinanceShareCapitalIssuerTerms.version > terms.version,
                    )
                    .limit(1)
                )
                is not None
            ):
                raise JourneyError("capital_issuer_terms_changed", 409)
            session.add(
                FinanceShareCapitalIssuerApproval(
                    terms_id=terms_id,
                    terms_sha256=terms.terms_sha256,
                    approved_by=actor.user_id,
                    assignment_id=assignment.id,
                    approved_at=approved_at,
                    audit_id=_record(
                        workflow,
                        branch_id=branch_id,
                        actor=actor,
                        terms_id=terms_id,
                        terms_sha256=terms.terms_sha256,
                        approved=True,
                    ),
                )
            )
            session.flush()
            return _view(terms, approved=True)

        return command(request, session, approve)

    return execute(request, run)
