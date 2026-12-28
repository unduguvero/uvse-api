"""Scoped sandbox investment disclosure drafting and independent approval."""

from collections.abc import Callable
from datetime import datetime
from hashlib import sha256
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, Field, JsonValue, StrictBool, StrictInt, StringConstraints
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.investments.governance import (
    latest_investment_version,
    record_investment_draft,
    record_investment_publication,
)
from uvse_api.domains.finance.investments.models import (
    FinanceInvestmentDraft,
    FinanceInvestmentOpportunity,
    FinanceInvestmentVersion,
    InvestmentScopeKind,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import (
    AssignmentSnapshot,
    OrganizationKind,
    ScopedRole,
)
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

_PATH = "/admin/grow/investment-sponsors/{sponsor_id}/investment-drafts"
router = APIRouter(
    tags=["Grow investment governance"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
ShortText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]
Disclosure = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]
SyntheticReference = Annotated[str, Field(max_length=64, pattern=r"^synthetic-[a-z0-9_.:-]+$")]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class DraftRequest(Contract):
    opportunity_id: UUID | None = None
    expected_version: Annotated[StrictInt, Field(ge=0, lt=2**31 - 1)]
    title: ShortText
    provider_name: ShortText
    provider_reference: SyntheticReference
    provider_authorization_reference: SyntheticReference
    provider_authorization_sha256: Digest
    disclosure_reference: SyntheticReference
    terms: Disclosure
    risk_disclosure: Disclosure
    effective_at: AwareDatetime | None = None
    expires_at: AwareDatetime


class PublicationRequest(Contract):
    expected_version: Annotated[StrictInt, Field(gt=0, lt=2**31)]
    review_sha256: Digest
    confirm_provider_authorization: StrictBool


class DraftView(Contract):
    draft_id: UUID
    opportunity_id: UUID
    sponsor_id: UUID
    sponsor_name: str
    scope_kind: InvestmentScopeKind
    drafter_id: UUID
    version: int
    title: str
    provider_name: str
    provider_reference: str
    provider_authorization_reference: str
    provider_authorization_sha256: str
    disclosure_reference: str
    terms: str
    terms_sha256: str
    risk_disclosure: str
    risk_sha256: str
    review_sha256: str
    effective_at: datetime | None
    expires_at: datetime
    created_at: datetime
    state: Literal["draft", "published"]
    published_effective_at: datetime | None


class DraftList(Contract):
    items: list[DraftView]
    next_after: UUID | None


def _clock(session: Session) -> datetime:
    clock = session.scalar(select(func.clock_timestamp()))
    if not isinstance(clock, datetime):
        raise JourneyError("finance_clock_unavailable", 503)
    return clock


def _actor(workflow: CompletionWorkflow) -> AuthenticatedActor:
    actor = workflow.actor(Audience.ADMIN, business=True)
    settings = workflow.settings
    if settings.environment != "test" and not is_local_sandbox(settings):
        raise JourneyError("investment_catalogue_sandbox_unavailable", 503)
    workflow.budget("finance_investment_governance", str(actor.user_id), limit=40)
    return actor


def _sponsor(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    sponsor_id: UUID,
    *,
    require_totp: bool,
    lock: bool = True,
) -> AssignmentSnapshot:
    session = workflow.session
    login_statement = (
        select(IdentitySession)
        .where(IdentitySession.id == actor.session_id, IdentitySession.user_id == actor.user_id)
        .execution_options(populate_existing=True)
    )
    login = session.scalar(login_statement.with_for_update(read=True) if lock else login_statement)
    grant = (
        workflow.organizations.assignment(
            login.assignment_id, actor.user_id, now=_clock(session), lock=lock
        )
        if login is not None and login.assignment_id is not None
        else None
    )
    if (
        grant is None
        or grant.scope.organization_id != sponsor_id
        or grant.role not in {ScopedRole.BRANCH_ADMIN, ScopedRole.FOUNDATION_ADMIN}
        or not workflow.authorizer.authorize(
            actor,
            "finance.grow.program_catalogue.manage",
            ResourceScope(
                "organization",
                resource_id=sponsor_id,
                organization_id=sponsor_id,
                tenant_id=grant.scope.foundation_id,
            ),
        )
    ):
        raise JourneyError("investment_sponsor_access_denied", 403)
    if require_totp and not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    if workflow.actor(Audience.ADMIN, business=True) != actor:
        raise JourneyError("authentication_required", 401)
    return grant


def _draft(
    session: Session, sponsor_id: UUID, draft_id: UUID
) -> tuple[FinanceInvestmentDraft, FinanceInvestmentOpportunity, FinanceInvestmentVersion | None]:
    row = session.execute(
        select(FinanceInvestmentDraft, FinanceInvestmentOpportunity, FinanceInvestmentVersion)
        .join(
            FinanceInvestmentOpportunity,
            FinanceInvestmentOpportunity.id == FinanceInvestmentDraft.opportunity_id,
        )
        .outerjoin(
            FinanceInvestmentVersion, FinanceInvestmentVersion.id == FinanceInvestmentDraft.id
        )
        .where(
            FinanceInvestmentDraft.id == draft_id,
            FinanceInvestmentOpportunity.scope_organization_id == sponsor_id,
        )
    ).one_or_none()
    if row is None:
        raise JourneyError("investment_draft_not_found", 404)
    return row[0], row[1], row[2]


def _view(
    draft: FinanceInvestmentDraft,
    opportunity: FinanceInvestmentOpportunity,
    publication: FinanceInvestmentVersion | None,
) -> DraftView:
    return DraftView(
        draft_id=draft.id,
        opportunity_id=opportunity.id,
        sponsor_id=opportunity.scope_organization_id,
        sponsor_name=draft.sponsor_name,
        scope_kind=opportunity.scope_kind,
        drafter_id=draft.drafter_id,
        version=draft.version,
        title=draft.title,
        provider_name=draft.provider_name,
        provider_reference=draft.provider_reference,
        provider_authorization_reference=draft.provider_authorization_reference,
        provider_authorization_sha256=draft.provider_authorization_sha256,
        disclosure_reference=draft.disclosure_reference,
        terms=draft.terms,
        terms_sha256=draft.terms_sha256,
        risk_disclosure=draft.risk_disclosure,
        risk_sha256=draft.risk_sha256,
        review_sha256=draft.review_sha256,
        effective_at=draft.effective_at,
        expires_at=draft.expires_at,
        created_at=draft.created_at,
        state="published" if publication is not None else "draft",
        published_effective_at=publication.effective_at if publication else None,
    )


def _opportunity(
    session: Session, sponsor: AssignmentSnapshot, opportunity_id: UUID | None
) -> FinanceInvestmentOpportunity:
    scope = sponsor.scope
    if opportunity_id is None:
        opportunity = FinanceInvestmentOpportunity(
            scope_organization_id=scope.organization_id,
            scope_kind="foundation" if scope.kind == OrganizationKind.FOUNDATION else "branch",
        )
        session.add(opportunity)
        session.flush()
        return opportunity
    existing = session.scalar(
        select(FinanceInvestmentOpportunity)
        .where(
            FinanceInvestmentOpportunity.id == opportunity_id,
            FinanceInvestmentOpportunity.scope_organization_id == scope.organization_id,
        )
        .with_for_update()
    )
    if existing is None:
        raise JourneyError("investment_opportunity_not_found", 404)
    return existing


def _window(*, now: datetime, effective_at: datetime | None, expires_at: datetime) -> datetime:
    start = effective_at if effective_at is not None else now
    if start < now or expires_at <= start:
        raise JourneyError("investment_disclosure_window_unavailable", 409)
    return start


def _once(
    session: Session,
    *,
    actor: AuthenticatedActor,
    operation: str,
    key: str,
    payload: dict[str, JsonValue],
    write: Callable[[Session], StoredResult],
) -> UUID:
    try:
        stored = execute_once(
            session,
            principal_id=actor.user_id,
            operation=operation,
            key=key,
            payload=payload,
            command=write,
        )
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    except IntegrityError as error:
        diagnostic = getattr(error.orig, "diag", None)
        if getattr(diagnostic, "constraint_name", None) in {
            "investment_governed_draft",
            "investment_governed_publication",
            "uq_investment_opportunity_version",
        }:
            raise JourneyError("investment_disclosure_evidence_changed", 409) from None
        raise
    return UUID(str(stored.body["draft_id"]))


@router.get(_PATH, response_model=DraftList)
def list_investment_drafts(
    sponsor_id: UUID,
    request: Request,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=50)] = 25,
    after: UUID | None = None,
) -> DraftList | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> DraftList | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _actor(workflow)

        def read() -> DraftList:
            _sponsor(workflow, actor, sponsor_id, require_totp=False)
            statement = (
                select(
                    FinanceInvestmentDraft, FinanceInvestmentOpportunity, FinanceInvestmentVersion
                )
                .join(
                    FinanceInvestmentOpportunity,
                    FinanceInvestmentOpportunity.id == FinanceInvestmentDraft.opportunity_id,
                )
                .outerjoin(
                    FinanceInvestmentVersion,
                    FinanceInvestmentVersion.id == FinanceInvestmentDraft.id,
                )
                .where(FinanceInvestmentOpportunity.scope_organization_id == sponsor_id)
                .order_by(FinanceInvestmentDraft.id)
                .limit(limit + 1)
            )
            if after is not None:
                statement = statement.where(FinanceInvestmentDraft.id > after)
            rows = session.execute(statement).all()
            return DraftList(
                items=[
                    _view(draft, opportunity, published)
                    for draft, opportunity, published in rows[:limit]
                ],
                next_after=rows[limit - 1][0].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(_PATH, response_model=DraftView, status_code=201)
def create_investment_draft(
    sponsor_id: UUID,
    body: DraftRequest,
    request: Request,
    response: Response,
    key: IdempotencyKey,
) -> DraftView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> DraftView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _actor(workflow)

        def prepare() -> DraftView:
            workflow.person_links.lock_identities((actor.user_id,))
            grant = _sponsor(workflow, actor, sponsor_id, require_totp=True)

            def save(current: Session) -> StoredResult:
                opportunity = _opportunity(current, grant, body.opportunity_id)
                latest = latest_investment_version(current, opportunity.id)
                if body.expected_version != (latest.version if latest else 0):
                    raise JourneyError("investment_opportunity_revision_conflict", 409)
                now = _clock(current)
                earliest = _window(
                    now=now, effective_at=body.effective_at, expires_at=body.expires_at
                )
                if latest is not None and earliest < latest.effective_at:
                    raise JourneyError("investment_disclosure_window_unavailable", 409)
                draft = FinanceInvestmentDraft(
                    id=uuid4(),
                    opportunity_id=opportunity.id,
                    version=body.expected_version + 1,
                    title=body.title,
                    sponsor_name=grant.scope.name,
                    provider_name=body.provider_name,
                    provider_reference=body.provider_reference,
                    provider_authorization_reference=body.provider_authorization_reference,
                    provider_authorization_sha256=body.provider_authorization_sha256,
                    disclosure_reference=body.disclosure_reference,
                    terms=body.terms,
                    risk_disclosure=body.risk_disclosure,
                    effective_at=body.effective_at,
                    expires_at=body.expires_at,
                    drafter_id=actor.user_id,
                    drafter_assignment_id=grant.id,
                    drafter_session_id=actor.session_id,
                    created_at=now,
                )
                record_investment_draft(
                    current, opportunity=opportunity, draft=draft, request_id=workflow.request_id
                )
                return StoredResult(201, {"draft_id": str(draft.id)})

            result_id = _once(
                session,
                actor=actor,
                operation="finance.investment.disclosure.draft",
                key=key,
                payload={
                    "sponsor_id": str(sponsor_id),
                    "draft_sha256": sha256(body.model_dump_json().encode()).hexdigest(),
                },
                write=save,
            )
            return _view(*_draft(session, sponsor_id, result_id))

        return command(request, session, prepare)

    return execute(request, run)


@router.post(_PATH + "/{draft_id}/approve", response_model=DraftView)
def approve_investment_draft(
    sponsor_id: UUID,
    draft_id: UUID,
    body: PublicationRequest,
    request: Request,
    response: Response,
    key: IdempotencyKey,
) -> DraftView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> DraftView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _actor(workflow)

        def approve() -> DraftView:
            _sponsor(workflow, actor, sponsor_id, require_totp=False, lock=False)
            draft, _, _ = _draft(session, sponsor_id, draft_id)
            workflow.person_links.lock_identities((actor.user_id, draft.drafter_id))
            grant = _sponsor(workflow, actor, sponsor_id, require_totp=True)
            if (
                session.scalar(
                    select(func.uvse_finance_group_same_person(actor.user_id, draft.drafter_id))
                )
                is not False
            ):
                raise JourneyError("investment_independent_approver_required", 403)
            if not body.confirm_provider_authorization:
                raise JourneyError("investment_provider_authorization_confirmation_required", 422)
            if (draft.version, draft.review_sha256) != (body.expected_version, body.review_sha256):
                raise JourneyError("investment_disclosure_revision_conflict", 409)

            def save(current: Session) -> StoredResult:
                opportunity = _opportunity(current, grant, draft.opportunity_id)
                latest = latest_investment_version(current, opportunity.id)
                if draft.version != (latest.version if latest else 0) + 1:
                    raise JourneyError("investment_opportunity_revision_conflict", 409)
                clock = _clock(current)
                effective_at = _window(
                    now=clock, effective_at=draft.effective_at, expires_at=draft.expires_at
                )
                if latest is not None and effective_at < latest.effective_at:
                    raise JourneyError("investment_disclosure_window_unavailable", 409)
                record_investment_publication(
                    current,
                    opportunity=opportunity,
                    draft=draft,
                    reviewer_id=actor.user_id,
                    reviewer_session_id=actor.session_id,
                    reviewer_assignment_id=grant.id,
                    effective_at=effective_at,
                    request_id=workflow.request_id,
                )
                return StoredResult(200, {"draft_id": str(draft.id)})

            result_id = _once(
                session,
                actor=actor,
                operation="finance.investment.disclosure.publish",
                key=key,
                payload={
                    "sponsor_id": str(sponsor_id),
                    "draft_id": str(draft_id),
                    **body.model_dump(mode="json"),
                },
                write=save,
            )
            return _view(*_draft(session, sponsor_id, result_id))

        return command(request, session, approve)

    return execute(request, run)
