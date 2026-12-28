"""Upload, discover and disclose exact private sandbox capital evidence."""

from asyncio import timeout
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, cast
from uuid import UUID

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy import Select, and_, func, or_, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, undefer
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.finance_share_capital_evidence_storage import (
    CaseDocumentRef,
    CaseEvidenceScope,
    open_case_document,
    record_delivery,
    scoped_evidence,
    store_case_document,
    stored_dividend_refs,
)
from uvse_api.api.journeys.finance_share_capital_issuer_terms import (
    Digest,
    _now,
    _same_person,
    _selected_custody,
)
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.finance.share_capital.dividend_models import (
    FinanceShareCapitalDividendDeclaration,
    FinanceShareCapitalDividendEntitlement,
)
from uvse_api.domains.finance.share_capital.evidence_models import (
    CapitalCaseEvidence,
    CapitalEvidenceMedia,
    CapitalEvidencePurpose,
)
from uvse_api.domains.finance.share_capital.policy_models import (
    FinanceShareCapitalIssuerApproval,
    FinanceShareCapitalIssuerTerms,
)
from uvse_api.domains.finance.share_capital.redemption import redemption_decisions, redemption_state
from uvse_api.domains.finance.share_capital.redemption_funding_models import (
    FinanceCapitalRedemptionFunding,
    FinanceCapitalRedemptionFundingVote,
)
from uvse_api.domains.finance.share_capital.redemption_models import (
    FinanceShareCapitalRedemptionQuote,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.contracts import AssignmentSnapshot, ScopedRole
from uvse_api.integrations.private_storage.cipher import MAX_DOCUMENT_BYTES
from uvse_api.integrations.private_storage.images import canonical_image
from uvse_api.integrations.private_storage.pdfs import canonical_pdf

router = APIRouter(
    prefix="/admin/finance/share-capital/issuers/{branch_id}/evidence/{purpose}/{case_id}",
    tags=["Private sandbox capital evidence"],
    responses={
        status: {"model": ErrorResponse}
        for status in (401, 403, 404, 408, 409, 413, 415, 422, 429, 503)
    },
)
_MEDIA = {"image/jpeg", "image/png", "application/pdf"}
_BINARY = {media: {"schema": {"type": "string", "format": "binary"}} for media in sorted(_MEDIA)}
_UPLOAD = {"requestBody": {"required": True, "content": _BINARY}}
_DOWNLOAD: dict[int | str, dict[str, object]] = {
    200: {"description": "Authenticated capital case document", "content": _BINARY}
}


class CapitalEvidenceView(Contract):
    evidence_id: UUID
    evidence_sha256: Digest
    issuer_terms_id: UUID
    purpose: CapitalEvidencePurpose
    media_type: CapitalEvidenceMedia
    byte_size: int
    page_count: int | None
    uploaded_at: datetime


class CapitalEvidencePage(Contract):
    items: list[CapitalEvidenceView]
    next_after: UUID | None


@dataclass(frozen=True, slots=True)
class EvidenceAccess:
    scope: CaseEvidenceScope
    assignment: AssignmentSnapshot
    document: CaseDocumentRef | None
    maker_id: UUID
    maker_assignment_id: UUID


def _operator(workflow: RequestWorkflow, operation: str, *, limit: int) -> AuthenticatedActor:
    actor = workflow.actor(Audience.ADMIN, business=True)
    workflow.budget("capital_evidence_" + operation, str(actor.user_id), limit=limit)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("capital_case_evidence_sandbox_required", 503)
    return actor


def _unavailable() -> JourneyError:
    return JourneyError("capital_case_evidence_unavailable", 404)


def _lock_people(session: Session, identities: set[UUID]) -> None:
    # Other capital commands may already hold these rows while waiting for custody.
    # Yield instead of reversing the lock order around a private read.
    try:
        locked = set(
            session.scalars(
                select(Identity.id)
                .where(Identity.id.in_(identities))
                .order_by(Identity.id)
                .with_for_update(read=True, nowait=True)
            )
        )
    except DBAPIError as error:
        if getattr(error.orig, "sqlstate", None) in {"55P03", "40P01"}:
            raise JourneyError("capital_case_evidence_busy", 409, retry_after=1) from None
        raise
    if locked != identities:
        raise _unavailable()


def _redemption_access(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    scope: CaseEvidenceScope,
    assignment: AssignmentSnapshot,
    *,
    upload: bool,
) -> EvidenceAccess:
    session = workflow.session
    quote = session.get(FinanceShareCapitalRedemptionQuote, scope.case_id, populate_existing=True)
    if quote is None or (
        quote.issuer_terms_id,
        quote.branch_id,
        quote.custody_foundation_id,
    ) != (scope.issuer_terms_id, scope.branch_id, scope.foundation_id):
        raise _unavailable()
    funding = session.get(FinanceCapitalRedemptionFunding, quote.id, populate_existing=True)
    _lock_people(
        session,
        {
            actor.user_id,
            quote.holder_id,
            *((funding.requester_id,) if funding is not None else ()),
            *session.scalars(
                select(FinanceCapitalRedemptionFundingVote.reviewer_id).where(
                    FinanceCapitalRedemptionFundingVote.quote_id == quote.id
                )
            ),
        },
    )
    if funding is None:
        if assignment.scope.organization_id != scope.issuer_id or _same_person(
            workflow, actor.user_id, quote.holder_id
        ):
            raise _unavailable()
        if (
            upload
            and redemption_state(quote, redemption_decisions(session, quote.id), _now(session))
            != "funding_pending"
        ):
            raise _unavailable()
        return EvidenceAccess(scope, assignment, None, actor.user_id, assignment.id)
    if upload or _same_person(workflow, actor.user_id, quote.holder_id):
        raise _unavailable()
    if actor.user_id == funding.requester_id:
        if assignment.id != funding.requester_assignment_id:
            raise _unavailable()
    elif (
        _same_person(workflow, actor.user_id, funding.requester_id)
        or session.scalar(
            select(FinanceCapitalRedemptionFundingVote.quote_id)
            .where(
                FinanceCapitalRedemptionFundingVote.quote_id == quote.id,
                FinanceCapitalRedemptionFundingVote.side
                != ("branch" if assignment.role is ScopedRole.BRANCH_ADMIN else "foundation"),
                func.uvse_finance_group_same_person(
                    actor.user_id, FinanceCapitalRedemptionFundingVote.reviewer_id
                ),
            )
            .limit(1)
        )
        is not None
    ):
        raise _unavailable()
    return EvidenceAccess(
        scope,
        assignment,
        CaseDocumentRef("redemption_funding", funding.evidence_id, funding.evidence_sha256),
        funding.requester_id,
        funding.requester_assignment_id,
    )


def _dividend_access(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    scope: CaseEvidenceScope,
    assignment: AssignmentSnapshot,
    purpose: CapitalEvidencePurpose,
    *,
    upload: bool,
) -> EvidenceAccess:
    session = workflow.session
    declaration = session.get(
        FinanceShareCapitalDividendDeclaration, scope.case_id, populate_existing=True
    )
    if declaration is None:
        _lock_people(session, {actor.user_id})
        if assignment.role is not ScopedRole.BRANCH_ADMIN:
            raise _unavailable()
        return EvidenceAccess(scope, assignment, None, actor.user_id, assignment.id)
    if upload or declaration.issuer_terms_id != scope.issuer_terms_id:
        raise _unavailable()
    if assignment.role is ScopedRole.BRANCH_ADMIN:
        _lock_people(session, {actor.user_id})
        if (actor.user_id, assignment.id) != (
            declaration.drafted_by,
            declaration.draft_assignment_id,
        ):
            raise _unavailable()
    else:
        holders = set(
            session.scalars(
                select(FinanceShareCapitalDividendEntitlement.member_id).where(
                    FinanceShareCapitalDividendEntitlement.declaration_id == declaration.id
                )
            )
        )
        _lock_people(session, {actor.user_id, declaration.drafted_by, *holders})
        if (
            _same_person(workflow, actor.user_id, declaration.drafted_by)
            or session.scalar(
                select(FinanceShareCapitalDividendEntitlement.id)
                .where(
                    FinanceShareCapitalDividendEntitlement.declaration_id == declaration.id,
                    func.uvse_finance_group_same_person(
                        actor.user_id, FinanceShareCapitalDividendEntitlement.member_id
                    ),
                )
                .limit(1)
            )
            is not None
        ):
            raise _unavailable()
    return EvidenceAccess(
        scope,
        assignment,
        next(ref for ref in stored_dividend_refs(declaration) if ref.purpose == purpose),
        declaration.drafted_by,
        declaration.draft_assignment_id,
    )


def _access(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    branch_id: UUID,
    issuer_terms_id: UUID,
    case_id: UUID,
    purpose: CapitalEvidencePurpose,
    *,
    upload: bool,
) -> EvidenceAccess:
    session = workflow.session
    foundation_id, assignment = _selected_custody(
        workflow,
        actor,
        branch_id=branch_id,
        role=None,
        lock_for_change=True,
    )
    terms = session.get(FinanceShareCapitalIssuerTerms, issuer_terms_id, populate_existing=True)
    approval = session.get(FinanceShareCapitalIssuerApproval, issuer_terms_id)
    if terms is None or approval is None or terms.custody_branch_id != branch_id:
        raise _unavailable()
    scope = CaseEvidenceScope.for_terms(case_id, terms, foundation_id)
    if purpose == "redemption_funding":
        return _redemption_access(workflow, actor, scope, assignment, upload=upload)
    if (
        not terms.dividends_eligible
        or terms.issuer_classification == "unverified"
        or session.scalar(select(func.uvse_capital_dividend_custody_current(terms.id))) is not True
    ):
        raise _unavailable()
    return _dividend_access(workflow, actor, scope, assignment, purpose, upload=upload)


def _query(access: EvidenceAccess, purpose: CapitalEvidencePurpose) -> Select[CapitalCaseEvidence]:
    query = scoped_evidence(access.scope, purpose).where(
        CapitalCaseEvidence.uploader_id == access.maker_id,
        CapitalCaseEvidence.assignment_id == access.maker_assignment_id,
    )
    if access.document is not None:
        query = query.where(
            CapitalCaseEvidence.id == access.document.evidence_id,
            CapitalCaseEvidence.sha256 == access.document.sha256,
        )
    return query


def _view(row: CapitalCaseEvidence) -> CapitalEvidenceView:
    return CapitalEvidenceView(
        evidence_id=row.id,
        evidence_sha256=row.sha256,
        issuer_terms_id=row.issuer_terms_id,
        purpose=row.purpose,
        media_type=row.media_type,
        byte_size=row.byte_size,
        page_count=row.page_count,
        uploaded_at=row.uploaded_at,
    )


@router.post("", response_model=CapitalEvidenceView, status_code=201, openapi_extra=_UPLOAD)
async def upload_capital_case_evidence(
    branch_id: UUID,
    purpose: CapitalEvidencePurpose,
    case_id: UUID,
    issuer_terms_id: UUID,
    request: Request,
) -> CapitalEvidenceView | JSONResponse:
    def admit(session: Session) -> tuple[AuthenticatedActor, EvidenceAccess] | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _operator(workflow, "upload", limit=15)
        return command(
            request,
            session,
            lambda: (
                actor,
                _access(workflow, actor, branch_id, issuer_terms_id, case_id, purpose, upload=True),
            ),
        )

    admitted = await run_in_threadpool(execute, request, admit)
    if isinstance(admitted, JSONResponse):
        return admitted
    media_type = request.headers.get("content-type")
    if media_type is None or media_type not in _MEDIA:
        return error_response(request, JourneyError("capital_case_evidence_type_unsupported", 415))
    content = bytearray()
    try:
        async with timeout(30):
            async for chunk in request.stream():
                if len(content) + len(chunk) > MAX_DOCUMENT_BYTES:
                    return error_response(
                        request, JourneyError("capital_case_evidence_too_large", 413)
                    )
                content.extend(chunk)
    except TimeoutError:
        return error_response(request, JourneyError("request_timeout", 408))
    except ClientDisconnect:
        return error_response(request, JourneyError("capital_case_evidence_invalid", 422))
    try:
        if media_type == "application/pdf":
            pdf = await run_in_threadpool(
                canonical_pdf,
                bytes(content),
                content_type=media_type,
                manual_review_only=True,
            )
            canonical, canonical_media, page_count = pdf.content, "application/pdf", pdf.page_count
        else:
            image = await run_in_threadpool(
                canonical_image, bytes(content), content_type=media_type
            )
            canonical, canonical_media, page_count = image.content, image.media_type, None
    except ValueError:
        return error_response(request, JourneyError("capital_case_evidence_invalid", 422))
    if not 1 <= len(canonical) <= MAX_DOCUMENT_BYTES:
        return error_response(request, JourneyError("capital_case_evidence_too_large", 413))

    def persist(session: Session) -> CapitalEvidenceView | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def save() -> CapitalEvidenceView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            if actor != admitted[0]:
                raise JourneyError("authentication_required", 401)
            access = _access(
                workflow, actor, branch_id, issuer_terms_id, case_id, purpose, upload=True
            )
            if access != admitted[1]:
                raise _unavailable()
            return _view(
                store_case_document(
                    workflow,
                    access.scope,
                    purpose,
                    actor,
                    access.assignment,
                    canonical,
                    cast(CapitalEvidenceMedia, canonical_media),
                    page_count,
                )
            )

        return command(request, session, save)

    return await run_in_threadpool(execute, request, persist)


@router.get("", response_model=CapitalEvidencePage)
def list_capital_case_evidence(
    branch_id: UUID,
    purpose: CapitalEvidencePurpose,
    case_id: UUID,
    issuer_terms_id: UUID,
    request: Request,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
    after: UUID | None = None,
) -> CapitalEvidencePage | JSONResponse:
    def run(session: Session) -> CapitalEvidencePage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _operator(workflow, "catalog", limit=30)

        def read() -> CapitalEvidencePage:
            access = _access(
                workflow, actor, branch_id, issuer_terms_id, case_id, purpose, upload=False
            )
            query = _query(access, purpose)
            if after is not None:
                anchor = session.scalar(query.where(CapitalCaseEvidence.id == after))
                if anchor is None:
                    raise _unavailable()
                query = query.where(
                    or_(
                        CapitalCaseEvidence.uploaded_at < anchor.uploaded_at,
                        and_(
                            CapitalCaseEvidence.uploaded_at == anchor.uploaded_at,
                            CapitalCaseEvidence.id < anchor.id,
                        ),
                    )
                )
            rows = list(
                session.scalars(
                    query.order_by(
                        CapitalCaseEvidence.uploaded_at.desc(), CapitalCaseEvidence.id.desc()
                    ).limit(limit + 1)
                )
            )
            return CapitalEvidencePage(
                items=[_view(row) for row in rows[:limit]],
                next_after=rows[limit - 1].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get("/{evidence_id}", response_class=Response, responses=_DOWNLOAD)
def download_capital_case_evidence(
    branch_id: UUID,
    purpose: CapitalEvidencePurpose,
    case_id: UUID,
    evidence_id: UUID,
    issuer_terms_id: UUID,
    request: Request,
) -> Response:
    def run(session: Session) -> Response:
        workflow = RequestWorkflow(session, request)
        actor = _operator(workflow, "read", limit=30)

        def read() -> Response:
            access = _access(
                workflow, actor, branch_id, issuer_terms_id, case_id, purpose, upload=False
            )
            row = session.scalar(
                _query(access, purpose)
                .where(CapitalCaseEvidence.id == evidence_id)
                .options(undefer(CapitalCaseEvidence.ciphertext))
            )
            if row is None:
                raise _unavailable()
            content = open_case_document(workflow, row)
            if (
                workflow.actor(Audience.ADMIN, business=True) != actor
                or _access(
                    workflow,
                    actor,
                    branch_id,
                    issuer_terms_id,
                    case_id,
                    purpose,
                    upload=False,
                )
                != access
            ):
                raise _unavailable()
            record_delivery(workflow, row, actor, access.assignment, at=_now(session))
            return Response(
                content,
                media_type=row.media_type,
                headers={
                    "Cache-Control": "no-store",
                    "Pragma": "no-cache",
                    "Content-Disposition": "attachment",
                    "X-Content-Type-Options": "nosniff",
                    "Content-Security-Policy": "default-src 'none'; sandbox",
                },
            )

        return command(request, session, read)

    return execute(request, run)
