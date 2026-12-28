"""Collect private sandbox welfare proposals without opening a fund or moving money."""

from asyncio import timeout
from datetime import UTC, datetime
from hashlib import sha256
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, JsonValue, StrictBool, ValidationError
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.finance_welfare_proposal_evidence import (
    EvidenceDigest as EvidenceDigest,
)
from uvse_api.api.journeys.finance_welfare_proposal_evidence import (
    WelfareProposalEvidenceView,
    WelfareProposalTerms,
    require_proposal_evidence,
    save_proposal_evidence,
)
from uvse_api.api.journeys.finance_welfare_proposal_evidence import (
    WelfarePurpose as WelfarePurpose,
)
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.service import ensure_account
from uvse_api.domains.finance.welfare.custody import welfare_fund_amounts, welfare_fund_ledger_code
from uvse_api.domains.finance.welfare.models import WelfareFund, WelfareFundProposal
from uvse_api.domains.finance.welfare.use_models import WelfareResidualTerms
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import (
    AssignmentSnapshot,
    OrganizationKind,
    ScopedRole,
)
from uvse_api.domains.organizations.models import Membership
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.integrations.private_storage.cipher import MAX_DOCUMENT_BYTES
from uvse_api.integrations.private_storage.images import canonical_image

router = APIRouter(
    prefix="/admin/finance/groups/{group_id}/welfare-fund-proposals",
    tags=["Welfare fund proposals"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
type IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]

client_router = APIRouter(
    prefix="/client/finance/welfare-funds",
    tags=["Welfare fund discovery"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)


class WelfareFundProposalRequest(WelfareProposalTerms):
    allow_partial_before_target: StrictBool
    allow_residual_beneficiary_payout: StrictBool = False
    evidence_id: UUID
    evidence_sha256: EvidenceDigest


class WelfareProposalBeneficiaryView(Contract):
    beneficiary_id: UUID
    beneficiary_membership_id: UUID
    display_name: str


class WelfareProposalBeneficiaryPage(Contract):
    items: list[WelfareProposalBeneficiaryView]
    next_cursor: UUID | None


class WelfareFundProposalView(WelfareFundProposalRequest):
    proposal_id: UUID
    group_id: UUID
    cbo_id: UUID
    branch_id: UUID
    terms_sha256: EvidenceDigest
    proposed_at: AwareDatetime
    state: Literal["proposed"] = "proposed"
    residual_handling: Literal["case_specific_hold"] = "case_specific_hold"
    residual_terms_sha256: EvidenceDigest | None = None


class WelfareFundView(Contract):
    proposal_id: UUID
    group_id: UUID
    terms_sha256: EvidenceDigest
    state: Literal["open", "closed"]
    currency: Literal["KES"] = "KES"
    target_minor: str
    recognized_funding_minor: str
    target_met: bool
    restricted_balance_minor: str
    closes_at: AwareDatetime
    closed_at: AwareDatetime | None
    residual_handling: Literal["case_specific_hold"] = "case_specific_hold"


class WelfareFundDiscoveryItem(Contract):
    proposal_id: UUID
    group_id: UUID
    purpose: WelfarePurpose
    target_minor: str
    closes_at: AwareDatetime
    state: Literal["proposed", "open", "closed"]
    recognized_funding_minor: str
    target_met: bool
    restricted_balance_minor: str
    beneficiary_verified: bool
    allow_partial_before_target: bool
    residual_handling: Literal["case_specific_hold"] = "case_specific_hold"
    residual_disposition: Literal["pay_verified_beneficiary"] | None


class WelfareFundDiscoveryPage(Contract):
    items: list[WelfareFundDiscoveryItem]
    has_more: bool
    next_before_proposal_id: UUID | None


class WelfareClientFundDiscoveryItem(Contract):
    fund_id: UUID
    purpose: WelfarePurpose
    currency: Literal["KES"] = "KES"
    target_minor: str
    recognized_funding_minor: str
    target_met: bool
    restricted_balance_minor: str
    closes_at: AwareDatetime
    state: Literal["open", "closed"]
    allow_partial_before_target: bool
    residual_handling: Literal["case_specific_hold"] = "case_specific_hold"
    residual_disposition: Literal["pay_verified_beneficiary"] | None
    approval_roles: tuple[Literal["cbo_admin"], Literal["branch_admin"]] = (
        "cbo_admin",
        "branch_admin",
    )
    disclosure_sha256: EvidenceDigest
    beneficiary_verified: bool


class WelfareClientFundDiscoveryPage(Contract):
    items: list[WelfareClientFundDiscoveryItem]
    has_more: bool
    next_before_fund_id: UUID | None


def _now(session: Session) -> datetime:
    clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return clock


def _view(row: WelfareFundProposal, residual_digest: str | None = None) -> WelfareFundProposalView:
    return WelfareFundProposalView(
        proposal_id=row.id,
        group_id=row.group_id,
        cbo_id=row.cbo_id,
        branch_id=row.branch_id,
        beneficiary_id=row.beneficiary_id,
        beneficiary_membership_id=row.beneficiary_membership_id,
        purpose=cast(WelfarePurpose, row.purpose),
        target_minor=str(row.target_minor),
        closes_at=row.closes_at,
        allow_partial_before_target=row.allow_partial_before_target,
        allow_residual_beneficiary_payout=residual_digest is not None,
        evidence_id=row.evidence_id,
        evidence_sha256=row.evidence_sha256,
        terms_sha256=row.terms_sha256,
        residual_terms_sha256=residual_digest,
        proposed_at=row.proposed_at,
    )


def _beneficiary_is_verified(
    workflow: CompletionWorkflow, proposal: WelfareFundProposal, residual_digest: str | None
) -> bool:
    try:
        _beneficiary(
            workflow,
            proposal.group_id,
            proposal.cbo_id,
            _view(proposal, residual_digest),
            lock=False,
        )
    except JourneyError as error:
        if error.code == "finance_welfare_beneficiary_unavailable":
            return False
        raise
    return True


def _admin_fund_discovery_item(
    session: Session,
    workflow: CompletionWorkflow,
    proposal: WelfareFundProposal,
    now: datetime,
) -> WelfareFundDiscoveryItem:
    residual = session.get(WelfareResidualTerms, proposal.id)
    fund = session.get(WelfareFund, proposal.id)
    if fund is None:
        funded_minor = 0
        balance_minor = 0
        target_met = False
        state: Literal["proposed", "open", "closed"] = (
            "closed" if proposal.closes_at <= now else "proposed"
        )
    else:
        try:
            amounts = welfare_fund_amounts(session, fund)
        except ValueError:
            raise JourneyError("finance_welfare_custody_reconciliation_required", 409) from None
        funded_minor = amounts.funded_minor
        balance_minor = amounts.balance_minor
        target_met = funded_minor >= proposal.target_minor
        state = "closed" if fund.closed_at is not None or proposal.closes_at <= now else "open"
    return WelfareFundDiscoveryItem(
        proposal_id=proposal.id,
        group_id=proposal.group_id,
        purpose=cast(WelfarePurpose, proposal.purpose),
        target_minor=str(proposal.target_minor),
        closes_at=proposal.closes_at,
        state=state,
        recognized_funding_minor=str(funded_minor),
        target_met=target_met,
        restricted_balance_minor=str(balance_minor),
        beneficiary_verified=_beneficiary_is_verified(
            workflow, proposal, residual.terms_sha256 if residual else None
        ),
        allow_partial_before_target=proposal.allow_partial_before_target,
        residual_disposition=("pay_verified_beneficiary" if residual is not None else None),
    )


def _welfare_disclosure_digest(
    proposal: WelfareFundProposal, residual: WelfareResidualTerms | None
) -> str:
    return sha256(
        "\0".join(
            (
                "uvse.welfare.contribution.v1",
                proposal.terms_sha256,
                residual.terms_sha256 if residual else "",
            )
        ).encode("ascii")
    ).hexdigest()


@router.get("", response_model=WelfareFundDiscoveryPage)
def list_welfare_fund_proposals(
    group_id: UUID,
    request: Request,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    before_proposal_id: UUID | None = None,
) -> WelfareFundDiscoveryPage | JSONResponse:
    """List only the selected Group Leader's own Group proposals and ring-fenced balances."""
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareFundDiscoveryPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _operator(workflow, operation="finance_welfare_proposal_list", limit=60)

        def read() -> WelfareFundDiscoveryPage:
            leader = _group_leader(workflow, actor, group_id)
            _, cbo_id, branch_id, _ = leader.scope.ancestry
            scoped = select(WelfareFundProposal).where(
                WelfareFundProposal.group_id == group_id,
                WelfareFundProposal.cbo_id == cbo_id,
                WelfareFundProposal.branch_id == branch_id,
            )
            query = scoped
            if before_proposal_id is not None:
                cursor = session.scalar(scoped.where(WelfareFundProposal.id == before_proposal_id))
                if cursor is None:
                    raise JourneyError("finance_welfare_proposal_not_found", 404)
                query = query.where(
                    or_(
                        WelfareFundProposal.proposed_at < cursor.proposed_at,
                        and_(
                            WelfareFundProposal.proposed_at == cursor.proposed_at,
                            WelfareFundProposal.id < cursor.id,
                        ),
                    )
                )
            rows = list(
                session.scalars(
                    query.order_by(
                        WelfareFundProposal.proposed_at.desc(), WelfareFundProposal.id.desc()
                    ).limit(limit + 1)
                )
            )
            has_more = len(rows) > limit
            page_rows = rows[:limit]
            items = [
                _admin_fund_discovery_item(session, workflow, row, _now(session))
                for row in page_rows
            ]
            if _group_leader(workflow, actor, group_id) != leader:
                raise JourneyError("finance_welfare_scope_denied", 403)
            return WelfareFundDiscoveryPage(
                items=items,
                has_more=has_more,
                next_before_proposal_id=page_rows[-1].id if has_more and page_rows else None,
            )

        return command(request, session, read)

    return execute(request, run)


def _operator(
    workflow: CompletionWorkflow, *, operation: str = "finance_welfare_proposal", limit: int = 25
) -> AuthenticatedActor:
    actor = workflow.actor(Audience.ADMIN, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_welfare_proposals_unavailable", 503)
    workflow.budget(operation, str(actor.user_id), limit=limit)
    return actor


def _group_leader(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, group_id: UUID
) -> AssignmentSnapshot:
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    selected = workflow.session_view(actor)
    if selected.assignment_id is None or selected.organization_id != group_id:
        raise JourneyError("finance_welfare_scope_denied", 403)
    current = workflow.organizations.assignment(
        selected.assignment_id, actor.user_id, now=_now(workflow.session), lock=True
    )
    if (
        current is None
        or current.role is not ScopedRole.GROUP_LEADER
        or current.scope.kind is not OrganizationKind.GROUP
        or current.scope.organization_id != group_id
        or len(current.scope.ancestry) != 4
        or not workflow.authorizer.authorize(
            actor,
            "finance.contribution.manage",
            ResourceScope(
                "organization",
                resource_id=group_id,
                organization_id=group_id,
                tenant_id=current.scope.foundation_id,
            ),
        )
    ):
        raise JourneyError("finance_welfare_scope_denied", 403)
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    return current


def _beneficiary(
    workflow: CompletionWorkflow,
    group_id: UUID,
    cbo_id: UUID,
    body: WelfareProposalTerms,
    *,
    lock: bool = True,
) -> None:
    now = _now(workflow.session)
    member = workflow.organizations.membership(
        body.beneficiary_membership_id, body.beneficiary_id, now=now, lock=lock
    )
    identity = workflow.session.get(Identity, body.beneficiary_id, populate_existing=True)
    if (
        member is None
        or member.group_id != group_id
        or member.cbo_id != cbo_id
        or identity is None
        or identity.status != "active"
        or identity.activated_at is None
        or identity.activated_at > now
    ):
        raise JourneyError("finance_welfare_beneficiary_unavailable", 409)


_PROPOSAL_IMAGE_TYPES = ("image/jpeg", "image/png")
_PROPOSAL_BINARY_CONTENT = {
    media_type: {"schema": {"type": "string", "format": "binary"}}
    for media_type in _PROPOSAL_IMAGE_TYPES
}


@router.get("/beneficiaries", response_model=WelfareProposalBeneficiaryPage)
def list_welfare_proposal_beneficiaries(
    group_id: UUID,
    request: Request,
    response: Response,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 25,
) -> WelfareProposalBeneficiaryPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareProposalBeneficiaryPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _operator(workflow, operation="finance_welfare_proposal_beneficiaries", limit=60)

        def read() -> WelfareProposalBeneficiaryPage:
            leader = _group_leader(workflow, actor, group_id)
            now = _now(session)
            eligible = (
                select(Membership.id, Membership.user_id, Profile)
                .join(Identity, Identity.id == Membership.user_id)
                .outerjoin(Profile, Profile.user_id == Identity.id)
                .where(
                    Membership.group_id == group_id,
                    Membership.cbo_id == leader.scope.ancestry[1],
                    Membership.state == "active",
                    Membership.starts_at <= now,
                    or_(Membership.expires_at.is_(None), Membership.expires_at > now),
                    Identity.status == "active",
                    Identity.activated_at <= now,
                )
            )
            if cursor is not None:
                if session.execute(eligible.where(Membership.id == cursor)).first() is None:
                    raise JourneyError("finance_welfare_cursor_invalid", 422)
                eligible = eligible.where(Membership.id > cursor)
            rows = list(session.execute(eligible.order_by(Membership.id).limit(limit + 1)))
            items: list[WelfareProposalBeneficiaryView] = []
            for membership_id, user_id, profile in rows[:limit]:
                name = (
                    " ".join(
                        part
                        for part in (profile.first_name, profile.middle_name, profile.last_name)
                        if part
                    ).strip()
                    if profile
                    else ""
                )
                items.append(
                    WelfareProposalBeneficiaryView(
                        beneficiary_id=user_id,
                        beneficiary_membership_id=membership_id,
                        display_name=name or "Member",
                    )
                )
            if _group_leader(workflow, actor, group_id) != leader:
                raise JourneyError("finance_welfare_scope_denied", 403)
            return WelfareProposalBeneficiaryPage(
                items=items, next_cursor=rows[limit - 1][0] if len(rows) > limit else None
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/evidence",
    response_model=WelfareProposalEvidenceView,
    status_code=201,
    openapi_extra={"requestBody": {"required": True, "content": _PROPOSAL_BINARY_CONTENT}},
    responses={code: {"model": ErrorResponse} for code in (408, 413, 415)},
)
async def upload_welfare_proposal_evidence(
    group_id: UUID,
    key: IdempotencyKey,
    proposal_header: Annotated[
        str,
        Header(
            alias="X-UVSE-Welfare-Proposal",
            min_length=2,
            max_length=1024,
            description="Compact JSON containing all exact proposal terms except the evidence reference.",
        ),
    ],
    request: Request,
    response: Response,
) -> WelfareProposalEvidenceView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    if request.url.query or not proposal_header.isascii():
        return error_response(request, JourneyError("finance_welfare_proposal_terms_invalid", 422))
    try:
        terms = WelfareProposalTerms.model_validate_json(proposal_header, strict=True)
    except ValidationError:
        return error_response(request, JourneyError("finance_welfare_proposal_terms_invalid", 422))

    def admit(session: Session) -> tuple[AuthenticatedActor, AssignmentSnapshot] | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _operator(workflow, operation="finance_welfare_proposal_evidence_upload", limit=15)

        def check() -> tuple[AuthenticatedActor, AssignmentSnapshot]:
            leader = _group_leader(workflow, actor, group_id)
            _beneficiary(workflow, group_id, leader.scope.ancestry[1], terms, lock=False)
            return actor, leader

        return command(request, session, check)

    admitted = await run_in_threadpool(execute, request, admit)
    if isinstance(admitted, JSONResponse):
        return admitted
    media_type = request.headers.get("content-type")
    if media_type is None or media_type not in _PROPOSAL_IMAGE_TYPES:
        return error_response(
            request, JourneyError("finance_welfare_evidence_type_unsupported", 415)
        )
    content = bytearray()
    try:
        async with timeout(30):
            async for chunk in request.stream():
                if len(content) + len(chunk) > MAX_DOCUMENT_BYTES:
                    return error_response(
                        request, JourneyError("finance_welfare_evidence_too_large", 413)
                    )
                content.extend(chunk)
    except TimeoutError:
        return error_response(request, JourneyError("request_timeout", 408))
    except ClientDisconnect:
        return error_response(request, JourneyError("finance_welfare_evidence_invalid", 422))
    body_sha256 = sha256(content).hexdigest()
    try:
        image = await run_in_threadpool(canonical_image, bytes(content), content_type=media_type)
    except ValueError:
        return error_response(request, JourneyError("finance_welfare_evidence_invalid", 422))

    def persist(session: Session) -> WelfareProposalEvidenceView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def save() -> WelfareProposalEvidenceView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            if actor != admitted[0]:
                raise JourneyError("authentication_required", 401)
            workflow.person_links.lock_identities((actor.user_id, terms.beneficiary_id))
            leader = _group_leader(workflow, actor, group_id)
            if leader != admitted[1]:
                raise JourneyError("finance_welfare_scope_denied", 403)
            _beneficiary(workflow, group_id, leader.scope.ancestry[1], terms)

            def upload(current: Session) -> StoredResult:
                now = _now(current)
                if terms.closes_at <= now:
                    raise JourneyError("finance_welfare_deadline_elapsed", 422)
                proof = save_proposal_evidence(workflow, actor, leader, terms, image, now)
                return StoredResult(201, proof.model_dump(mode="json"))

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.welfare.proposal.evidence_upload:{group_id}",
                    key=key,
                    payload={
                        "assignment_id": str(leader.id),
                        "ancestry": [str(org_id) for org_id in leader.scope.ancestry],
                        "terms": terms.model_dump(mode="json"),
                        "media_type": media_type,
                        "body_sha256": body_sha256,
                    },
                    command=upload,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            if _group_leader(workflow, actor, group_id) != leader:
                raise JourneyError("finance_welfare_scope_denied", 403)
            return WelfareProposalEvidenceView.model_validate(result.body)

        return command(request, session, save)

    return await run_in_threadpool(execute, request, persist)


def _read_proposal_evidence(
    workflow: CompletionWorkflow, proposal: WelfareFundProposal
) -> tuple[bytes, str]:
    residual = workflow.session.get(WelfareResidualTerms, proposal.id)
    return require_proposal_evidence(
        workflow,
        _view(proposal, residual.terms_sha256 if residual else None),
        evidence_id=proposal.evidence_id,
        evidence_sha256=proposal.evidence_sha256,
        group_id=proposal.group_id,
        cbo_id=proposal.cbo_id,
        branch_id=proposal.branch_id,
        proposer_id=proposal.proposer_id,
        assignment_id=proposal.proposer_assignment_id,
        proposal_id=proposal.id,
    )


@router.get(
    "/{proposal_id}/evidence",
    response_class=Response,
    responses={200: {"description": "Private proposal image", "content": _PROPOSAL_BINARY_CONTENT}},
)
def read_welfare_proposal_evidence(group_id: UUID, proposal_id: UUID, request: Request) -> Response:
    def run(session: Session) -> Response:
        workflow = CompletionWorkflow(session, request)
        actor = _operator(workflow, operation="finance_welfare_proposal_evidence_read", limit=25)

        def read() -> Response:
            leader = _group_leader(workflow, actor, group_id)
            proposal = session.scalar(
                select(WelfareFundProposal).where(
                    WelfareFundProposal.id == proposal_id,
                    WelfareFundProposal.group_id == group_id,
                    WelfareFundProposal.cbo_id == leader.scope.ancestry[1],
                    WelfareFundProposal.branch_id == leader.scope.ancestry[2],
                    WelfareFundProposal.proposer_id == actor.user_id,
                    WelfareFundProposal.proposer_assignment_id == leader.id,
                )
            )
            if proposal is None:
                raise JourneyError("finance_welfare_proposal_not_found", 404)
            content, media_type = _read_proposal_evidence(workflow, proposal)
            if workflow.actor(Audience.ADMIN, business=True) != actor:
                raise JourneyError("authentication_required", 401)
            if _group_leader(workflow, actor, group_id) != leader:
                raise JourneyError("finance_welfare_scope_denied", 403)
            append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.welfare.proposal.evidence_read",
                resource_type="finance_welfare_fund_proposal",
                resource_id=proposal_id,
                scope_id=group_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"assignment_id": str(leader.id)},
            )
            return Response(
                content,
                media_type=media_type,
                headers={
                    "Cache-Control": "no-store",
                    "Pragma": "no-cache",
                    "Content-Disposition": "attachment",
                    "X-Content-Type-Options": "nosniff",
                },
            )

        return command(request, session, read)

    return execute(request, run)


@router.post("", response_model=WelfareFundProposalView, status_code=201)
def propose_welfare_fund(
    group_id: UUID,
    body: WelfareFundProposalRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> WelfareFundProposalView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareFundProposalView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def propose() -> WelfareFundProposalView:
            actor = _operator(workflow)
            assignment_id = session.scalar(
                select(IdentitySession.assignment_id).where(
                    IdentitySession.id == actor.session_id, IdentitySession.user_id == actor.user_id
                )
            )
            hint = (
                workflow.organizations.assignment(assignment_id, actor.user_id, now=_now(session))
                if assignment_id is not None
                else None
            )
            if (
                hint is None
                or hint.role is not ScopedRole.GROUP_LEADER
                or hint.scope.organization_id != group_id
            ):
                raise JourneyError("finance_welfare_scope_denied", 403)
            member = workflow.organizations.membership(
                body.beneficiary_membership_id, body.beneficiary_id, now=_now(session)
            )
            if member is None or member.group_id != group_id:
                raise JourneyError("finance_welfare_beneficiary_unavailable", 409)
            workflow.person_links.lock_identities((actor.user_id, body.beneficiary_id))
            leader = _group_leader(workflow, actor, group_id)
            _, cbo_id, branch_id, _ = leader.scope.ancestry
            closes = body.closes_at.astimezone(UTC)
            exact_digest = sha256(
                "\0".join(
                    (
                        "uvse.welfare.proposal.v1",
                        str(group_id),
                        str(cbo_id),
                        str(branch_id),
                        str(body.beneficiary_id),
                        str(body.beneficiary_membership_id),
                        body.purpose,
                        body.target_minor,
                        closes.isoformat(),
                        "true" if body.allow_partial_before_target else "false",
                        str(body.evidence_id),
                        body.evidence_sha256,
                        "case_specific_hold",
                    )
                ).encode()
            ).hexdigest()
            residual_digest = (
                sha256(
                    b"uvse.welfare.residual.v1\0"
                    + exact_digest.encode("ascii")
                    + b"\0pay_verified_beneficiary"
                ).hexdigest()
                if body.allow_residual_beneficiary_payout
                else None
            )

            def persist(current: Session) -> StoredResult:
                _beneficiary(workflow, group_id, cbo_id, body)
                if _group_leader(workflow, actor, group_id) != leader:
                    raise JourneyError("finance_welfare_scope_denied", 403)
                if closes <= _now(current):
                    raise JourneyError("finance_welfare_deadline_elapsed", 422)
                require_proposal_evidence(
                    workflow,
                    body,
                    evidence_id=body.evidence_id,
                    evidence_sha256=body.evidence_sha256,
                    group_id=group_id,
                    cbo_id=cbo_id,
                    branch_id=branch_id,
                    proposer_id=actor.user_id,
                    assignment_id=leader.id,
                    proposal_id=None,
                )
                proposal_id = uuid4()
                now = _now(current)
                if closes <= now:
                    raise JourneyError("finance_welfare_deadline_elapsed", 422)
                details: dict[str, str | int | bool | None] = {
                    "purpose": "welfare_fund",
                    "amount_minor": int(body.target_minor),
                }
                if residual_digest is not None:
                    details["terms_sha256"] = f"sha256:{residual_digest}"
                audit = append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.welfare.fund.proposed",
                    resource_type="finance_welfare_fund_proposal",
                    resource_id=proposal_id,
                    scope_id=group_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details=details,
                )
                proposal = WelfareFundProposal(
                    id=proposal_id,
                    group_id=group_id,
                    cbo_id=cbo_id,
                    branch_id=branch_id,
                    proposer_id=actor.user_id,
                    proposer_assignment_id=leader.id,
                    beneficiary_id=body.beneficiary_id,
                    beneficiary_membership_id=body.beneficiary_membership_id,
                    purpose=body.purpose,
                    target_minor=int(body.target_minor),
                    closes_at=closes,
                    allow_partial_before_target=body.allow_partial_before_target,
                    evidence_id=body.evidence_id,
                    evidence_sha256=body.evidence_sha256,
                    terms_sha256=exact_digest,
                    proposed_at=now,
                    audit_id=audit.id,
                )
                current.add(proposal)
                current.flush()
                if residual_digest is not None:
                    current.add(
                        WelfareResidualTerms(
                            proposal_id=proposal.id,
                            disposition="pay_verified_beneficiary",
                            terms_sha256=residual_digest,
                        )
                    )
                    current.flush()
                _beneficiary(workflow, group_id, cbo_id, body)
                if _group_leader(workflow, actor, group_id) != leader:
                    raise JourneyError("finance_welfare_scope_denied", 403)
                if closes <= _now(current):
                    raise JourneyError("finance_welfare_deadline_elapsed", 422)
                return StoredResult(201, _view(proposal, residual_digest).model_dump(mode="json"))

            try:
                payload: dict[str, JsonValue] = {"terms_sha256": exact_digest}
                if residual_digest is not None:
                    payload["residual_terms_sha256"] = residual_digest
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.welfare.fund.propose:{group_id}",
                    key=key,
                    payload=payload,
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            if _group_leader(workflow, actor, group_id) != leader:
                raise JourneyError("finance_welfare_scope_denied", 403)
            return WelfareFundProposalView.model_validate(result.body)

        return command(request, session, propose)

    return execute(request, run)


@router.get("/{proposal_id}", response_model=WelfareFundProposalView)
def read_welfare_fund_proposal(
    group_id: UUID, proposal_id: UUID, request: Request, response: Response
) -> WelfareFundProposalView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareFundProposalView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> WelfareFundProposalView:
            actor = _operator(workflow)
            leader = _group_leader(workflow, actor, group_id)
            proposal = session.scalar(
                select(WelfareFundProposal).where(
                    WelfareFundProposal.id == proposal_id,
                    WelfareFundProposal.group_id == group_id,
                    WelfareFundProposal.cbo_id == leader.scope.ancestry[1],
                    WelfareFundProposal.branch_id == leader.scope.ancestry[2],
                )
            )
            if proposal is None:
                raise JourneyError("finance_welfare_proposal_not_found", 404)
            residual = session.get(WelfareResidualTerms, proposal.id)
            if _group_leader(workflow, actor, group_id) != leader:
                raise JourneyError("finance_welfare_proposal_not_found", 404)
            return _view(proposal, residual.terms_sha256 if residual else None)

        return command(request, session, read)

    return execute(request, run)


def _fund_view(
    session: Session, proposal: WelfareFundProposal, fund: WelfareFund
) -> WelfareFundView:
    try:
        amounts = welfare_fund_amounts(session, fund)
    except ValueError:
        raise JourneyError("finance_welfare_custody_reconciliation_required", 409) from None
    return WelfareFundView(
        proposal_id=proposal.id,
        group_id=proposal.group_id,
        terms_sha256=proposal.terms_sha256,
        state="closed" if fund.closed_at is not None else "open",
        target_minor=str(proposal.target_minor),
        recognized_funding_minor=str(amounts.funded_minor),
        target_met=amounts.funded_minor >= proposal.target_minor,
        restricted_balance_minor=str(amounts.balance_minor),
        closes_at=proposal.closes_at,
        closed_at=fund.closed_at,
    )


@router.get("/{proposal_id}/fund", response_model=WelfareFundView)
@router.put("/{proposal_id}/fund", response_model=WelfareFundView)
def read_or_open_welfare_fund(
    group_id: UUID, proposal_id: UUID, request: Request, response: Response
) -> WelfareFundView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareFundView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def operate() -> WelfareFundView:
            actor = _operator(workflow)
            leader = _group_leader(workflow, actor, group_id)
            opening = request.method == "PUT"
            query = select(WelfareFundProposal).where(
                WelfareFundProposal.id == proposal_id,
                WelfareFundProposal.group_id == group_id,
                WelfareFundProposal.cbo_id == leader.scope.ancestry[1],
                WelfareFundProposal.branch_id == leader.scope.ancestry[2],
            )
            if opening:
                query = query.with_for_update()
            proposal = session.scalar(query.execution_options(populate_existing=True))
            if proposal is None:
                raise JourneyError("finance_welfare_proposal_not_found", 404)
            fund = session.get(WelfareFund, proposal_id, populate_existing=True)
            if fund is None:
                if not opening:
                    raise JourneyError("finance_welfare_fund_not_found", 404)
                _beneficiary(workflow, group_id, proposal.cbo_id, _view(proposal))
                _read_proposal_evidence(workflow, proposal)
                now = _now(session)
                if proposal.closes_at <= now:
                    raise JourneyError("finance_welfare_deadline_elapsed", 422)
                account_id = ensure_account(
                    session,
                    code=welfare_fund_ledger_code(proposal.id),
                    name="Restricted welfare fund",
                    account_type="liability",
                    normal_side="credit",
                )
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.welfare.fund.opened",
                    resource_type="finance_welfare_fund",
                    resource_id=proposal_id,
                    scope_id=group_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"state": "open"},
                )
                fund = WelfareFund(
                    proposal_id=proposal_id,
                    ledger_account_id=account_id,
                    opened_at=now,
                    opened_audit_id=audit.id,
                )
                session.add(fund)
                session.flush()
                _beneficiary(workflow, group_id, proposal.cbo_id, _view(proposal))
                if proposal.closes_at <= _now(session):
                    raise JourneyError("finance_welfare_deadline_elapsed", 422)
            detail = _fund_view(session, proposal, fund)
            if _group_leader(workflow, actor, group_id) != leader:
                raise JourneyError("finance_welfare_scope_denied", 403)
            return detail

        return command(request, session, operate)

    return execute(request, run)


@client_router.get("", response_model=WelfareClientFundDiscoveryPage)
def list_client_welfare_funds(
    request: Request,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    before_fund_id: UUID | None = None,
) -> WelfareClientFundDiscoveryPage | JSONResponse:
    """Discover only open funds inside the selected Client membership's own Group/CBO."""
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareClientFundDiscoveryPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
            raise JourneyError("finance_welfare_contributions_unavailable", 503)
        workflow.budget("finance_welfare_fund_discovery", str(actor.user_id), limit=60)

        def read() -> WelfareClientFundDiscoveryPage:
            membership = _selected_member_scope(workflow, actor, _now(session))
            if membership.group_id is None or len(membership.scope.ancestry) != 4:
                return WelfareClientFundDiscoveryPage(
                    items=[], has_more=False, next_before_fund_id=None
                )
            now = _now(session)
            query = (
                select(WelfareFundProposal, WelfareFund)
                .join(WelfareFund, WelfareFund.proposal_id == WelfareFundProposal.id)
                .where(
                    WelfareFundProposal.group_id == membership.group_id,
                    WelfareFundProposal.cbo_id == membership.cbo_id,
                    WelfareFundProposal.branch_id == membership.scope.ancestry[2],
                    WelfareFund.closed_at.is_(None),
                    WelfareFundProposal.closes_at > now,
                )
            )
            if before_fund_id is not None:
                cursor = session.execute(
                    select(WelfareFundProposal, WelfareFund)
                    .join(WelfareFund, WelfareFund.proposal_id == WelfareFundProposal.id)
                    .where(
                        WelfareFundProposal.id == before_fund_id,
                        WelfareFundProposal.group_id == membership.group_id,
                        WelfareFundProposal.cbo_id == membership.cbo_id,
                        WelfareFundProposal.branch_id == membership.scope.ancestry[2],
                        WelfareFund.closed_at.is_(None),
                        WelfareFundProposal.closes_at > now,
                    )
                ).one_or_none()
                if cursor is None:
                    raise JourneyError("finance_welfare_fund_not_found", 404)
                cursor_proposal, _ = cursor
                query = query.where(
                    or_(
                        WelfareFundProposal.proposed_at < cursor_proposal.proposed_at,
                        and_(
                            WelfareFundProposal.proposed_at == cursor_proposal.proposed_at,
                            WelfareFundProposal.id < cursor_proposal.id,
                        ),
                    )
                )
            rows = list(
                session.execute(
                    query.order_by(
                        WelfareFundProposal.proposed_at.desc(), WelfareFundProposal.id.desc()
                    ).limit(limit + 1)
                )
            )
            has_more = len(rows) > limit
            page_rows = rows[:limit]
            items: list[WelfareClientFundDiscoveryItem] = []
            for proposal, fund in page_rows:
                residual = session.get(WelfareResidualTerms, proposal.id)
                try:
                    amounts = welfare_fund_amounts(session, fund)
                except ValueError:
                    raise JourneyError(
                        "finance_welfare_custody_reconciliation_required", 409
                    ) from None
                items.append(
                    WelfareClientFundDiscoveryItem(
                        fund_id=fund.proposal_id,
                        purpose=cast(WelfarePurpose, proposal.purpose),
                        target_minor=str(proposal.target_minor),
                        recognized_funding_minor=str(amounts.funded_minor),
                        target_met=amounts.funded_minor >= proposal.target_minor,
                        restricted_balance_minor=str(amounts.balance_minor),
                        closes_at=proposal.closes_at,
                        state="open",
                        allow_partial_before_target=proposal.allow_partial_before_target,
                        residual_disposition=(
                            "pay_verified_beneficiary" if residual is not None else None
                        ),
                        disclosure_sha256=_welfare_disclosure_digest(proposal, residual),
                        beneficiary_verified=_beneficiary_is_verified(
                            workflow,
                            proposal,
                            residual.terms_sha256 if residual else None,
                        ),
                    )
                )
            candidate_ids = {fund.proposal_id for _, fund in rows}
            if before_fund_id is not None:
                candidate_ids.add(before_fund_id)
            if candidate_ids:
                still_open = set(
                    session.scalars(
                        select(WelfareFund.proposal_id)
                        .join(
                            WelfareFundProposal, WelfareFundProposal.id == WelfareFund.proposal_id
                        )
                        .where(
                            WelfareFund.proposal_id.in_(candidate_ids),
                            WelfareFund.closed_at.is_(None),
                            WelfareFundProposal.closes_at > _now(session),
                        )
                    )
                )
                if still_open != candidate_ids:
                    raise JourneyError("finance_welfare_fund_discovery_changed", 409)
            if _selected_member_scope(workflow, actor, _now(session)) != membership:
                raise JourneyError("finance_welfare_fund_not_found", 404)
            return WelfareClientFundDiscoveryPage(
                items=items,
                has_more=has_more,
                next_before_fund_id=(
                    page_rows[-1][1].proposal_id if has_more and page_rows else None
                ),
            )

        return command(request, session, read)

    return execute(request, run)
