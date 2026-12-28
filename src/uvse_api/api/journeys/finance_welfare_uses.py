"""Reserve exact welfare cases for independent CBO and Branch decisions."""

from datetime import datetime
from hashlib import sha256
from time import monotonic
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator
from sqlalchemy import and_, exists, or_, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_welfare_evidence_storage import (
    require_review_delivery,
    require_unused_evidence,
)
from uvse_api.api.journeys.finance_welfare_funds import (
    EvidenceDigest,
    IdempotencyKey,
    _beneficiary,
    _beneficiary_is_verified,
    _group_leader,
    _now,
    _operator,
    _view,
)
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.welfare.custody import welfare_fund_amounts, welfare_use_capacity
from uvse_api.domains.finance.welfare.models import WelfareFund, WelfareFundProposal
from uvse_api.domains.finance.welfare.settlement_models import WelfareSettlement
from uvse_api.domains.finance.welfare.use_models import (
    WelfareResidualTerms,
    WelfareUseCase,
    WelfareUseDecision,
)
from uvse_api.domains.iam.contracts import AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import OrganizationKind, ScopedRole
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

WELFARE_USES_PATH = (
    "/admin/finance/groups/{group_id}/welfare-fund-proposals/{proposal_id}/fund/use-cases"
)

router = APIRouter(
    prefix=WELFARE_USES_PATH,
    tags=["Welfare fund decisions"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
review_queue_router = APIRouter(
    prefix="/admin/finance/welfare",
    tags=["Welfare fund review discovery"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)

type UseKind = Literal["payout", "residual_beneficiary"]
type UseSide = Literal["cbo", "branch"]
type UseStatus = Literal["pending", "approved", "declined", "expired", "posted"]


class WelfareUseRequest(Contract):
    kind: UseKind
    amount_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,18}$")]
    evidence_id: UUID
    evidence_sha256: EvidenceDigest

    @field_validator("amount_minor")
    @classmethod
    def signed_amount(cls, value: str) -> str:
        if int(value) > MAX_MINOR_UNITS:
            raise ValueError("Unsupported welfare payout amount")
        return value


class WelfareUseDecisionRequest(Contract):
    case_sha256: EvidenceDigest
    decision: Literal["approved", "declined"]


class WelfareUseView(WelfareUseRequest):
    case_id: UUID
    proposal_id: UUID
    beneficiary_id: UUID
    case_sha256: EvidenceDigest
    state: UseStatus
    cbo_decision: Literal["approved", "declined"] | None
    branch_decision: Literal["approved", "declined"] | None
    requested_at: datetime
    settled_at: datetime | None = None
    journal_batch_id: UUID | None = None


class WelfareReviewQueueItem(Contract):
    case_id: UUID
    proposal_id: UUID
    group_id: UUID
    kind: UseKind
    amount_minor: str
    case_sha256: EvidenceDigest
    state: Literal["pending"] = "pending"
    requested_at: datetime
    purpose: Literal["medical", "bereavement", "disaster", "education", "other"]
    target_minor: str
    target_met: bool
    recognized_funding_minor: str
    restricted_balance_minor: str
    fund_state: Literal["open", "closed"]
    beneficiary_verified: bool
    allow_partial_before_target: bool
    residual_handling: Literal["case_specific_hold"] = "case_specific_hold"
    residual_disposition: Literal["pay_verified_beneficiary"] | None
    cbo_decision: Literal["approved", "declined"] | None
    branch_decision: Literal["approved", "declined"] | None


class WelfareReviewQueuePage(Contract):
    review_side: UseSide
    items: list[WelfareReviewQueueItem]
    has_more: bool
    next_before_case_id: UUID | None


def _proposal_and_fund(
    workflow: CompletionWorkflow, group_id: UUID, proposal_id: UUID, *, lock: bool
) -> tuple[WelfareFundProposal, WelfareFund]:
    session = workflow.session
    proposal = session.get(WelfareFundProposal, proposal_id)
    if proposal is None or proposal.group_id != group_id:
        raise JourneyError("finance_welfare_fund_not_found", 404)
    fund = session.get(WelfareFund, proposal_id, with_for_update=lock, populate_existing=True)
    if fund is None:
        raise JourneyError("finance_welfare_fund_not_found", 404)
    return proposal, fund


def _review_authority(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    proposal: WelfareFundProposal,
    *,
    lock: bool,
) -> tuple[UseSide, UUID]:
    group = None
    if lock:
        group = workflow.organizations.scope(proposal.group_id, lock=True)
        if group is None or group.ancestry[:3] != (
            proposal.group_id,
            proposal.cbo_id,
            proposal.branch_id,
        ):
            raise JourneyError("finance_welfare_review_scope_denied", 403)
        selected_id = workflow.session_view(actor).assignment_id
    else:
        selected_id = workflow.session.scalar(
            select(IdentitySession.assignment_id).where(
                IdentitySession.id == actor.session_id, IdentitySession.user_id == actor.user_id
            )
        )
    current = (
        workflow.organizations.assignment(
            selected_id, actor.user_id, now=_now(workflow.session), lock=lock
        )
        if selected_id is not None
        else None
    )
    if current is None:
        raise JourneyError("finance_welfare_review_scope_denied", 403)
    scope = current.scope
    side: UseSide
    if (
        current.role is ScopedRole.CBO_ADMIN
        and scope.kind is OrganizationKind.CBO
        and scope.ancestry[:2] == (proposal.cbo_id, proposal.branch_id)
    ):
        side = "cbo"
    elif (
        current.role is ScopedRole.BRANCH_ADMIN
        and scope.kind is OrganizationKind.BRANCH
        and scope.organization_id == proposal.branch_id
    ):
        side = "branch"
    else:
        raise JourneyError("finance_welfare_review_scope_denied", 403)
    if lock:
        if (
            group is None
            or scope.foundation_id != group.foundation_id
            or not workflow.authorizer.authorize(
                actor,
                "finance.contribution.manage",
                ResourceScope(
                    "organization",
                    resource_id=scope.organization_id,
                    organization_id=scope.organization_id,
                    tenant_id=scope.foundation_id,
                ),
            )
        ):
            raise JourneyError("finance_welfare_review_scope_denied", 403)
        if not workflow.mfa.require_recent(actor):
            raise JourneyError("mfa_recent_proof_required", 403)
    return side, current.id


def _decisions(session: Session, case_id: UUID) -> list[WelfareUseDecision]:
    return list(
        session.scalars(select(WelfareUseDecision).where(WelfareUseDecision.case_id == case_id))
    )


def _status(
    record: WelfareUseCase,
    proposal: WelfareFundProposal,
    choices: list[WelfareUseDecision],
    now: datetime,
) -> UseStatus:
    if any(choice.decision == "declined" for choice in choices):
        return "declined"
    if record.kind == "payout" and now >= proposal.closes_at:
        return "expired"
    return "approved" if len(choices) == 2 else "pending"


def _detail(
    record: WelfareUseCase,
    proposal: WelfareFundProposal,
    choices: list[WelfareUseDecision],
    now: datetime,
    *,
    settlement: WelfareSettlement | None = None,
) -> WelfareUseView:
    decisions: dict[str, Literal["approved", "declined"]] = {
        choice.side: cast(Literal["approved", "declined"], choice.decision) for choice in choices
    }
    return WelfareUseView(
        case_id=record.id,
        proposal_id=proposal.id,
        beneficiary_id=proposal.beneficiary_id,
        kind=cast(UseKind, record.kind),
        amount_minor=str(record.amount_minor),
        evidence_id=record.evidence_id,
        evidence_sha256=record.evidence_sha256,
        case_sha256=record.case_sha256,
        state="posted" if settlement is not None else _status(record, proposal, choices, now),
        cbo_decision=decisions.get("cbo"),
        branch_decision=decisions.get("branch"),
        requested_at=record.requested_at,
        settled_at=settlement.posted_at if settlement else None,
        journal_batch_id=settlement.journal_batch_id if settlement else None,
    )


def _check_funds(
    session: Session,
    proposal: WelfareFundProposal,
    fund: WelfareFund,
    kind: UseKind,
    amount: int,
    *,
    prior_case_id: UUID | None = None,
) -> None:
    now = _now(session)
    if kind == "payout":
        if fund.closed_at is not None or now >= proposal.closes_at:
            raise JourneyError("finance_welfare_fund_closed", 409)
    else:
        residual = session.get(WelfareResidualTerms, proposal.id)
        if (
            fund.closed_at is None
            or residual is None
            or residual.disposition != "pay_verified_beneficiary"
        ):
            raise JourneyError("finance_welfare_residual_use_not_disclosed", 409)
    try:
        funded, available = welfare_use_capacity(session, fund, kind, exclude_case_id=prior_case_id)
    except ValueError:
        raise JourneyError("finance_welfare_custody_reconciliation_required", 409) from None
    if (
        kind == "payout"
        and funded < proposal.target_minor
        and not proposal.allow_partial_before_target
    ):
        raise JourneyError("finance_welfare_partial_not_disclosed", 409)
    if available < amount:
        raise JourneyError("finance_welfare_unencumbered_balance_required", 409)


def _assignment_is_current(
    workflow: CompletionWorkflow,
    user_id: UUID,
    assignment_id: UUID,
    role: ScopedRole,
    organization_id: UUID,
    *,
    lock: bool = True,
) -> bool:
    current = workflow.organizations.assignment(
        assignment_id, user_id, now=_now(workflow.session), lock=lock
    )
    return (
        current is not None
        and current.role is role
        and current.scope.organization_id == organization_id
    )


def _prior_review_is_current(
    workflow: CompletionWorkflow,
    proposal: WelfareFundProposal,
    choice: WelfareUseDecision,
    conflicts: GroupDecisionConflicts,
    *,
    lock: bool = True,
) -> bool:
    role, organization_id = (
        (ScopedRole.CBO_ADMIN, proposal.cbo_id)
        if choice.side == "cbo"
        else (ScopedRole.BRANCH_ADMIN, proposal.branch_id)
    )
    return not conflicts.interested(choice.reviewer_id) and _assignment_is_current(
        workflow,
        choice.reviewer_id,
        choice.reviewer_assignment_id,
        role,
        organization_id,
        lock=lock,
    )


def _selected_review_scope(
    workflow: CompletionWorkflow, actor: AuthenticatedActor
) -> tuple[UseSide, UUID, UUID]:
    selected = workflow.session_view(actor)
    if selected.assignment_id is None:
        raise JourneyError("finance_welfare_review_scope_denied", 403)
    current = workflow.organizations.assignment(
        selected.assignment_id, actor.user_id, now=_now(workflow.session)
    )
    if current is None:
        raise JourneyError("finance_welfare_review_scope_denied", 403)
    live_scope = workflow.organizations.scope(current.scope.organization_id)
    if (
        live_scope is None
        or live_scope.kind is not current.scope.kind
        or live_scope.ancestry != current.scope.ancestry
    ):
        raise JourneyError("finance_welfare_review_scope_denied", 403)
    if (
        current.role is ScopedRole.CBO_ADMIN
        and current.scope.kind is OrganizationKind.CBO
        and len(current.scope.ancestry) >= 3
    ):
        side: UseSide = "cbo"
    elif (
        current.role is ScopedRole.BRANCH_ADMIN
        and current.scope.kind is OrganizationKind.BRANCH
        and len(current.scope.ancestry) >= 2
    ):
        side = "branch"
    else:
        raise JourneyError("finance_welfare_review_scope_denied", 403)
    if not workflow.authorizer.authorize(
        actor,
        "finance.contribution.manage",
        ResourceScope(
            "organization",
            resource_id=current.scope.organization_id,
            organization_id=current.scope.organization_id,
            tenant_id=current.scope.foundation_id,
        ),
    ):
        raise JourneyError("finance_welfare_review_scope_denied", 403)
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    return side, current.id, current.scope.organization_id


@review_queue_router.get("/review-queue", response_model=WelfareReviewQueuePage)
def list_welfare_review_queue(
    request: Request,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    before_case_id: UUID | None = None,
) -> WelfareReviewQueuePage | JSONResponse:
    """Discover only current, pending cases for the selected CBO/Branch approval side."""
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareReviewQueuePage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _operator(workflow, operation="finance_welfare_review_queue", limit=60)

        def read() -> WelfareReviewQueuePage:
            side, assignment_id, organization_id = _selected_review_scope(workflow, actor)
            scope_filter = (
                WelfareFundProposal.cbo_id == organization_id
                if side == "cbo"
                else WelfareFundProposal.branch_id == organization_id
            )
            now = _now(session)
            query = (
                select(WelfareUseCase, WelfareFundProposal, WelfareFund)
                .join(
                    WelfareFundProposal,
                    WelfareFundProposal.id == WelfareUseCase.fund_id,
                )
                .join(WelfareFund, WelfareFund.proposal_id == WelfareFundProposal.id)
                .where(scope_filter)
                .where(
                    ~exists(
                        select(WelfareUseDecision.id).where(
                            WelfareUseDecision.case_id == WelfareUseCase.id,
                            WelfareUseDecision.side == side,
                        )
                    ),
                    ~exists(
                        select(WelfareUseDecision.id).where(
                            WelfareUseDecision.case_id == WelfareUseCase.id,
                            WelfareUseDecision.decision == "declined",
                        )
                    ),
                    ~exists(
                        select(WelfareSettlement.case_id).where(
                            WelfareSettlement.case_id == WelfareUseCase.id
                        )
                    ),
                    or_(
                        WelfareUseCase.kind != "payout",
                        and_(
                            WelfareFund.closed_at.is_(None),
                            WelfareFundProposal.closes_at > now,
                        ),
                    ),
                    or_(
                        WelfareUseCase.kind != "residual_beneficiary",
                        and_(
                            WelfareFund.closed_at.is_not(None),
                            exists(
                                select(WelfareResidualTerms.proposal_id).where(
                                    WelfareResidualTerms.proposal_id == WelfareFundProposal.id,
                                    WelfareResidualTerms.disposition == "pay_verified_beneficiary",
                                )
                            ),
                        ),
                    ),
                )
            )

            def visible(
                record: WelfareUseCase, proposal: WelfareFundProposal, fund: WelfareFund
            ) -> list[WelfareUseDecision] | None:
                group_scope = workflow.organizations.scope(proposal.group_id)
                if (
                    group_scope is None
                    or group_scope.ancestry[:3]
                    != (proposal.group_id, proposal.cbo_id, proposal.branch_id)
                    or not _assignment_is_current(
                        workflow,
                        record.requester_id,
                        record.requester_assignment_id,
                        ScopedRole.GROUP_LEADER,
                        proposal.group_id,
                        lock=False,
                    )
                ):
                    return None
                try:
                    if _review_authority(workflow, actor, proposal, lock=False) != (
                        side,
                        assignment_id,
                    ):
                        return None
                except JourneyError as error:
                    if error.code == "finance_welfare_review_scope_denied":
                        return None
                    raise
                checked_at = _now(session)
                if record.kind == "payout" and (
                    fund.closed_at is not None or proposal.closes_at <= checked_at
                ):
                    return None
                choices = _decisions(session, record.id)
                if (
                    any(choice.side == side for choice in choices)
                    or _status(record, proposal, choices, checked_at) != "pending"
                ):
                    return None
                conflicts = GroupDecisionConflicts(
                    workflow.person_links,
                    {record.requester_id, proposal.beneficiary_id, proposal.proposer_id},
                )
                if conflicts.interested(actor.user_id) or any(
                    conflicts.same_person(actor.user_id, choice.reviewer_id) for choice in choices
                ):
                    return None
                if any(
                    not _prior_review_is_current(workflow, proposal, choice, conflicts, lock=False)
                    for choice in choices
                ):
                    return None
                return choices

            cursor = None
            if before_case_id is not None:
                cursor = session.execute(
                    query.where(WelfareUseCase.id == before_case_id)
                ).one_or_none()
                if cursor is None or visible(*cursor) is None:
                    raise JourneyError("finance_welfare_use_not_found", 404)
                cursor_requested_at = cursor[0].requested_at
                query = query.where(
                    or_(
                        WelfareUseCase.requested_at < cursor_requested_at,
                        and_(
                            WelfareUseCase.requested_at == cursor_requested_at,
                            WelfareUseCase.id < before_case_id,
                        ),
                    )
                )

            # Look ahead only for a visible case and retain an exposed case as the cursor.
            # Keep the potentially sparse scan bounded within this request.
            rows = session.execute(
                query.order_by(WelfareUseCase.requested_at.desc(), WelfareUseCase.id.desc())
                .limit(1001)
                .execution_options(yield_per=50, populate_existing=True)
            )
            page_rows: list[tuple[WelfareUseCase, WelfareFundProposal, WelfareFund]] = []
            items: list[WelfareReviewQueueItem] = []
            has_more = False
            scan_deadline = monotonic() + 5
            for scanned, (record, proposal, fund) in enumerate(rows, start=1):
                if scanned > 1000 or monotonic() >= scan_deadline:
                    raise JourneyError("finance_welfare_review_queue_busy", 503)
                choices = visible(record, proposal, fund)
                if choices is None:
                    continue
                if len(items) == limit:
                    has_more = True
                    page_rows.append((record, proposal, fund))
                    break
                page_rows.append((record, proposal, fund))
                try:
                    amounts = welfare_fund_amounts(session, fund)
                except ValueError:
                    raise JourneyError(
                        "finance_welfare_custody_reconciliation_required", 409
                    ) from None
                residual = session.get(WelfareResidualTerms, proposal.id)
                items.append(
                    WelfareReviewQueueItem(
                        case_id=record.id,
                        proposal_id=proposal.id,
                        group_id=proposal.group_id,
                        kind=cast(UseKind, record.kind),
                        amount_minor=str(record.amount_minor),
                        case_sha256=record.case_sha256,
                        requested_at=record.requested_at,
                        purpose=cast(
                            Literal["medical", "bereavement", "disaster", "education", "other"],
                            proposal.purpose,
                        ),
                        target_minor=str(proposal.target_minor),
                        target_met=amounts.funded_minor >= proposal.target_minor,
                        recognized_funding_minor=str(amounts.funded_minor),
                        restricted_balance_minor=str(amounts.balance_minor),
                        fund_state=(
                            "closed"
                            if fund.closed_at is not None or proposal.closes_at <= now
                            else "open"
                        ),
                        beneficiary_verified=_beneficiary_is_verified(
                            workflow,
                            proposal,
                            residual.terms_sha256 if residual else None,
                        ),
                        allow_partial_before_target=proposal.allow_partial_before_target,
                        residual_disposition=(
                            "pay_verified_beneficiary" if residual is not None else None
                        ),
                        cbo_decision=next(
                            (
                                cast(Literal["approved", "declined"], choice.decision)
                                for choice in choices
                                if choice.side == "cbo"
                            ),
                            None,
                        ),
                        branch_decision=next(
                            (
                                cast(Literal["approved", "declined"], choice.decision)
                                for choice in choices
                                if choice.side == "branch"
                            ),
                            None,
                        ),
                    )
                )
            rows.close()
            if cursor is not None:
                page_rows.append((cursor[0], cursor[1], cursor[2]))
            for record, proposal, _ in page_rows:
                refreshed = session.get(WelfareFund, proposal.id, populate_existing=True)
                if refreshed is None or visible(record, proposal, refreshed) is None:
                    raise JourneyError("finance_welfare_review_queue_changed", 409)
            if _selected_review_scope(workflow, actor) != (
                side,
                assignment_id,
                organization_id,
            ):
                raise JourneyError("finance_welfare_review_scope_denied", 403)
            return WelfareReviewQueuePage(
                review_side=side,
                items=items,
                has_more=has_more,
                next_before_case_id=items[-1].case_id if has_more else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post("", response_model=WelfareUseView, status_code=201)
def request_welfare_use(
    group_id: UUID,
    proposal_id: UUID,
    body: WelfareUseRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> WelfareUseView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareUseView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def operate() -> WelfareUseView:
            actor = _operator(workflow)
            proposal, fund = _proposal_and_fund(workflow, group_id, proposal_id, lock=True)
            workflow.person_links.lock_identities((actor.user_id, proposal.beneficiary_id))
            leader = _group_leader(workflow, actor, group_id)
            if leader.scope.ancestry[1:3] != (proposal.cbo_id, proposal.branch_id):
                raise JourneyError("finance_welfare_scope_denied", 403)
            residual = (
                session.get(WelfareResidualTerms, proposal.id) if body.kind != "payout" else None
            )
            digest = sha256(
                "\0".join(
                    (
                        "uvse.welfare.use.v1",
                        str(proposal.id),
                        proposal.terms_sha256,
                        residual.terms_sha256 if residual else "",
                        str(actor.user_id),
                        str(leader.id),
                        body.kind,
                        body.amount_minor,
                        str(body.evidence_id),
                        body.evidence_sha256,
                    )
                ).encode("ascii")
            ).hexdigest()

            def persist(current: Session) -> StoredResult:
                _beneficiary(workflow, group_id, proposal.cbo_id, _view(proposal))
                amount = int(body.amount_minor)
                _check_funds(session, proposal, fund, body.kind, amount)
                if _group_leader(workflow, actor, group_id) != leader:
                    raise JourneyError("finance_welfare_scope_denied", 403)
                record_id = uuid4()
                audit = append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.welfare.use.requested",
                    resource_type="finance_welfare_use_case",
                    resource_id=record_id,
                    scope_id=proposal.group_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={"terms_sha256": f"sha256:{digest}", "assignment_id": str(leader.id)},
                )
                now = _now(current)
                record = WelfareUseCase(
                    id=record_id,
                    fund_id=fund.proposal_id,
                    requester_id=actor.user_id,
                    requester_assignment_id=leader.id,
                    kind=body.kind,
                    amount_minor=amount,
                    evidence_id=body.evidence_id,
                    evidence_sha256=body.evidence_sha256,
                    case_sha256=digest,
                    requested_at=now,
                    audit_id=audit.id,
                )
                require_unused_evidence(current, proposal, record)
                current.add(record)
                current.flush()
                return StoredResult(201, _detail(record, proposal, [], now).model_dump(mode="json"))

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.welfare.use.request:{proposal.id}",
                    key=key,
                    payload={"case_sha256": digest},
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            return WelfareUseView.model_validate(result.body)

        return command(request, session, operate)

    return execute(request, run)


@router.get("/{case_id}", response_model=WelfareUseView)
def read_welfare_use(
    group_id: UUID, proposal_id: UUID, case_id: UUID, request: Request, response: Response
) -> WelfareUseView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareUseView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def operate() -> WelfareUseView:
            actor = _operator(workflow)
            proposal, _ = _proposal_and_fund(workflow, group_id, proposal_id, lock=False)
            record = session.get(WelfareUseCase, case_id)
            if record is None or record.fund_id != proposal.id:
                raise JourneyError("finance_welfare_use_not_found", 404)
            if actor.user_id == record.requester_id:
                leader = _group_leader(workflow, actor, group_id)
                if leader.scope.ancestry[1:3] != (proposal.cbo_id, proposal.branch_id):
                    raise JourneyError("finance_welfare_scope_denied", 403)
            else:
                workflow.person_links.lock_identities(
                    (
                        actor.user_id,
                        record.requester_id,
                        proposal.beneficiary_id,
                        proposal.proposer_id,
                    )
                )
                _review_authority(workflow, actor, proposal, lock=True)
                if GroupDecisionConflicts(
                    workflow.person_links,
                    (record.requester_id, proposal.beneficiary_id, proposal.proposer_id),
                ).interested(actor.user_id):
                    raise JourneyError("finance_welfare_review_independence_required", 403)
            return _detail(
                record,
                proposal,
                _decisions(session, record.id),
                _now(session),
                settlement=session.get(WelfareSettlement, record.id),
            )

        return command(request, session, operate)

    return execute(request, run)


@router.put("/{case_id}/decision", response_model=WelfareUseView)
def decide_welfare_use(
    group_id: UUID,
    proposal_id: UUID,
    case_id: UUID,
    body: WelfareUseDecisionRequest,
    request: Request,
    response: Response,
) -> WelfareUseView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareUseView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def operate() -> WelfareUseView:
            actor = _operator(workflow)
            hint, _ = _proposal_and_fund(workflow, group_id, proposal_id, lock=False)
            authority = _review_authority(workflow, actor, hint, lock=False)
            proposal, fund = _proposal_and_fund(workflow, group_id, proposal_id, lock=True)
            record = session.get(WelfareUseCase, case_id)
            if record is None or record.fund_id != proposal.id:
                raise JourneyError("finance_welfare_use_not_found", 404)
            choices = _decisions(session, record.id)
            side, assignment_id = authority
            interested = {record.requester_id, proposal.beneficiary_id, proposal.proposer_id}
            other_choices = [choice for choice in choices if choice.side != side]
            workflow.person_links.lock_identities(
                {*interested, actor.user_id, *(choice.reviewer_id for choice in other_choices)}
            )
            conflicts = GroupDecisionConflicts(workflow.person_links, interested)
            if conflicts.interested(actor.user_id) or any(
                conflicts.same_person(actor.user_id, choice.reviewer_id) for choice in other_choices
            ):
                raise JourneyError("finance_welfare_review_independence_required", 403)
            if _review_authority(workflow, actor, proposal, lock=True) != authority:
                raise JourneyError("finance_welfare_review_scope_denied", 403)
            if record.case_sha256 != body.case_sha256:
                raise JourneyError("finance_welfare_use_revision_conflict", 409)
            now = _now(session)
            existing = next((choice for choice in choices if choice.side == side), None)
            if existing is not None:
                if (
                    existing.reviewer_id != actor.user_id
                    or existing.reviewer_assignment_id != assignment_id
                    or existing.decision != body.decision
                ):
                    raise JourneyError("finance_welfare_review_already_recorded", 409)
                return _detail(
                    record,
                    proposal,
                    choices,
                    now,
                    settlement=session.get(WelfareSettlement, record.id),
                )
            if _status(record, proposal, choices, now) != "pending":
                raise JourneyError("finance_welfare_use_unavailable", 409)
            evidence_read_id = None
            if body.decision == "approved":
                evidence_read_id = require_review_delivery(
                    session, record, actor, side, assignment_id
                )
                _beneficiary(workflow, group_id, proposal.cbo_id, _view(proposal))
                if not _assignment_is_current(
                    workflow,
                    record.requester_id,
                    record.requester_assignment_id,
                    ScopedRole.GROUP_LEADER,
                    group_id,
                ):
                    raise JourneyError("finance_welfare_use_requester_stale", 409)
                for choice in other_choices:
                    if not _prior_review_is_current(workflow, proposal, choice, conflicts):
                        raise JourneyError("finance_welfare_review_stale", 409)
                _check_funds(
                    session,
                    proposal,
                    fund,
                    cast(UseKind, record.kind),
                    record.amount_minor,
                    prior_case_id=record.id,
                )
            if _review_authority(workflow, actor, proposal, lock=True) != authority:
                raise JourneyError("finance_welfare_review_scope_denied", 403)
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.welfare.use.decided",
                resource_type="finance_welfare_use_case",
                resource_id=record.id,
                scope_id=proposal.cbo_id if side == "cbo" else proposal.branch_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "terms_sha256": f"sha256:{record.case_sha256}",
                    "assignment_id": str(assignment_id),
                    "state": body.decision,
                    "purpose": side,
                },
            )
            decision = WelfareUseDecision(
                id=uuid4(),
                case_id=record.id,
                reviewer_id=actor.user_id,
                reviewer_assignment_id=assignment_id,
                side=side,
                decision=body.decision,
                case_sha256=record.case_sha256,
                decided_at=_now(session),
                evidence_read_id=evidence_read_id,
                audit_id=audit.id,
            )
            session.add(decision)
            session.flush()
            return _detail(record, proposal, [*choices, decision], decision.decided_at)

        return command(request, session, operate)

    return execute(request, run)
