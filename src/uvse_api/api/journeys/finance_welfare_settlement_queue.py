"""Discover dual-approved welfare cases awaiting the branch settlement action."""

from datetime import datetime
from time import monotonic
from typing import Annotated, cast
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import and_, exists, or_, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_welfare_evidence_storage import require_posting_evidence
from uvse_api.api.journeys.finance_welfare_funds import (
    EvidenceDigest,
    _beneficiary,
    _operator,
    _view,
)
from uvse_api.api.journeys.finance_welfare_settlements import _beneficiary_wallet
from uvse_api.api.journeys.finance_welfare_uses import (
    UseKind,
    _assignment_is_current,
    _check_funds,
    _decisions,
    _prior_review_is_current,
    _review_authority,
    _selected_review_scope,
)
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.welfare.models import WelfareFund, WelfareFundProposal
from uvse_api.domains.finance.welfare.settlement_models import WelfareSettlement
from uvse_api.domains.finance.welfare.use_models import WelfareUseCase, WelfareUseDecision
from uvse_api.domains.organizations.contracts import ScopedRole

router = APIRouter(
    prefix="/admin/finance/welfare",
    tags=["Welfare settlement discovery"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)


class WelfareSettlementQueueItem(Contract):
    """Only the identifiers and terms needed to resume the existing settlement POST."""

    case_id: UUID
    proposal_id: UUID
    group_id: UUID
    kind: UseKind
    amount_minor: str
    case_sha256: EvidenceDigest
    requested_at: datetime


class WelfareSettlementQueuePage(Contract):
    items: list[WelfareSettlementQueueItem]
    has_more: bool
    next_before_case_id: UUID | None


@router.get("/settlement-queue", response_model=WelfareSettlementQueuePage)
def list_welfare_settlement_queue(
    request: Request,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    before_case_id: UUID | None = None,
) -> WelfareSettlementQueuePage | JSONResponse:
    """List current dual-approved cases the selected Branch Admin approved."""
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareSettlementQueuePage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = _operator(workflow, operation="finance_welfare_settlement_queue", limit=60)

        def read() -> WelfareSettlementQueuePage:
            side, assignment_id, organization_id = _selected_review_scope(workflow, actor)
            if side != "branch":
                raise JourneyError("finance_welfare_settlement_authority_required", 403)

            branch_approval = exists(
                select(WelfareUseDecision.id).where(
                    WelfareUseDecision.case_id == WelfareUseCase.id,
                    WelfareUseDecision.side == "branch",
                    WelfareUseDecision.decision == "approved",
                    WelfareUseDecision.case_sha256 == WelfareUseCase.case_sha256,
                    WelfareUseDecision.reviewer_id == actor.user_id,
                    WelfareUseDecision.reviewer_assignment_id == assignment_id,
                )
            )
            cbo_approval = exists(
                select(WelfareUseDecision.id).where(
                    WelfareUseDecision.case_id == WelfareUseCase.id,
                    WelfareUseDecision.side == "cbo",
                    WelfareUseDecision.decision == "approved",
                    WelfareUseDecision.case_sha256 == WelfareUseCase.case_sha256,
                )
            )
            base_query = (
                select(WelfareUseCase, WelfareFundProposal, WelfareFund)
                .join(WelfareFundProposal, WelfareFundProposal.id == WelfareUseCase.fund_id)
                .join(WelfareFund, WelfareFund.proposal_id == WelfareFundProposal.id)
                .where(
                    WelfareFundProposal.branch_id == organization_id,
                    branch_approval,
                    cbo_approval,
                    ~exists(
                        select(WelfareSettlement.case_id).where(
                            WelfareSettlement.case_id == WelfareUseCase.id
                        )
                    ),
                )
            )

            def visible(
                record: WelfareUseCase, proposal: WelfareFundProposal, fund: WelfareFund
            ) -> bool:
                if session.get(WelfareSettlement, record.id, populate_existing=True) is not None:
                    return False
                group_scope = workflow.organizations.scope(proposal.group_id)
                if group_scope is None or group_scope.ancestry[:3] != (
                    proposal.group_id,
                    proposal.cbo_id,
                    proposal.branch_id,
                ):
                    return False
                try:
                    if _review_authority(workflow, actor, proposal, lock=False) != (
                        "branch",
                        assignment_id,
                    ):
                        return False
                except JourneyError:
                    return False

                choices = _decisions(session, record.id)
                approved = {
                    choice.side: choice
                    for choice in choices
                    if choice.decision == "approved" and choice.case_sha256 == record.case_sha256
                }
                branch = approved.get("branch")
                cbo = approved.get("cbo")
                if (
                    len(choices) != 2
                    or branch is None
                    or cbo is None
                    or branch.reviewer_id != actor.user_id
                    or branch.reviewer_assignment_id != assignment_id
                ):
                    return False

                conflicts = GroupDecisionConflicts(
                    workflow.person_links,
                    {record.requester_id, proposal.proposer_id, proposal.beneficiary_id},
                )
                if (
                    conflicts.interested(actor.user_id)
                    or conflicts.interested(branch.reviewer_id)
                    or conflicts.interested(cbo.reviewer_id)
                    or conflicts.same_person(branch.reviewer_id, cbo.reviewer_id)
                    or not all(
                        _prior_review_is_current(workflow, proposal, choice, conflicts, lock=False)
                        for choice in choices
                    )
                    or not _assignment_is_current(
                        workflow,
                        record.requester_id,
                        record.requester_assignment_id,
                        ScopedRole.GROUP_LEADER,
                        proposal.group_id,
                        lock=False,
                    )
                ):
                    return False

                try:
                    require_posting_evidence(session, proposal, record, cbo, branch)
                    _beneficiary(
                        workflow,
                        proposal.group_id,
                        proposal.cbo_id,
                        _view(proposal),
                        lock=False,
                    )
                    _check_funds(
                        session,
                        proposal,
                        fund,
                        cast(UseKind, record.kind),
                        record.amount_minor,
                        prior_case_id=record.id,
                    )
                    _beneficiary_wallet(session, proposal.beneficiary_id)
                except JourneyError:
                    # The queue is only a convenience. The settlement POST remains
                    # authoritative and unavailable cases must stay hidden here.
                    return False
                return True

            query = base_query
            cursor = None
            if before_case_id is not None:
                cursor = session.execute(
                    base_query.where(WelfareUseCase.id == before_case_id)
                ).one_or_none()
                if cursor is None or not visible(*cursor):
                    raise JourneyError("finance_welfare_use_not_found", 404)
                cursor_record = cursor[0]
                query = query.where(
                    or_(
                        WelfareUseCase.requested_at < cursor_record.requested_at,
                        and_(
                            WelfareUseCase.requested_at == cursor_record.requested_at,
                            WelfareUseCase.id < before_case_id,
                        ),
                    )
                )

            rows = session.execute(
                query.order_by(WelfareUseCase.requested_at.desc(), WelfareUseCase.id.desc())
                .limit(1001)
                .execution_options(yield_per=50, populate_existing=True)
            )
            page_rows: list[tuple[WelfareUseCase, WelfareFundProposal, WelfareFund]] = []
            items: list[WelfareSettlementQueueItem] = []
            has_more = False
            scan_deadline = monotonic() + 5
            for scanned, row in enumerate(rows, start=1):
                if scanned > 1000 or monotonic() >= scan_deadline:
                    raise JourneyError("finance_welfare_settlement_queue_busy", 503)
                record, proposal, fund = row
                if not visible(record, proposal, fund):
                    continue
                if len(items) == limit:
                    has_more = True
                    break
                page_rows.append(row)
                items.append(
                    WelfareSettlementQueueItem(
                        case_id=record.id,
                        proposal_id=proposal.id,
                        group_id=proposal.group_id,
                        kind=cast(UseKind, record.kind),
                        amount_minor=str(record.amount_minor),
                        case_sha256=record.case_sha256,
                        requested_at=record.requested_at,
                    )
                )
            rows.close()

            for record, proposal, _ in page_rows:
                refreshed = session.get(WelfareFund, proposal.id, populate_existing=True)
                if refreshed is None or not visible(record, proposal, refreshed):
                    raise JourneyError("finance_welfare_settlement_queue_changed", 409)
            if _selected_review_scope(workflow, actor) != (side, assignment_id, organization_id):
                raise JourneyError("finance_welfare_settlement_authority_required", 403)
            return WelfareSettlementQueuePage(
                items=items,
                has_more=has_more,
                next_before_case_id=items[-1].case_id if has_more and items else None,
            )

        return command(request, session, read)

    return execute(request, run)
