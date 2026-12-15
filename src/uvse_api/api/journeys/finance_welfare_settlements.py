"""Post a fully approved welfare case into its named member's wallet."""

from datetime import datetime
from hashlib import sha256
from typing import Literal, cast
from uuid import UUID

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_welfare_evidence_storage import (
    read_evidence,
    require_posting_evidence,
)
from uvse_api.api.journeys.finance_welfare_funds import (
    EvidenceDigest,
    IdempotencyKey,
    _beneficiary,
    _now,
    _operator,
    _view,
)
from uvse_api.api.journeys.finance_welfare_uses import (
    WELFARE_USES_PATH,
    UseKind,
    _assignment_is_current,
    _check_funds,
    _decisions,
    _proposal_and_fund,
    _review_authority,
)
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.finance.welfare.settlement_models import (
    WELFARE_SETTLEMENT_SOURCE,
    WelfareSettlement,
)
from uvse_api.domains.finance.welfare.use_models import WelfareUseCase
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.organizations.contracts import ScopedRole
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    prefix=WELFARE_USES_PATH,
    tags=["Welfare fund settlement"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)


class WelfareSettlementRequest(Contract):
    case_sha256: EvidenceDigest


class WelfareSettlementReceipt(Contract):
    case_id: UUID
    proposal_id: UUID
    kind: UseKind
    case_sha256: EvidenceDigest
    amount_minor: str
    currency: Literal["KES"] = "KES"
    state: Literal["posted"] = "posted"
    journal_batch_id: UUID
    posted_at: datetime


def _beneficiary_wallet(session: Session, beneficiary_id: UUID) -> FinanceWallet:
    wallet = session.scalar(
        select(FinanceWallet)
        .where(FinanceWallet.identity_id == beneficiary_id)
        .execution_options(populate_existing=True)
    )
    account = (
        session.get(FinanceAccount, wallet.ledger_account_id, populate_existing=True)
        if wallet
        else None
    )
    if (
        wallet is None
        or not wallet.is_active_personal_for(beneficiary_id)
        or account is None
        or account.code != f"wallet:identity:{beneficiary_id}:personal"
        or (account.account_type, account.normal_side, account.currency, account.state)
        != ("liability", "credit", "KES", "active")
    ):
        raise JourneyError("finance_welfare_beneficiary_wallet_required", 409)
    return wallet


def _receipt(posted: WelfareSettlement, record: WelfareUseCase) -> WelfareSettlementReceipt:
    return WelfareSettlementReceipt(
        case_id=posted.case_id,
        proposal_id=posted.fund_id,
        kind=cast(UseKind, record.kind),
        case_sha256=record.case_sha256,
        amount_minor=str(posted.amount_minor),
        journal_batch_id=posted.journal_batch_id,
        posted_at=posted.posted_at,
    )


@router.post("/{case_id}/settlement", response_model=WelfareSettlementReceipt)
def settle_welfare_use(
    group_id: UUID,
    proposal_id: UUID,
    case_id: UUID,
    body: WelfareSettlementRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> WelfareSettlementReceipt | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareSettlementReceipt | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def operate() -> WelfareSettlementReceipt:
            actor = _operator(workflow)
            proposal_hint, _ = _proposal_and_fund(workflow, group_id, proposal_id, lock=False)
            authority = _review_authority(workflow, actor, proposal_hint, lock=False)
            if authority[0] != "branch":
                raise JourneyError("finance_welfare_settlement_authority_required", 403)
            proposal, fund = _proposal_and_fund(workflow, group_id, proposal_id, lock=True)
            record = session.get(WelfareUseCase, case_id)
            if record is None or record.fund_id != proposal.id:
                workflow.person_links.lock_identities((actor.user_id,))
                _review_authority(workflow, actor, proposal, lock=True)
                raise JourneyError("finance_welfare_use_not_found", 404)
            choices = _decisions(session, case_id)
            interested = {record.requester_id, proposal.proposer_id, proposal.beneficiary_id}
            workflow.person_links.lock_identities(
                {*interested, actor.user_id, *(decision.reviewer_id for decision in choices)}
            )
            if _review_authority(workflow, actor, proposal, lock=True) != authority:
                raise JourneyError("finance_welfare_settlement_authority_required", 403)
            conflicts = GroupDecisionConflicts(workflow.person_links, interested)
            if conflicts.interested(actor.user_id):
                raise JourneyError("finance_welfare_review_independence_required", 403)
            if record.case_sha256 != body.case_sha256:
                raise JourneyError("finance_welfare_use_revision_conflict", 409)
            approved = {
                decision.side: decision
                for decision in choices
                if decision.decision == "approved" and decision.case_sha256 == record.case_sha256
            }
            branch = approved.get("branch")
            cbo = approved.get("cbo")
            if branch is not None and (
                branch.reviewer_id != actor.user_id or branch.reviewer_assignment_id != authority[1]
            ):
                raise JourneyError("finance_welfare_settlement_authority_required", 403)
            if branch is None or cbo is None:
                raise JourneyError("finance_welfare_dual_approval_required", 409)

            def require_live_authority(*, new_payment: bool) -> None:
                if (
                    conflicts.interested(branch.reviewer_id)
                    or conflicts.interested(cbo.reviewer_id)
                    or conflicts.same_person(branch.reviewer_id, cbo.reviewer_id)
                ):
                    raise JourneyError("finance_welfare_review_independence_required", 403)
                if (
                    workflow.actor(Audience.ADMIN, business=True) != actor
                    or _review_authority(workflow, actor, proposal, lock=True) != authority
                ):
                    raise JourneyError("finance_welfare_settlement_authority_required", 403)
                if new_payment:
                    _beneficiary(workflow, group_id, proposal.cbo_id, _view(proposal))
                    if not _assignment_is_current(
                        workflow,
                        record.requester_id,
                        record.requester_assignment_id,
                        ScopedRole.GROUP_LEADER,
                        group_id,
                    ):
                        raise JourneyError("finance_welfare_use_requester_stale", 409)
                    if not _assignment_is_current(
                        workflow,
                        cbo.reviewer_id,
                        cbo.reviewer_assignment_id,
                        ScopedRole.CBO_ADMIN,
                        proposal.cbo_id,
                    ):
                        raise JourneyError("finance_welfare_review_stale", 409)

            def persist(current: Session) -> StoredResult:
                posted = current.get(WelfareSettlement, case_id)
                if posted is not None:
                    return StoredResult(200, _receipt(posted, record).model_dump(mode="json"))

                require_live_authority(new_payment=True)
                require_posting_evidence(current, proposal, record, cbo, branch)
                read_evidence(workflow, proposal, record)
                _check_funds(
                    current,
                    proposal,
                    fund,
                    cast(UseKind, record.kind),
                    record.amount_minor,
                    prior_case_id=record.id,
                )
                wallet = _beneficiary_wallet(current, proposal.beneficiary_id)
                wallet_id, wallet_account_id = wallet.id, wallet.ledger_account_id
                digest = sha256(
                    "\0".join(
                        str(part)
                        for part in (
                            "uvse.welfare.settlement.v1",
                            proposal.id,
                            record.id,
                            record.case_sha256,
                            record.audit_id,
                            cbo.audit_id,
                            branch.audit_id,
                            authority[1],
                            proposal.beneficiary_id,
                            wallet.id,
                            wallet.ledger_account_id,
                            record.amount_minor,
                        )
                    ).encode("ascii")
                ).hexdigest()
                now = _now(current)
                audit = append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.welfare.use.settled",
                    resource_type="finance_welfare_use_case",
                    resource_id=record.id,
                    scope_id=proposal.branch_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={
                        "terms_sha256": f"sha256:{digest}",
                        "assignment_id": str(authority[1]),
                        "amount_minor": record.amount_minor,
                        "state": "posted",
                    },
                )
                try:
                    journal_id = post_journal(
                        current,
                        source_type=WELFARE_SETTLEMENT_SOURCE,
                        source_id=record.id,
                        audit_record_id=audit.id,
                        posted_at=now,
                        lines=(
                            JournalLine(fund.ledger_account_id, "debit", record.amount_minor),
                            JournalLine(wallet.ledger_account_id, "credit", record.amount_minor),
                        ),
                    )
                except ValueError as error:
                    raise JourneyError(
                        "finance_welfare_settlement_ledger_unavailable", 409
                    ) from error
                confirmed = _beneficiary_wallet(current, proposal.beneficiary_id)
                if (confirmed.id, confirmed.ledger_account_id) != (wallet_id, wallet_account_id):
                    raise JourneyError("finance_welfare_beneficiary_wallet_required", 409)
                require_live_authority(new_payment=True)
                if record.kind == "payout" and _now(current) >= proposal.closes_at:
                    raise JourneyError("finance_welfare_fund_closed", 409)
                posted = WelfareSettlement(
                    case_id=record.id,
                    fund_id=fund.proposal_id,
                    cbo_decision_id=cbo.id,
                    branch_decision_id=branch.id,
                    wallet_id=wallet_id,
                    wallet_ledger_account_id=wallet_account_id,
                    amount_minor=record.amount_minor,
                    posted_at=now,
                    journal_batch_id=journal_id,
                    audit_id=audit.id,
                )
                current.add(posted)
                current.flush()
                enqueue(
                    current,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="finance_welfare_use_case",
                    resource_id=record.id,
                )
                return StoredResult(200, _receipt(posted, record).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.welfare.use.settlement",
                    key=key,
                    payload={
                        "proposal_id": str(proposal.id),
                        "case_id": str(case_id),
                        "case_sha256": record.case_sha256,
                        "assignment_id": str(authority[1]),
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            require_live_authority(new_payment=False)
            posted = session.get(WelfareSettlement, case_id, populate_existing=True)
            if posted is None:
                raise JourneyError("finance_welfare_settlement_receipt_unavailable", 409)
            receipt = _receipt(posted, record)
            if receipt != WelfareSettlementReceipt.model_validate(stored.body):
                raise JourneyError("finance_welfare_settlement_receipt_unavailable", 409)
            return receipt

        return command(request, session, operate)

    return execute(request, run)
