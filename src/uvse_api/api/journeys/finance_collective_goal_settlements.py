"""Settle an approved collective goal installment in the local sandbox ledger."""

from datetime import datetime
from hashlib import sha256
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, StrictInt
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_collective_goal_evidence_storage import (
    require_installment_evidence,
    require_plan_evidence,
)
from uvse_api.api.journeys.finance_collective_goal_installment_service import (
    budget_reserved,
    lock_installment_authority,
)
from uvse_api.api.journeys.finance_collective_goal_installments import _ADMIN, _row
from uvse_api.api.journeys.finance_collective_goal_plans import Digest, _clock, _sandbox
from uvse_api.api.journeys.finance_contribution_programs import IdempotencyKey
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.collective_installment_models import (
    CollectiveGoalInstallmentDecision,
)
from uvse_api.domains.finance.contribution_programs.collective_installment_settlement_models import (
    COLLECTIVE_INSTALLMENT_JOURNAL,
    CollectiveGoalInstallmentSettlement,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionEscrowAccount,
    ContributionPaymentAllocation,
    ContributionRefund,
)
from uvse_api.domains.finance.contribution_programs.service import reconcile_contribution_cycle
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    tags=["Collective goal installment settlement"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 503)},
)


class SettlementRequest(Contract):
    expected_version: Annotated[StrictInt, Field(ge=2, le=2)]
    terms_digest: Digest
    cycle_id: UUID


class SettlementReceipt(Contract):
    installment_id: UUID
    goal_id: UUID
    plan_id: UUID
    cycle_id: UUID
    journal_batch_id: UUID
    amount_minor: str
    currency: Literal["KES"] = "KES"
    state: Literal["posted"] = "posted"
    terms_digest: Digest
    posted_at: datetime


def _receipt(
    posted: CollectiveGoalInstallmentSettlement, goal_id: UUID, plan_id: UUID, terms_digest: str
) -> SettlementReceipt:
    return SettlementReceipt(
        installment_id=posted.installment_id,
        goal_id=goal_id,
        plan_id=plan_id,
        cycle_id=posted.cycle_id,
        journal_batch_id=posted.journal_batch_id,
        amount_minor=str(posted.amount_minor),
        terms_digest=terms_digest,
        posted_at=posted.posted_at,
    )


def _custody(
    workflow: RequestWorkflow, goal_id: UUID, cycle_id: UUID, *, amount_minor: int
) -> ContributionEscrowAccount:
    session = workflow.session
    cycle = session.scalar(
        select(ContributionCycle)
        .where(ContributionCycle.program_id == goal_id)
        .order_by(ContributionCycle.cycle_number.desc())
        .limit(1)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if (
        cycle is None
        or cycle.id != cycle_id
        or cycle.currency != "KES"
        or cycle.state not in {"active", "completion_requested", "release_pending", "expired"}
        or cycle.escrow_account_id is None
    ):
        raise JourneyError("finance_collective_installment_cycle_unavailable", 409)
    escrow = session.get(ContributionEscrowAccount, cycle.escrow_account_id, populate_existing=True)
    if (
        escrow is None
        or escrow.goal_program_id != goal_id
        or escrow.state != "active"
        or escrow.currency != "KES"
    ):
        raise JourneyError("finance_collective_installment_custody_unavailable", 409)
    refund_id = session.scalar(
        select(ContributionRefund.id)
        .join(
            ContributionPaymentAllocation,
            ContributionPaymentAllocation.id == ContributionRefund.payment_allocation_id,
        )
        .where(ContributionPaymentAllocation.cycle_id == cycle.id)
        .limit(1)
    )
    if refund_id is not None:
        raise JourneyError("finance_collective_installment_custody_encumbered", 409)
    try:
        available = reconcile_contribution_cycle(
            session, cycle_id=cycle.id, authority=workflow.organizations
        )
    except ValueError as error:
        raise JourneyError("finance_collective_installment_reconciliation_required", 409) from error
    if available < amount_minor:
        raise JourneyError("finance_collective_installment_insufficient_custody", 409)
    return escrow


def _beneficiary_wallet(
    session: Session, beneficiary_id: UUID | None, custody_ledger_id: UUID
) -> FinanceWallet:
    unavailable = "finance_collective_installment_beneficiary_wallet_required"
    if beneficiary_id is None:
        raise JourneyError(unavailable, 409)
    hint = session.execute(
        select(FinanceWallet.id, FinanceWallet.ledger_account_id).where(
            FinanceWallet.identity_id == beneficiary_id
        )
    ).one_or_none()
    if hint is None or hint.ledger_account_id == custody_ledger_id:
        raise JourneyError(unavailable, 409)

    # Follow journal posting's chart-before-wallet order. Yield if a competing
    # wallet operation already holds a row instead of waiting with the goal locked.
    accounts = {
        account.id: account
        for account in session.scalars(
            select(FinanceAccount)
            .where(FinanceAccount.id.in_((custody_ledger_id, hint.ledger_account_id)))
            .order_by(FinanceAccount.id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    }
    destination = accounts.get(hint.ledger_account_id)
    wallet = session.scalar(
        select(FinanceWallet)
        .where(FinanceWallet.id == hint.id)
        .with_for_update(nowait=True)
        .execution_options(populate_existing=True)
    )
    if (
        destination is None
        or destination.code != f"wallet:identity:{beneficiary_id}:personal"
        or destination.state != "active"
        or destination.currency != "KES"
        or destination.account_type != "liability"
        or destination.normal_side != "credit"
        or wallet is None
        or wallet.ledger_account_id != destination.id
        or not wallet.is_active_personal_for(beneficiary_id)
    ):
        raise JourneyError(unavailable, 409)
    return wallet


@router.post(f"{_ADMIN}/{{installment_id}}/settlement", response_model=SettlementReceipt)
def settle_collective_goal_installment(
    goal_id: UUID,
    plan_id: UUID,
    installment_id: UUID,
    body: SettlementRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> SettlementReceipt | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> SettlementReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        _sandbox(workflow)
        workflow.budget("collective_installment_settlement", str(actor.user_id), limit=20)

        def settle() -> SettlementReceipt:
            row = _row(session, goal_id, plan_id, installment_id)
            authority = lock_installment_authority(
                workflow, actor, goal_id, plan_id, installment=row
            )
            assignment_id = authority.assignment_id
            assert assignment_id is not None
            if row.terms_digest != body.terms_digest:
                raise JourneyError("finance_collective_installment_terms_changed", 409)
            decision = session.get(CollectiveGoalInstallmentDecision, row.id)
            if decision is None or decision.decision != "approve":
                raise JourneyError("finance_collective_installment_approval_required", 409)
            if (
                decision.reviewer_id != actor.user_id
                or decision.reviewer_assignment_id != assignment_id
            ):
                raise JourneyError(
                    "finance_collective_installment_execution_authority_required", 403
                )

            def persist(current: Session) -> StoredResult:
                posted = current.get(CollectiveGoalInstallmentSettlement, row.id)
                if posted is not None:
                    if posted.cycle_id != body.cycle_id:
                        raise JourneyError("finance_collective_installment_cycle_unavailable", 409)
                    return StoredResult(
                        200,
                        _receipt(posted, goal_id, plan_id, row.terms_digest).model_dump(
                            mode="json"
                        ),
                    )

                require_plan_evidence(current, authority.plan)
                require_installment_evidence(current, row)
                if budget_reserved(current, authority.plan) > authority.plan.budget_minor:
                    raise JourneyError("finance_collective_installment_budget_exceeded", 409)
                escrow = _custody(workflow, goal_id, body.cycle_id, amount_minor=row.amount_minor)
                beneficiary_id = authority.plan.beneficiary_identity_id
                wallet = _beneficiary_wallet(current, beneficiary_id, escrow.ledger_account_id)
                material = ":".join(
                    str(value)
                    for value in (
                        "uvse.collective.installment.settlement.v1",
                        row.id,
                        decision.audit_record_id,
                        actor.user_id,
                        assignment_id,
                        row.terms_digest,
                        body.cycle_id,
                        escrow.id,
                        beneficiary_id,
                        wallet.id,
                        wallet.ledger_account_id,
                        row.amount_minor,
                    )
                )
                now = _clock(current)
                audit = append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.collective_installment.posted",
                    resource_type="finance_collective_installment",
                    resource_id=row.id,
                    scope_id=authority.plan.organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={
                        "amount_minor": row.amount_minor,
                        "version": authority.plan.revision,
                        "terms_sha256": f"sha256:{sha256(material.encode('ascii')).hexdigest()}",
                        "state": "posted",
                    },
                )
                try:
                    batch_id = post_journal(
                        current,
                        source_type=COLLECTIVE_INSTALLMENT_JOURNAL,
                        source_id=row.id,
                        audit_record_id=audit.id,
                        posted_at=now,
                        lines=(
                            JournalLine(escrow.ledger_account_id, "debit", row.amount_minor),
                            JournalLine(wallet.ledger_account_id, "credit", row.amount_minor),
                        ),
                    )
                except ValueError as error:
                    raise JourneyError(
                        "finance_collective_installment_ledger_unavailable", 409
                    ) from error
                posted = CollectiveGoalInstallmentSettlement(
                    installment_id=row.id,
                    cycle_id=body.cycle_id,
                    escrow_account_id=escrow.id,
                    beneficiary_wallet_id=wallet.id,
                    beneficiary_ledger_account_id=wallet.ledger_account_id,
                    amount_minor=row.amount_minor,
                    journal_batch_id=batch_id,
                    audit_record_id=audit.id,
                    posted_at=now,
                )
                current.add(posted)
                current.flush()
                enqueue(
                    current,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="finance_collective_installment",
                    resource_id=row.id,
                )
                return StoredResult(
                    200,
                    _receipt(posted, goal_id, plan_id, row.terms_digest).model_dump(mode="json"),
                )

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.collective_goal.installment.settlement",
                    key=key,
                    payload={
                        "goal_id": str(goal_id),
                        "plan_id": str(plan_id),
                        "installment_id": str(row.id),
                        "assignment_id": str(assignment_id),
                        **body.model_dump(mode="json"),
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            final = lock_installment_authority(workflow, actor, goal_id, plan_id, installment=row)
            if (
                final.assignment_id != assignment_id
                or final.plan.id != authority.plan.id
                or workflow.actor(Audience.ADMIN, business=True) != actor
            ):
                raise JourneyError(
                    "finance_collective_installment_execution_authority_required", 403
                )
            posted = session.get(
                CollectiveGoalInstallmentSettlement, row.id, populate_existing=True
            )
            if posted is None:
                raise JourneyError("finance_collective_installment_receipt_unavailable", 409)
            receipt = _receipt(posted, goal_id, plan_id, row.terms_digest)
            if receipt != SettlementReceipt.model_validate(stored.body):
                raise JourneyError("finance_collective_installment_receipt_unavailable", 409)
            return receipt

        return command(request, session, settle)

    return execute(request, run)
