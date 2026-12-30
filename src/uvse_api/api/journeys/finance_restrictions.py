"""Member-facing financial eligibility status and shared request enforcement context."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.compliance.contracts import get_kyc_snapshot, kyc_verification_applies
from uvse_api.domains.finance.policies.debit_limits import lock_member_wallet_for_movement
from uvse_api.domains.finance.policies.eligibility import (
    MemberEligibilityStatus,
    evaluate_member_eligibility,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.organizations.contracts import (
    MembershipSnapshot,
    OrganizationKind,
    OrganizationScope,
)

BlockerCode = Literal["kyc", "activation_fee"]
NextStepCode = Literal["complete_kyc", "pay_activation_fee"]

router = APIRouter(
    tags=["Finance eligibility"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 429, 503)},
)


@dataclass(frozen=True, slots=True)
class SelectedMemberEligibility:
    """Current member scope and its effective eligibility evaluation."""

    branch_organization_id: UUID
    membership: MembershipSnapshot
    status: MemberEligibilityStatus
    evaluated_at: datetime


class MemberFinanceEligibilityResponse(Contract):
    branch_organization_id: UUID
    policy_id: UUID | None
    effective_at: datetime | None
    restricted: bool
    kyc_required: bool
    kyc_satisfied: bool
    activation_fee_required: bool
    activation_fee_satisfied: bool
    blockers: list[BlockerCode]
    next_steps: list[NextStepCode]


def selected_member_eligibility(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    *,
    now: datetime,
    lock: bool = False,
) -> SelectedMemberEligibility:
    """Resolve current Branch policy and member satisfaction using the authenticated scope."""
    membership = _selected_member_scope(workflow, actor, now, lock=lock)
    return member_eligibility_for_membership(workflow, membership, now=now, lock=lock)


def member_finance_branch_scope(
    workflow: CompletionWorkflow, membership: MembershipSnapshot, *, lock: bool = False
) -> OrganizationScope:
    """Resolve the current policy Branch from the member's validated CBO."""
    cbo_scope = workflow.organizations.scope(membership.cbo_id, lock=lock)
    if cbo_scope is None or cbo_scope.kind != OrganizationKind.CBO or len(cbo_scope.ancestry) < 2:
        raise JourneyError("finance_eligibility_scope_unavailable", 503)
    branch_scope = workflow.organizations.scope(cbo_scope.ancestry[1], lock=lock)
    if (
        branch_scope is None
        or branch_scope.kind != OrganizationKind.BRANCH
        or branch_scope.foundation_id != cbo_scope.foundation_id
    ):
        raise JourneyError("finance_eligibility_scope_unavailable", 503)
    return branch_scope


def member_eligibility_for_membership(
    workflow: CompletionWorkflow,
    membership: MembershipSnapshot,
    *,
    now: datetime | None,
    lock: bool = False,
) -> SelectedMemberEligibility:
    """Evaluate one already-authorized membership without changing actor capacity."""
    branch_id = member_finance_branch_scope(workflow, membership, lock=lock).organization_id
    try:
        kyc = get_kyc_snapshot(workflow.session, membership.user_id, lock=lock)
        if now is None:
            now = workflow.session.execute(select(func.clock_timestamp())).scalar_one()
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
        status = evaluate_member_eligibility(
            workflow.session,
            membership=membership,
            branch_organization_id=branch_id,
            kyc_verified_for_scope=kyc_verification_applies(
                workflow.session,
                kyc,
                user_id=membership.user_id,
                membership_id=membership.id,
                organization_id=membership.scope.organization_id,
            ),
            now=now,
        )
    except ValueError:
        raise JourneyError("finance_eligibility_state_unavailable", 503) from None
    return SelectedMemberEligibility(branch_id, membership, status, now)


def revalidate_member_movement_scope(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    expected: MembershipSnapshot,
) -> MembershipSnapshot:
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    now: datetime = workflow.session.execute(select(func.clock_timestamp())).scalar_one()
    current = _selected_member_scope(workflow, actor, now, lock=True)
    if current.id != expected.id or current.scope.ancestry != expected.scope.ancestry:
        raise JourneyError("finance_wallet_scope_denied", 403)
    return current


def admit_member_wallet_movement(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    expected: MembershipSnapshot,
) -> tuple[FinanceWallet, SelectedMemberEligibility]:
    """Authorize a new movement against the member and policy after wallet lock waits."""
    try:
        wallet = lock_member_wallet_for_movement(workflow.session, actor.user_id)
    except ValueError as error:
        if str(error) != "finance_wallet_unavailable":
            raise
        raise JourneyError("finance_wallet_unavailable", 409) from None
    membership = revalidate_member_movement_scope(workflow, actor, expected)
    eligibility = member_eligibility_for_membership(workflow, membership, now=None, lock=True)
    if eligibility.status.restricted:
        raise JourneyError(
            "finance_member_restricted",
            403,
            blockers=list(eligibility.status.pending_requirements),
        )
    return wallet, eligibility


def eligibility_response(
    selected: SelectedMemberEligibility,
) -> MemberFinanceEligibilityResponse:
    status = selected.status
    next_step_by_blocker: dict[BlockerCode, NextStepCode] = {
        "kyc": "complete_kyc",
        "activation_fee": "pay_activation_fee",
    }
    blockers = list(status.pending_requirements)
    return MemberFinanceEligibilityResponse(
        branch_organization_id=selected.branch_organization_id,
        policy_id=status.policy_id,
        effective_at=status.effective_at,
        restricted=status.restricted,
        kyc_required=status.kyc_required,
        kyc_satisfied=status.kyc_satisfied,
        activation_fee_required=status.activation_fee_required,
        activation_fee_satisfied=status.activation_fee_satisfied,
        blockers=blockers,
        next_steps=[next_step_by_blocker[blocker] for blocker in blockers],
    )


@router.get("/client/finance/eligibility", response_model=MemberFinanceEligibilityResponse)
def read_client_finance_eligibility(
    request: Request, response: Response
) -> MemberFinanceEligibilityResponse | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> MemberFinanceEligibilityResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_eligibility_read", str(actor.user_id), limit=30)

        def read() -> MemberFinanceEligibilityResponse:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            selected = selected_member_eligibility(workflow, actor, now=now)
            return eligibility_response(selected)

        return command(request, session, read)

    return execute(request, run)
