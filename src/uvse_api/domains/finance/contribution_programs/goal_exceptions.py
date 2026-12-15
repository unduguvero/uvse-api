"""Owner-requested personal-goal exceptions with one exact Branch decision."""

import hashlib
import json
from collections.abc import Callable
from datetime import datetime
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCloseoutRequest,
    ContributionCycle,
    ContributionEscrowAccount,
    ContributionExtensionRequest,
    ContributionGoalException,
    ContributionGoalWithdrawal,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionProgram,
    ContributionRefund,
)
from uvse_api.domains.finance.contribution_programs.service import (
    PERSONAL_GOAL_ANNUAL_WITHDRAWAL_LIMIT,
    _goal_withdrawal_accounts,
    _lock_personal_goal_withdrawal_quota,
    _post_goal_withdrawal,
    _require_personal_goal_withdrawal_cycle,
    personal_goal_withdrawal_year,
    reconcile_contribution_cycle,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.organizations.contracts import OrganizationAuthority
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue

GOAL_EXCEPTION_RESOURCE = "contribution_goal_exception"
type ExceptionKind = Literal["withdrawal", "close"]
type Decision = Literal["approve", "decline"]


def lock_goal_cycle(
    session: Session, cycle_id: UUID
) -> tuple[ContributionProgram, ContributionCycle]:
    """Lock in the same program then cycle order as ordinary finance commands."""
    require_transaction(session)
    program_id = session.scalar(
        select(ContributionCycle.program_id).where(ContributionCycle.id == cycle_id)
    )
    program = (
        session.get(ContributionProgram, program_id, with_for_update=True, populate_existing=True)
        if program_id is not None
        else None
    )
    cycle = session.get(ContributionCycle, cycle_id, with_for_update=True, populate_existing=True)
    if program is None or cycle is None or cycle.program_id != program.id:
        raise LookupError("finance_goal_exception_unavailable")
    return program, cycle


def _exception_assets(
    session: Session,
    *,
    program: ContributionProgram,
    cycle: ContributionCycle,
    kind: str,
    owner_id: UUID,
    custody_branch_id: UUID,
    amount_minor: int,
) -> tuple[ContributionEscrowAccount, FinanceWallet]:
    _require_personal_goal_withdrawal_cycle(
        session,
        program=program,
        cycle=cycle,
        member_identity_id=owner_id,
        allowed_states=("active", "expired") if kind == "close" else ("active",),
    )
    if (
        type(amount_minor) is not int
        or not 1 <= amount_minor <= MAX_MINOR_UNITS
        or amount_minor > cycle.collected_minor
        or (kind == "close" and amount_minor != cycle.collected_minor)
    ):
        raise ValueError("finance_goal_exception_amount_unavailable")
    if kind == "withdrawal" and amount_minor == cycle.collected_minor:
        raise ValueError("finance_goal_exception_explicit_close_required")

    escrow, wallet = _goal_withdrawal_accounts(session, cycle=cycle, member_identity_id=owner_id)
    if escrow.branch_organization_id != custody_branch_id:
        raise ValueError("finance_goal_exception_scope_changed")

    payment = ContributionPaymentAllocation
    participant = ContributionParticipation
    other_claim = session.scalar(
        select(payment.id)
        .join(participant, participant.id == payment.participation_id)
        .where(
            payment.cycle_id == cycle.id,
            or_(
                payment.payer_identity_id != owner_id,
                payment.source_wallet_id != wallet.id,
                payment.escrow_account_id != escrow.id,
                payment.program_id != program.id,
                participant.program_id != program.id,
                participant.identity_id.is_distinct_from(owner_id),
                participant.target_type != "member",
            ),
        )
        .limit(1)
    )
    if (
        other_claim is not None
        or session.scalar(
            select(ContributionGoalWithdrawal.id)
            .where(
                ContributionGoalWithdrawal.cycle_id == cycle.id,
                or_(
                    ContributionGoalWithdrawal.member_identity_id != owner_id,
                    ContributionGoalWithdrawal.destination_wallet_id != wallet.id,
                ),
            )
            .limit(1)
        )
        is not None
    ):
        raise ValueError("finance_goal_exception_source_claim_unresolved")

    pending_refund = session.scalar(
        select(ContributionRefund.id)
        .join(payment, payment.id == ContributionRefund.payment_allocation_id)
        .where(
            payment.cycle_id == cycle.id,
            ContributionRefund.state.in_(("pending_approval", "approved")),
        )
        .limit(1)
    )
    pending_closeout = session.scalar(
        select(ContributionCloseoutRequest.id)
        .where(
            ContributionCloseoutRequest.cycle_id == cycle.id,
            ContributionCloseoutRequest.state.in_(("pending", "approved")),
        )
        .limit(1)
    )
    pending_extension = session.scalar(
        select(ContributionExtensionRequest.id)
        .where(
            ContributionExtensionRequest.cycle_id == cycle.id,
            ContributionExtensionRequest.state == "pending",
        )
        .limit(1)
    )
    if any(item is not None for item in (pending_refund, pending_closeout, pending_extension)):
        raise ValueError("finance_goal_exception_settlement_pending")

    if kind == "close" and (
        session.scalar(
            select(ContributionParticipation.id)
            .where(
                ContributionParticipation.program_id == program.id,
                ContributionParticipation.identity_id.is_distinct_from(owner_id),
                ContributionParticipation.state.not_in(("declined", "removed")),
            )
            .limit(1)
        )
        is not None
        or session.scalar(
            select(ContributionCycle.id)
            .where(
                ContributionCycle.program_id == program.id,
                ContributionCycle.id != cycle.id,
                or_(
                    ContributionCycle.collected_minor != 0,
                    ContributionCycle.state.not_in(("completed", "cancelled", "expired")),
                ),
            )
            .limit(1)
        )
        is not None
    ):
        raise ValueError("finance_goal_exception_source_claim_unresolved")
    return escrow, wallet


def _require_exhausted(
    session: Session, *, owner_id: UUID, now: datetime, timezone_name: str
) -> int:
    year = personal_goal_withdrawal_year(session, now=now, timezone_name=timezone_name)
    quota = _lock_personal_goal_withdrawal_quota(
        session, member_identity_id=owner_id, calendar_year=year
    )
    if quota.withdrawal_count < PERSONAL_GOAL_ANNUAL_WITHDRAWAL_LIMIT:
        raise ValueError("finance_goal_exception_allowance_available")
    return year


def _record_case_audit(
    session: Session,
    case: ContributionGoalException,
    *,
    actor_id: UUID,
    action: Literal["requested", "approved", "declined"],
    request_id: UUID,
) -> UUID:
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action=f"finance.contribution.goal_exception_{action}",
        resource_type=GOAL_EXCEPTION_RESOURCE,
        resource_id=case.id,
        scope_id=case.branch_id,
        request_id=request_id,
        outcome="success",
        details={
            "amount_minor": case.amount_minor,
            "cycle_version": case.cycle_version,
            "terms_sha256": f"sha256:{case.terms_digest}",
            "purpose": case.kind,
        },
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type=GOAL_EXCEPTION_RESOURCE,
        resource_id=case.id,
    )
    return audit.id


def request_goal_exception(
    session: Session,
    *,
    program: ContributionProgram,
    cycle: ContributionCycle,
    owner_id: UUID,
    membership_id: UUID,
    member_scope_id: UUID,
    branch_id: UUID,
    custody_branch_id: UUID | None = None,
    kind: ExceptionKind,
    amount_minor: int,
    expected_cycle_version: int,
    timezone_name: str,
    reason: str,
    request_id: UUID,
    authority: OrganizationAuthority,
    recheck_owner: Callable[[], datetime],
) -> ContributionGoalException:
    if cycle.version != expected_cycle_version:
        raise ValueError("finance_goal_exception_terms_changed")
    clock = recheck_owner()
    year = _require_exhausted(session, owner_id=owner_id, now=clock, timezone_name=timezone_name)
    escrow, wallet = _exception_assets(
        session,
        program=program,
        cycle=cycle,
        kind=kind,
        owner_id=owner_id,
        custody_branch_id=custody_branch_id or branch_id,
        amount_minor=amount_minor,
    )
    if (
        reconcile_contribution_cycle(session, cycle_id=cycle.id, authority=authority)
        != cycle.collected_minor
    ):
        raise ValueError("finance_goal_withdrawal_balance_mismatch")
    clock = recheck_owner()
    if personal_goal_withdrawal_year(session, now=clock, timezone_name=timezone_name) != year:
        raise ValueError("finance_goal_exception_terms_changed")
    exact_terms = (
        "uvse.goal-exception.v1",
        str(program.id),
        program.version,
        str(cycle.id),
        cycle.version,
        str(owner_id),
        str(membership_id),
        str(member_scope_id),
        str(branch_id),
        str(escrow.id),
        str(wallet.id),
        str(amount_minor),
        str(cycle.collected_minor),
        kind,
        year,
        timezone_name,
        reason,
    )
    row = ContributionGoalException(
        id=uuid4(),
        program_id=program.id,
        cycle_id=cycle.id,
        member_identity_id=owner_id,
        membership_id=membership_id,
        member_scope_id=member_scope_id,
        branch_id=branch_id,
        escrow_id=escrow.id,
        wallet_id=wallet.id,
        program_version=program.version,
        cycle_version=cycle.version,
        amount_minor=amount_minor,
        original_balance_minor=cycle.collected_minor,
        calendar_year=year,
        timezone_name=timezone_name,
        kind=kind,
        reason=reason,
        terms_digest=hashlib.sha256(
            json.dumps(exact_terms, separators=(",", ":")).encode()
        ).hexdigest(),
        requested_at=clock,
        state="pending",
    )
    row.audit_record_id = _record_case_audit(
        session, row, actor_id=owner_id, action="requested", request_id=request_id
    )
    session.add(row)
    session.flush()
    return row


def decide_goal_exception(
    session: Session,
    *,
    program: ContributionProgram,
    cycle: ContributionCycle,
    case: ContributionGoalException,
    decision: Decision,
    expected_digest: str,
    approver_id: UUID,
    assignment_id: UUID,
    timezone_name: str,
    request_id: UUID,
    authority: OrganizationAuthority,
    recheck_approval: Callable[[], datetime],
) -> ContributionGoalWithdrawal | None:
    if case.state != "pending":
        raise ValueError("finance_goal_exception_already_decided")
    if (
        case.terms_digest != expected_digest
        or case.program_id != program.id
        or case.cycle_id != cycle.id
    ):
        raise ValueError("finance_goal_exception_terms_changed")

    clock = recheck_approval()
    withdrawal = None
    if decision == "approve":
        if (
            case.program_version != program.version
            or case.cycle_version != cycle.version
            or case.original_balance_minor != cycle.collected_minor
            or case.timezone_name != timezone_name
            or case.calendar_year
            != personal_goal_withdrawal_year(session, now=clock, timezone_name=timezone_name)
        ):
            raise ValueError("finance_goal_exception_terms_changed")
        year = _require_exhausted(
            session, owner_id=case.member_identity_id, now=clock, timezone_name=timezone_name
        )
        if case.calendar_year != year:
            raise ValueError("finance_goal_exception_terms_changed")
        custody_branch_id = session.scalar(
            select(ContributionEscrowAccount.branch_organization_id).where(
                ContributionEscrowAccount.id == case.escrow_id
            )
        )
        if custody_branch_id is None:
            raise ValueError("finance_goal_exception_scope_changed")
        escrow, wallet = _exception_assets(
            session,
            program=program,
            cycle=cycle,
            kind=case.kind,
            owner_id=case.member_identity_id,
            custody_branch_id=custody_branch_id,
            amount_minor=case.amount_minor,
        )
        if escrow.id != case.escrow_id or wallet.id != case.wallet_id:
            raise ValueError("finance_goal_exception_terms_changed")
        withdrawal = _post_goal_withdrawal(
            session,
            program=program,
            cycle=cycle,
            escrow=escrow,
            wallet=wallet,
            member_identity_id=case.member_identity_id,
            actor_id=approver_id,
            calendar_year=year,
            timezone_name=timezone_name,
            amount_minor=case.amount_minor,
            request_id=request_id,
            idempotency_key=case.id,
            authority=authority,
            exception_id=case.id,
        )
        clock = recheck_approval()
        if personal_goal_withdrawal_year(session, now=clock, timezone_name=timezone_name) != year:
            raise ValueError("finance_goal_exception_terms_changed")
        if case.kind == "close":
            cycle.state = "cancelled"
            cycle.ended_at = clock
            program.state = "cancelled"
            program.version += 1

    state: Literal["approved", "declined"] = "approved" if decision == "approve" else "declined"
    decision_audit_id = _record_case_audit(
        session, case, actor_id=approver_id, action=state, request_id=request_id
    )
    case.state = state
    case.assignment_id = assignment_id
    case.decided_by = approver_id
    case.decided_at = clock
    case.decision_audit_id = decision_audit_id
    session.flush()
    return withdrawal
