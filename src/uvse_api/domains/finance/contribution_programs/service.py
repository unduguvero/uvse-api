"""Purpose restricted accounting primitives for approved contribution programs."""

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import case, func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.collective_installment_settlement_models import (
    COLLECTIVE_INSTALLMENT_JOURNAL,
    CollectiveGoalInstallmentSettlement,
)
from uvse_api.domains.finance.contribution_programs.collective_residual_models import (
    COLLECTIVE_RESIDUAL_JOURNAL,
    CollectiveGoalResidualCase,
    CollectiveGoalResidualSettlement,
    residual_journal_source,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCloseoutRequest,
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionEscrowAccount,
    ContributionGoalWithdrawal,
    ContributionGoalWithdrawalQuota,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionProgram,
    ContributionRefund,
    MerryGoRoundObligationAllocation,
)
from uvse_api.domains.finance.contributions.models import (
    ContributionObligation,
    ContributionSubscription,
)
from uvse_api.domains.finance.contributions.service import split_merry_go_round_minor
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import (
    JournalLine,
    ensure_account,
    post_journal,
)
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_sources import (
    CBO_GUARANTEE_BASIS,
    CBO_GUARANTEE_PAYMENT_SOURCE,
)
from uvse_api.domains.finance.merry_go_round.funding_source import require_mgr_payment_source
from uvse_api.domains.finance.merry_go_round.models import (
    MerryGoRoundRecipient,
    MerryGoRoundRound,
)
from uvse_api.domains.finance.merry_go_round.reversal_ledger import (
    INVERSE_ALLOCATION_SOURCE,
    inverse_allocation_lines,
    require_exact_journal,
    require_exact_refund,
)
from uvse_api.domains.finance.merry_go_round.reversal_models import (
    MerryGoRoundAllocationReversal,
    MerryGoRoundReversalCase,
)
from uvse_api.domains.finance.merry_go_round.savings_application_models import (
    SAVINGS_RECOVERY_BASIS,
    SAVINGS_RECOVERY_PAYMENT_SOURCE,
    SAVINGS_RECOVERY_REFUND_SOURCE,
)
from uvse_api.domains.finance.merry_go_round.service import (
    cancel_round_after_refunds,
    collecting_round_destination,
    complete_payout_round,
    lock_payout_round,
    require_current_turn_for_refund,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_debit_limit_policy_admission,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.finance.savings.service import ensure_cbo_savings_account
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.organizations.contracts import OrganizationAuthority, OrganizationKind
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.jobs.service import enqueue_job
from uvse_api.infrastructure.outbox.service import enqueue

ReleasePermissionCheck = Callable[[UUID, str, UUID], bool]
SameHumanCheck = Callable[[UUID], bool]
CollectiveRefundGrant = Callable[[UUID, str, UUID, UUID | None], UUID | None]
PERSONAL_GOAL_ANNUAL_WITHDRAWAL_LIMIT = 3
PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED = "finance_goal_funding_claim_unresolved"
COLLECTIVE_DISBURSEMENT_REQUIRED = "finance_collective_goal_dedicated_disbursement_required"


def has_personal_goal_capacity(session: Session, *, owner_id: UUID, limit: int) -> bool:
    """Serialize goal creation across the member's scopes until the caller commits."""
    require_transaction(session)
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:owner, 0))"),
        {"owner": f"finance:personal-goal-capacity:{owner_id}"},
    )
    program = ContributionProgram
    open_count = session.execute(
        select(func.count())
        .select_from(program)
        .where(
            program.owner_type == "member",
            program.owner_identity_id == owner_id,
            program.program_type == "personal_goal",
            program.state.not_in(("completed", "cancelled", "declined")),
        )
    ).scalar_one()
    return open_count < limit


def _has_approved_closeout(session: Session, cycle_id: UUID) -> bool:
    return (
        session.scalar(
            select(ContributionCloseoutRequest.id)
            .where(
                ContributionCloseoutRequest.cycle_id == cycle_id,
                ContributionCloseoutRequest.state == "approved",
            )
            .limit(1)
        )
        is not None
    )


def _has_approved_goal_completion(session: Session, cycle_id: UUID) -> bool:
    return (
        session.scalar(
            select(ContributionCloseoutRequest.id)
            .where(
                ContributionCloseoutRequest.cycle_id == cycle_id,
                ContributionCloseoutRequest.request_type == "completion",
                ContributionCloseoutRequest.state == "approved",
            )
            .limit(1)
        )
        is not None
    )


def _record_merry_go_round_payout_hold(
    session: Session,
    *,
    actor_id: UUID | None,
    actor_type: Literal["user", "system"] = "user",
    cycle_id: UUID,
    scope_id: UUID,
    request_id: UUID,
    reason_code: str = "recipient_wallet_unavailable",
) -> UUID:
    audit = append_audit(
        session,
        actor_type=actor_type,
        actor_id=actor_id,
        action="finance.contribution.payout_held_for_review",
        resource_type="contribution_cycle",
        resource_id=cycle_id,
        scope_id=scope_id,
        request_id=request_id,
        outcome="success",
        details={
            "purpose": "merry_go_round_payout",
            "state": "held_for_review",
            "reason_code": reason_code,
        },
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="contribution_cycle",
        resource_id=cycle_id,
    )
    return audit.id


def group_membership_has_open_commitments(
    session: Session,
    *,
    membership_id: UUID,
    member_user_id: UUID,
    group_id: UUID,
) -> bool:
    """Return whether moving a member would detach an active Group contribution."""
    subscription_id = session.scalar(
        select(ContributionSubscription.id)
        .join(
            ContributionObligation,
            ContributionObligation.id == ContributionSubscription.obligation_id,
        )
        .where(
            ContributionSubscription.member_id == member_user_id,
            ContributionSubscription.state.in_(("invited", "requested", "active")),
            ContributionObligation.organization_id == group_id,
            ContributionObligation.state == "open",
        )
        .limit(1)
    )
    if subscription_id is not None:
        return True

    recipient_id = session.scalar(
        select(MerryGoRoundRecipient.id)
        .join(ContributionProgram, ContributionProgram.id == MerryGoRoundRecipient.program_id)
        .where(
            MerryGoRoundRecipient.membership_id == membership_id,
            ContributionProgram.scope_organization_id == group_id,
            ContributionProgram.program_type == "merry_go_round",
            ContributionProgram.state.in_(("approved", "active", "paused")),
        )
        .limit(1)
    )
    return (
        recipient_id is not None
        or session.scalar(
            select(func.uvse_member_has_collective_residual(member_user_id, group_id))
        )
        is not False
    )


def ensure_branch_escrow(
    session: Session,
    *,
    authority: OrganizationAuthority,
    branch_organization_id: UUID,
) -> ContributionEscrowAccount:
    """Return the one liability-only escrow ledger account owned by a live Branch."""
    require_transaction(session)
    branch = authority.scope(branch_organization_id, lock=True)
    if branch is None or branch.kind is not OrganizationKind.BRANCH:
        raise ValueError("contribution_escrow_branch_scope_invalid")

    account_id = ensure_account(
        session,
        code=f"finance:contribution:escrow:branch:{branch.organization_id}",
        name=f"{branch.name} contribution escrow liability",
        account_type="liability",
        normal_side="credit",
    )
    escrow_id = session.scalar(
        pg_insert(ContributionEscrowAccount)
        .values(
            branch_organization_id=branch.organization_id,
            branch_organization_kind="branch",
            ledger_account_id=account_id,
            currency="KES",
            state="active",
        )
        .on_conflict_do_nothing(
            index_elements=[ContributionEscrowAccount.branch_organization_id],
            index_where=ContributionEscrowAccount.goal_program_id.is_(None),
        )
        .returning(ContributionEscrowAccount.id)
    )
    if escrow_id is not None:
        escrow = session.get(ContributionEscrowAccount, escrow_id)
    else:
        escrow = session.scalar(
            select(ContributionEscrowAccount)
            .where(
                ContributionEscrowAccount.branch_organization_id == branch.organization_id,
                ContributionEscrowAccount.goal_program_id.is_(None),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    if (
        escrow is None
        or escrow.ledger_account_id != account_id
        or escrow.state != "active"
        or escrow.currency != "KES"
    ):
        raise ValueError("contribution_escrow_provisioning_conflict")
    session.flush()
    return escrow


def ensure_collective_goal_escrow(
    session: Session, *, authority: OrganizationAuthority, program: ContributionProgram
) -> ContributionEscrowAccount:
    """Create the liability account while approving a new Group or CBO goal."""
    require_transaction(session)
    scope = authority.scope(program.scope_organization_id, lock=True)
    if (
        program.program_type != "organization_goal"
        or program.state != "proposed"
        or program.owner_type != "organization"
        or program.owner_organization_id != program.scope_organization_id
        or scope is None
        or scope.kind not in {OrganizationKind.GROUP, OrganizationKind.CBO}
        or len(scope.ancestry) < 3
    ):
        raise ValueError("finance_collective_goal_custody_unavailable")
    account_id = ensure_account(
        session,
        code=f"finance:contribution:escrow:goal:{program.id}",
        name=f"Collective goal {program.id} funding liability",
        account_type="liability",
        normal_side="credit",
    )
    escrow = ContributionEscrowAccount(
        goal_program_id=program.id,
        branch_organization_id=scope.ancestry[-2],
        branch_organization_kind="branch",
        ledger_account_id=account_id,
        currency="KES",
        state="active",
    )
    session.add(escrow)
    session.flush()
    return escrow


@dataclass(frozen=True, slots=True)
class WalletCollectionPayment:
    """Payment inputs locked by the shared posting operation."""

    program: ContributionProgram
    cycle: ContributionCycle
    participation: ContributionParticipation
    snapshot: ContributionCycleParticipation
    escrow: ContributionEscrowAccount
    wallet: FinanceWallet
    remaining_minor: int


@dataclass(frozen=True, slots=True)
class SavingsRecoveryPayment:
    """Locked installment and savings custody for an overdue recovery application."""

    program: ContributionProgram
    cycle: ContributionCycle
    participation: ContributionParticipation
    snapshot: ContributionCycleParticipation
    escrow: ContributionEscrowAccount
    savings: FinanceSavingsAccount
    remaining_minor: int


def contribution_payment_receipt(
    session: Session,
    *,
    payer_identity_id: UUID,
    source_wallet_id: UUID | None,
    participation_id: UUID,
    cycle_id: UUID,
    amount_minor: int | None,
    idempotency_key: UUID,
    allow_receipt: bool = True,
) -> ContributionPaymentAllocation | None:
    """Resolve only an exact posted owner-wallet command for an already authorized payer."""
    command = session.scalar(
        select(ContributionPaymentCommand).where(
            ContributionPaymentCommand.payer_identity_id == payer_identity_id,
            ContributionPaymentCommand.idempotency_key == idempotency_key,
        )
    )
    if command is None:
        return None
    allocation = session.scalar(
        select(ContributionPaymentAllocation).where(
            ContributionPaymentAllocation.payment_command_id == command.id
        )
    )
    if (
        not allow_receipt
        or source_wallet_id is None
        or command.state != "posted"
        or command.funding_basis != "owner_wallet"
        or allocation is None
        or command.cycle_id != cycle_id
        or command.source_wallet_id != source_wallet_id
        or command.participation_id != participation_id
        or command.amount_minor != amount_minor
    ):
        raise ValueError("contribution_payment_idempotency_conflict")
    return allocation


def post_contribution_payment(
    session: Session,
    *,
    payer_identity_id: UUID,
    source_wallet_id: UUID | None,
    participation_id: UUID,
    cycle_id: UUID,
    amount_minor: int | None,
    idempotency_key: UUID,
    request_id: UUID,
    authority: OrganizationAuthority | None = None,
    collect_from_mandate: Callable[[WalletCollectionPayment], int] | None = None,
    admit_manual_merry_go_round: Callable[[WalletCollectionPayment, int], None] | None = None,
    recover_from_mandate: Callable[[WalletCollectionPayment], int] | None = None,
    source_savings_account_id: UUID | None = None,
    recover_from_savings: Callable[[SavingsRecoveryPayment], int] | None = None,
    source_cbo_id: UUID | None = None,
    recover_from_cbo_guarantee: Callable[
        [WalletCollectionPayment], tuple[int, UUID | None, datetime]
    ]
    | None = None,
    admit_collective_goal: Callable[[WalletCollectionPayment, int], tuple[UUID | None, datetime]]
    | None = None,
    admit_personal_goal: Callable[[WalletCollectionPayment], str] | None = None,
) -> ContributionPaymentAllocation:
    """Post one installment to cycle escrow from the authorized original account."""
    require_transaction(session)
    savings_recovery = recover_from_savings is not None
    cbo_recovery = recover_from_cbo_guarantee is not None
    recovering = recover_from_mandate is not None or savings_recovery or cbo_recovery
    if (
        (recovering and collect_from_mandate is not None)
        or sum(
            admission is not None
            for admission in (
                admit_collective_goal,
                admit_manual_merry_go_round,
                admit_personal_goal,
            )
        )
        > 1
        or (
            savings_recovery != (source_savings_account_id is not None)
            or savings_recovery == (source_wallet_id is not None)
            or (savings_recovery and recover_from_mandate is not None)
            or cbo_recovery != (source_cbo_id is not None)
            or (cbo_recovery and (savings_recovery or recover_from_mandate is not None))
        )
    ):
        raise ValueError("contribution_payment_authority_invalid")
    automation = recover_from_mandate or collect_from_mandate
    automated = automation is not None or savings_recovery or cbo_recovery
    if not automated:
        if type(amount_minor) is not int or not 1 <= amount_minor <= MAX_MINOR_UNITS:
            raise ValueError("contribution_payment_amount_invalid")
    elif (
        amount_minor is not None
        or admit_manual_merry_go_round is not None
        or admit_collective_goal is not None
        or admit_personal_goal is not None
    ):
        raise ValueError("contribution_payment_amount_invalid")

    lock_material = (
        b"uvse.contribution.payment.v1\0" + payer_identity_id.bytes + idempotency_key.bytes
    )
    lock_key = int.from_bytes(hashlib.sha256(lock_material).digest()[:8], "big", signed=True)
    session.execute(select(func.pg_advisory_xact_lock(lock_key)))

    existing = contribution_payment_receipt(
        session,
        payer_identity_id=payer_identity_id,
        source_wallet_id=source_wallet_id,
        participation_id=participation_id,
        cycle_id=cycle_id,
        amount_minor=amount_minor,
        idempotency_key=idempotency_key,
        allow_receipt=not automated,
    )
    if existing is not None:
        return existing
    if admit_personal_goal is not None:
        if source_wallet_id is None or not lock_wallet_debit_admission(
            session, source_wallet_id, wait=False
        ):
            raise ValueError("finance_debit_wallet_busy")
        lock_debit_limit_policy_admission(session)

    # Keep the row-lock order aligned with Admin assignment and fixed-total
    # rebalancing: program -> cycle -> participation. Locking participation
    # first can deadlock when an Admin holds the program/cycle and waits to
    # adjust that participant's outstanding amount.
    participation = session.get(ContributionParticipation, participation_id, populate_existing=True)
    if (
        participation is None
        or participation.target_type != "member"
        or participation.identity_id != payer_identity_id
    ):
        raise PermissionError("contribution_participation_unavailable")
    program = session.scalar(
        select(ContributionProgram)
        .where(ContributionProgram.id == participation.program_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    cycle = session.scalar(
        select(ContributionCycle)
        .where(
            ContributionCycle.id == cycle_id,
            ContributionCycle.program_id == participation.program_id,
            ContributionCycle.state == "active",
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if (
        program is None
        or program.state != "active"
        or cycle is None
        or cycle.escrow_account_id is None
        or (not recovering and cycle.program_version != program.version)
    ):
        raise ValueError("contribution_cycle_unavailable")
    deadline_clock = session.scalar(select(func.clock_timestamp()))
    if deadline_clock is None:
        raise RuntimeError("contribution_cycle_clock_unavailable")
    if recovering:
        if cycle.due_at >= deadline_clock:
            raise ValueError("contribution_cycle_recovery_not_overdue")
    elif cycle.due_at <= deadline_clock:
        raise ValueError("contribution_cycle_deadline_elapsed")
    participation = session.scalar(
        select(ContributionParticipation)
        .where(
            ContributionParticipation.id == participation_id,
            ContributionParticipation.program_id == program.id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if (
        participation is None
        or participation.target_type != "member"
        or participation.identity_id != payer_identity_id
        or participation.state != "approved"
        or participation.assigned_minor is None
    ):
        raise PermissionError("contribution_participation_unavailable")
    cycle_participation = session.scalar(
        select(ContributionCycleParticipation)
        .where(
            ContributionCycleParticipation.cycle_id == cycle.id,
            ContributionCycleParticipation.participation_id == participation.id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if cycle_participation is None or cycle_participation.state != "enrolled":
        raise PermissionError("contribution_cycle_participation_unavailable")
    escrow = session.scalar(
        select(ContributionEscrowAccount)
        .where(
            ContributionEscrowAccount.id == cycle.escrow_account_id,
            ContributionEscrowAccount.state == "active",
            ContributionEscrowAccount.currency == "KES",
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    wallet_scope = (
        (
            FinanceWallet.organization_id == source_cbo_id,
            FinanceWallet.organization_kind == "cbo",
            FinanceWallet.identity_id.is_(None),
            FinanceWallet.purpose == "general",
        )
        if cbo_recovery
        else (
            FinanceWallet.identity_id == payer_identity_id,
            FinanceWallet.purpose == "personal",
        )
    )
    wallet = (
        session.scalar(
            select(FinanceWallet)
            .where(
                FinanceWallet.id == source_wallet_id,
                *wallet_scope,
                FinanceWallet.state == "active",
                FinanceWallet.currency == "KES",
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if source_wallet_id is not None
        else None
    )
    savings = (
        session.scalar(
            select(FinanceSavingsAccount)
            .where(
                FinanceSavingsAccount.id == source_savings_account_id,
                FinanceSavingsAccount.owner_identity_id == payer_identity_id,
                FinanceSavingsAccount.owner_type == "identity",
                FinanceSavingsAccount.purpose == "personal_savings",
                FinanceSavingsAccount.state == "active",
                FinanceSavingsAccount.currency == "KES",
            )
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
        if source_savings_account_id is not None
        else None
    )
    source = wallet if wallet is not None else savings
    if escrow is None or source is None:
        raise PermissionError("contribution_payment_account_unavailable")
    collective = program.program_type == "organization_goal"
    personal = program.program_type == "personal_goal"
    if collective:
        if escrow.goal_program_id != program.id or admit_collective_goal is None:
            raise ValueError("finance_collective_goal_custody_unavailable")
    elif escrow.goal_program_id is not None or admit_collective_goal is not None:
        raise ValueError("contribution_payment_account_unavailable")
    if personal != (admit_personal_goal is not None):
        raise ValueError("personal_goal_debit_admission_required")

    paid_minor = session.scalar(
        select(func.coalesce(func.sum(ContributionPaymentAllocation.amount_minor), 0)).where(
            ContributionPaymentAllocation.cycle_id == cycle.id,
            ContributionPaymentAllocation.participation_id == participation.id,
        )
    )
    withdrawn_minor = 0
    if personal:
        withdrawn_minor = int(
            session.scalar(
                select(func.coalesce(func.sum(ContributionGoalWithdrawal.amount_minor), 0)).where(
                    ContributionGoalWithdrawal.cycle_id == cycle.id,
                    ContributionGoalWithdrawal.member_identity_id == payer_identity_id,
                )
            )
            or 0
        )
    net_paid = max(0, int(paid_minor or 0) - withdrawn_minor)
    governed = automated or admit_manual_merry_go_round is not None or collective or personal
    limit_policy_id = None
    admitted_at = None
    if governed:
        if not (collective or personal) and program.program_type != "merry_go_round":
            raise ValueError("contribution_payment_mandate_product_invalid")
        remaining = min(
            cycle_participation.assigned_minor - net_paid,
            cycle.target_minor - cycle.collected_minor,
        )
        if recover_from_savings is not None and savings is not None:
            amount_minor = recover_from_savings(
                SavingsRecoveryPayment(
                    program, cycle, participation, cycle_participation, escrow, savings, remaining
                )
            )
        elif wallet is not None:
            context = WalletCollectionPayment(
                program, cycle, participation, cycle_participation, escrow, wallet, remaining
            )
            if automation is not None:
                amount_minor = automation(context)
            elif recover_from_cbo_guarantee is not None:
                amount_minor, limit_policy_id, admitted_at = recover_from_cbo_guarantee(context)
            elif admit_manual_merry_go_round is not None and amount_minor is not None:
                admit_manual_merry_go_round(context, amount_minor)
            elif admit_collective_goal is not None and amount_minor is not None:
                limit_policy_id, admitted_at = admit_collective_goal(context, amount_minor)
            elif admit_personal_goal is not None and amount_minor is not None:
                environment = admit_personal_goal(context)
                admitted_at = session.execute(select(func.clock_timestamp())).scalar_one()
                limit_policy_id = authorize_wallet_debit(
                    session,
                    source=wallet,
                    total_debit_minor=amount_minor,
                    environment=environment,
                    admitted_at=admitted_at,
                )
                if limit_policy_id is None:
                    raise ValueError("finance_debit_limit_policy_unavailable")
        deadline_clock = session.execute(select(func.clock_timestamp())).scalar_one()
        if not recovering and cycle.due_at <= deadline_clock:
            raise ValueError("contribution_cycle_deadline_elapsed")
    if type(amount_minor) is not int or not 1 <= amount_minor <= MAX_MINOR_UNITS:
        raise ValueError("contribution_payment_amount_invalid")
    next_participant_total = net_paid + amount_minor
    if next_participant_total > cycle_participation.assigned_minor:
        raise ValueError("contribution_payment_assignment_exceeded")
    next_collected_minor = cycle.collected_minor + amount_minor
    if next_collected_minor > cycle.target_minor:
        raise ValueError("contribution_cycle_target_exceeded")
    if personal:
        # Original-source refunds are unavailable at the target or after any withdrawal.
        reaches_target = next_collected_minor == cycle.target_minor
        if payer_identity_id != program.owner_identity_id and (
            reaches_target
            or session.scalar(
                select(ContributionGoalWithdrawal.id)
                .where(ContributionGoalWithdrawal.cycle_id == cycle.id)
                .limit(1)
            )
            is not None
        ):
            raise ValueError(PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED)
        if reaches_target or withdrawn_minor > 0:
            _require_personal_goal_owner_funding(session, program=program, cycle=cycle)

    funding_basis = "overdue_wallet_recovery" if recovering else "owner_wallet"
    purpose = "contribution_payment"
    if cbo_recovery:
        funding_basis = CBO_GUARANTEE_BASIS
        purpose = "merry_go_round_cbo_guarantee"
    elif savings_recovery:
        funding_basis = SAVINGS_RECOVERY_BASIS
        purpose = "merry_go_round_savings_recovery"
    elif recovering:
        purpose = "merry_go_round_wallet_recovery"
    elif automated:
        purpose = "merry_go_round_wallet_collection"
    elif collective:
        purpose = "collective_goal_funding"
    elif personal:
        purpose = "personal_goal_funding"
    audit_details: dict[str, str | int | bool | None] = {"purpose": purpose}
    if limit_policy_id is not None:
        audit_details["debit_limit_policy_id"] = str(limit_policy_id)
    audit = append_audit(
        session,
        actor_type="system" if automated else "user",
        actor_id=None if automated else payer_identity_id,
        action="finance.contribution.payment_posted",
        resource_type="contribution_cycle",
        resource_id=cycle.id,
        scope_id=program.scope_organization_id,
        request_id=request_id,
        outcome="success",
        details=audit_details,
    )
    command = ContributionPaymentCommand(
        cycle_id=cycle.id,
        participation_id=participation.id,
        payer_identity_id=payer_identity_id,
        source_wallet_id=source_wallet_id,
        source_savings_account_id=source_savings_account_id,
        idempotency_key=idempotency_key,
        amount_minor=amount_minor,
        currency="KES",
        state="pending",
        funding_basis=funding_basis,
        audit_record_id=audit.id,
    )
    session.add(command)
    session.flush()
    payment_source = "finance.contribution.payment"
    if cbo_recovery:
        payment_source = CBO_GUARANTEE_PAYMENT_SOURCE
    elif savings_recovery:
        payment_source = SAVINGS_RECOVERY_PAYMENT_SOURCE
    journal_id = post_journal(
        session,
        source_type=payment_source,
        source_id=command.id,
        audit_record_id=audit.id,
        posted_at=admitted_at or (deadline_clock if governed else None),
        lines=(
            JournalLine(source.ledger_account_id, "debit", amount_minor),
            JournalLine(escrow.ledger_account_id, "credit", amount_minor),
        ),
    )
    command.journal_batch_id = journal_id
    command.state = "posted"
    cycle.collected_minor = next_collected_minor
    allocation = ContributionPaymentAllocation(
        program_id=program.id,
        cycle_id=cycle.id,
        participation_id=participation.id,
        payer_identity_id=payer_identity_id,
        source_wallet_id=source_wallet_id,
        source_savings_account_id=source_savings_account_id,
        escrow_account_id=escrow.id,
        payment_command_id=command.id,
        journal_batch_id=journal_id,
        amount_minor=amount_minor,
        currency="KES",
    )
    session.add(allocation)
    if (
        program.program_type == "merry_go_round"
        and next_participant_total == cycle_participation.assigned_minor
    ):
        _allocate_merry_go_round_obligation(
            session,
            program=program,
            cycle=cycle,
            participation=participation,
            escrow=escrow,
            amount_minor=cycle_participation.assigned_minor,
            request_id=request_id,
            authority=authority,
            automated=automated,
        )
    if program.program_type == "merry_go_round" and cycle.collected_minor >= cycle.target_minor:
        enqueue_job(
            session,
            job_type="finance.merry_go_round.payout",
            dedupe_key=f"mgr-payout:{cycle.id}",
            subject_type="contribution_cycle",
            subject_id=cycle.id,
            scope_id=program.scope_organization_id,
            correlation_id=request_id,
        )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="contribution_cycle",
        resource_id=cycle.id,
    )
    session.flush()
    batch = session.get(FinanceJournalBatch, journal_id)
    if batch is None:
        raise ValueError("contribution_payment_journal_missing")
    if personal and cycle.due_at <= session.execute(select(func.clock_timestamp())).scalar_one():
        raise ValueError("contribution_cycle_deadline_elapsed")
    return allocation


def personal_goal_withdrawal_year(
    session: Session, *, now: datetime, timezone_name: str, lock_empty_history: bool = False
) -> int:
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("finance_goal_withdrawal_clock_unavailable")
    if not timezone_name.strip():
        raise ValueError("finance_goal_withdrawal_timezone_required")
    _require_goal_calendar_timezone(
        session, timezone_name=timezone_name, lock_empty_history=lock_empty_history
    )
    try:
        return now.astimezone(ZoneInfo(timezone_name)).year
    except ZoneInfoNotFoundError:
        raise ValueError("finance_goal_withdrawal_timezone_invalid") from None


def require_open_personal_goal_withdrawal(
    session: Session,
    *,
    program: ContributionProgram,
    cycle: ContributionCycle,
    member_identity_id: UUID,
) -> None:
    _require_personal_goal_withdrawal_cycle(
        session,
        program=program,
        cycle=cycle,
        member_identity_id=member_identity_id,
        allowed_states=("active",),
    )
    _require_personal_goal_owner_funding(session, program=program, cycle=cycle)


def _require_personal_goal_owner_funding(
    session: Session, *, program: ContributionProgram, cycle: ContributionCycle
) -> None:
    """Keep mixed goal balances in escrow for the governed original-source refund path."""
    if program.program_type != "personal_goal":
        return
    if (
        program.owner_identity_id is None
        or session.scalar(
            select(ContributionPaymentAllocation.id)
            .where(
                ContributionPaymentAllocation.cycle_id == cycle.id,
                ContributionPaymentAllocation.payer_identity_id != program.owner_identity_id,
            )
            .limit(1)
        )
        is not None
    ):
        raise ValueError(PERSONAL_GOAL_FUNDING_CLAIM_UNRESOLVED)


def _require_personal_goal_withdrawal_cycle(
    session: Session,
    *,
    program: ContributionProgram,
    cycle: ContributionCycle,
    member_identity_id: UUID,
    allowed_states: tuple[str, ...],
) -> None:
    if (
        program.program_type != "personal_goal"
        or program.owner_type != "member"
        or program.owner_identity_id != member_identity_id
        or program.beneficiary_type != "member"
        or program.beneficiary_identity_id != member_identity_id
        or program.state != "active"
        or cycle.state not in allowed_states
        or cycle.escrow_account_id is None
        or cycle.collected_minor <= 0
        or cycle.collected_minor >= cycle.target_minor
        or cycle.program_version != program.version
    ):
        raise ValueError("finance_goal_withdrawal_unavailable")
    payout_id = session.scalar(
        select(ContributionPayout.id).where(ContributionPayout.cycle_id == cycle.id).limit(1)
    )
    if payout_id is not None:
        raise ValueError("finance_goal_withdrawal_settlement_pending")


def _lock_personal_goal_withdrawal_quota(
    session: Session, *, member_identity_id: UUID, calendar_year: int
) -> ContributionGoalWithdrawalQuota:
    """Lock the same member-year row for withdrawals and incomplete goal closures."""
    session.execute(
        pg_insert(ContributionGoalWithdrawalQuota)
        .values(
            member_identity_id=member_identity_id,
            calendar_year=calendar_year,
            withdrawal_count=0,
        )
        .on_conflict_do_nothing(
            index_elements=[
                ContributionGoalWithdrawalQuota.member_identity_id,
                ContributionGoalWithdrawalQuota.calendar_year,
            ]
        )
    )
    quota = session.scalar(
        select(ContributionGoalWithdrawalQuota)
        .where(
            ContributionGoalWithdrawalQuota.member_identity_id == member_identity_id,
            ContributionGoalWithdrawalQuota.calendar_year == calendar_year,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if quota is None:
        raise ValueError("finance_goal_withdrawal_quota_unavailable")
    successful_withdrawals = session.scalar(
        select(func.count())
        .select_from(ContributionGoalWithdrawal)
        .where(
            ContributionGoalWithdrawal.member_identity_id == member_identity_id,
            ContributionGoalWithdrawal.calendar_year == calendar_year,
            ContributionGoalWithdrawal.exception_id.is_(None),
        )
    )
    if int(successful_withdrawals or 0) != quota.withdrawal_count:
        raise ValueError("finance_goal_withdrawal_quota_mismatch")
    return quota


def require_ordinary_incomplete_goal_closeout(
    session: Session,
    *,
    program: ContributionProgram,
    cycle: ContributionCycle,
    timezone_name: str | None,
) -> None:
    """Keep under-target personal goals on the shared withdrawal allowance."""
    if program.program_type != "personal_goal" or cycle.collected_minor >= cycle.target_minor:
        return
    require_transaction(session)
    if program.owner_type != "member" or program.owner_identity_id is None:
        raise ValueError("finance_goal_closeout_owner_unavailable")
    if timezone_name is None or not timezone_name.strip():
        raise ValueError("finance_goal_withdrawal_timezone_unconfigured")
    # Both paths lock the program and cycle before taking the quota row.
    # Only a withdrawal creates calendar history, so closure does not take
    # the advisory lock for the first withdrawal while holding program locks.
    now = session.execute(select(func.clock_timestamp())).scalar_one()
    year = personal_goal_withdrawal_year(session, now=now, timezone_name=timezone_name)
    quota = _lock_personal_goal_withdrawal_quota(
        session, member_identity_id=program.owner_identity_id, calendar_year=year
    )
    if quota.withdrawal_count >= PERSONAL_GOAL_ANNUAL_WITHDRAWAL_LIMIT:
        raise ValueError("finance_goal_closeout_exception_required")


def request_personal_goal_withdrawal(
    session: Session,
    *,
    member_identity_id: UUID,
    cycle_id: UUID,
    amount_minor: int,
    idempotency_key: UUID,
    request_id: UUID,
    now: datetime,
    timezone_name: str,
    authority: OrganizationAuthority | None = None,
    admit: Callable[[ContributionProgram, ContributionCycle, ContributionEscrowAccount], datetime]
    | None = None,
) -> ContributionGoalWithdrawal:
    """Immediately post one quota-limited personal-goal withdrawal to its owner's wallet."""
    require_transaction(session)
    if type(amount_minor) is not int or not 1 <= amount_minor <= MAX_MINOR_UNITS:
        raise ValueError("finance_goal_withdrawal_amount_invalid")
    calendar_year = personal_goal_withdrawal_year(
        session, now=now, timezone_name=timezone_name, lock_empty_history=True
    )

    lock_material = (
        b"uvse.contribution.goal.withdrawal.v1\0" + member_identity_id.bytes + idempotency_key.bytes
    )
    lock_key = int.from_bytes(hashlib.sha256(lock_material).digest()[:8], "big", signed=True)
    session.execute(select(func.pg_advisory_xact_lock(lock_key)))
    existing = session.scalar(
        select(ContributionGoalWithdrawal).where(
            ContributionGoalWithdrawal.member_identity_id == member_identity_id,
            ContributionGoalWithdrawal.idempotency_key == idempotency_key,
            ContributionGoalWithdrawal.exception_id.is_(None),
        )
    )
    if existing is not None:
        if existing.cycle_id != cycle_id or existing.amount_minor != amount_minor:
            raise ValueError("finance_goal_withdrawal_idempotency_conflict")
        return existing

    cycle_ref = session.get(ContributionCycle, cycle_id, populate_existing=True)
    if cycle_ref is None:
        raise ValueError("finance_goal_withdrawal_unavailable")
    program = session.scalar(
        select(ContributionProgram)
        .where(ContributionProgram.id == cycle_ref.program_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    cycle = session.scalar(
        select(ContributionCycle)
        .where(
            ContributionCycle.id == cycle_id,
            ContributionCycle.program_id == cycle_ref.program_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if program is None or cycle is None or cycle.escrow_account_id is None:
        raise ValueError("finance_goal_withdrawal_unavailable")
    require_open_personal_goal_withdrawal(
        session, program=program, cycle=cycle, member_identity_id=member_identity_id
    )

    quota = _lock_personal_goal_withdrawal_quota(
        session, member_identity_id=member_identity_id, calendar_year=calendar_year
    )
    if quota.withdrawal_count >= PERSONAL_GOAL_ANNUAL_WITHDRAWAL_LIMIT:
        raise ValueError("finance_goal_withdrawal_limit_reached")

    escrow, wallet = _goal_withdrawal_accounts(
        session, cycle=cycle, member_identity_id=member_identity_id
    )
    posted_at = admit(program, cycle, escrow) if admit is not None else None
    if (
        posted_at is not None
        and personal_goal_withdrawal_year(session, now=posted_at, timezone_name=timezone_name)
        != calendar_year
    ):
        raise ValueError("finance_goal_withdrawal_calendar_changed")
    withdrawal = _post_goal_withdrawal(
        session,
        cycle=cycle,
        program=program,
        escrow=escrow,
        wallet=wallet,
        member_identity_id=member_identity_id,
        actor_id=member_identity_id,
        calendar_year=calendar_year,
        timezone_name=timezone_name,
        amount_minor=amount_minor,
        request_id=request_id,
        idempotency_key=idempotency_key,
        authority=authority,
        posted_at=posted_at,
    )
    quota.withdrawal_count += 1
    session.flush()
    return withdrawal


def _goal_withdrawal_accounts(
    session: Session, *, cycle: ContributionCycle, member_identity_id: UUID
) -> tuple[ContributionEscrowAccount, FinanceWallet]:
    escrow = session.scalar(
        select(ContributionEscrowAccount)
        .where(
            ContributionEscrowAccount.id == cycle.escrow_account_id,
            ContributionEscrowAccount.state == "active",
            ContributionEscrowAccount.currency == "KES",
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    wallet = session.scalar(
        select(FinanceWallet)
        .where(
            FinanceWallet.identity_id == member_identity_id,
            FinanceWallet.purpose == "personal",
            FinanceWallet.state == "active",
            FinanceWallet.currency == "KES",
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if escrow is None or wallet is None:
        raise ValueError("finance_goal_withdrawal_account_unavailable")

    return escrow, wallet


def _post_goal_withdrawal(
    session: Session,
    *,
    cycle: ContributionCycle,
    program: ContributionProgram,
    escrow: ContributionEscrowAccount,
    wallet: FinanceWallet,
    member_identity_id: UUID,
    actor_id: UUID,
    calendar_year: int,
    timezone_name: str,
    amount_minor: int,
    request_id: UUID,
    idempotency_key: UUID,
    authority: OrganizationAuthority | None,
    exception_id: UUID | None = None,
    posted_at: datetime | None = None,
) -> ContributionGoalWithdrawal:
    """Post an admitted withdrawal using the shared ledger and cycle evidence."""
    available_minor = reconcile_contribution_cycle(session, cycle_id=cycle.id, authority=authority)
    if available_minor != cycle.collected_minor:
        raise ValueError("finance_goal_withdrawal_balance_mismatch")
    if amount_minor > available_minor:
        raise ValueError("finance_goal_withdrawal_insufficient_balance")

    withdrawal_id = uuid4()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action="finance.contribution.goal_withdrawal_posted",
        resource_type="contribution_goal_withdrawal",
        resource_id=withdrawal_id,
        scope_id=program.scope_organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "purpose": (
                "personal_goal_exception" if exception_id else "personal_goal_partial_withdrawal"
            ),
            "amount_minor": amount_minor,
        },
    )
    journal_id = post_journal(
        session,
        source_type="finance.contribution.goal_withdrawal",
        source_id=withdrawal_id,
        audit_record_id=audit.id,
        posted_at=posted_at,
        lines=(
            JournalLine(escrow.ledger_account_id, "debit", amount_minor),
            JournalLine(wallet.ledger_account_id, "credit", amount_minor),
        ),
    )
    withdrawal = ContributionGoalWithdrawal(
        id=withdrawal_id,
        program_id=program.id,
        cycle_id=cycle.id,
        member_identity_id=member_identity_id,
        destination_wallet_id=wallet.id,
        calendar_year=calendar_year,
        timezone_name=timezone_name,
        idempotency_key=idempotency_key,
        amount_minor=amount_minor,
        journal_batch_id=journal_id,
        audit_record_id=audit.id,
        exception_id=exception_id,
    )
    if posted_at is not None:
        withdrawal.created_at = posted_at
    session.add(withdrawal)
    cycle.collected_minor -= amount_minor
    cycle.version += 1
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="contribution_goal_withdrawal",
        resource_id=withdrawal.id,
    )
    session.flush()
    return withdrawal


def _require_goal_calendar_timezone(
    session: Session, *, timezone_name: str, lock_empty_history: bool
) -> None:
    """Bind quota history to one approved timezone and reject later config drift."""
    statement = select(ContributionGoalWithdrawal.timezone_name).distinct().limit(2)
    configured_timezones = set(session.scalars(statement))
    if not configured_timezones and lock_empty_history:
        lock_key = int.from_bytes(
            hashlib.sha256(b"uvse.contribution.goal.calendar_timezone.v1").digest()[:8],
            "big",
            signed=True,
        )
        session.execute(select(func.pg_advisory_xact_lock(lock_key)))
        configured_timezones = set(session.scalars(statement))
    if len(configured_timezones) > 1:
        raise ValueError("finance_goal_withdrawal_timezone_history_conflict")
    if configured_timezones and configured_timezones != {timezone_name}:
        raise ValueError("finance_goal_withdrawal_timezone_changed")


def _allocate_merry_go_round_obligation(
    session: Session,
    *,
    program: ContributionProgram,
    cycle: ContributionCycle,
    participation: ContributionParticipation,
    escrow: ContributionEscrowAccount,
    amount_minor: int,
    request_id: UUID,
    authority: OrganizationAuthority | None,
    automated: bool = False,
) -> MerryGoRoundObligationAllocation:
    """Move one fully funded MGR obligation to its three immutable destinations."""
    if program.program_type != "merry_go_round":
        raise ValueError("merry_go_round_allocation_rounding_policy_unavailable")
    share_capital_minor, cbo_savings_minor, cycle_pot_minor = split_merry_go_round_minor(
        amount_minor
    )
    if participation.identity_id is None:
        raise ValueError("merry_go_round_allocation_member_unavailable")
    existing = session.scalar(
        select(MerryGoRoundObligationAllocation)
        .where(
            MerryGoRoundObligationAllocation.cycle_id == cycle.id,
            MerryGoRoundObligationAllocation.participation_id == participation.id,
        )
        .with_for_update()
    )
    if existing is not None:
        if (
            existing.amount_minor != amount_minor
            or existing.member_identity_id != participation.identity_id
        ):
            raise ValueError("merry_go_round_allocation_conflict")
        return existing

    if authority is None:
        raise ValueError("merry_go_round_allocation_scope_unavailable")
    group_scope = authority.scope(program.scope_organization_id, lock=True)
    if group_scope is None or group_scope.kind is not OrganizationKind.GROUP:
        raise ValueError("merry_go_round_allocation_scope_unavailable")
    ancestor_scopes = [
        authority.scope(organization_id, lock=True) for organization_id in group_scope.ancestry[1:]
    ]
    cbo_scope = next(
        (
            scope
            for scope in ancestor_scopes
            if scope is not None and scope.kind is OrganizationKind.CBO
        ),
        None,
    )
    branch_scope = next(
        (
            scope
            for scope in ancestor_scopes
            if scope is not None and scope.kind is OrganizationKind.BRANCH
        ),
        None,
    )
    round_row = session.scalar(
        select(MerryGoRoundRound).where(MerryGoRoundRound.cycle_id == cycle.id)
    )
    scheduled_recipient = (
        session.get(MerryGoRoundRecipient, round_row.recipient_id)
        if round_row is not None
        else None
    )
    member_recipient = (
        session.scalar(
            select(MerryGoRoundRecipient).where(
                MerryGoRoundRecipient.program_id == program.id,
                MerryGoRoundRecipient.rotation_number == scheduled_recipient.rotation_number,
                MerryGoRoundRecipient.identity_id == participation.identity_id,
            )
        )
        if scheduled_recipient is not None
        else None
    )
    now = session.scalar(select(func.clock_timestamp()))
    membership = (
        authority.membership(
            member_recipient.membership_id,
            participation.identity_id,
            now=now,
            lock=True,
        )
        if member_recipient is not None and now is not None
        else None
    )
    if (
        cbo_scope is None
        or branch_scope is None
        or membership is None
        or membership.group_id != group_scope.organization_id
        or membership.cbo_id != cbo_scope.organization_id
        or cbo_scope.ancestry[1] != branch_scope.organization_id
    ):
        raise ValueError("merry_go_round_allocation_membership_unavailable")

    branch_organization_id = branch_scope.organization_id
    cbo_organization_id = cbo_scope.organization_id

    share_capital_account_id = ensure_account(
        session,
        code=f"finance:mgr:share:{branch_organization_id}:{participation.identity_id}",
        name="MGR member attributed Branch share capital",
        account_type="liability",
        normal_side="credit",
    )
    cbo_savings_account = ensure_cbo_savings_account(
        session,
        authority=authority,
        cbo_organization_id=cbo_organization_id,
    )
    cbo_savings_account_id = cbo_savings_account.ledger_account_id
    cycle_pot_account_id = ensure_account(
        session,
        code=f"finance:mgr:pot:{cycle.id}",
        name="MGR cycle pot",
        account_type="liability",
        normal_side="credit",
    )
    allocation_id = uuid4()
    audit = append_audit(
        session,
        actor_type="system" if automated else "user",
        actor_id=None if automated else participation.identity_id,
        action="finance.contribution.merry_go_round_obligation_allocated",
        resource_type="contribution_cycle",
        resource_id=cycle.id,
        scope_id=program.scope_organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "purpose": "merry_go_round_obligation_allocation",
            "participation_id": str(participation.id),
            "amount_minor": amount_minor,
            "share_capital_minor": share_capital_minor,
            "cbo_savings_minor": cbo_savings_minor,
            "cycle_pot_minor": cycle_pot_minor,
            "rounding_policy": "largest_remainder_pot_tiebreak_v1",
        },
    )
    journal_id = post_journal(
        session,
        source_type="finance.contribution.merry_go_round_allocation",
        source_id=allocation_id,
        audit_record_id=audit.id,
        lines=(
            JournalLine(escrow.ledger_account_id, "debit", amount_minor),
            JournalLine(share_capital_account_id, "credit", share_capital_minor),
            JournalLine(cbo_savings_account_id, "credit", cbo_savings_minor),
            JournalLine(cycle_pot_account_id, "credit", cycle_pot_minor),
        ),
    )
    allocation = MerryGoRoundObligationAllocation(
        id=allocation_id,
        program_id=program.id,
        cycle_id=cycle.id,
        participation_id=participation.id,
        member_identity_id=participation.identity_id,
        branch_organization_id=branch_organization_id,
        cbo_organization_id=cbo_organization_id,
        escrow_account_id=escrow.id,
        amount_minor=amount_minor,
        share_capital_minor=share_capital_minor,
        cbo_savings_minor=cbo_savings_minor,
        cycle_pot_minor=cycle_pot_minor,
        share_capital_account_id=share_capital_account_id,
        cbo_savings_account_id=cbo_savings_account_id,
        cycle_pot_account_id=cycle_pot_account_id,
        journal_batch_id=journal_id,
        audit_record_id=audit.id,
    )
    session.add(allocation)
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="contribution_cycle",
        resource_id=cycle.id,
    )
    session.flush()
    return allocation


def _reconcile_merry_go_round_allocations(
    session: Session,
    *,
    cycle: ContributionCycle,
    program: ContributionProgram,
    payments: list[ContributionPaymentAllocation],
    refunds: list[ContributionRefund],
    allocations: list[MerryGoRoundObligationAllocation],
    payout: ContributionPayout | None,
    authority: OrganizationAuthority | None,
    escrow: ContributionEscrowAccount,
) -> tuple[int, set[UUID]]:
    """Validate each funded obligation split and the isolated cycle-pot ledger."""
    reversal = session.scalar(
        select(MerryGoRoundReversalCase).where(
            MerryGoRoundReversalCase.cycle_id == cycle.id,
            MerryGoRoundReversalCase.state == "posted",
        )
    )
    inverse_journals: set[UUID] = set()
    if reversal is not None:
        inverse_journals = _reconcile_merry_go_round_reversal(
            session,
            reversal=reversal,
            cycle=cycle,
            program=program,
            escrow=escrow,
            payments=payments,
            refunds=refunds,
            allocations=allocations,
            payout=payout,
        )
    participants = list(
        session.execute(
            select(ContributionCycleParticipation, ContributionParticipation)
            .join(
                ContributionParticipation,
                ContributionParticipation.id == ContributionCycleParticipation.participation_id,
            )
            .where(ContributionCycleParticipation.cycle_id == cycle.id)
        )
    )
    participation_by_id = {
        participation.id: (cycle_participation, participation)
        for cycle_participation, participation in participants
    }
    if not participation_by_id and cycle.collected_minor:
        raise ValueError("merry_go_round_allocation_participation_mismatch")

    paid_by_participation: dict[UUID, int] = {}
    refund_total_by_payment_id: dict[UUID, int] = {}
    refund_by_payment_id: dict[UUID, int] = {}
    for refund in refunds:
        refund_total_by_payment_id[refund.payment_allocation_id] = (
            refund_total_by_payment_id.get(refund.payment_allocation_id, 0) + refund.amount_minor
        )
        if refund.state == "posted":
            refund_by_payment_id[refund.payment_allocation_id] = (
                refund_by_payment_id.get(refund.payment_allocation_id, 0) + refund.amount_minor
            )
    refunded_by_participation: dict[UUID, int] = {}
    refund_records_by_participation: dict[UUID, int] = {}
    for payment in payments:
        participant_pair = participation_by_id.get(payment.participation_id)
        if participant_pair is None:
            raise ValueError("merry_go_round_allocation_participation_mismatch")
        _, participation = participant_pair
        if (
            participation.identity_id is None
            or payment.payer_identity_id != participation.identity_id
        ):
            raise ValueError("merry_go_round_allocation_payer_mismatch")
        command = session.get(ContributionPaymentCommand, payment.payment_command_id)
        if payment.source_savings_account_id is not None or (
            command is not None and command.funding_basis == CBO_GUARANTEE_BASIS
        ):
            require_mgr_payment_source(session, payment, escrow)
        else:
            wallet = session.get(FinanceWallet, payment.source_wallet_id)
            if (
                wallet is None
                or wallet.identity_id != participation.identity_id
                or wallet.purpose != "personal"
                or wallet.currency != "KES"
            ):
                raise ValueError("merry_go_round_allocation_payer_mismatch")
        paid_by_participation[payment.participation_id] = (
            paid_by_participation.get(payment.participation_id, 0) + payment.amount_minor
        )
        if payment.refunded_minor != refund_by_payment_id.get(payment.id, 0):
            raise ValueError("merry_go_round_allocation_refund_mismatch")
        refunded = refund_by_payment_id.get(payment.id, 0)
        refunded_by_participation[payment.participation_id] = (
            refunded_by_participation.get(payment.participation_id, 0) + refunded
        )
        if refund_total_by_payment_id.get(payment.id, 0) > 0:
            refund_records_by_participation[payment.participation_id] = (
                refund_records_by_participation.get(payment.participation_id, 0) + 1
            )

    allocation_by_participation = {row.participation_id: row for row in allocations}
    if len(allocation_by_participation) != len(allocations):
        raise ValueError("merry_go_round_allocation_duplicate")
    for cycle_participation, participation in participants:
        assigned = cycle_participation.assigned_minor
        if assigned <= 0:
            raise ValueError("merry_go_round_allocation_assignment_mismatch")
        paid = paid_by_participation.get(participation.id, 0)
        refunded = refunded_by_participation.get(participation.id, 0)
        net_paid = paid - refunded
        allocation = allocation_by_participation.get(participation.id)
        if net_paid < 0 or net_paid > assigned:
            raise ValueError("merry_go_round_allocation_payment_mismatch")
        if allocation is None:
            if paid == assigned and refunded == 0:
                raise ValueError("merry_go_round_allocation_missing")
            continue
        if (
            cycle_participation.state != "enrolled"
            or participation.identity_id is None
            or allocation.program_id != program.id
            or allocation.cycle_id != cycle.id
            or allocation.member_identity_id != participation.identity_id
            or allocation.amount_minor != assigned
            or (
                allocation.share_capital_minor,
                allocation.cbo_savings_minor,
                allocation.cycle_pot_minor,
            )
            != split_merry_go_round_minor(assigned)
            or paid != assigned
            or (
                reversal is None
                and (refunded != 0 or refund_records_by_participation.get(participation.id, 0) > 0)
            )
        ):
            raise ValueError("merry_go_round_allocation_obligation_mismatch")

        group_scope = (
            authority.scope(program.scope_organization_id, lock=True) if authority else None
        )
        cbo_scope = (
            authority.scope(allocation.cbo_organization_id, lock=True) if authority else None
        )
        branch_scope = (
            authority.scope(allocation.branch_organization_id, lock=True) if authority else None
        )
        share = session.get(FinanceAccount, allocation.share_capital_account_id)
        savings = session.get(FinanceAccount, allocation.cbo_savings_account_id)
        savings_ownership = session.scalar(
            select(FinanceSavingsAccount).where(
                FinanceSavingsAccount.owner_type == "organization",
                FinanceSavingsAccount.owner_organization_id == allocation.cbo_organization_id,
                FinanceSavingsAccount.owner_organization_kind == "cbo",
                FinanceSavingsAccount.purpose == "cbo_savings",
                FinanceSavingsAccount.ledger_account_id == allocation.cbo_savings_account_id,
            )
        )
        pot = session.get(FinanceAccount, allocation.cycle_pot_account_id)
        batch = session.get(FinanceJournalBatch, allocation.journal_batch_id)
        if (
            group_scope is None
            or group_scope.kind is not OrganizationKind.GROUP
            or cbo_scope is None
            or cbo_scope.kind is not OrganizationKind.CBO
            or branch_scope is None
            or branch_scope.kind is not OrganizationKind.BRANCH
            or group_scope.ancestry[1:2] != (cbo_scope.organization_id,)
            or cbo_scope.ancestry[1:2] != (branch_scope.organization_id,)
            or allocation.escrow_account_id != escrow.id
            or escrow.branch_organization_id != branch_scope.organization_id
            or share is None
            or share.code
            != f"finance:mgr:share:{branch_scope.organization_id}:{participation.identity_id}"
            or share.account_type != "liability"
            or share.normal_side != "credit"
            or savings is None
            or savings.code != f"finance:mgr:savings:{cbo_scope.organization_id}"
            or savings.account_type != "liability"
            or savings.normal_side != "credit"
            or savings_ownership is None
            or pot is None
            or pot.code != f"finance:mgr:pot:{cycle.id}"
            or pot.account_type != "liability"
            or pot.normal_side != "credit"
            or batch is None
            or batch.source_type != "finance.contribution.merry_go_round_allocation"
            or batch.source_id != allocation.id
            or batch.audit_record_id != allocation.audit_record_id
        ):
            raise ValueError("merry_go_round_allocation_journal_mismatch")
        entries = list(
            session.scalars(
                select(FinanceJournalEntry).where(
                    FinanceJournalEntry.journal_batch_id == allocation.journal_batch_id
                )
            )
        )
        expected_lines = {
            (escrow.ledger_account_id, "debit", allocation.amount_minor),
            (share.id, "credit", allocation.share_capital_minor),
            (savings.id, "credit", allocation.cbo_savings_minor),
            (pot.id, "credit", allocation.cycle_pot_minor),
        }
        actual_lines = {(row.account_id, row.direction, row.amount_minor) for row in entries}
        if len(entries) != 4 or actual_lines != expected_lines:
            raise ValueError("merry_go_round_allocation_journal_mismatch")

    for participation_id in allocation_by_participation:
        if participation_id not in participation_by_id:
            raise ValueError("merry_go_round_allocation_participation_mismatch")

    allocated_minor = sum(row.amount_minor for row in allocations) if reversal is None else 0
    net_collected_minor = cycle.collected_minor - sum(
        row.amount_minor for row in refunds if row.state == "posted"
    )
    if allocated_minor > net_collected_minor or net_collected_minor < 0:
        raise ValueError("merry_go_round_allocation_collection_mismatch")
    if cycle.collected_minor >= cycle.target_minor:
        enrolled_participation_ids = {
            cycle_participation.participation_id
            for cycle_participation, _participation in participants
            if cycle_participation.state == "enrolled"
        }
        if (
            allocated_minor != net_collected_minor
            or len(allocation_by_participation) != len(enrolled_participation_ids)
            or set(allocation_by_participation) != enrolled_participation_ids
        ):
            raise ValueError("merry_go_round_allocation_missing")

    pot_account_ids = {row.cycle_pot_account_id for row in allocations}
    if len(pot_account_ids) > 1:
        raise ValueError("merry_go_round_cycle_pot_mismatch")
    if not pot_account_ids:
        if payout is not None or (
            cycle.collected_minor >= cycle.target_minor and cycle.collected_minor > 0
        ):
            raise ValueError("merry_go_round_cycle_pot_mismatch")
        return allocated_minor, inverse_journals

    pot_account_id = next(iter(pot_account_ids))
    expected_pot_minor = sum(row.cycle_pot_minor for row in allocations) if reversal is None else 0
    if payout is not None and payout.state == "posted":
        if payout.amount_minor != expected_pot_minor or payout.journal_batch_id is None:
            raise ValueError("merry_go_round_payout_journal_mismatch")
        payout_batch = session.get(FinanceJournalBatch, payout.journal_batch_id)
        destination = (
            session.get(FinanceWallet, payout.destination_wallet_id)
            if payout.destination_wallet_id is not None
            else None
        )
        if (
            payout_batch is None
            or destination is None
            or destination.identity_id != payout.beneficiary_identity_id
            or destination.purpose != "personal"
            or destination.currency != "KES"
        ):
            raise ValueError("merry_go_round_payout_journal_mismatch")
        payout_entries = list(
            session.scalars(
                select(FinanceJournalEntry).where(
                    FinanceJournalEntry.journal_batch_id == payout.journal_batch_id
                )
            )
        )
        expected_payout_lines = {
            (pot_account_id, "debit", payout.amount_minor),
            (destination.ledger_account_id, "credit", payout.amount_minor),
        }
        actual_payout_lines = {
            (row.account_id, row.direction, row.amount_minor) for row in payout_entries
        }
        if (
            payout_batch.source_type != "finance.contribution.payout"
            or payout_batch.source_id != payout.id
            or len(payout_entries) != 2
            or actual_payout_lines != expected_payout_lines
        ):
            raise ValueError("merry_go_round_payout_journal_mismatch")
        expected_pot_minor -= payout.amount_minor
    pot_balance = session.scalar(
        select(
            func.coalesce(
                func.sum(
                    case(
                        (
                            FinanceJournalEntry.direction == "credit",
                            FinanceJournalEntry.amount_minor,
                        ),
                        else_=-FinanceJournalEntry.amount_minor,
                    )
                ),
                0,
            )
        ).where(FinanceJournalEntry.account_id == pot_account_id)
    )
    if int(pot_balance or 0) != expected_pot_minor:
        raise ValueError("merry_go_round_cycle_pot_mismatch")
    return allocated_minor, inverse_journals


def _reconcile_merry_go_round_reversal(
    session: Session,
    *,
    reversal: MerryGoRoundReversalCase,
    cycle: ContributionCycle,
    program: ContributionProgram,
    escrow: ContributionEscrowAccount,
    payments: list[ContributionPaymentAllocation],
    refunds: list[ContributionRefund],
    allocations: list[MerryGoRoundObligationAllocation],
    payout: ContributionPayout | None,
) -> set[UUID]:
    if (
        cycle.state != "cancelled"
        or reversal.group_id != program.scope_organization_id
        or reversal.branch_id != escrow.branch_organization_id
        or reversal.posted_at is None
        or reversal.posted_at != cycle.ended_at
        or reversal.posted_audit_id is None
        or (
            payout is not None
            and (payout.state != "rejected" or payout.journal_batch_id is not None)
        )
    ):
        raise ValueError("mgr_reversal_reconciliation_mismatch")
    by_allocation = {
        row.allocation_id: row.journal_batch_id
        for row in session.scalars(
            select(MerryGoRoundAllocationReversal).where(
                MerryGoRoundAllocationReversal.case_id == reversal.id
            )
        )
    }
    by_payment = {refund.payment_allocation_id: refund for refund in refunds}
    if set(by_allocation) != {row.id for row in allocations} or set(by_payment) != {
        payment.id for payment in payments
    }:
        raise ValueError("mgr_reversal_reconciliation_mismatch")
    for allocation in allocations:
        require_exact_journal(
            session,
            batch_id=by_allocation[allocation.id],
            source_type=INVERSE_ALLOCATION_SOURCE,
            source_id=allocation.id,
            audit_id=reversal.posted_audit_id,
            lines=inverse_allocation_lines(allocation, escrow.ledger_account_id),
        )
    for payment in payments:
        source = require_mgr_payment_source(session, payment, escrow)
        refund = by_payment[payment.id]
        if source.savings_account_id is not None:
            if (
                refund.destination_savings_account_id != source.savings_account_id
                or refund.journal_batch_id is None
            ):
                raise ValueError("mgr_reversal_reconciliation_mismatch")
            require_exact_journal(
                session,
                batch_id=refund.journal_batch_id,
                source_type=SAVINGS_RECOVERY_REFUND_SOURCE,
                source_id=refund.id,
                audit_id=reversal.posted_audit_id,
                lines=(
                    JournalLine(escrow.ledger_account_id, "debit", payment.amount_minor),
                    JournalLine(source.ledger_account_id, "credit", payment.amount_minor),
                ),
            )
            continue
        require_exact_refund(
            session,
            refund=refund,
            payment=payment,
            escrow_ledger_id=escrow.ledger_account_id,
            source_ledger_id=source.ledger_account_id,
            audit_id=reversal.posted_audit_id,
            cbo_guarantee=source.cbo_guarantee,
        )
    if (
        not allocations
        and session.scalar(select(func.uvse_mgr_cycle_has_cbo_guarantee(cycle.id))) is not True
    ):
        raise ValueError("mgr_reversal_reconciliation_mismatch")
    return set(by_allocation.values())


def reconcile_contribution_cycle(
    session: Session,
    *,
    cycle_id: UUID,
    authority: OrganizationAuthority | None = None,
) -> int:
    """Compare cycle sub-ledger liability with its exact immutable journal entries."""
    require_transaction(session)
    cycle = session.scalar(
        select(ContributionCycle)
        .where(ContributionCycle.id == cycle_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    if cycle is None or cycle.escrow_account_id is None:
        raise ValueError("contribution_cycle_unavailable")
    program = session.get(ContributionProgram, cycle.program_id)
    if program is None:
        raise ValueError("contribution_program_unavailable")
    escrow = session.get(ContributionEscrowAccount, cycle.escrow_account_id)
    if escrow is None or escrow.state != "active":
        raise ValueError("contribution_escrow_unavailable")
    dedicated = escrow.goal_program_id is not None
    if dedicated and (
        escrow.goal_program_id != program.id or program.program_type != "organization_goal"
    ):
        raise ValueError("contribution_cycle_journal_mismatch")
    installments = (
        list(
            session.scalars(
                select(CollectiveGoalInstallmentSettlement).where(
                    CollectiveGoalInstallmentSettlement.cycle_id == cycle.id
                )
            )
        )
        if dedicated
        else []
    )
    for installment in installments:
        if installment.escrow_account_id != escrow.id:
            raise ValueError("contribution_cycle_journal_mismatch")
        require_exact_journal(
            session,
            batch_id=installment.journal_batch_id,
            source_type=COLLECTIVE_INSTALLMENT_JOURNAL,
            source_id=installment.installment_id,
            audit_id=installment.audit_record_id,
            lines=(
                JournalLine(escrow.ledger_account_id, "debit", installment.amount_minor),
                JournalLine(
                    installment.beneficiary_ledger_account_id, "credit", installment.amount_minor
                ),
            ),
        )
    residual_minor = 0
    residual_batches: list[UUID] = []
    if dedicated and installments and cycle.state == "cancelled":
        residual = session.execute(
            select(CollectiveGoalResidualCase, CollectiveGoalResidualSettlement)
            .join(CollectiveGoalResidualSettlement)
            .where(CollectiveGoalResidualCase.cycle_id == cycle.id)
        ).one_or_none()
        if residual is not None:
            proposal, settlement = residual
            shares = [share for share in proposal.shares if int(share["refund_minor"]) > 0]
            if (
                not installments
                or cycle.state != "cancelled"
                or len(shares) != len(settlement.journal_batch_ids)
            ):
                raise ValueError("contribution_cycle_journal_mismatch")
            for share, batch_ref in zip(shares, settlement.journal_batch_ids, strict=True):
                batch_id = UUID(batch_ref)
                amount = int(share["refund_minor"])
                require_exact_journal(
                    session,
                    batch_id=batch_id,
                    source_type=COLLECTIVE_RESIDUAL_JOURNAL,
                    source_id=residual_journal_source(
                        proposal.closeout_id, UUID(share["wallet_id"])
                    ),
                    audit_id=settlement.audit_id,
                    lines=(
                        JournalLine(escrow.ledger_account_id, "debit", amount),
                        JournalLine(UUID(share["ledger_id"]), "credit", amount),
                    ),
                )
                residual_batches.append(batch_id)
                residual_minor += amount
            if residual_minor != proposal.amount_minor or len(set(residual_batches)) != len(
                residual_batches
            ):
                raise ValueError("contribution_cycle_journal_mismatch")
    payments = list(
        session.scalars(
            select(ContributionPaymentAllocation)
            .where(ContributionPaymentAllocation.cycle_id == cycle_id)
            .with_for_update(read=True)
        )
    )
    payment_ids = [payment.id for payment in payments]
    refunds = (
        list(
            session.scalars(
                select(ContributionRefund)
                .join(
                    ContributionPaymentAllocation,
                    ContributionPaymentAllocation.id == ContributionRefund.payment_allocation_id,
                )
                .where(ContributionPaymentAllocation.cycle_id == cycle_id)
                .with_for_update(read=True)
            )
        )
        if payment_ids
        else []
    )
    goal_withdrawals = list(
        session.scalars(
            select(ContributionGoalWithdrawal)
            .where(ContributionGoalWithdrawal.cycle_id == cycle_id)
            .with_for_update(read=True)
        )
    )
    payout = session.scalar(
        select(ContributionPayout)
        .where(ContributionPayout.cycle_id == cycle_id)
        .with_for_update(read=True)
    )
    obligation_allocations = list(
        session.scalars(
            select(MerryGoRoundObligationAllocation)
            .where(MerryGoRoundObligationAllocation.cycle_id == cycle_id)
            .with_for_update(read=True)
        )
    )
    if dedicated and (
        payout is not None
        or goal_withdrawals
        or any(
            row.escrow_account_id != escrow.id or row.program_id != program.id for row in payments
        )
    ):
        raise ValueError("contribution_cycle_journal_mismatch")
    if program.program_type == "personal_goal":
        goal_net_collected = sum(row.amount_minor for row in payments)
        goal_net_collected -= sum(row.amount_minor for row in refunds if row.state == "posted")
        goal_net_collected -= sum(row.amount_minor for row in goal_withdrawals)
        if goal_net_collected != cycle.collected_minor:
            raise ValueError("contribution_cycle_collection_mismatch")
    elif sum(row.amount_minor for row in payments) != cycle.collected_minor:
        raise ValueError("contribution_cycle_collection_mismatch")

    allocated_minor = 0
    inverse_journals: set[UUID] = set()
    if program.program_type == "merry_go_round":
        allocated_minor, inverse_journals = _reconcile_merry_go_round_allocations(
            session,
            cycle=cycle,
            program=program,
            payments=payments,
            refunds=refunds,
            allocations=obligation_allocations,
            payout=payout,
            authority=authority,
            escrow=escrow,
        )
    elif obligation_allocations:
        raise ValueError("contribution_cycle_journal_mismatch")

    batches = {row.journal_batch_id for row in payments}
    batches.update(
        row.journal_batch_id
        for row in refunds
        if row.state == "posted" and row.journal_batch_id is not None
    )
    batches.update(row.journal_batch_id for row in goal_withdrawals)
    batches.update(row.journal_batch_id for row in installments)
    batches.update(residual_batches)
    batches.update(row.journal_batch_id for row in obligation_allocations)
    batches.update(inverse_journals)
    if (
        program.program_type != "merry_go_round"
        and payout is not None
        and payout.state == "posted"
        and payout.journal_batch_id is not None
    ):
        batches.add(payout.journal_batch_id)
    if not batches:
        if cycle.collected_minor != 0:
            raise ValueError("contribution_cycle_journal_mismatch")
        return 0
    actual_minor = session.scalar(
        select(
            func.coalesce(
                func.sum(
                    case(
                        (
                            FinanceJournalEntry.direction == "credit",
                            FinanceJournalEntry.amount_minor,
                        ),
                        else_=-FinanceJournalEntry.amount_minor,
                    )
                ),
                0,
            )
        ).where(
            FinanceJournalEntry.account_id == escrow.ledger_account_id,
            FinanceJournalEntry.journal_batch_id.in_(batches),
        )
    )
    expected_minor = (
        cycle.collected_minor - sum(row.amount_minor for row in installments) - residual_minor
    )
    if program.program_type != "personal_goal":
        expected_minor -= sum(row.amount_minor for row in refunds if row.state == "posted")
    if program.program_type == "merry_go_round":
        expected_minor -= allocated_minor
    elif payout is not None and payout.state == "posted":
        expected_minor -= payout.amount_minor
    if int(actual_minor or 0) != expected_minor or expected_minor < 0:
        raise ValueError("contribution_cycle_journal_mismatch")
    return expected_minor


def require_collective_original_payment(
    session: Session,
    *,
    cycle: ContributionCycle,
    payment: ContributionPaymentAllocation,
    escrow: ContributionEscrowAccount,
    wallet: FinanceWallet,
) -> None:
    """Tie a collective payer-source refund to its exact original posted wallet debit."""
    command = session.get(
        ContributionPaymentCommand, payment.payment_command_id, populate_existing=True
    )
    unavailable = "finance_collective_refund_original_payment_unverified"
    if (
        command is None
        or command.state != "posted"
        or command.funding_basis != "owner_wallet"
        or command.cycle_id != cycle.id
        or payment.cycle_id != cycle.id
        or payment.program_id != cycle.program_id
        or payment.escrow_account_id != escrow.id
        or cycle.escrow_account_id != escrow.id
        or command.participation_id != payment.participation_id
        or command.payer_identity_id != payment.payer_identity_id
        or command.payer_identity_id != wallet.identity_id
        or command.source_wallet_id != payment.source_wallet_id
        or command.source_wallet_id != wallet.id
        or command.journal_batch_id != payment.journal_batch_id
        or command.amount_minor != payment.amount_minor
        or wallet.organization_id is not None
        or wallet.purpose != "personal"
    ):
        raise ValueError(unavailable)
    try:
        require_exact_journal(
            session,
            batch_id=payment.journal_batch_id,
            source_type="finance.contribution.payment",
            source_id=command.id,
            audit_id=command.audit_record_id,
            lines=(
                JournalLine(wallet.ledger_account_id, "debit", payment.amount_minor),
                JournalLine(escrow.ledger_account_id, "credit", payment.amount_minor),
            ),
        )
    except ValueError as error:
        raise ValueError(unavailable) from error


class MerryGoRoundRecipientRecoveryFunding(ValueError):
    """A reconciled recipient contribution includes fallback funding."""


def _require_merry_go_round_recipient_obligation(
    session: Session,
    *,
    cycle_id: UUID,
    recipient_identity_id: UUID,
) -> int:
    """Require the scheduled recipient's own personal-wallet obligation to be settled."""
    row = session.execute(
        select(ContributionCycleParticipation, ContributionParticipation)
        .join(
            ContributionParticipation,
            ContributionParticipation.id == ContributionCycleParticipation.participation_id,
        )
        .where(
            ContributionCycleParticipation.cycle_id == cycle_id,
            ContributionParticipation.identity_id == recipient_identity_id,
            ContributionCycleParticipation.state == "enrolled",
        )
        .with_for_update(read=True)
    ).one_or_none()
    if row is None:
        raise ValueError("merry_go_round_recipient_obligation_unsettled")
    cycle_participation, participation = row
    assigned_minor = cycle_participation.assigned_minor
    allocation = session.scalar(
        select(MerryGoRoundObligationAllocation)
        .where(
            MerryGoRoundObligationAllocation.cycle_id == cycle_id,
            MerryGoRoundObligationAllocation.participation_id == participation.id,
            MerryGoRoundObligationAllocation.member_identity_id == recipient_identity_id,
        )
        .with_for_update(read=True)
    )
    cycle = session.get(ContributionCycle, cycle_id, populate_existing=True)
    escrow = (
        session.get(ContributionEscrowAccount, cycle.escrow_account_id, populate_existing=True)
        if cycle is not None and cycle.escrow_account_id is not None
        else None
    )
    payments = session.execute(
        select(ContributionPaymentAllocation, ContributionPaymentCommand)
        .join(
            ContributionPaymentCommand,
            ContributionPaymentCommand.id == ContributionPaymentAllocation.payment_command_id,
        )
        .where(
            ContributionPaymentAllocation.cycle_id == cycle_id,
            ContributionPaymentAllocation.participation_id == participation.id,
        )
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    ).all()
    if (
        assigned_minor <= 0
        or allocation is None
        or allocation.amount_minor != assigned_minor
        or cycle is None
        or escrow is None
        or escrow.state != "active"
        or escrow.currency != "KES"
        or sum(payment.amount_minor for payment, _command in payments) != assigned_minor
    ):
        raise ValueError("merry_go_round_recipient_obligation_unsettled")
    for payment, command in payments:
        if (
            payment.payer_identity_id != recipient_identity_id
            or payment.refunded_minor != 0
            or payment.program_id != cycle.program_id
            or payment.escrow_account_id != escrow.id
            or payment.currency != "KES"
            or command.currency != "KES"
            or command.state != "posted"
            or command.cycle_id != cycle.id
            or command.participation_id != participation.id
            or command.payer_identity_id != recipient_identity_id
            or command.amount_minor != payment.amount_minor
            or command.journal_batch_id != payment.journal_batch_id
        ):
            raise ValueError("merry_go_round_recipient_obligation_unsettled")
        try:
            require_mgr_payment_source(session, payment, escrow)
        except ValueError as failure:
            raise ValueError("merry_go_round_recipient_obligation_unsettled") from failure
    if any(command.funding_basis != "owner_wallet" for _payment, command in payments):
        raise MerryGoRoundRecipientRecoveryFunding("merry_go_round_recipient_obligation_unsettled")
    return assigned_minor


def auto_post_merry_go_round_payout(
    session: Session,
    *,
    cycle_id: UUID,
    request_id: UUID,
    authority: OrganizationAuthority,
    recipient_is_active: Callable[[UUID, UUID, UUID, datetime], bool],
) -> ContributionPayout:
    """Post a fully reconciled MGR pot to its scheduled recipient without manual approval."""
    require_transaction(session)
    cycle_ref = session.get(ContributionCycle, cycle_id, populate_existing=True)
    if cycle_ref is None:
        raise ValueError("contribution_cycle_not_releasable")
    program = session.scalar(
        select(ContributionProgram)
        .where(ContributionProgram.id == cycle_ref.program_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    cycle = session.scalar(
        select(ContributionCycle)
        .where(
            ContributionCycle.id == cycle_id,
            ContributionCycle.program_id == cycle_ref.program_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    payout = session.scalar(
        select(ContributionPayout)
        .where(ContributionPayout.cycle_id == cycle_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if (
        program is None
        or cycle is None
        or program.program_type != "merry_go_round"
        or program.state != "active"
        or cycle.state not in {"active", "release_pending"}
        or cycle.collected_minor < cycle.target_minor
    ):
        if payout is not None and payout.state == "posted":
            return payout
        raise ValueError("contribution_cycle_not_releasable")
    if payout is not None and payout.state == "posted":
        return payout
    if payout is not None and payout.state == "held_for_review":
        return payout

    round_row = session.scalar(
        select(MerryGoRoundRound)
        .where(MerryGoRoundRound.cycle_id == cycle.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if round_row is None or round_row.state not in {"collecting", "release_pending"}:
        raise ValueError("merry_go_round_recipient_unavailable")
    recipient = session.scalar(
        select(MerryGoRoundRecipient)
        .where(
            MerryGoRoundRecipient.program_id == program.id,
            MerryGoRoundRecipient.id == round_row.recipient_id,
        )
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    now = session.scalar(select(func.clock_timestamp()))
    if (
        recipient is None
        or now is None
        or not recipient_is_active(
            recipient.identity_id,
            recipient.membership_id,
            program.scope_organization_id,
            now,
        )
    ):
        raise ValueError("merry_go_round_recipient_unavailable")
    if payout is not None and (
        payout.beneficiary_identity_id != recipient.identity_id
        or payout.beneficiary_organization_id is not None
    ):
        raise ValueError("merry_go_round_payout_recipient_conflict")
    recipient_has_recovery_funding = False
    try:
        _require_merry_go_round_recipient_obligation(
            session, cycle_id=cycle.id, recipient_identity_id=recipient.identity_id
        )
    except MerryGoRoundRecipientRecoveryFunding:
        recipient_has_recovery_funding = True
    reconciled_minor = reconcile_contribution_cycle(session, cycle_id=cycle.id, authority=authority)
    allocations = list(
        session.scalars(
            select(MerryGoRoundObligationAllocation)
            .where(MerryGoRoundObligationAllocation.cycle_id == cycle.id)
            .with_for_update(read=True)
        )
    )
    pot_account_ids = {row.cycle_pot_account_id for row in allocations}
    payout_amount_minor = sum(row.cycle_pot_minor for row in allocations)
    if (
        reconciled_minor != 0
        or not allocations
        or sum(row.amount_minor for row in allocations) != cycle.target_minor
        or len(pot_account_ids) != 1
        or payout_amount_minor <= 0
        or (payout is not None and payout.amount_minor != payout_amount_minor)
    ):
        raise ValueError("contribution_payout_reconciliation_mismatch")
    pot_account_id = next(iter(pot_account_ids))
    pot_account = session.get(FinanceAccount, pot_account_id)
    escrow = session.get(ContributionEscrowAccount, cycle.escrow_account_id)
    if (
        pot_account is None
        or pot_account.account_type != "liability"
        or pot_account.normal_side != "credit"
        or escrow is None
    ):
        raise ValueError("contribution_payout_account_unavailable")

    wallet = session.scalar(
        select(FinanceWallet)
        .where(
            FinanceWallet.identity_id == recipient.identity_id,
            FinanceWallet.purpose == "personal",
            FinanceWallet.currency == "KES",
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    recipient_identity_id = recipient.identity_id
    recipient_membership_id = recipient.membership_id
    recipient_group_id = program.scope_organization_id

    def require_active_recipient() -> datetime:
        clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
        if not recipient_is_active(
            recipient_identity_id, recipient_membership_id, recipient_group_id, clock
        ):
            raise ValueError("merry_go_round_recipient_unavailable")
        return clock

    require_active_recipient()
    if recipient_has_recovery_funding or wallet is None or wallet.state != "active":
        if payout is None:
            payout = ContributionPayout(
                cycle_id=cycle.id,
                beneficiary_identity_id=recipient.identity_id,
                beneficiary_organization_id=None,
                destination_wallet_id=None,
                amount_minor=payout_amount_minor,
                state="held_for_review",
            )
            session.add(payout)
            session.flush()
        else:
            payout.destination_wallet_id = None
            payout.state = "held_for_review"
        cycle.state = "release_pending"
        round_row.state = "release_pending"
        hold_audit_id = _record_merry_go_round_payout_hold(
            session,
            actor_id=None,
            actor_type="system",
            cycle_id=cycle.id,
            scope_id=program.scope_organization_id,
            request_id=request_id,
            reason_code=(
                "recipient_recovery_funding"
                if recipient_has_recovery_funding
                else "recipient_wallet_unavailable"
            ),
        )
        if recipient_has_recovery_funding:
            payout.recovery_hold_audit_id = hold_audit_id
        require_active_recipient()
        session.flush()
        return payout

    if payout is None:
        payout = ContributionPayout(
            cycle_id=cycle.id,
            beneficiary_identity_id=recipient.identity_id,
            beneficiary_organization_id=None,
            destination_wallet_id=wallet.id,
            amount_minor=payout_amount_minor,
            state="approved",
        )
        session.add(payout)
        session.flush()
    else:
        payout.destination_wallet_id = wallet.id
        payout.state = "approved"
    cycle.state = "release_pending"
    round_row.state = "release_pending"
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.contribution.payout_posted",
        resource_type="contribution_cycle",
        resource_id=cycle.id,
        scope_id=program.scope_organization_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "merry_go_round_payout", "state": "posted"},
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="contribution_cycle",
        resource_id=cycle.id,
    )
    journal_id = post_journal(
        session,
        source_type="finance.contribution.payout",
        source_id=payout.id,
        audit_record_id=audit.id,
        lines=(
            JournalLine(pot_account_id, "debit", payout_amount_minor),
            JournalLine(wallet.ledger_account_id, "credit", payout_amount_minor),
        ),
    )
    payout.state = "posted"
    payout.journal_batch_id = journal_id
    payout.posted_at = require_active_recipient()
    cycle.state = "completed"
    cycle.ended_at = payout.posted_at
    complete_payout_round(session, program=program, round_row=round_row)
    session.flush()
    return payout


def request_contribution_payout(
    session: Session,
    *,
    cycle_id: UUID,
    actor_id: UUID,
    request_id: UUID,
    recipient_is_active: Callable[[UUID, UUID, UUID, datetime], bool] | None = None,
    authority: OrganizationAuthority | None = None,
) -> ContributionPayout:
    """Create a beneficiary-locked payout request for a fully funded cycle."""
    require_transaction(session)
    cycle_ref = session.get(ContributionCycle, cycle_id, populate_existing=True)
    if cycle_ref is None:
        raise ValueError("contribution_cycle_not_releasable")
    program = session.scalar(
        select(ContributionProgram)
        .where(ContributionProgram.id == cycle_ref.program_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    cycle = session.scalar(
        select(ContributionCycle)
        .where(
            ContributionCycle.id == cycle_id,
            ContributionCycle.program_id == cycle_ref.program_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if cycle is None or program is None:
        raise ValueError("contribution_cycle_not_releasable")
    if program.program_type == "organization_goal":
        raise ValueError(COLLECTIVE_DISBURSEMENT_REQUIRED)
    existing = session.scalar(
        select(ContributionPayout).where(ContributionPayout.cycle_id == cycle.id)
    )
    if existing is not None:
        return existing
    if cycle.state != "active" or cycle.collected_minor < cycle.target_minor:
        raise ValueError("contribution_cycle_not_releasable")
    if program.state != "active":
        raise ValueError("contribution_program_unavailable")
    _require_personal_goal_owner_funding(session, program=program, cycle=cycle)
    if program.program_type == "personal_goal" and not _has_approved_goal_completion(
        session, cycle.id
    ):
        raise ValueError("personal_goal_completion_approval_required")
    reconciled_minor = reconcile_contribution_cycle(session, cycle_id=cycle.id, authority=authority)
    payout_amount_minor = cycle.collected_minor
    if program.program_type == "merry_go_round":
        if reconciled_minor != 0:
            raise ValueError("contribution_cycle_not_reconciled")
        payout_amount_minor = int(
            session.scalar(
                select(
                    func.coalesce(func.sum(MerryGoRoundObligationAllocation.cycle_pot_minor), 0)
                ).where(MerryGoRoundObligationAllocation.cycle_id == cycle.id)
            )
            or 0
        )
        if payout_amount_minor <= 0:
            raise ValueError("contribution_cycle_not_releasable")
    elif reconciled_minor != cycle.collected_minor:
        raise ValueError("contribution_cycle_not_reconciled")
    round_row = None
    recipient: MerryGoRoundRecipient | None = None
    wallet: FinanceWallet | None = None
    beneficiary_identity_id = program.beneficiary_identity_id
    beneficiary_organization_id = program.beneficiary_organization_id
    if program.program_type == "merry_go_round":
        if recipient_is_active is None:
            raise ValueError("merry_go_round_recipient_unavailable")
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("contribution_cycle_clock_unavailable")
        round_row, recipient, wallet = collecting_round_destination(
            session,
            program=program,
            cycle=cycle,
            now=now,
            recipient_is_active=recipient_is_active,
        )
        _require_merry_go_round_recipient_obligation(
            session,
            cycle_id=cycle.id,
            recipient_identity_id=recipient.identity_id,
        )
        beneficiary_identity_id = recipient.identity_id
        beneficiary_organization_id = None
    elif program.beneficiary_type == "member" and program.beneficiary_identity_id is not None:
        wallet = session.scalar(
            select(FinanceWallet).where(
                FinanceWallet.identity_id == program.beneficiary_identity_id,
                FinanceWallet.purpose == "personal",
                FinanceWallet.state == "active",
                FinanceWallet.currency == "KES",
            )
        )
    elif (
        program.beneficiary_type == "organization"
        and program.beneficiary_organization_id is not None
    ):
        wallet = session.scalar(
            select(FinanceWallet).where(
                FinanceWallet.organization_id == program.beneficiary_organization_id,
                FinanceWallet.purpose == "general",
                FinanceWallet.state == "active",
                FinanceWallet.currency == "KES",
            )
        )
    else:
        wallet = None
    if wallet is None and program.program_type != "merry_go_round":
        raise ValueError("contribution_beneficiary_wallet_unavailable")
    held_for_wallet_review = program.program_type == "merry_go_round" and (
        wallet is None or wallet.state != "active"
    )
    initial_state = "held_for_review" if held_for_wallet_review else "pending_approval"
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action="finance.contribution.payout_requested",
        resource_type="contribution_cycle",
        resource_id=cycle.id,
        scope_id=program.scope_organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "purpose": (
                "merry_go_round_payout"
                if program.program_type == "merry_go_round"
                else "contribution_payout"
            ),
            "state": initial_state,
        },
    )
    payout = ContributionPayout(
        cycle_id=cycle.id,
        beneficiary_identity_id=beneficiary_identity_id,
        beneficiary_organization_id=beneficiary_organization_id,
        destination_wallet_id=(
            wallet.id if wallet is not None and wallet.state == "active" else None
        ),
        amount_minor=payout_amount_minor,
        state=initial_state,
    )
    session.add(payout)
    cycle.state = "release_pending"
    if round_row is not None:
        round_row.state = "release_pending"
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="contribution_cycle",
        resource_id=cycle.id,
    )
    if held_for_wallet_review:
        _record_merry_go_round_payout_hold(
            session,
            actor_id=actor_id,
            cycle_id=cycle.id,
            scope_id=program.scope_organization_id,
            request_id=request_id,
        )
    session.flush()
    if recipient is not None and recipient_is_active is not None:
        clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
        if not recipient_is_active(
            recipient.identity_id, recipient.membership_id, program.scope_organization_id, clock
        ):
            raise ValueError("merry_go_round_recipient_unavailable")
    return payout


def approve_contribution_payout(
    session: Session,
    *,
    payout_id: UUID,
    approver_id: UUID,
    approval_side: str,
    authority: OrganizationAuthority,
    authorize: ReleasePermissionCheck,
    same_human: SameHumanCheck | None = None,
    request_id: UUID,
) -> ContributionPayout:
    """Record one scoped release approval and post only after the other side approves."""
    require_transaction(session)
    if approval_side not in {"branch_custodian", "owner_admin"}:
        raise ValueError("contribution_approval_side_invalid")
    payout_ref = session.get(ContributionPayout, payout_id, populate_existing=True)
    if payout_ref is None:
        raise ValueError("contribution_payout_unavailable")
    cycle_ref = session.get(ContributionCycle, payout_ref.cycle_id, populate_existing=True)
    if cycle_ref is None:
        raise ValueError("contribution_payout_unavailable")
    program = session.scalar(
        select(ContributionProgram)
        .where(ContributionProgram.id == cycle_ref.program_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    cycle = session.scalar(
        select(ContributionCycle)
        .where(
            ContributionCycle.id == cycle_ref.id,
            ContributionCycle.program_id == cycle_ref.program_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    payout = session.scalar(
        select(ContributionPayout)
        .where(ContributionPayout.id == payout_id, ContributionPayout.cycle_id == cycle_ref.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if (
        cycle is None
        or program is None
        or payout is None
        or payout.state not in {"pending_approval", "approved", "posted", "held_for_review"}
        or (payout.state != "posted" and cycle.state != "release_pending")
    ):
        raise ValueError("contribution_payout_unavailable")
    if payout.state == "held_for_review" and program.program_type != "merry_go_round":
        raise ValueError("contribution_payout_unavailable")
    escrow: ContributionEscrowAccount | None = None
    destination: FinanceWallet | None = None
    round_row = (
        lock_payout_round(session, cycle_id=cycle.id, payout=payout)
        if program.program_type == "merry_go_round"
        else None
    )
    scope_id = program.scope_organization_id
    payout_source_account_id: UUID | None = None
    if approval_side == "branch_custodian":
        owner_scope = authority.scope(program.scope_organization_id, lock=True)
        if owner_scope is None:
            raise ValueError("contribution_payout_scope_unavailable")
        branch_scope = None
        for candidate_id in owner_scope.ancestry:
            candidate_scope = authority.scope(candidate_id, lock=True)
            if candidate_scope is not None and candidate_scope.kind is OrganizationKind.BRANCH:
                branch_scope = candidate_scope
                break
        if branch_scope is None:
            raise ValueError("contribution_payout_scope_unavailable")
        requested_scope_id = branch_scope.organization_id
        target_field = "branch_approved_by"
        previous = payout.branch_approved_by
    else:
        requested_scope_id = program.owner_organization_id or program.scope_organization_id
        target_field = "owner_approved_by"
        previous = payout.owner_approved_by
    if not authorize(approver_id, approval_side, requested_scope_id):
        raise PermissionError("contribution_payout_access_denied")
    if program.program_type == "organization_goal":
        raise ValueError(COLLECTIVE_DISBURSEMENT_REQUIRED)
    if payout.state == "posted":
        if previous == approver_id:
            return payout
        raise ValueError("contribution_payout_unavailable")
    if previous is not None:
        if previous != approver_id and payout.state != "held_for_review":
            raise ValueError("contribution_payout_approval_conflict")
        if previous == approver_id and payout.state != "held_for_review":
            return payout
    _require_personal_goal_owner_funding(session, program=program, cycle=cycle)
    was_held_for_review = payout.state == "held_for_review"
    other_approver = (
        payout.owner_approved_by
        if approval_side == "branch_custodian"
        else payout.branch_approved_by
    )
    if other_approver == approver_id or (
        other_approver is not None and same_human is not None and same_human(other_approver)
    ):
        raise PermissionError("contribution_payout_distinct_approver_required")
    completes_approval = (
        approval_side == "branch_custodian" or payout.branch_approved_by is not None
    ) and (approval_side == "owner_admin" or payout.owner_approved_by is not None)
    if (
        completes_approval
        and program.program_type == "personal_goal"
        and not _has_approved_goal_completion(session, cycle.id)
    ):
        raise ValueError("personal_goal_completion_approval_required")
    if completes_approval and program.program_type == "merry_go_round":
        if payout.beneficiary_identity_id is None:
            raise ValueError("merry_go_round_recipient_unavailable")
        _require_merry_go_round_recipient_obligation(
            session, cycle_id=cycle.id, recipient_identity_id=payout.beneficiary_identity_id
        )
    setattr(payout, target_field, approver_id)
    complete = payout.branch_approved_by is not None and payout.owner_approved_by is not None
    if complete:
        reconciled_minor = reconcile_contribution_cycle(
            session, cycle_id=cycle.id, authority=authority
        )
        escrow = session.get(ContributionEscrowAccount, cycle.escrow_account_id)
        if program.program_type == "merry_go_round":
            allocations = list(
                session.scalars(
                    select(MerryGoRoundObligationAllocation).where(
                        MerryGoRoundObligationAllocation.cycle_id == cycle.id
                    )
                )
            )
            pot_account_ids = {row.cycle_pot_account_id for row in allocations}
            expected_pot_minor = sum(row.cycle_pot_minor for row in allocations)
            if (
                reconciled_minor != 0
                or len(pot_account_ids) != 1
                or expected_pot_minor != payout.amount_minor
            ):
                raise ValueError("contribution_payout_reconciliation_mismatch")
            payout_source_account_id = next(iter(pot_account_ids))
            pot_account = session.get(FinanceAccount, payout_source_account_id)
            if (
                pot_account is None
                or pot_account.account_type != "liability"
                or pot_account.normal_side != "credit"
            ):
                raise ValueError("contribution_payout_account_unavailable")
            destination = session.scalar(
                select(FinanceWallet)
                .where(
                    FinanceWallet.identity_id == payout.beneficiary_identity_id,
                    FinanceWallet.purpose == "personal",
                    FinanceWallet.currency == "KES",
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            payout.destination_wallet_id = (
                destination.id
                if destination is not None and destination.state == "active"
                else None
            )
        else:
            if reconciled_minor != payout.amount_minor:
                raise ValueError("contribution_payout_reconciliation_mismatch")
            payout_source_account_id = escrow.ledger_account_id if escrow is not None else None
        if program.program_type != "merry_go_round" and payout.destination_wallet_id is not None:
            destination = session.scalar(
                select(FinanceWallet)
                .where(FinanceWallet.id == payout.destination_wallet_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        if escrow is None or payout_source_account_id is None:
            raise ValueError("contribution_payout_account_unavailable")
        if destination is None or destination.state != "active":
            if program.program_type != "merry_go_round":
                raise ValueError("contribution_payout_account_unavailable")
            if not was_held_for_review:
                payout.state = "held_for_review"
                _record_merry_go_round_payout_hold(
                    session,
                    actor_id=approver_id,
                    cycle_id=cycle.id,
                    scope_id=scope_id,
                    request_id=request_id,
                )
                session.flush()
                return payout
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=approver_id,
        action=(
            "finance.contribution.payout_posted"
            if complete and destination is not None and destination.state == "active"
            else "finance.contribution.payout_approved"
        ),
        resource_type="contribution_cycle",
        resource_id=cycle.id,
        scope_id=scope_id,
        request_id=request_id,
        outcome="success",
        details={
            "purpose": (
                "merry_go_round_payout"
                if program.program_type == "merry_go_round"
                else "contribution_payout"
            ),
            "state": (
                "posted"
                if complete and destination is not None and destination.state == "active"
                else "held_for_review"
                if payout.state == "held_for_review"
                else "approved"
            ),
        },
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="contribution_cycle",
        resource_id=cycle.id,
    )
    if complete and destination is not None and destination.state == "active":
        if escrow is None:
            raise ValueError("contribution_payout_account_unavailable")
        if payout_source_account_id is None:
            raise ValueError("contribution_payout_account_unavailable")
        journal_id = post_journal(
            session,
            source_type="finance.contribution.payout",
            source_id=payout.id,
            audit_record_id=audit.id,
            lines=(
                JournalLine(payout_source_account_id, "debit", payout.amount_minor),
                JournalLine(destination.ledger_account_id, "credit", payout.amount_minor),
            ),
        )
        payout.state = "posted"
        payout.journal_batch_id = journal_id
        payout.posted_at = session.execute(select(func.clock_timestamp())).scalar_one()
        cycle.state = "completed"
        cycle.ended_at = payout.posted_at
        if program.program_type != "merry_go_round" and (
            program.recurrence is None or _has_approved_closeout(session, cycle.id)
        ):
            program.state = "completed"
            program.version += 1
        if round_row is not None:
            complete_payout_round(session, program=program, round_row=round_row)
    elif payout.state != "held_for_review":
        payout.state = "approved"
    session.flush()
    return payout


def request_contribution_refunds(
    session: Session,
    *,
    cycle_id: UUID,
    actor_id: UUID,
    request_id: UUID,
    authority: OrganizationAuthority | None = None,
    timezone_name: str | None = None,
) -> list[ContributionRefund]:
    """Create one full payer-source refund for every paid allocation in an under-target cycle."""
    require_transaction(session)
    cycle_ref = session.get(ContributionCycle, cycle_id, populate_existing=True)
    if cycle_ref is None:
        raise ValueError("contribution_cycle_unavailable")
    program = session.scalar(
        select(ContributionProgram)
        .where(ContributionProgram.id == cycle_ref.program_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    cycle = session.scalar(
        select(ContributionCycle)
        .where(
            ContributionCycle.id == cycle_id,
            ContributionCycle.program_id == cycle_ref.program_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if cycle is None or program is None:
        raise ValueError("contribution_cycle_unavailable")
    if (
        program.program_type == "organization_goal"
        and session.scalar(
            select(CollectiveGoalInstallmentSettlement.installment_id)
            .where(CollectiveGoalInstallmentSettlement.cycle_id == cycle.id)
            .limit(1)
        )
        is not None
    ):
        raise ValueError("finance_collective_goal_residual_settlement_required")
    if program.program_type == "personal_goal":
        withdrawal_id = session.scalar(
            select(ContributionGoalWithdrawal.id)
            .where(ContributionGoalWithdrawal.cycle_id == cycle.id)
            .limit(1)
        )
        if withdrawal_id is not None:
            raise ValueError("personal_goal_withdrawn_closeout_settlement_required")
    existing = list(
        session.scalars(
            select(ContributionRefund)
            .join(
                ContributionPaymentAllocation,
                ContributionPaymentAllocation.id == ContributionRefund.payment_allocation_id,
            )
            .where(ContributionPaymentAllocation.cycle_id == cycle.id)
            .order_by(ContributionRefund.id)
        )
    )
    if existing:
        return existing
    if cycle.state not in {"active", "expired", "refund_pending"}:
        raise ValueError("contribution_cycle_not_refundable")
    if cycle.collected_minor >= cycle.target_minor:
        raise ValueError("contribution_cycle_target_met")
    if program.state not in {"active", "paused"}:
        raise ValueError("contribution_program_unavailable")
    if program.program_type == "merry_go_round":
        require_current_turn_for_refund(session, cycle=cycle)
        guarantee = session.scalar(
            select(ContributionPaymentCommand.id)
            .where(
                ContributionPaymentCommand.cycle_id == cycle.id,
                ContributionPaymentCommand.state == "posted",
                ContributionPaymentCommand.funding_basis == CBO_GUARANTEE_BASIS,
            )
            .limit(1)
        )
        if guarantee is not None:
            raise ValueError("merry_go_round_cbo_guarantee_settlement_required")
        allocated_obligation_id = session.scalar(
            select(MerryGoRoundObligationAllocation.id)
            .where(MerryGoRoundObligationAllocation.cycle_id == cycle.id)
            .limit(1)
        )
        if allocated_obligation_id is not None:
            raise ValueError("merry_go_round_allocated_obligation_settlement_required")
    require_ordinary_incomplete_goal_closeout(
        session, program=program, cycle=cycle, timezone_name=timezone_name
    )
    reconcile_contribution_cycle(session, cycle_id=cycle.id, authority=authority)
    payments = list(
        session.scalars(
            select(ContributionPaymentAllocation)
            .where(
                ContributionPaymentAllocation.cycle_id == cycle.id,
                ContributionPaymentAllocation.refunded_minor == 0,
            )
            .order_by(ContributionPaymentAllocation.id)
            .with_for_update()
        )
    )
    if program.program_type == "organization_goal" and payments:
        escrow = session.get(ContributionEscrowAccount, cycle.escrow_account_id)
        if escrow is None:
            raise ValueError("finance_collective_refund_original_payment_unverified")
        for payment in payments:
            wallet = session.get(FinanceWallet, payment.source_wallet_id, populate_existing=True)
            if wallet is None:
                raise ValueError("finance_collective_refund_original_payment_unverified")
            require_collective_original_payment(
                session, cycle=cycle, payment=payment, escrow=escrow, wallet=wallet
            )
    if not payments:
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=actor_id,
            action="finance.contribution.cancelled_unfunded",
            resource_type="contribution_cycle",
            resource_id=cycle.id,
            scope_id=program.scope_organization_id,
            request_id=request_id,
            outcome="success",
            details={"purpose": "contribution_refund", "state": "cancelled"},
        )
        cycle.state = "cancelled"
        cycle.ended_at = session.execute(select(func.clock_timestamp())).scalar_one()
        if program.program_type != "merry_go_round" and (
            program.recurrence is None or _has_approved_closeout(session, cycle.id)
        ):
            program.state = "cancelled"
            program.version += 1
        if program.program_type == "merry_go_round":
            cancel_round_after_refunds(session, cycle_id=cycle.id, program=program)
        enqueue(
            session,
            audit=audit,
            event_type=audit.action,
            resource_type="contribution_cycle",
            resource_id=cycle.id,
        )
        return []
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action="finance.contribution.refunds_requested",
        resource_type="contribution_cycle",
        resource_id=cycle.id,
        scope_id=program.scope_organization_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "contribution_refund", "count": len(payments)},
    )
    refunds = [
        ContributionRefund(
            payment_allocation_id=payment.id,
            destination_wallet_id=payment.source_wallet_id,
            destination_savings_account_id=payment.source_savings_account_id,
            amount_minor=payment.amount_minor,
            state="pending_approval",
        )
        for payment in payments
    ]
    session.add_all(refunds)
    cycle.state = "refund_pending"
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="contribution_cycle",
        resource_id=cycle.id,
    )
    session.flush()
    return refunds


def approve_contribution_refund(
    session: Session,
    *,
    refund_id: UUID,
    approver_id: UUID,
    approval_side: str,
    authority: OrganizationAuthority,
    authorize: ReleasePermissionCheck,
    same_human: SameHumanCheck | None = None,
    request_id: UUID,
    timezone_name: str | None = None,
    collective_grant: CollectiveRefundGrant | None = None,
    lock_collective_actors: Callable[[tuple[UUID, ...]], None] | None = None,
) -> ContributionRefund:
    """Return a payer's exact source funds after distinct Branch and owner approvals."""
    require_transaction(session)
    if approval_side not in {"branch_custodian", "owner_admin"}:
        raise ValueError("contribution_approval_side_invalid")
    refund_ref = session.get(ContributionRefund, refund_id, populate_existing=True)
    if refund_ref is None:
        raise ValueError("contribution_refund_unavailable")
    payment_ref = session.get(
        ContributionPaymentAllocation,
        refund_ref.payment_allocation_id,
        populate_existing=True,
    )
    cycle_ref = (
        session.get(ContributionCycle, payment_ref.cycle_id, populate_existing=True)
        if payment_ref is not None
        else None
    )
    if cycle_ref is None:
        raise ValueError("contribution_refund_unavailable")
    program = session.scalar(
        select(ContributionProgram)
        .where(ContributionProgram.id == cycle_ref.program_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    cycle = session.scalar(
        select(ContributionCycle)
        .where(
            ContributionCycle.id == cycle_ref.id,
            ContributionCycle.program_id == cycle_ref.program_id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    refund = session.scalar(
        select(ContributionRefund)
        .where(ContributionRefund.id == refund_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    payment = (
        session.scalar(
            select(ContributionPaymentAllocation)
            .where(
                ContributionPaymentAllocation.id == refund.payment_allocation_id,
                ContributionPaymentAllocation.cycle_id == cycle.id,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if refund is not None and cycle is not None
        else None
    )
    if (
        payment is None
        or cycle is None
        or program is None
        or refund is None
        or refund.state not in {"pending_approval", "approved", "posted"}
        or (refund.state != "posted" and cycle.state != "refund_pending")
        or refund.destination_wallet_id != payment.source_wallet_id
        or refund.destination_savings_account_id != payment.source_savings_account_id
        or payment.escrow_account_id != cycle.escrow_account_id
        or (
            refund.state != "posted"
            and refund.amount_minor != payment.amount_minor - payment.refunded_minor
        )
    ):
        raise ValueError("contribution_refund_unavailable")
    collective = program.program_type == "organization_goal"
    if not collective and (
        refund.branch_approval_audit_id is not None or refund.owner_approval_audit_id is not None
    ):
        raise ValueError("finance_collective_refund_original_payment_unverified")
    if collective:
        if lock_collective_actors is None or collective_grant is None:
            raise PermissionError("contribution_refund_access_denied")
        lock_collective_actors(
            tuple(
                actor_id
                for actor_id in (approver_id, refund.owner_approved_by, refund.branch_approved_by)
                if actor_id is not None
            )
        )
    branch_scope_id = None
    owner_scope_id = program.owner_organization_id or program.scope_organization_id
    if approval_side == "branch_custodian" or collective:
        owner_scope = authority.scope(program.scope_organization_id, lock=True)
        if owner_scope is None:
            raise ValueError("contribution_refund_scope_unavailable")
        branch_scope = None
        for candidate_id in owner_scope.ancestry:
            candidate_scope = authority.scope(candidate_id, lock=True)
            if candidate_scope is not None and candidate_scope.kind is OrganizationKind.BRANCH:
                branch_scope = candidate_scope
                break
        if branch_scope is None:
            raise ValueError("contribution_refund_scope_unavailable")
        branch_scope_id = branch_scope.organization_id
    if approval_side == "branch_custodian":
        if branch_scope_id is None:
            raise ValueError("contribution_refund_scope_unavailable")
        requested_scope_id = branch_scope_id
        target_field = "branch_approved_by"
        assignment_field = "branch_approval_assignment_id"
        approval_audit_field = "branch_approval_audit_id"
        previous = refund.branch_approved_by
    else:
        requested_scope_id = owner_scope_id
        target_field = "owner_approved_by"
        assignment_field = "owner_approval_assignment_id"
        approval_audit_field = "owner_approval_audit_id"
        previous = refund.owner_approved_by
    if not authorize(approver_id, approval_side, requested_scope_id):
        raise PermissionError("contribution_refund_access_denied")
    acting_grant = None
    if collective and collective_grant is not None:
        acting_grant = collective_grant(approver_id, approval_side, requested_scope_id, None)
        if acting_grant is None:
            raise PermissionError("contribution_refund_access_denied")
    if refund.state == "posted":
        if previous == approver_id:
            return refund
        raise ValueError("contribution_refund_unavailable")

    def exact_approval(side: str) -> bool:
        return (
            session.scalar(select(func.uvse_collective_refund_approval_matches(refund_id, side)))
            is True
        )

    def validate_collective_authorities(*, recorded: bool = False) -> None:
        if collective_grant is None or other_scope_id is None or same_human is None:
            raise PermissionError("contribution_refund_access_denied")
        if collective_grant(approver_id, approval_side, requested_scope_id, None) != acting_grant:
            raise PermissionError("contribution_refund_access_denied")
        if recorded and not exact_approval(approval_side):
            raise ValueError("finance_collective_refund_prior_approval_stale")
        if other_approver is not None:
            if (
                other_grant is None
                or other_approver == approver_id
                or same_human(other_approver)
                or collective_grant(other_approver, other_side, other_scope_id, other_grant)
                != other_grant
                or not exact_approval(other_side)
            ):
                raise ValueError("finance_collective_refund_prior_approval_stale")

    prior_assignment: UUID | None = getattr(refund, assignment_field)
    if previous is not None and (
        not collective
        or (
            prior_assignment is not None
            and collective_grant is not None
            and collective_grant(previous, approval_side, requested_scope_id, prior_assignment)
            == prior_assignment
            and exact_approval(approval_side)
        )
    ):
        if previous != approver_id:
            raise ValueError("contribution_refund_approval_conflict")
        return refund
    other_approver = (
        refund.owner_approved_by
        if approval_side == "branch_custodian"
        else refund.branch_approved_by
    )
    other_side = "owner_admin" if approval_side == "branch_custodian" else "branch_custodian"
    other_scope_id = owner_scope_id if approval_side == "branch_custodian" else branch_scope_id
    other_grant = (
        refund.owner_approval_assignment_id
        if approval_side == "branch_custodian"
        else refund.branch_approval_assignment_id
    )
    if other_approver == approver_id or (
        other_approver is not None and same_human is not None and same_human(other_approver)
    ):
        raise PermissionError("contribution_refund_distinct_approver_required")
    if collective:
        if other_scope_id is None:
            raise ValueError("contribution_refund_scope_unavailable")
        validate_collective_authorities()
        source_custody = session.get(ContributionEscrowAccount, payment.escrow_account_id)
        source_wallet = session.scalar(
            select(FinanceWallet)
            .where(FinanceWallet.id == payment.source_wallet_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if source_custody is None or source_wallet is None:
            raise ValueError("finance_collective_refund_original_payment_unverified")
        require_collective_original_payment(
            session, cycle=cycle, payment=payment, escrow=source_custody, wallet=source_wallet
        )
        setattr(refund, assignment_field, acting_grant)
    if program.program_type == "merry_go_round":
        require_current_turn_for_refund(session, cycle=cycle)
    require_ordinary_incomplete_goal_closeout(
        session, program=program, cycle=cycle, timezone_name=timezone_name
    )
    setattr(refund, target_field, approver_id)
    complete = refund.branch_approved_by is not None and refund.owner_approved_by is not None
    audit_details: dict[str, str | int | bool | None] = {
        "purpose": "contribution_refund",
        "state": "posted" if complete else "approved",
    }
    if acting_grant is not None:
        digest = session.scalar(
            select(
                func.uvse_collective_refund_approval_digest(
                    refund.id, approval_side, acting_grant, approver_id
                )
            )
        )
        if not isinstance(digest, str):
            raise ValueError("finance_collective_refund_original_payment_unverified")
        audit_details["terms_sha256"] = digest
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=approver_id,
        action=(
            "finance.contribution.refund_posted"
            if complete
            else "finance.contribution.refund_approved"
        ),
        resource_type="contribution_cycle",
        resource_id=cycle.id,
        scope_id=program.scope_organization_id,
        request_id=request_id,
        outcome="success",
        details=audit_details,
    )
    if acting_grant is not None:
        setattr(refund, approval_audit_field, audit.id)
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="contribution_cycle",
        resource_id=cycle.id,
    )
    if complete:
        if (
            refund.destination_wallet_id != payment.source_wallet_id
            or refund.destination_savings_account_id != payment.source_savings_account_id
        ):
            raise ValueError("contribution_refund_source_conflict")
        outstanding_refunds = session.scalar(
            select(func.coalesce(func.sum(ContributionRefund.amount_minor), 0))
            .join(
                ContributionPaymentAllocation,
                ContributionPaymentAllocation.id == ContributionRefund.payment_allocation_id,
            )
            .where(
                ContributionPaymentAllocation.cycle_id == cycle.id,
                ContributionRefund.state.in_(("pending_approval", "approved")),
            )
        )
        if reconcile_contribution_cycle(session, cycle_id=cycle.id, authority=authority) != int(
            outstanding_refunds or 0
        ):
            raise ValueError("contribution_refund_reconciliation_mismatch")
        escrow = session.get(ContributionEscrowAccount, cycle.escrow_account_id)
        if escrow is None:
            raise ValueError("contribution_refund_account_unavailable")
        if payment.source_savings_account_id is not None:
            if program.program_type != "merry_go_round":
                raise ValueError("contribution_refund_source_conflict")
            savings = session.get(
                FinanceSavingsAccount,
                payment.source_savings_account_id,
                with_for_update=True,
                populate_existing=True,
            )
            if savings is None:
                raise ValueError("contribution_refund_account_unavailable")
            source = require_mgr_payment_source(session, payment, escrow, require_active=True)
            principal = session.scalar(
                select(
                    func.uvse_mgr_savings_ordinary_principal(savings.id, payment.payer_identity_id)
                )
            )
            if principal is None or principal + refund.amount_minor > MAX_MINOR_UNITS:
                raise ValueError("contribution_refund_account_unavailable")
            destination_ledger_id = source.ledger_account_id
            refund_source = SAVINGS_RECOVERY_REFUND_SOURCE
        else:
            destination = session.get(FinanceWallet, payment.source_wallet_id)
            if destination is None or destination.state != "active":
                raise ValueError("contribution_refund_account_unavailable")
            destination_ledger_id = destination.ledger_account_id
            refund_source = "finance.contribution.refund"
        journal_id = post_journal(
            session,
            source_type=refund_source,
            source_id=refund.id,
            audit_record_id=audit.id,
            lines=(
                JournalLine(escrow.ledger_account_id, "debit", refund.amount_minor),
                JournalLine(destination_ledger_id, "credit", refund.amount_minor),
            ),
        )
        posted_at = session.execute(select(func.clock_timestamp())).scalar_one()
        refund.state = "posted"
        refund.journal_batch_id = journal_id
        refund.posted_at = posted_at
        payment.refunded_minor += refund.amount_minor
        if program.program_type == "personal_goal":
            if cycle.collected_minor < refund.amount_minor:
                raise ValueError("contribution_refund_collection_mismatch")
            cycle.collected_minor -= refund.amount_minor
            cycle.version += 1
        remaining = session.scalar(
            select(func.count())
            .select_from(ContributionRefund)
            .join(
                ContributionPaymentAllocation,
                ContributionPaymentAllocation.id == ContributionRefund.payment_allocation_id,
            )
            .where(
                ContributionPaymentAllocation.cycle_id == cycle.id,
                ContributionRefund.state != "posted",
            )
        )
        if remaining == 0:
            cycle.state = "cancelled"
            cycle.ended_at = refund.posted_at
            if program.program_type != "merry_go_round" and (
                program.recurrence is None or _has_approved_closeout(session, cycle.id)
            ):
                program.state = "cancelled"
                program.version += 1
            if program.program_type == "merry_go_round":
                cancel_round_after_refunds(session, cycle_id=cycle.id, program=program)
    else:
        refund.state = "approved"
    session.flush()
    if collective:
        validate_collective_authorities(recorded=True)
    return refund
