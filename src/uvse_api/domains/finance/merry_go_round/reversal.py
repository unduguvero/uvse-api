"""Governed, exact pre-payout MGR corrections in the sandbox."""

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from typing import Literal
from uuid import UUID, uuid4

from psycopg.errors import CheckViolation, LockNotAvailable
from sqlalchemy import case, func, select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit, get_audit_reference
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionEscrowAccount,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionProgram,
    ContributionRefund,
    MerryGoRoundObligationAllocation,
)
from uvse_api.domains.finance.contribution_programs.service import reconcile_contribution_cycle
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import post_journal
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_sources import CBO_GUARANTEE_BASIS
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_void import (
    lock_unpaid_cbo_guarantees,
    record_cbo_guarantee_void,
)
from uvse_api.domains.finance.merry_go_round.funding_source import (
    MerryGoRoundFundingSource,
    require_mgr_payment_source,
)
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient, MerryGoRoundRound
from uvse_api.domains.finance.merry_go_round.reversal_ledger import (
    INVERSE_ALLOCATION_SOURCE,
    inverse_allocation_lines,
    refund_lines,
    refund_source_type,
)
from uvse_api.domains.finance.merry_go_round.reversal_models import (
    MerryGoRoundAllocationReversal,
    MerryGoRoundReversalApproval,
    MerryGoRoundReversalCase,
)
from uvse_api.domains.finance.merry_go_round.service import require_current_turn_for_refund
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.finance.savings.organization_wallet_funding import (
    proven_ordinary_withdrawal_batches,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.organizations.contracts import (
    AssignmentSnapshot,
    OrganizationAuthority,
    OrganizationKind,
    ScopedRole,
)
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue

Side = Literal["group", "branch"]
Reason = Literal["approved_cancellation"]
CurrentAuthority = Callable[[str, UUID], AssignmentSnapshot]
ApproverIsActive = Callable[[UUID], bool]
LockPeople = Callable[[tuple[UUID, ...]], None]
SamePerson = Callable[[UUID, UUID], bool]


@dataclass(frozen=True, slots=True)
class Turn:
    program: ContributionProgram
    cycle: ContributionCycle
    group_id: UUID
    cbo_id: UUID
    branch_id: UUID


@dataclass(frozen=True, slots=True)
class SelectedFunds:
    payments: tuple[ContributionPaymentAllocation, ...]
    splits: tuple[MerryGoRoundObligationAllocation, ...]

    def has_cbo_guarantee(self, session: Session, cycle_id: UUID) -> bool:
        return (
            session.scalar(
                select(ContributionPaymentCommand.id)
                .where(
                    ContributionPaymentCommand.cycle_id == cycle_id,
                    ContributionPaymentCommand.state == "posted",
                    ContributionPaymentCommand.funding_basis == CBO_GUARANTEE_BASIS,
                )
                .limit(1)
            )
            is not None
        )

    def digest(self, session: Session, turn: Turn) -> str:
        if self.has_cbo_guarantee(session, turn.cycle.id) or any(
            payment.source_savings_account_id is not None for payment in self.payments
        ):
            digest = session.execute(
                text("SELECT uvse_mgr_reversal_savings_digest(:id)"), {"id": turn.cycle.id}
            ).scalar_one_or_none()
            if not isinstance(digest, str):
                raise ValueError("settlement_evidence_changed")
            return digest
        # Preserve the original v1 evidence of wallet-only pending and posted cases.
        evidence = [
            f"{turn.cycle.id}:{turn.cycle.version}:{turn.cycle.state}:{turn.program.version}",
            *(
                f"payment:{p.id}:{p.journal_batch_id}:{p.amount_minor}:{p.refunded_minor}"
                for p in self.payments
            ),
            *(f"split:{a.id}:{a.journal_batch_id}:{a.amount_minor}" for a in self.splits),
        ]
        return sha256("\n".join(evidence).encode()).hexdigest()


def _locked_turn(session: Session, cycle_id: UUID, authority: OrganizationAuthority) -> Turn:
    require_transaction(session)
    program_id = session.scalar(
        select(ContributionCycle.program_id).where(ContributionCycle.id == cycle_id)
    )
    program = session.scalar(
        select(ContributionProgram)
        .where(ContributionProgram.id == program_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    cycle = session.scalar(
        select(ContributionCycle)
        .where(ContributionCycle.id == cycle_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if (
        program is None
        or cycle is None
        or program.program_type != "merry_go_round"
        or program.owner_type != "organization"
        or program.owner_organization_id != program.scope_organization_id
        or cycle.program_id != program.id
    ):
        raise ValueError("mgr_reversal_unavailable")
    group = authority.scope(program.scope_organization_id, lock=True)
    if group is None or group.kind is not OrganizationKind.GROUP or len(group.ancestry) != 4:
        raise ValueError("mgr_reversal_unavailable")
    return Turn(program, cycle, group.organization_id, group.ancestry[1], group.ancestry[2])


def _selected_funds(session: Session, cycle_id: UUID) -> SelectedFunds:
    payments = tuple(
        session.scalars(
            select(ContributionPaymentAllocation)
            .where(ContributionPaymentAllocation.cycle_id == cycle_id)
            .order_by(ContributionPaymentAllocation.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    )
    splits = tuple(
        session.scalars(
            select(MerryGoRoundObligationAllocation)
            .where(MerryGoRoundObligationAllocation.cycle_id == cycle_id)
            .order_by(MerryGoRoundObligationAllocation.id)
        )
    )
    return SelectedFunds(payments, splits)


def _require_assignment(assignment: AssignmentSnapshot, side: str, scope_id: UUID) -> None:
    expected = ScopedRole.GROUP_LEADER if side == "group" else ScopedRole.BRANCH_ADMIN
    if assignment.scope.organization_id != scope_id or assignment.role is not expected:
        raise PermissionError("mgr_reversal_scope")


def _record_event(
    session: Session,
    *,
    action: str,
    case_id: UUID,
    group_id: UUID,
    actor_id: UUID,
    request_id: UUID,
    details: dict[str, str | int | bool | None],
) -> UUID:
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action=action,
        resource_type="merry_go_round_reversal",
        resource_id=case_id,
        scope_id=group_id,
        request_id=request_id,
        outcome="success",
        details=details,
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="merry_go_round_reversal",
        resource_id=case_id,
    )
    return audit.id


def request_reversal(
    session: Session,
    *,
    cycle_id: UUID,
    reason: Reason,
    authority: OrganizationAuthority,
    current_authority: CurrentAuthority,
    request_id: UUID,
) -> MerryGoRoundReversalCase:
    turn = _locked_turn(session, cycle_id, authority)
    actor = current_authority("group", turn.group_id)
    _require_assignment(actor, "group", turn.group_id)
    funds = _selected_funds(session, cycle_id)
    case_id = uuid4()
    digest = funds.digest(session, turn)
    audit_id = _record_event(
        session,
        action="finance.contribution.mgr_reversal_requested",
        case_id=case_id,
        group_id=turn.group_id,
        actor_id=actor.user_id,
        request_id=request_id,
        details={"state": "pending", "reason_code": reason, "terms_sha256": f"sha256:{digest}"},
    )
    row = MerryGoRoundReversalCase(
        id=case_id,
        cycle_id=cycle_id,
        group_id=turn.group_id,
        branch_id=turn.branch_id,
        reason_code=reason,
        amount_minor=sum(payment.amount_minor for payment in funds.payments),
        snapshot_digest=digest,
        opened_audit_id=audit_id,
    )
    session.add(row)
    session.flush()
    return row


def read_reversal(
    session: Session, *, case_id: UUID, side: Side, current_authority: CurrentAuthority
) -> MerryGoRoundReversalCase:
    row = session.get(MerryGoRoundReversalCase, case_id, populate_existing=True)
    if row is None:
        raise ValueError("mgr_reversal_unavailable")
    scope_id = row.group_id if side == "group" else row.branch_id
    _require_assignment(current_authority(side, scope_id), side, scope_id)
    return row


def _independent(
    approvers: tuple[UUID, ...],
    interested: set[UUID],
    *,
    lock_people: LockPeople,
    same_person: SamePerson,
) -> None:
    lock_people(tuple(sorted({*approvers, *interested})))
    if any(
        reviewer == other or same_person(reviewer, other)
        for index, reviewer in enumerate(approvers)
        for other in (*approvers[index + 1 :], *sorted(interested))
    ):
        raise PermissionError("mgr_reversal_independent_approver_required")


def _require_debits_attributed(
    session: Session, account_ids: set[UUID], allowed_batches: set[UUID], reason: str
) -> None:
    if not account_ids:
        return
    debit = session.scalar(
        select(FinanceJournalEntry.id)
        .where(
            FinanceJournalEntry.account_id.in_(account_ids),
            FinanceJournalEntry.direction == "debit",
            FinanceJournalEntry.journal_batch_id.not_in(allowed_batches),
            ~func.uvse_capital_redemption_capital_debit(FinanceJournalEntry.id),
        )
        .limit(1)
    )
    if debit is not None:
        raise ValueError(reason)


def _require_balances(session: Session, required: Counter[UUID]) -> None:
    rows = session.execute(
        select(
            FinanceJournalEntry.account_id,
            func.sum(
                case(
                    (FinanceJournalEntry.direction == "credit", FinanceJournalEntry.amount_minor),
                    else_=-FinanceJournalEntry.amount_minor,
                )
            ),
        )
        .where(FinanceJournalEntry.account_id.in_(list(required)))
        .group_by(FinanceJournalEntry.account_id)
    )
    balances: dict[UUID, int] = {account_id: amount for account_id, amount in rows}
    if any(balances.get(account_id, 0) < amount for account_id, amount in required.items()):
        raise ValueError("unencumbered_balance_unproved")


def _lock_and_prove_accounts(
    session: Session,
    *,
    turn: Turn,
    escrow: ContributionEscrowAccount,
    funds: SelectedFunds,
) -> dict[UUID, MerryGoRoundFundingSource]:
    savings_ids = {row.cbo_savings_account_id for row in funds.splits}
    savings = list(
        session.scalars(
            select(FinanceSavingsAccount)
            .where(
                FinanceSavingsAccount.ledger_account_id.in_(savings_ids),
                FinanceSavingsAccount.owner_organization_id == turn.cbo_id,
                FinanceSavingsAccount.owner_organization_kind == "cbo",
                FinanceSavingsAccount.purpose == "cbo_savings",
                FinanceSavingsAccount.state == "active",
            )
            .order_by(FinanceSavingsAccount.id)
            .with_for_update(read=True, nowait=True)
            .execution_options(populate_existing=True)
        )
    )
    if len(savings) != len(savings_ids):
        raise ValueError("unencumbered_balance_unproved")

    source_savings_ids = {
        payment.source_savings_account_id
        for payment in funds.payments
        if payment.source_savings_account_id is not None
    }
    original_savings = {
        row.id: row.ledger_account_id
        for row in session.scalars(
            select(FinanceSavingsAccount)
            .where(FinanceSavingsAccount.id.in_(source_savings_ids))
            .order_by(FinanceSavingsAccount.id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    }
    if set(original_savings) != source_savings_ids:
        raise ValueError("original_savings_unavailable")

    source_ids = {
        payment.source_wallet_id
        for payment in funds.payments
        if payment.source_wallet_id is not None
    }
    original_wallet_accounts: dict[UUID, UUID] = {
        wallet_id: account_id
        for wallet_id, account_id in session.execute(
            select(FinanceWallet.id, FinanceWallet.ledger_account_id).where(
                FinanceWallet.id.in_(source_ids)
            )
        )
    }
    required: Counter[UUID] = Counter()
    for allocation in funds.splits:
        for line in inverse_allocation_lines(allocation, escrow.ledger_account_id):
            if line.direction == "debit":
                required[line.account_id] += line.amount_minor
    split_account_ids = set(required)
    liability_ids = {*split_account_ids, escrow.ledger_account_id}
    original_savings_ledgers = set(original_savings.values())
    if original_savings_ledgers & (liability_ids | set(original_wallet_accounts.values())):
        raise ValueError("original_savings_unavailable")
    all_account_ids = {
        *liability_ids,
        *original_wallet_accounts.values(),
        *original_savings_ledgers,
    }
    accounts = list(
        session.scalars(
            select(FinanceAccount)
            .where(FinanceAccount.id.in_(all_account_ids))
            .order_by(FinanceAccount.id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    )
    if len(accounts) != len(all_account_ids) or any(
        row.state != "active"
        or row.currency != "KES"
        or row.normal_side != "credit"
        or row.account_type != "liability"
        for row in accounts
    ):
        raise ValueError("account_unavailable")

    wallets = {
        row.id: row
        for row in session.scalars(
            select(FinanceWallet)
            .where(FinanceWallet.ledger_account_id.in_(all_account_ids))
            .order_by(FinanceWallet.id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    }
    if set(wallets) != source_ids or any(
        row.ledger_account_id in liability_ids
        or row.ledger_account_id != original_wallet_accounts.get(row.id)
        or row.state != "active"
        or row.purpose not in {"personal", "general"}
        or row.currency != "KES"
        for row in wallets.values()
    ):
        raise ValueError("original_wallet_unavailable")
    # Keep the ledger's account, wallet, balance lock order across every batch.
    session.scalars(
        select(FinanceWalletBalance)
        .where(FinanceWalletBalance.wallet_id.in_(source_ids))
        .order_by(FinanceWalletBalance.wallet_id)
        .with_for_update(nowait=True)
        .execution_options(populate_existing=True)
    ).all()

    original_sources: dict[UUID, MerryGoRoundFundingSource] = {}
    savings_restorations: Counter[tuple[UUID, UUID]] = Counter()
    for payment in funds.payments:
        if payment.program_id != turn.program.id or payment.refunded_minor != 0:
            raise ValueError("payment_attribution_unproved")
        try:
            source = require_mgr_payment_source(session, payment, escrow, require_active=True)
        except ValueError:
            error = (
                "original_savings_unavailable"
                if payment.source_savings_account_id is not None
                else "payment_attribution_unproved"
            )
            raise ValueError(error) from None
        expected_id = None
        if source.savings_account_id is not None:
            expected_id = original_savings.get(source.savings_account_id)
            savings_restorations[(source.savings_account_id, payment.payer_identity_id)] += (
                payment.amount_minor
            )
        elif source.wallet_id is not None:
            expected_id = original_wallet_accounts.get(source.wallet_id)
        if expected_id != source.ledger_account_id:
            raise ValueError("payment_attribution_unproved")
        original_sources[payment.id] = source
    for (savings_id, payer_id), amount in savings_restorations.items():
        principal = session.scalar(
            select(func.uvse_mgr_savings_ordinary_principal(savings_id, payer_id))
        )
        if principal is None or principal + amount > MAX_MINOR_UNITS:
            raise ValueError("original_savings_unavailable")
    # Pooled credits have no per-obligation spend allocation. A positive net balance
    # alone cannot establish that an unattributed debit spared the selected credits.
    attributed_debits = set(
        session.scalars(
            select(MerryGoRoundAllocationReversal.journal_batch_id)
            .join(
                MerryGoRoundReversalCase,
                MerryGoRoundReversalCase.id == MerryGoRoundAllocationReversal.case_id,
            )
            .join(
                FinanceJournalEntry,
                FinanceJournalEntry.journal_batch_id
                == MerryGoRoundAllocationReversal.journal_batch_id,
            )
            .where(
                MerryGoRoundReversalCase.state == "posted",
                FinanceJournalEntry.account_id.in_(split_account_ids),
            )
        )
    )
    for account in savings:
        attributed_debits.update(
            proven_ordinary_withdrawal_batches(
                session, savings_id=account.id, ledger_id=account.ledger_account_id
            )
        )
    _require_debits_attributed(
        session, split_account_ids, attributed_debits, "unencumbered_balance_unproved"
    )
    unsplit_minor = sum(p.amount_minor for p in funds.payments) - sum(
        row.amount_minor for row in funds.splits
    )
    if unsplit_minor:
        _require_debits_attributed(
            session,
            {escrow.ledger_account_id},
            {row.journal_batch_id for row in funds.splits},
            "escrow_attribution_unproved",
        )
        required[escrow.ledger_account_id] = unsplit_minor
    _require_balances(session, required)
    return original_sources


def _post_settlement(
    session: Session,
    *,
    turn: Turn,
    row: MerryGoRoundReversalCase,
    funds: SelectedFunds,
    approvals: dict[str, MerryGoRoundReversalApproval],
    actor_id: UUID,
    authority: OrganizationAuthority,
    request_id: UUID,
) -> None:
    cycle = turn.cycle
    payout = session.scalar(
        select(ContributionPayout)
        .where(ContributionPayout.cycle_id == cycle.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if payout is not None:
        issued_journal = session.scalar(
            select(FinanceJournalBatch.id).where(
                FinanceJournalBatch.source_type == "finance.contribution.payout",
                FinanceJournalBatch.source_id == payout.id,
            )
        )
        if (
            payout.state == "posted"
            or payout.journal_batch_id is not None
            or payout.posted_at is not None
            or issued_journal is not None
        ):
            raise ValueError("payout_already_issued")
        if payout.state != "rejected" and (
            payout.state != "held_for_review"
            or payout.recovery_hold_audit_id is None
            or payout.destination_wallet_id is not None
        ):
            raise ValueError("existing_payout_review")
    require_current_turn_for_refund(session, cycle=cycle)
    round_row = session.scalar(
        select(MerryGoRoundRound)
        .where(MerryGoRoundRound.cycle_id == cycle.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    escrow = session.get(ContributionEscrowAccount, cycle.escrow_account_id, populate_existing=True)
    if (
        round_row is None
        or round_row.state not in {"collecting", "release_pending"}
        or cycle.state
        not in {"active", "end_requested", "refund_pending", "release_pending", "expired"}
        or turn.program.state not in {"active", "paused"}
        or escrow is None
        or escrow.state != "active"
        or escrow.branch_organization_id != turn.branch_id
    ):
        raise ValueError("turn_unavailable_for_settlement")
    if not funds.splits and not funds.has_cbo_guarantee(session, cycle.id):
        raise ValueError("no_split_funds")
    if (
        session.scalar(
            select(ContributionRefund.id)
            .where(ContributionRefund.payment_allocation_id.in_([p.id for p in funds.payments]))
            .limit(1)
        )
        is not None
    ):
        raise ValueError("existing_refund_review")
    if funds.digest(session, turn) != row.snapshot_digest:
        raise ValueError("settlement_evidence_changed")
    if any(
        allocation.branch_organization_id != turn.branch_id
        or allocation.cbo_organization_id != turn.cbo_id
        for allocation in funds.splits
    ):
        raise ValueError("allocation_scope_changed")
    try:
        lock_unpaid_cbo_guarantees(session, cycle.id)
        original_sources = _lock_and_prove_accounts(session, turn=turn, escrow=escrow, funds=funds)
    except OperationalError as failure:
        if not isinstance(failure.orig, LockNotAvailable):
            raise
        raise ValueError("financial_accounts_busy") from None
    reconcile_contribution_cycle(session, cycle_id=cycle.id, authority=authority)

    audit_id = _record_event(
        session,
        action="finance.contribution.mgr_reversal_posted",
        case_id=row.id,
        group_id=turn.group_id,
        actor_id=actor_id,
        request_id=request_id,
        details={
            "state": "posted",
            "amount_minor": cycle.collected_minor,
            "terms_sha256": f"sha256:{row.snapshot_digest}",
        },
    )
    posted_at = session.execute(select(func.clock_timestamp())).scalar_one()
    for allocation in funds.splits:
        batch_id = post_journal(
            session,
            source_type=INVERSE_ALLOCATION_SOURCE,
            source_id=allocation.id,
            audit_record_id=audit_id,
            lines=inverse_allocation_lines(allocation, escrow.ledger_account_id),
            posted_at=posted_at,
        )
        session.add(
            MerryGoRoundAllocationReversal(
                allocation_id=allocation.id, case_id=row.id, journal_batch_id=batch_id
            )
        )
    for payment in funds.payments:
        source = original_sources[payment.id]
        refund_id = uuid4()
        batch_id = post_journal(
            session,
            source_type=refund_source_type(payment, cbo_guarantee=source.cbo_guarantee),
            source_id=refund_id,
            audit_record_id=audit_id,
            lines=refund_lines(
                payment,
                escrow.ledger_account_id,
                source.ledger_account_id,
            ),
            posted_at=posted_at,
        )
        refunded = ContributionRefund(
            id=refund_id,
            payment_allocation_id=payment.id,
            destination_wallet_id=source.wallet_id,
            destination_savings_account_id=source.savings_account_id,
            amount_minor=payment.amount_minor,
            branch_approved_by=approvals["branch"].identity_id,
            owner_approved_by=approvals["group"].identity_id,
            state="posted",
            posted_at=posted_at,
            journal_batch_id=batch_id,
        )
        session.add(refunded)
        payment.refunded_minor = payment.amount_minor
        if source.cbo_guarantee:
            session.flush()
            record_cbo_guarantee_void(
                session,
                payment=payment,
                refund=refunded,
                audit_id=audit_id,
                reversal_case_id=row.id,
            )
    session.flush()
    cycle.state = "cancelled"
    cycle.ended_at = posted_at
    cycle.version += 1
    round_row.state = "cancelled"
    round_row.completed_at = posted_at
    if turn.program.state == "active":
        turn.program.state = "paused"
        turn.program.version += 1
    if payout is not None and payout.state == "held_for_review":
        payout.state = "rejected"
    row.state = "posted"
    row.blocker = None
    row.posted_at = posted_at
    row.posted_audit_id = audit_id
    session.flush()
    reconcile_contribution_cycle(session, cycle_id=cycle.id, authority=authority)
    proof_constraints = (
        "mgr_reversal_settlement_guard",
        "mgr_allocation_reversal_guard",
        "mgr_recovery_payout_rejection_guard",
        "mgr_savings_reversal_receipt_guard",
        "mgr_cbo_guarantee_void_proof",
        "mgr_cbo_guarantee_refund_proof",
        "mgr_cbo_guarantee_refunded_allocation_proof",
        "mgr_cbo_guarantee_refund_batch_proof",
        "mgr_cbo_guarantee_refund_entry_proof",
    )
    constraints = ", ".join(proof_constraints)
    try:
        session.execute(text(f"SET CONSTRAINTS {constraints} IMMEDIATE"))
    except IntegrityError as failure:
        original = failure.orig
        if (
            not isinstance(original, CheckViolation)
            or original.diag.constraint_name not in proof_constraints
        ):
            raise
        raise ValueError("settlement_proof_failed") from None
    session.execute(text(f"SET CONSTRAINTS {constraints} DEFERRED"))


def approve_reversal(
    session: Session,
    *,
    case_id: UUID,
    side: Side,
    expected_digest: str,
    authority: OrganizationAuthority,
    current_authority: CurrentAuthority,
    approver_is_active: ApproverIsActive,
    lock_people: LockPeople,
    same_person: SamePerson,
    now: Callable[[], datetime],
    request_id: UUID,
) -> MerryGoRoundReversalCase:
    cycle_id = session.scalar(
        select(MerryGoRoundReversalCase.cycle_id).where(MerryGoRoundReversalCase.id == case_id)
    )
    if cycle_id is None:
        raise ValueError("mgr_reversal_unavailable")
    turn = _locked_turn(session, cycle_id, authority)
    row = session.scalar(
        select(MerryGoRoundReversalCase)
        .where(MerryGoRoundReversalCase.id == case_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None or row.group_id != turn.group_id or row.branch_id != turn.branch_id:
        raise ValueError("mgr_reversal_unavailable")
    scope_id = turn.group_id if side == "group" else turn.branch_id
    actor = current_authority(side, scope_id)
    _require_assignment(actor, side, scope_id)
    if expected_digest != row.snapshot_digest:
        raise ValueError("mgr_reversal_snapshot_conflict")
    approvals = {
        approval.side: approval
        for approval in session.scalars(
            select(MerryGoRoundReversalApproval).where(
                MerryGoRoundReversalApproval.case_id == row.id
            )
        )
    }
    prior = approvals.get(side)
    if prior is not None and (
        prior.identity_id != actor.user_id or prior.assignment_id != actor.id
    ):
        raise PermissionError("mgr_reversal_approval_already_recorded")
    if row.state == "posted":
        return row

    funds = _selected_funds(session, cycle_id)
    scheduled_recipient = session.scalar(
        select(MerryGoRoundRecipient.identity_id)
        .join(MerryGoRoundRound, MerryGoRoundRound.recipient_id == MerryGoRoundRecipient.id)
        .where(MerryGoRoundRound.cycle_id == cycle_id)
    )
    interested = {payment.payer_identity_id for payment in funds.payments}
    if scheduled_recipient is not None:
        interested.add(scheduled_recipient)
    opening = get_audit_reference(session, row.opened_audit_id)
    if opening is None or opening.actor_id is None:
        raise ValueError("mgr_reversal_unavailable")
    interested.add(opening.actor_id)
    other_approvers = tuple(
        approval.identity_id for key, approval in sorted(approvals.items()) if key != side
    )
    _independent(
        (actor.user_id, *other_approvers),
        interested,
        lock_people=lock_people,
        same_person=same_person,
    )
    if prior is None:
        audit_id = _record_event(
            session,
            action="finance.contribution.mgr_reversal_approved",
            case_id=row.id,
            group_id=turn.group_id,
            actor_id=actor.user_id,
            request_id=request_id,
            details={"state": "approved", "terms_sha256": f"sha256:{row.snapshot_digest}"},
        )
        approval = MerryGoRoundReversalApproval(
            case_id=row.id,
            side=side,
            identity_id=actor.user_id,
            assignment_id=actor.id,
            audit_id=audit_id,
        )
        session.add(approval)
        approvals[side] = approval
    if len(approvals) < 2:
        return row
    session.flush()

    def check_approvals(*, lock: bool) -> None:
        clock = now()
        for approval_side, approval in sorted(approvals.items()):
            assignment = authority.assignment(
                approval.assignment_id, approval.identity_id, now=clock, lock=lock
            )
            if assignment is None or not approver_is_active(approval.identity_id):
                raise ValueError("approval_authority_changed")
            assignment_scope = turn.group_id if approval_side == "group" else turn.branch_id
            _require_assignment(assignment, approval_side, assignment_scope)

    try:
        with session.begin_nested():
            check_approvals(lock=True)
            check_approvals(lock=False)
            _post_settlement(
                session,
                turn=turn,
                row=row,
                funds=funds,
                approvals=approvals,
                actor_id=actor.user_id,
                authority=authority,
                request_id=request_id,
            )
            check_approvals(lock=False)
    except (PermissionError, ValueError) as failure:
        blocker = str(failure)
        row.blocker = _BLOCKER_CODE.get(blocker, "settlement_proof_failed")
        _record_event(
            session,
            action="finance.contribution.mgr_reversal_blocked",
            case_id=row.id,
            group_id=turn.group_id,
            actor_id=actor.user_id,
            request_id=request_id,
            details={"state": "pending", "reason_code": row.blocker},
        )
    session.flush()
    return row


_BLOCKER_CODE = {
    "approval_authority_changed": "approval_authority_changed",
    "mgr_reversal_scope": "approval_authority_changed",
    "account_unavailable": "account_unavailable",
    "allocation_scope_changed": "allocation_scope_changed",
    "escrow_attribution_unproved": "escrow_attribution_unproved",
    "existing_payout_review": "existing_payout_review",
    "existing_refund_review": "existing_refund_review",
    "finance_insufficient_available_funds": "unencumbered_balance_unproved",
    "finance_wallet_unavailable": "original_wallet_unavailable",
    "financial_accounts_busy": "financial_accounts_busy",
    "merry_go_round_superseded_settlement_required": "superseded_turn",
    "mgr_cbo_guarantee_repayment_recorded": "mgr_cbo_guarantee_repayment_recorded",
    "no_split_funds": "no_split_funds",
    "original_wallet_unavailable": "original_wallet_unavailable",
    "original_savings_unavailable": "original_savings_unavailable",
    "payment_attribution_unproved": "payment_attribution_unproved",
    "payout_already_issued": "payout_already_issued",
    "settlement_evidence_changed": "settlement_evidence_changed",
    "turn_unavailable_for_settlement": "turn_unavailable_for_settlement",
    "unencumbered_balance_unproved": "unencumbered_balance_unproved",
}
