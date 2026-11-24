"""Purpose restricted accounting primitives for approved contribution programs."""

import hashlib
from collections.abc import Callable
from datetime import datetime
from uuid import UUID

from sqlalchemy import case, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCloseoutRequest,
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionEscrowAccount,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionProgram,
    ContributionRefund,
)
from uvse_api.domains.finance.contributions.models import (
    ContributionObligation,
    ContributionSubscription,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import (
    JournalLine,
    ensure_account,
    post_journal,
)
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient
from uvse_api.domains.finance.merry_go_round.service import (
    cancel_round_after_refunds,
    collecting_round_destination,
    complete_payout_round,
    lock_payout_round,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.organizations.contracts import OrganizationAuthority, OrganizationKind
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue

ReleasePermissionCheck = Callable[[UUID, str, UUID], bool]
SameHumanCheck = Callable[[UUID], bool]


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


def _record_merry_go_round_payout_hold(
    session: Session,
    *,
    actor_id: UUID,
    cycle_id: UUID,
    scope_id: UUID,
    request_id: UUID,
) -> None:
    audit = append_audit(
        session,
        actor_type="user",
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
            "reason_code": "recipient_wallet_unavailable",
        },
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="contribution_cycle",
        resource_id=cycle_id,
    )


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
    return recipient_id is not None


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
        .on_conflict_do_nothing(index_elements=[ContributionEscrowAccount.branch_organization_id])
        .returning(ContributionEscrowAccount.id)
    )
    if escrow_id is not None:
        escrow = session.get(ContributionEscrowAccount, escrow_id)
    else:
        escrow = session.scalar(
            select(ContributionEscrowAccount)
            .where(ContributionEscrowAccount.branch_organization_id == branch.organization_id)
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


def post_contribution_payment(
    session: Session,
    *,
    payer_identity_id: UUID,
    source_wallet_id: UUID,
    participation_id: UUID,
    cycle_id: UUID,
    amount_minor: int,
    idempotency_key: UUID,
    request_id: UUID,
) -> ContributionPaymentAllocation:
    """Post one member installment from their personal wallet to the cycle escrow."""
    require_transaction(session)
    if type(amount_minor) is not int or not 1 <= amount_minor <= MAX_MINOR_UNITS:
        raise ValueError("contribution_payment_amount_invalid")

    lock_material = (
        b"uvse.contribution.payment.v1\0" + payer_identity_id.bytes + idempotency_key.bytes
    )
    lock_key = int.from_bytes(hashlib.sha256(lock_material).digest()[:8], "big", signed=True)
    session.execute(select(func.pg_advisory_xact_lock(lock_key)))

    existing = session.scalar(
        select(ContributionPaymentCommand).where(
            ContributionPaymentCommand.payer_identity_id == payer_identity_id,
            ContributionPaymentCommand.idempotency_key == idempotency_key,
        )
    )
    if existing is not None:
        allocation = session.scalar(
            select(ContributionPaymentAllocation).where(
                ContributionPaymentAllocation.payment_command_id == existing.id
            )
        )
        if (
            allocation is None
            or existing.cycle_id != cycle_id
            or existing.source_wallet_id != source_wallet_id
            or existing.participation_id != participation_id
            or existing.amount_minor != amount_minor
        ):
            raise ValueError("contribution_payment_idempotency_conflict")
        return allocation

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
        or cycle.program_version != program.version
    ):
        raise ValueError("contribution_cycle_unavailable")
    deadline_clock = session.scalar(select(func.clock_timestamp()))
    if deadline_clock is None:
        raise RuntimeError("contribution_cycle_clock_unavailable")
    if cycle.due_at <= deadline_clock:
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
    wallet = session.scalar(
        select(FinanceWallet)
        .where(
            FinanceWallet.id == source_wallet_id,
            FinanceWallet.identity_id == payer_identity_id,
            FinanceWallet.purpose == "personal",
            FinanceWallet.state == "active",
            FinanceWallet.currency == "KES",
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if escrow is None or wallet is None:
        raise PermissionError("contribution_payment_account_unavailable")

    paid_minor = session.scalar(
        select(func.coalesce(func.sum(ContributionPaymentAllocation.amount_minor), 0)).where(
            ContributionPaymentAllocation.cycle_id == cycle.id,
            ContributionPaymentAllocation.participation_id == participation.id,
        )
    )
    next_participant_total = int(paid_minor or 0) + amount_minor
    if next_participant_total > cycle_participation.assigned_minor:
        raise ValueError("contribution_payment_assignment_exceeded")
    if cycle.collected_minor + amount_minor > cycle.target_minor:
        raise ValueError("contribution_cycle_target_exceeded")

    audit = append_audit(
        session,
        actor_type="user",
        actor_id=payer_identity_id,
        action="finance.contribution.payment_posted",
        resource_type="contribution_cycle",
        resource_id=cycle.id,
        scope_id=program.scope_organization_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "contribution_payment"},
    )
    command = ContributionPaymentCommand(
        cycle_id=cycle.id,
        participation_id=participation.id,
        payer_identity_id=payer_identity_id,
        source_wallet_id=wallet.id,
        idempotency_key=idempotency_key,
        amount_minor=amount_minor,
        currency="KES",
        state="pending",
        audit_record_id=audit.id,
    )
    session.add(command)
    session.flush()
    journal_id = post_journal(
        session,
        source_type="finance.contribution.payment",
        source_id=command.id,
        audit_record_id=audit.id,
        lines=(
            JournalLine(wallet.ledger_account_id, "debit", amount_minor),
            JournalLine(escrow.ledger_account_id, "credit", amount_minor),
        ),
    )
    command.journal_batch_id = journal_id
    command.state = "posted"
    cycle.collected_minor += amount_minor
    allocation = ContributionPaymentAllocation(
        program_id=program.id,
        cycle_id=cycle.id,
        participation_id=participation.id,
        payer_identity_id=payer_identity_id,
        source_wallet_id=wallet.id,
        escrow_account_id=escrow.id,
        payment_command_id=command.id,
        journal_batch_id=journal_id,
        amount_minor=amount_minor,
        currency="KES",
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
    batch = session.get(FinanceJournalBatch, journal_id)
    if batch is None:
        raise ValueError("contribution_payment_journal_missing")
    return allocation


def reconcile_contribution_cycle(session: Session, *, cycle_id: UUID) -> int:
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
    escrow = session.get(ContributionEscrowAccount, cycle.escrow_account_id)
    if escrow is None or escrow.state != "active":
        raise ValueError("contribution_escrow_unavailable")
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
    payout = session.scalar(
        select(ContributionPayout)
        .where(ContributionPayout.cycle_id == cycle_id)
        .with_for_update(read=True)
    )
    if sum(row.amount_minor for row in payments) != cycle.collected_minor:
        raise ValueError("contribution_cycle_collection_mismatch")

    batches = {row.journal_batch_id for row in payments}
    batches.update(
        row.journal_batch_id
        for row in refunds
        if row.state == "posted" and row.journal_batch_id is not None
    )
    if payout is not None and payout.state == "posted" and payout.journal_batch_id is not None:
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
    expected_minor = cycle.collected_minor
    expected_minor -= sum(row.amount_minor for row in refunds if row.state == "posted")
    if payout is not None and payout.state == "posted":
        expected_minor -= payout.amount_minor
    if int(actual_minor or 0) != expected_minor or expected_minor < 0:
        raise ValueError("contribution_cycle_journal_mismatch")
    return expected_minor


def request_contribution_payout(
    session: Session,
    *,
    cycle_id: UUID,
    actor_id: UUID,
    request_id: UUID,
    recipient_is_active: Callable[[UUID, UUID, UUID, datetime], bool] | None = None,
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
    existing = session.scalar(
        select(ContributionPayout).where(ContributionPayout.cycle_id == cycle.id)
    )
    if existing is not None:
        return existing
    if cycle.state != "active" or cycle.collected_minor < cycle.target_minor:
        raise ValueError("contribution_cycle_not_releasable")
    if program.state != "active":
        raise ValueError("contribution_program_unavailable")
    if reconcile_contribution_cycle(session, cycle_id=cycle.id) != cycle.collected_minor:
        raise ValueError("contribution_cycle_not_reconciled")
    round_row = None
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
        destination_wallet_id=wallet.id if wallet is not None else None,
        amount_minor=cycle.collected_minor,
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
    if payout.state == "posted":
        if previous == approver_id:
            return payout
        raise ValueError("contribution_payout_unavailable")
    if previous is not None:
        if previous != approver_id and payout.state != "held_for_review":
            raise ValueError("contribution_payout_approval_conflict")
        if previous == approver_id and payout.state != "held_for_review":
            return payout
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
    setattr(payout, target_field, approver_id)
    complete = payout.branch_approved_by is not None and payout.owner_approved_by is not None
    if complete:
        reconciled_minor = reconcile_contribution_cycle(session, cycle_id=cycle.id)
        if reconciled_minor != payout.amount_minor:
            raise ValueError("contribution_payout_reconciliation_mismatch")
        escrow = session.get(ContributionEscrowAccount, cycle.escrow_account_id)
        if program.program_type == "merry_go_round":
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
            payout.destination_wallet_id = destination.id if destination is not None else None
        elif payout.destination_wallet_id is not None:
            destination = session.scalar(
                select(FinanceWallet)
                .where(FinanceWallet.id == payout.destination_wallet_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        if escrow is None:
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
        journal_id = post_journal(
            session,
            source_type="finance.contribution.payout",
            source_id=payout.id,
            audit_record_id=audit.id,
            lines=(
                JournalLine(escrow.ledger_account_id, "debit", payout.amount_minor),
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
    session: Session, *, cycle_id: UUID, actor_id: UUID, request_id: UUID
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
    reconcile_contribution_cycle(session, cycle_id=cycle.id)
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
        or (
            refund.state != "posted"
            and refund.amount_minor != payment.amount_minor - payment.refunded_minor
        )
    ):
        raise ValueError("contribution_refund_unavailable")
    if approval_side == "branch_custodian":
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
        requested_scope_id = branch_scope.organization_id
        target_field = "branch_approved_by"
        previous = refund.branch_approved_by
    else:
        requested_scope_id = program.owner_organization_id or program.scope_organization_id
        target_field = "owner_approved_by"
        previous = refund.owner_approved_by
    if not authorize(approver_id, approval_side, requested_scope_id):
        raise PermissionError("contribution_refund_access_denied")
    if refund.state == "posted":
        if previous == approver_id:
            return refund
        raise ValueError("contribution_refund_unavailable")
    if previous is not None:
        if previous != approver_id:
            raise ValueError("contribution_refund_approval_conflict")
        return refund
    other_approver = (
        refund.owner_approved_by
        if approval_side == "branch_custodian"
        else refund.branch_approved_by
    )
    if other_approver == approver_id or (
        other_approver is not None and same_human is not None and same_human(other_approver)
    ):
        raise PermissionError("contribution_refund_distinct_approver_required")
    setattr(refund, target_field, approver_id)
    complete = refund.branch_approved_by is not None and refund.owner_approved_by is not None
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
        details={"purpose": "contribution_refund", "state": "posted" if complete else "approved"},
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="contribution_cycle",
        resource_id=cycle.id,
    )
    if complete:
        if refund.destination_wallet_id != payment.source_wallet_id:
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
        if reconcile_contribution_cycle(session, cycle_id=cycle.id) != int(
            outstanding_refunds or 0
        ):
            raise ValueError("contribution_refund_reconciliation_mismatch")
        escrow = session.get(ContributionEscrowAccount, cycle.escrow_account_id)
        destination = session.get(FinanceWallet, payment.source_wallet_id)
        if escrow is None or destination is None or destination.state != "active":
            raise ValueError("contribution_refund_account_unavailable")
        journal_id = post_journal(
            session,
            source_type="finance.contribution.refund",
            source_id=refund.id,
            audit_record_id=audit.id,
            lines=(
                JournalLine(escrow.ledger_account_id, "debit", refund.amount_minor),
                JournalLine(destination.ledger_account_id, "credit", refund.amount_minor),
            ),
        )
        refund.state = "posted"
        refund.journal_batch_id = journal_id
        refund.posted_at = session.execute(select(func.clock_timestamp())).scalar_one()
        payment.refunded_minor += refund.amount_minor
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
    return refund
