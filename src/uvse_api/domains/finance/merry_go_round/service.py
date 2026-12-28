"""Recipient-bound MGR round settlement helpers."""

from collections.abc import Callable
from datetime import datetime
from uuid import UUID

from sqlalchemy import Select, and_, func, or_, select
from sqlalchemy.orm import InstrumentedAttribute, Session, aliased

from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionProgram,
    ContributionRefund,
    MerryGoRoundObligationAllocation,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_sources import (
    CBO_GUARANTEE_REFUND_SOURCE,
)
from uvse_api.domains.finance.merry_go_round.models import (
    MerryGoRoundRecipient,
    MerryGoRoundRound,
    MerryGoRoundVoluntaryExit,
)
from uvse_api.domains.finance.merry_go_round.savings_application_models import (
    SAVINGS_RECOVERY_REFUND_SOURCE,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet


def collecting_round_destination(
    session: Session,
    *,
    program: ContributionProgram,
    cycle: ContributionCycle,
    now: datetime,
    recipient_is_active: Callable[[UUID, UUID, UUID, datetime], bool],
) -> tuple[MerryGoRoundRound, MerryGoRoundRecipient, FinanceWallet | None]:
    """Resolve the active round's recipient and any personal wallet under row locks."""
    round_row = session.scalar(
        select(MerryGoRoundRound)
        .where(
            MerryGoRoundRound.program_id == program.id,
            MerryGoRoundRound.cycle_id == cycle.id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    recipient = (
        session.scalar(
            select(MerryGoRoundRecipient)
            .where(
                MerryGoRoundRecipient.program_id == program.id,
                MerryGoRoundRecipient.id == round_row.recipient_id,
            )
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        if round_row is not None
        else None
    )
    wallet = (
        session.scalar(
            select(FinanceWallet)
            .where(
                FinanceWallet.identity_id == recipient.identity_id,
                FinanceWallet.purpose == "personal",
                FinanceWallet.currency == "KES",
            )
            .with_for_update()
        )
        if recipient is not None
        else None
    )
    if (
        round_row is None
        or round_row.state != "collecting"
        or recipient is None
        or not recipient_is_active(
            recipient.identity_id,
            recipient.membership_id,
            program.scope_organization_id,
            now,
        )
    ):
        raise ValueError("merry_go_round_recipient_unavailable")
    return round_row, recipient, wallet


def lock_payout_round(
    session: Session,
    *,
    cycle_id: UUID,
    payout: ContributionPayout,
) -> MerryGoRoundRound:
    """Ensure a payout is bound to this round's one approved recipient."""
    round_row = session.scalar(
        select(MerryGoRoundRound)
        .where(MerryGoRoundRound.cycle_id == cycle_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    recipient = (
        session.scalar(
            select(MerryGoRoundRecipient).where(
                MerryGoRoundRecipient.program_id == round_row.program_id,
                MerryGoRoundRecipient.id == round_row.recipient_id,
            )
        )
        if round_row is not None
        else None
    )
    expected_round_state = "completed" if payout.state == "posted" else "release_pending"
    if (
        round_row is None
        or recipient is None
        or round_row.state != expected_round_state
        or payout.beneficiary_identity_id != recipient.identity_id
        or payout.beneficiary_organization_id is not None
    ):
        raise ValueError("merry_go_round_payout_recipient_conflict")
    return round_row


def merry_go_round_cycle_roster(
    cycle_id: UUID | InstrumentedAttribute[UUID],
) -> Select[MerryGoRoundRecipient]:
    """Return the immutable roster belonging to a cycle's assigned turn."""
    recipient = MerryGoRoundRecipient
    assigned = aliased(MerryGoRoundRecipient)
    return (
        select(recipient)
        .join_from(
            recipient,
            assigned,
            (assigned.program_id == recipient.program_id)
            & (assigned.rotation_number == recipient.rotation_number),
        )
        .join(
            MerryGoRoundRound,
            (MerryGoRoundRound.recipient_id == assigned.id)
            & (MerryGoRoundRound.program_id == assigned.program_id),
        )
        .where(MerryGoRoundRound.cycle_id == cycle_id)
        .order_by(recipient.position)
    )


def _merry_go_round_member_roster(
    cycle_id: UUID | InstrumentedAttribute[UUID], *, membership_id: UUID, identity_id: UUID
) -> Select[MerryGoRoundRecipient]:
    member = MerryGoRoundRecipient
    exit_exists = (
        select(MerryGoRoundVoluntaryExit.id)
        .where(MerryGoRoundVoluntaryExit.recipient_id == member.id)
        .correlate(member)
        .exists()
    )
    return merry_go_round_cycle_roster(cycle_id).where(
        member.membership_id == membership_id,
        member.identity_id == identity_id,
        ~exit_exists,
    )


def merry_go_round_cycle_applies_to_member(
    session: Session, *, cycle_id: UUID, membership_id: UUID, identity_id: UUID
) -> bool:
    """Authorize live cycle details for the exact roster member with no recorded exit."""
    member_roster = _merry_go_round_member_roster(
        cycle_id, membership_id=membership_id, identity_id=identity_id
    )
    return session.scalar(member_roster) is not None


def current_merry_go_round_cycle(
    session: Session, *, program: ContributionProgram, membership_id: UUID, identity_id: UUID
) -> ContributionCycle | None:
    """Find the member's current collecting cycle independently of future enrollment."""
    if program.program_type != "merry_go_round" or program.state != "active":
        return None

    now = func.statement_timestamp()
    collecting_roster = (
        _merry_go_round_member_roster(
            ContributionCycle.id, membership_id=membership_id, identity_id=identity_id
        )
        .where(MerryGoRoundRound.program_id == program.id, MerryGoRoundRound.state == "collecting")
        .order_by(None)
        .correlate(ContributionCycle)
        .exists()
    )
    return session.scalar(
        select(ContributionCycle)
        .join(
            ContributionCycleParticipation,
            ContributionCycleParticipation.cycle_id == ContributionCycle.id,
        )
        .join(
            ContributionParticipation,
            ContributionParticipation.id == ContributionCycleParticipation.participation_id,
        )
        .where(
            ContributionCycle.program_id == program.id,
            ContributionCycle.program_version == program.version,
            ContributionCycle.state == "active",
            ContributionCycle.escrow_account_id.is_not(None),
            or_(ContributionCycle.starts_at.is_(None), ContributionCycle.starts_at <= now),
            ContributionCycle.due_at > now,
            ContributionCycleParticipation.state == "enrolled",
            ContributionParticipation.program_id == program.id,
            ContributionParticipation.target_type == "member",
            ContributionParticipation.identity_id == identity_id,
            ContributionParticipation.state == "approved",
            ContributionParticipation.assigned_minor.is_not(None),
            collecting_roster,
        )
        .order_by(ContributionCycle.cycle_number.desc())
        .limit(1)
    )


def has_unsettled_turns(session: Session, *, program_id: UUID) -> bool:
    unsettled = (
        select(MerryGoRoundRound.id)
        .where(
            MerryGoRoundRound.program_id == program_id,
            MerryGoRoundRound.state.in_(("scheduled", "collecting", "release_pending")),
        )
        .exists()
    )
    return bool(session.scalar(select(unsettled)))


def latest_rotation_is_complete(session: Session, *, program_id: UUID) -> bool:
    """Check every distinct recipient in the latest locked rotation."""
    recipient = MerryGoRoundRecipient
    latest = session.scalar(
        select(func.max(recipient.rotation_number)).where(recipient.program_id == program_id)
    )
    if latest is None:
        return False
    completed_turn = (
        select(MerryGoRoundRound.id)
        .where(
            MerryGoRoundRound.program_id == program_id,
            MerryGoRoundRound.recipient_id == recipient.id,
            MerryGoRoundRound.state == "completed",
        )
        .exists()
    )
    incomplete_recipient = session.scalar(
        select(recipient.id)
        .where(
            recipient.program_id == program_id,
            recipient.rotation_number == latest,
            ~completed_turn,
        )
        .limit(1)
    )
    return incomplete_recipient is None


def rotation_is_settled_for_exit(session: Session, *, program_id: UUID) -> bool:
    """Require recorded payouts or refunds for every earlier turn."""
    if has_unsettled_turns(session, program_id=program_id) or not latest_rotation_is_complete(
        session, program_id=program_id
    ):
        return False
    cycle = ContributionCycle
    turn = MerryGoRoundRound
    recipient = MerryGoRoundRecipient
    payout = ContributionPayout
    payment = ContributionPaymentAllocation
    refund = ContributionRefund
    batch = FinanceJournalBatch
    issued_payout = (
        select(payout.id)
        .join(batch, batch.id == payout.journal_batch_id)
        .where(
            payout.cycle_id == cycle.id,
            payout.state == "posted",
            payout.beneficiary_identity_id == recipient.identity_id,
            payout.beneficiary_organization_id.is_(None),
            batch.source_type == "finance.contribution.payout",
            batch.source_id == payout.id,
        )
        .exists()
    )
    posted_refund = (
        select(refund.id)
        .join(batch, batch.id == refund.journal_batch_id)
        .where(
            refund.payment_allocation_id == payment.id,
            refund.state == "posted",
            refund.amount_minor == payment.amount_minor,
            or_(
                and_(
                    payment.source_wallet_id.is_not(None),
                    refund.destination_wallet_id == payment.source_wallet_id,
                    refund.destination_savings_account_id.is_(None),
                    or_(
                        batch.source_type == "finance.contribution.refund",
                        and_(
                            batch.source_type == CBO_GUARANTEE_REFUND_SOURCE,
                            func.uvse_mgr_cbo_guarantee_void_proven(refund.id),
                        ),
                    ),
                ),
                and_(
                    payment.source_savings_account_id.is_not(None),
                    refund.destination_savings_account_id == payment.source_savings_account_id,
                    refund.destination_wallet_id.is_(None),
                    batch.source_type == SAVINGS_RECOVERY_REFUND_SOURCE,
                ),
            ),
            batch.source_id == refund.id,
        )
        .correlate(payment)
        .exists()
    )
    unpaid_refund = (
        select(payment.id)
        .where(
            payment.cycle_id == cycle.id,
            or_(payment.refunded_minor != payment.amount_minor, ~posted_refund),
        )
        .exists()
    )
    collected_from_payments = (
        select(func.coalesce(func.sum(payment.amount_minor), 0))
        .where(payment.cycle_id == cycle.id)
        .scalar_subquery()
    )
    missing_settlement = (
        select(turn.id)
        .join(cycle, cycle.id == turn.cycle_id)
        .join(recipient, recipient.id == turn.recipient_id)
        .where(
            turn.program_id == program_id,
            or_(
                cycle.program_id != program_id,
                and_(turn.state == "completed", or_(cycle.state != "completed", ~issued_payout)),
                and_(
                    turn.state == "cancelled",
                    or_(
                        cycle.state.not_in(("cancelled", "expired")),
                        cycle.collected_minor != collected_from_payments,
                        unpaid_refund,
                    ),
                ),
            ),
        )
        .exists()
    )
    return not session.scalar(select(missing_settlement))


def require_current_turn_for_refund(session: Session, *, cycle: ContributionCycle) -> None:
    """Reject a refund that would cancel an already superseded turn."""
    later_cycle = session.scalar(
        select(ContributionCycle.id)
        .where(
            ContributionCycle.program_id == cycle.program_id,
            ContributionCycle.cycle_number > cycle.cycle_number,
        )
        .limit(1)
    )
    if later_cycle is not None:
        raise ValueError("merry_go_round_superseded_settlement_required")


def is_unfunded_missed_turn(
    session: Session, *, cycle: ContributionCycle, round_row: MerryGoRoundRound
) -> bool:
    if (
        cycle.state != "expired"
        or cycle.collected_minor != 0
        or round_row.state != "cancelled"
        or round_row.cycle_id != cycle.id
        or round_row.program_id != cycle.program_id
    ):
        return False
    history_exists = session.scalar(
        select(
            or_(
                select(ContributionPaymentAllocation.id)
                .where(ContributionPaymentAllocation.cycle_id == cycle.id)
                .exists(),
                select(ContributionPaymentCommand.id)
                .where(ContributionPaymentCommand.cycle_id == cycle.id)
                .exists(),
                select(MerryGoRoundObligationAllocation.id)
                .where(MerryGoRoundObligationAllocation.cycle_id == cycle.id)
                .exists(),
                select(ContributionPayout.id)
                .where(ContributionPayout.cycle_id == cycle.id)
                .exists(),
            )
        )
    )
    return not history_exists


def complete_payout_round(
    session: Session,
    *,
    program: ContributionProgram,
    round_row: MerryGoRoundRound,
) -> None:
    """Record exactly one completed recipient turn after the ledger release posts."""
    if round_row.state != "release_pending":
        raise ValueError("merry_go_round_round_not_releasable")
    now = session.scalar(select(func.clock_timestamp()))
    if now is None:
        raise RuntimeError("merry_go_round_clock_unavailable")
    round_row.state = "completed"
    round_row.completed_at = now
    if (
        program.state == "active"
        and not has_unsettled_turns(session, program_id=program.id)
        and latest_rotation_is_complete(session, program_id=program.id)
    ):
        program.state = "paused"
        program.version += 1


def cancel_round_after_refunds(
    session: Session,
    *,
    cycle_id: UUID,
    program: ContributionProgram,
) -> None:
    """Close an unsettled MGR round only after exact original-source refunds post."""
    round_row = session.scalar(
        select(MerryGoRoundRound)
        .where(MerryGoRoundRound.cycle_id == cycle_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if round_row is not None:
        if round_row.state != "collecting":
            raise ValueError("merry_go_round_round_not_refundable")
        round_row.state = "cancelled"
        round_row.completed_at = session.scalar(select(func.clock_timestamp()))
        program.state = "paused"
        program.version += 1
