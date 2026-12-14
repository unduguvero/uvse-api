"""Recipient-bound MGR round settlement helpers."""

from collections.abc import Callable
from datetime import datetime
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionProgram,
    MerryGoRoundObligationAllocation,
)
from uvse_api.domains.finance.merry_go_round.models import (
    MerryGoRoundRecipient,
    MerryGoRoundRound,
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
    """Close an unsettled MGR round only after the source-wallet refunds post."""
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
