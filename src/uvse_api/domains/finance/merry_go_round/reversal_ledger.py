"""Exact journal proof shared by settlement and contribution reconciliation."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.finance.contribution_programs.models import (
    ContributionPaymentAllocation,
    ContributionRefund,
    MerryGoRoundObligationAllocation,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_sources import (
    CBO_GUARANTEE_REFUND_SOURCE,
)
from uvse_api.domains.finance.merry_go_round.savings_application_models import (
    SAVINGS_RECOVERY_REFUND_SOURCE,
)

INVERSE_ALLOCATION_SOURCE = "finance.contribution.merry_go_round_reversal"
WALLET_REFUND_SOURCE = "finance.contribution.refund"


def refund_source_type(
    payment: ContributionPaymentAllocation, *, cbo_guarantee: bool = False
) -> str:
    if cbo_guarantee:
        return CBO_GUARANTEE_REFUND_SOURCE
    return (
        SAVINGS_RECOVERY_REFUND_SOURCE
        if payment.source_savings_account_id is not None
        else WALLET_REFUND_SOURCE
    )


def inverse_allocation_lines(
    allocation: MerryGoRoundObligationAllocation, escrow_ledger_id: UUID
) -> tuple[JournalLine, ...]:
    return (
        JournalLine(allocation.share_capital_account_id, "debit", allocation.share_capital_minor),
        JournalLine(allocation.cbo_savings_account_id, "debit", allocation.cbo_savings_minor),
        JournalLine(allocation.cycle_pot_account_id, "debit", allocation.cycle_pot_minor),
        JournalLine(escrow_ledger_id, "credit", allocation.amount_minor),
    )


def refund_lines(
    payment: ContributionPaymentAllocation, escrow_ledger_id: UUID, source_ledger_id: UUID
) -> tuple[JournalLine, ...]:
    return (
        JournalLine(escrow_ledger_id, "debit", payment.amount_minor),
        JournalLine(source_ledger_id, "credit", payment.amount_minor),
    )


def require_exact_journal(
    session: Session,
    *,
    batch_id: UUID | None,
    source_type: str,
    source_id: UUID,
    lines: tuple[JournalLine, ...],
    audit_id: UUID | None = None,
) -> None:
    batch = session.get(FinanceJournalBatch, batch_id) if batch_id is not None else None
    if (
        batch is None
        or batch.state != "posted"
        or batch.source_type != source_type
        or batch.source_id != source_id
        or (audit_id is not None and batch.audit_record_id != audit_id)
    ):
        raise ValueError("mgr_reversal_journal_mismatch")
    entries = list(
        session.scalars(
            select(FinanceJournalEntry).where(FinanceJournalEntry.journal_batch_id == batch.id)
        )
    )
    if len(entries) != len(lines) or {
        (entry.account_id, entry.direction, entry.amount_minor) for entry in entries
    } != {(line.account_id, line.direction, line.amount_minor) for line in lines}:
        raise ValueError("mgr_reversal_journal_mismatch")


def require_exact_refund(
    session: Session,
    *,
    refund: ContributionRefund,
    payment: ContributionPaymentAllocation,
    escrow_ledger_id: UUID,
    source_ledger_id: UUID,
    audit_id: UUID,
    cbo_guarantee: bool = False,
) -> None:
    if (
        refund.payment_allocation_id != payment.id
        or refund.state != "posted"
        or refund.posted_at is None
        or refund.destination_wallet_id != payment.source_wallet_id
        or refund.destination_savings_account_id != payment.source_savings_account_id
        or refund.amount_minor != payment.amount_minor
        or payment.refunded_minor != payment.amount_minor
    ):
        raise ValueError("mgr_reversal_refund_mismatch")
    require_exact_journal(
        session,
        batch_id=refund.journal_batch_id,
        source_type=refund_source_type(payment, cbo_guarantee=cbo_guarantee),
        source_id=refund.id,
        audit_id=audit_id,
        lines=refund_lines(payment, escrow_ledger_id, source_ledger_id),
    )
