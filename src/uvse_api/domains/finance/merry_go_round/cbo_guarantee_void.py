"""Serialize MGR cancellation with repayment of the original CBO guarantee."""

from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from uvse_api.domains.finance.contribution_programs.models import (
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionRefund,
)
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_sources import CBO_GUARANTEE_BASIS
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_void_models import (
    MerryGoRoundCboGuaranteeVoid,
)
from uvse_api.infrastructure.database.transactions import require_transaction


def lock_unpaid_cbo_guarantees(session: Session, cycle_id: UUID) -> None:
    """Fence all accepted guarantee debts before a mixed-source refund can begin."""
    require_transaction(session)
    commands = session.scalars(
        select(ContributionPaymentCommand.id).where(
            ContributionPaymentCommand.cycle_id == cycle_id,
            ContributionPaymentCommand.state == "posted",
            ContributionPaymentCommand.funding_basis == CBO_GUARANTEE_BASIS,
        )
    ).all()
    if not commands:
        return
    uses = session.execute(
        text("""
        SELECT used.commitment_id, used.allocation_id FROM uvse_finance_mgr_cbo_guarantee_use used
        JOIN uvse_finance_contribution_payment_allocation allocation ON allocation.id = used.allocation_id
        WHERE allocation.cycle_id = :cycle AND used.state = 'posted'
        ORDER BY used.commitment_id FOR UPDATE OF used NOWAIT
    """),
        {"cycle": cycle_id},
    ).all()
    if len(uses) != len(commands):
        raise ValueError("mgr_cbo_guarantee_cancellation_unavailable")
    for used in uses:
        if (
            session.scalar(select(func.uvse_mgr_cbo_guarantee_payment_proven(used.allocation_id)))
            is not True
        ):
            raise ValueError("mgr_cbo_guarantee_cancellation_unavailable")
        if (
            session.scalar(select(func.uvse_mgr_cbo_guarantee_has_repayment(used.commitment_id)))
            is not False
        ):
            raise ValueError("mgr_cbo_guarantee_repayment_recorded")


def record_cbo_guarantee_void(
    session: Session,
    *,
    payment: ContributionPaymentAllocation,
    refund: ContributionRefund,
    audit_id: UUID,
    reversal_case_id: UUID,
) -> None:
    """Close an exact unpaid agreement through its linked treasury restoration."""
    require_transaction(session)
    if refund.state != "posted" or refund.posted_at is None or refund.journal_batch_id is None:
        raise ValueError("mgr_cbo_guarantee_cancellation_unavailable")
    used = session.execute(
        text("""
        SELECT commitment_id, source_wallet_id, principal_minor FROM uvse_finance_mgr_cbo_guarantee_use
        WHERE allocation_id = :allocation AND state = 'posted'
    """),
        {"allocation": payment.id},
    ).one_or_none()
    if (
        used is None
        or used.source_wallet_id != refund.destination_wallet_id
        or used.principal_minor != refund.amount_minor
        or refund.payment_allocation_id != payment.id
        or refund.destination_savings_account_id is not None
    ):
        raise ValueError("mgr_cbo_guarantee_cancellation_unavailable")
    session.add(
        MerryGoRoundCboGuaranteeVoid(
            commitment_id=used.commitment_id,
            refund_id=refund.id,
            audit_id=audit_id,
            reversal_case_id=reversal_case_id,
            voided_at=refund.posted_at,
        )
    )
