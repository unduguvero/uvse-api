"""Deterministic proportional terms for collective-goal residual custody."""

import hashlib
import json
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from uvse_api.domains.finance.contribution_programs.collective_installment_models import (
    CollectiveGoalInstallment,
    CollectiveGoalInstallmentDecision,
)
from uvse_api.domains.finance.contribution_programs.collective_installment_settlement_models import (
    CollectiveGoalInstallmentSettlement,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionEscrowAccount,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionRefund,
)
from uvse_api.domains.finance.contribution_programs.service import (
    reconcile_contribution_cycle,
    require_collective_original_payment,
)
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.wallets.models import FinanceWallet

UNAVAILABLE = "finance_collective_residual_unavailable"
ENCUMBERED = "finance_collective_residual_custody_encumbered"


@dataclass(frozen=True, slots=True)
class ResidualTerms:
    escrow_id: UUID
    ledger_id: UUID
    amount_minor: int
    shares: list[dict[str, str]]

    def digest(self, closeout_id: UUID, cycle: ContributionCycle) -> str:
        material = {
            "version": "uvse.collective.residual.v1",
            "closeout_id": str(closeout_id),
            "cycle_id": str(cycle.id),
            "cycle_version": cycle.version,
            "escrow_id": str(self.escrow_id),
            "ledger_id": str(self.ledger_id),
            "amount_minor": str(self.amount_minor),
            "shares": self.shares,
        }
        return hashlib.sha256(
            json.dumps(material, separators=(",", ":"), sort_keys=True).encode()
        ).hexdigest()


def has_collective_installments(session: Session, cycle_id: UUID) -> bool:
    return bool(
        session.scalar(
            select(CollectiveGoalInstallmentSettlement.installment_id)
            .where(CollectiveGoalInstallmentSettlement.cycle_id == cycle_id)
            .limit(1)
        )
    )


def require_unencumbered_residual(session: Session, cycle: ContributionCycle) -> None:
    if (
        session.scalar(
            select(CollectiveGoalInstallment.id)
            .outerjoin(CollectiveGoalInstallmentDecision)
            .outerjoin(CollectiveGoalInstallmentSettlement)
            .where(
                CollectiveGoalInstallment.goal_id == cycle.program_id,
                CollectiveGoalInstallmentSettlement.installment_id.is_(None),
                or_(
                    CollectiveGoalInstallmentDecision.installment_id.is_(None),
                    CollectiveGoalInstallmentDecision.decision == "approve",
                ),
            )
            .limit(1)
        )
        is not None
        or session.scalar(
            select(ContributionPaymentCommand.id)
            .where(
                ContributionPaymentCommand.cycle_id == cycle.id,
                ContributionPaymentCommand.state == "pending",
            )
            .limit(1)
        )
        is not None
        or session.scalar(
            select(ContributionRefund.id)
            .join(ContributionPaymentAllocation)
            .where(ContributionPaymentAllocation.cycle_id == cycle.id)
            .limit(1)
        )
        is not None
    ):
        raise ValueError(ENCUMBERED)


def proportional_minor(weights: dict[UUID, int], residual_minor: int) -> dict[UUID, int]:
    """Distribute each cent once, breaking equal remainders by original wallet UUID."""
    total = sum(weights.values())
    if not weights or min(weights.values()) <= 0 or not 0 < residual_minor <= total:
        raise ValueError(UNAVAILABLE)
    amounts: dict[UUID, int] = {}
    remainders: list[tuple[int, UUID]] = []
    for wallet_id, weight in sorted(weights.items()):
        amounts[wallet_id], remainder = divmod(residual_minor * weight, total)
        remainders.append((-remainder, wallet_id))
    needed = residual_minor - sum(amounts.values())
    for _, payer in sorted(remainders)[:needed]:
        amounts[payer] += 1
    return amounts


def residual_terms(session: Session, cycle: ContributionCycle) -> ResidualTerms:
    """Verify the entire closed cycle against its dedicated liability and original journals."""
    require_unencumbered_residual(session, cycle)
    escrow = (
        session.get(ContributionEscrowAccount, cycle.escrow_account_id, populate_existing=True)
        if cycle.escrow_account_id is not None
        else None
    )
    if (
        escrow is None
        or escrow.goal_program_id != cycle.program_id
        or escrow.state != "active"
        or escrow.currency != "KES"
        or cycle.currency != "KES"
        or not has_collective_installments(session, cycle.id)
    ):
        raise ValueError(UNAVAILABLE)
    payments = list(
        session.scalars(
            select(ContributionPaymentAllocation)
            .where(ContributionPaymentAllocation.cycle_id == cycle.id)
            .order_by(ContributionPaymentAllocation.id)
        )
    )
    wallet_ids = {payment.source_wallet_id for payment in payments}
    if None in wallet_ids:
        raise ValueError(UNAVAILABLE)
    hints = list(
        session.execute(
            select(FinanceWallet.id, FinanceWallet.ledger_account_id).where(
                FinanceWallet.id.in_(wallet_ids)
            )
        )
    )
    if len(hints) != len(wallet_ids):
        raise ValueError(UNAVAILABLE)
    ledger_ids = {escrow.ledger_account_id, *(hint.ledger_account_id for hint in hints)}
    # Ledger writers acquire chart then wallet locks. NOWAIT lets this case retry if an
    # unrelated wallet operation holds either lock while we hold the goal and cycle.
    accounts = list(
        session.scalars(
            select(FinanceAccount)
            .where(FinanceAccount.id.in_(ledger_ids))
            .order_by(FinanceAccount.id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    )
    if len(accounts) != len(ledger_ids) or any(
        (account.state, account.currency, account.account_type, account.normal_side)
        != ("active", "KES", "liability", "credit")
        for account in accounts
    ):
        raise ValueError(UNAVAILABLE)
    wallets = {
        wallet.id: wallet
        for wallet in session.scalars(
            select(FinanceWallet)
            .where(FinanceWallet.id.in_(wallet_ids))
            .order_by(FinanceWallet.id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    }
    weights: dict[UUID, int] = {}
    for payment in payments:
        wallet = wallets.get(payment.source_wallet_id) if payment.source_wallet_id else None
        if (
            wallet is None
            or wallet.ledger_account_id not in ledger_ids
            or wallet.ledger_account_id == escrow.ledger_account_id
            or not wallet.is_active_personal_for(payment.payer_identity_id)
            or payment.refunded_minor != 0
        ):
            raise ValueError(UNAVAILABLE)
        require_collective_original_payment(
            session, cycle=cycle, payment=payment, escrow=escrow, wallet=wallet
        )
        weights[wallet.id] = weights.get(wallet.id, 0) + payment.amount_minor

    remaining = reconcile_contribution_cycle(session, cycle_id=cycle.id)
    actual_position = session.scalar(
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
        ).where(FinanceJournalEntry.account_id == escrow.ledger_account_id)
    )
    if not 0 <= remaining <= MAX_MINOR_UNITS or actual_position != remaining:
        raise ValueError(ENCUMBERED)
    shares = (
        [
            {
                "wallet_id": str(wallet_id),
                "ledger_id": str(wallets[wallet_id].ledger_account_id),
                "payer_id": str(wallets[wallet_id].identity_id),
                "eligible_minor": str(weights[wallet_id]),
                "refund_minor": str(refund),
            }
            for wallet_id, refund in proportional_minor(weights, remaining).items()
        ]
        if remaining
        else []
    )
    return ResidualTerms(escrow.id, escrow.ledger_account_id, remaining, shares)
