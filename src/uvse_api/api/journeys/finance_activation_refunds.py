"""Return a terminated membership's partial fee in the local Finance sandbox."""

import argparse
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import Engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import get_settings
from uvse_api.domains.audit.contracts import append_audit, audit_matches_resource
from uvse_api.domains.finance.activation.models import (
    ACTIVATION_FEE_HELD_ACCOUNT,
    ACTIVATION_FEE_MINOR,
    FinanceActivationFee,
    FinanceActivationFeePayment,
    FinanceActivationFeeRecovery,
)
from uvse_api.domains.finance.activation.service import lock_activation_fee_membership
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.organizations.models import Membership
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.database.transactions import unit_of_work
from uvse_api.infrastructure.outbox.service import enqueue

type RecoveryReason = Literal[
    "membership_ended", "original_wallet_unavailable", "installment_evidence_invalid"
]


def _verified_source(
    session: Session, fee: FinanceActivationFee
) -> tuple[FinanceWallet, UUID] | None:
    installments = list(
        session.scalars(
            select(FinanceActivationFeePayment).where(
                FinanceActivationFeePayment.activation_fee_id == fee.id
            )
        )
    )
    if sum(payment.amount_minor for payment in installments) != fee.funded_minor:
        return None
    wallet_ids = {payment.source_wallet_id for payment in installments}
    if len(wallet_ids) != 1:
        return None
    held = session.scalar(
        select(FinanceAccount.id).where(
            FinanceAccount.code == ACTIVATION_FEE_HELD_ACCOUNT,
            FinanceAccount.account_type == "liability",
            FinanceAccount.normal_side == "credit",
            FinanceAccount.currency == "KES",
        )
    )
    wallet = session.scalar(
        select(FinanceWallet)
        .where(
            FinanceWallet.id == next(iter(wallet_ids)),
            FinanceWallet.identity_id == fee.member_user_id,
            FinanceWallet.purpose == "personal",
            FinanceWallet.organization_id.is_(None),
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if held is None or wallet is None:
        return None
    for payment in installments:
        batch = session.get(FinanceJournalBatch, payment.journal_batch_id)
        if batch is None or (
            batch.source_type,
            batch.source_id,
            batch.audit_record_id,
        ) != ("finance.activation_fee.installment", payment.id, payment.audit_record_id):
            return None
        if not audit_matches_resource(
            session,
            audit_record_id=payment.audit_record_id,
            resource_type="finance_activation_fee_payment",
            resource_id=payment.id,
            scope_id=fee.branch_organization_id,
        ):
            return None
        entries = session.execute(
            select(
                FinanceJournalEntry.account_id,
                FinanceJournalEntry.direction,
                FinanceJournalEntry.amount_minor,
                FinanceJournalEntry.currency,
            ).where(FinanceJournalEntry.journal_batch_id == batch.id)
        ).all()
        if len(entries) != 2 or set(entries) != {
            (wallet.ledger_account_id, "debit", payment.amount_minor, "KES"),
            (held, "credit", payment.amount_minor, "KES"),
        }:
            return None
    return wallet, held


def _record_exception(
    session: Session,
    *,
    fee: FinanceActivationFee,
    wallet_id: UUID | None,
    reason: RecoveryReason,
    request_id: UUID,
) -> RecoveryReason:
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.activation_fee.refund_exception",
        resource_type="finance_activation_fee",
        resource_id=fee.id,
        scope_id=fee.branch_organization_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": reason},
    )
    session.add(
        FinanceActivationFeeRecovery(
            activation_fee_id=fee.id,
            member_user_id=fee.member_user_id,
            original_wallet_id=wallet_id,
            amount_minor=fee.funded_minor,
            reason=reason,
            audit_record_id=audit.id,
        )
    )
    enqueue(
        session,
        audit=audit,
        event_type="finance.activation_fee.refund_exception",
        resource_type="finance_activation_fee",
        resource_id=fee.id,
    )
    return reason


def _post_refund(
    session: Session,
    *,
    fee: FinanceActivationFee,
    wallet: FinanceWallet,
    held: UUID,
    request_id: UUID,
) -> RecoveryReason:
    try:
        with session.begin_nested():
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.activation_fee.refunded",
                resource_type="finance_activation_fee",
                resource_id=fee.id,
                scope_id=fee.branch_organization_id,
                request_id=request_id,
                outcome="success",
                details={"purpose": "membership_ended"},
            )
            journal = post_journal(
                session,
                source_type="finance.activation_fee.refund",
                source_id=fee.id,
                audit_record_id=audit.id,
                lines=(
                    JournalLine(held, "debit", fee.funded_minor),
                    JournalLine(wallet.ledger_account_id, "credit", fee.funded_minor),
                ),
            )
            session.add(
                FinanceActivationFeeRecovery(
                    activation_fee_id=fee.id,
                    member_user_id=fee.member_user_id,
                    original_wallet_id=wallet.id,
                    amount_minor=fee.funded_minor,
                    reason="membership_ended",
                    journal_batch_id=journal,
                    audit_record_id=audit.id,
                )
            )
            enqueue(
                session,
                audit=audit,
                event_type="finance.activation_fee.refunded",
                resource_type="finance_activation_fee",
                resource_id=fee.id,
            )
    except ValueError as error:
        if str(error) not in {
            "finance_wallet_unavailable",
            "finance_journal_account_invalid",
            "finance_insufficient_available_funds",
        }:
            raise
        return _record_exception(
            session,
            fee=fee,
            wallet_id=wallet.id,
            reason="original_wallet_unavailable",
            request_id=request_id,
        )
    return "membership_ended"


def _recover_fee(session: Session, *, fee_id: UUID, membership_id: UUID) -> RecoveryReason | None:
    # Funding authorizes the membership before taking this same fee lock.
    membership = session.scalar(
        select(Membership)
        .where(
            Membership.id == membership_id,
            Membership.state == "revoked",
            Membership.revoked_at.is_not(None),
        )
        .with_for_update(read=True)
    )
    if membership is None:
        return None
    lock_activation_fee_membership(session, membership.id)
    fee = session.scalar(
        select(FinanceActivationFee)
        .where(
            FinanceActivationFee.id == fee_id,
            FinanceActivationFee.membership_id == membership.id,
            FinanceActivationFee.member_user_id == membership.user_id,
            FinanceActivationFee.cbo_organization_id == membership.cbo_id,
            FinanceActivationFee.completed_at.is_(None),
            FinanceActivationFee.allocation_journal_batch_id.is_(None),
            FinanceActivationFee.funded_minor.between(1, ACTIVATION_FEE_MINOR - 1),
        )
        .with_for_update()
    )
    if fee is None or session.get(FinanceActivationFeeRecovery, fee_id) is not None:
        return None
    request_id = uuid4()
    source = _verified_source(session, fee)
    if source is None:
        return _record_exception(
            session,
            fee=fee,
            wallet_id=None,
            reason="installment_evidence_invalid",
            request_id=request_id,
        )
    wallet, held = source
    if wallet.state != "active":
        return _record_exception(
            session,
            fee=fee,
            wallet_id=wallet.id,
            reason="original_wallet_unavailable",
            request_id=request_id,
        )
    return _post_refund(session, fee=fee, wallet=wallet, held=held, request_id=request_id)


def run_activation_fee_refunds(engine: Engine, *, limit: int = 50) -> tuple[int, int]:
    """Evaluate a bounded set, using one transaction per financial obligation."""
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("finance_activation_refund_limit_invalid")
    fee = FinanceActivationFee
    with unit_of_work(engine) as session:
        candidates = session.execute(
            select(fee.id, fee.membership_id)
            .join(Membership, Membership.id == fee.membership_id)
            .outerjoin(
                FinanceActivationFeeRecovery,
                FinanceActivationFeeRecovery.activation_fee_id == fee.id,
            )
            .where(
                Membership.state == "revoked",
                Membership.revoked_at.is_not(None),
                fee.completed_at.is_(None),
                fee.allocation_journal_batch_id.is_(None),
                fee.funded_minor.between(1, ACTIVATION_FEE_MINOR - 1),
                FinanceActivationFeeRecovery.activation_fee_id.is_(None),
            )
            .order_by(Membership.revoked_at, fee.id)
            .limit(limit)
        ).all()

    refunded = exceptions = 0
    for fee_id, membership_id in candidates:
        with unit_of_work(engine) as session:
            reason = _recover_fee(session, fee_id=fee_id, membership_id=membership_id)
        if reason == "membership_ended":
            refunded += 1
        elif reason is not None:
            exceptions += 1
    return refunded, exceptions


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=50)
    args = parser.parse_args()
    if not is_local_sandbox(get_settings()):
        parser.error("Activation fee refunds require the dedicated local Finance sandbox")
    try:
        refunded, exceptions = run_activation_fee_refunds(get_engine(), limit=args.limit)
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("finance_activation_fee_refund_failed")
    print(f"refunded={refunded} exceptions={exceptions}")
