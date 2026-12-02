"""Wallet-funded activation fee installments and exact-once final allocation."""

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.activation.models import (
    ACTIVATION_FEE_HELD_ACCOUNT,
    ACTIVATION_FEE_MINOR,
    FinanceActivationFee,
    FinanceActivationFeePayment,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.models import FinanceEligibilityPolicy
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.organizations.contracts import MembershipSnapshot
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue


@dataclass(frozen=True, slots=True)
class ActivationFeeWindow:
    """Current enforcement and any published upcoming payment window."""

    required_now: bool
    payment_available: bool
    effective_at: datetime | None
    policy_id: UUID | None


def activation_fee_window(
    session: Session, *, branch_organization_id: UUID, now: datetime
) -> ActivationFeeWindow:
    """Evaluate the latest effective and next scheduled Branch policy."""
    current = session.scalar(
        select(FinanceEligibilityPolicy)
        .where(
            FinanceEligibilityPolicy.branch_organization_id == branch_organization_id,
            FinanceEligibilityPolicy.state == "published",
            FinanceEligibilityPolicy.effective_at <= now,
        )
        .order_by(
            FinanceEligibilityPolicy.effective_at.desc(),
            FinanceEligibilityPolicy.version.desc(),
        )
        .limit(1)
    )
    if current is not None and current.activation_fee_required:
        return ActivationFeeWindow(True, True, current.effective_at, current.id)

    upcoming = session.scalar(
        select(FinanceEligibilityPolicy)
        .where(
            FinanceEligibilityPolicy.branch_organization_id == branch_organization_id,
            FinanceEligibilityPolicy.state == "published",
            FinanceEligibilityPolicy.effective_at > now,
        )
        .order_by(
            FinanceEligibilityPolicy.effective_at.asc(),
            FinanceEligibilityPolicy.version.asc(),
        )
        .limit(1)
    )
    if upcoming is not None and upcoming.activation_fee_required:
        return ActivationFeeWindow(False, True, upcoming.effective_at, upcoming.id)
    return ActivationFeeWindow(False, False, None, None)


def activation_fee_for_membership(
    session: Session,
    *,
    membership: MembershipSnapshot,
    branch_organization_id: UUID,
    lock: bool = False,
) -> FinanceActivationFee | None:
    statement = select(FinanceActivationFee).where(
        FinanceActivationFee.membership_id == membership.id,
        FinanceActivationFee.member_user_id == membership.user_id,
        FinanceActivationFee.cbo_organization_id == membership.cbo_id,
        FinanceActivationFee.branch_organization_id == branch_organization_id,
    )
    if lock:
        statement = statement.with_for_update()
    return session.scalar(statement.execution_options(populate_existing=True))


def lock_activation_fee_membership(session: Session, membership_id: UUID) -> None:
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, :seed))"),
        {"key": f"finance:activation-fee:{membership_id}", "seed": 0},
    )


def fund_activation_fee_installment(
    session: Session,
    *,
    membership: MembershipSnapshot,
    branch_organization_id: UUID,
    source_wallet: FinanceWallet,
    amount_minor: int,
    actor_id: UUID,
    request_id: UUID,
    now: datetime,
) -> tuple[FinanceActivationFee, FinanceActivationFeePayment]:
    """Post one installment and, at KES 600, allocate KES 300/300 atomically."""
    require_transaction(session)
    if (
        type(amount_minor) is not int
        or not 1 <= amount_minor <= ACTIVATION_FEE_MINOR
        or membership.user_id != actor_id
        or source_wallet.identity_id != actor_id
        or source_wallet.organization_id is not None
        or source_wallet.state != "active"
    ):
        raise ValueError("finance_activation_fee_payment_invalid")

    lock_activation_fee_membership(session, membership.id)

    fee = activation_fee_for_membership(
        session,
        membership=membership,
        branch_organization_id=branch_organization_id,
        lock=True,
    )
    window = activation_fee_window(session, branch_organization_id=branch_organization_id, now=now)
    if not window.payment_available and (fee is None or fee.funded_minor == 0):
        raise ValueError("finance_activation_fee_not_required")
    if fee is None:
        if window.policy_id is None:
            raise ValueError("finance_activation_fee_policy_unavailable")
        fee = FinanceActivationFee(
            eligibility_policy_id=window.policy_id,
            membership_id=membership.id,
            member_user_id=membership.user_id,
            cbo_organization_id=membership.cbo_id,
            branch_organization_id=branch_organization_id,
            funded_minor=0,
            version=1,
        )
        session.add(fee)
        session.flush()
        fee = session.scalar(
            select(FinanceActivationFee)
            .where(FinanceActivationFee.id == fee.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if fee is None:
            raise ValueError("finance_activation_fee_unavailable")
    if fee.completed_at is not None or fee.funded_minor >= ACTIVATION_FEE_MINOR:
        raise ValueError("finance_activation_fee_already_satisfied")
    remaining_minor = ACTIVATION_FEE_MINOR - fee.funded_minor
    if amount_minor > remaining_minor:
        raise ValueError("finance_activation_fee_overpayment")

    payment_id = uuid4()
    payment_audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action="finance.activation_fee.installment_posted",
        resource_type="finance_activation_fee_payment",
        resource_id=payment_id,
        scope_id=branch_organization_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "activation_fee_installment"},
    )
    held_account = ensure_account(
        session,
        code=ACTIVATION_FEE_HELD_ACCOUNT,
        name="Activation fee held funds",
        account_type="liability",
        normal_side="credit",
    )
    installment_batch = post_journal(
        session,
        source_type="finance.activation_fee.installment",
        source_id=payment_id,
        audit_record_id=payment_audit.id,
        lines=(
            JournalLine(source_wallet.ledger_account_id, "debit", amount_minor),
            JournalLine(held_account, "credit", amount_minor),
        ),
    )
    payment = FinanceActivationFeePayment(
        id=payment_id,
        activation_fee_id=fee.id,
        payer_identity_id=actor_id,
        source_wallet_id=source_wallet.id,
        journal_batch_id=installment_batch,
        audit_record_id=payment_audit.id,
        amount_minor=amount_minor,
    )
    session.add(payment)

    next_funded_minor = fee.funded_minor + amount_minor
    if next_funded_minor == ACTIVATION_FEE_MINOR:
        allocation_audit = append_audit(
            session,
            actor_type="user",
            actor_id=actor_id,
            action="finance.activation_fee.allocated",
            resource_type="finance_activation_fee",
            resource_id=fee.id,
            scope_id=branch_organization_id,
            request_id=request_id,
            outcome="success",
            details={"purpose": "activation_fee_300_300_allocation"},
        )
        mission_support = ensure_account(
            session,
            code="finance.system.mission_support",
            name="Mission Support Fund",
            account_type="liability",
            normal_side="credit",
        )
        registration = ensure_account(
            session,
            code="finance.system.registration",
            name="Registration Fund",
            account_type="liability",
            normal_side="credit",
        )
        allocation_batch = post_journal(
            session,
            source_type="finance.activation_fee.allocation",
            source_id=fee.id,
            audit_record_id=allocation_audit.id,
            lines=(
                JournalLine(held_account, "debit", ACTIVATION_FEE_MINOR),
                JournalLine(mission_support, "credit", ACTIVATION_FEE_MINOR // 2),
                JournalLine(registration, "credit", ACTIVATION_FEE_MINOR // 2),
            ),
        )
        fee.completed_at = now
        fee.allocation_journal_batch_id = allocation_batch
    fee.funded_minor = next_funded_minor
    fee.version += 1
    session.flush()
    enqueue(
        session,
        audit=payment_audit,
        event_type="finance.activation_fee.installment_posted",
        resource_type="finance_activation_fee",
        resource_id=fee.id,
    )
    installment = session.get(FinanceJournalBatch, installment_batch)
    if installment is None:
        raise ValueError("finance_activation_fee_journal_missing")
    return fee, payment


def total_activation_fee_payments(session: Session, fee_id: UUID) -> int:
    total = session.scalar(
        select(func.coalesce(func.sum(FinanceActivationFeePayment.amount_minor), 0)).where(
            FinanceActivationFeePayment.activation_fee_id == fee_id
        )
    )
    return int(total or 0)
