"""Wallet debit admission using server-side limits and open reservations."""

from datetime import UTC, datetime, time
from uuid import UUID
from zoneinfo import ZoneInfo

from sqlalchemy import case, false, func, or_, select, text
from sqlalchemy.orm import Session

from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionEscrowAccount,
    ContributionPaymentCommand,
    ContributionProgram,
)
from uvse_api.domains.finance.contributions.models import FinanceGroupPenaltyPayment
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.member_exit.late_payout_models import LATE_PAYOUT_RESOURCE
from uvse_api.domains.finance.member_exit.payout_settlement_models import (
    LATE_PAYOUT_SETTLEMENT_SOURCE,
)
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_use_models import (
    MerryGoRoundCboGuaranteeUse,
)
from uvse_api.domains.finance.policies.models import FinanceDebitLimitPolicy
from uvse_api.domains.finance.programs.matching_budget_models import (
    GrowMatchingBudgetIntent,
    GrowMatchingBudgetPosting,
)
from uvse_api.domains.finance.programs.savings_funding_models import GROW_SAVINGS_FUNDING_SOURCE
from uvse_api.domains.finance.requests.dispute_settlement_models import DISPUTE_SETTLEMENT_SOURCE
from uvse_api.domains.finance.requests.models import FinanceRequest
from uvse_api.domains.finance.savings.fixed_deposit_models import FIXED_DEPOSIT_FUNDING_SOURCE
from uvse_api.domains.finance.savings.models import PERSONAL_SAVINGS_FUNDING_SOURCE
from uvse_api.domains.finance.savings.organization_funding_models import (
    ORGANIZATION_SAVINGS_MEMBER_FUNDING_SOURCE,
)
from uvse_api.domains.finance.savings.organization_wallet_funding_models import (
    OrganizationSavingsWalletMovement,
)
from uvse_api.domains.finance.share_capital.dividend_settlement_models import (
    CAPITAL_DIVIDEND_FUNDING_SOURCE,
)
from uvse_api.domains.finance.share_capital.models import SHARE_CAPITAL_PURCHASE_SOURCE
from uvse_api.domains.finance.share_capital.redemption_funding_models import (
    CAPITAL_REDEMPTION_FUNDING_HOLD,
    CAPITAL_REDEMPTION_RESERVE_SOURCE,
)
from uvse_api.domains.finance.subscriptions.models import FinanceCboSubscriptionPayment
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.finance.welfare.funding_models import WELFARE_FUNDING_SOURCE
from uvse_api.infrastructure.database.transactions import require_transaction

_LIMIT_POLICY_LOCK = 438_170_113
_RESERVED_STATES = ("pending_approval", "approved", "processing", "needs_reconciliation")


def lock_debit_limit_policy_publication(session: Session) -> None:
    require_transaction(session)
    session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _LIMIT_POLICY_LOCK})


def lock_debit_limit_policy_admission(session: Session, *, wait: bool = True) -> bool:
    require_transaction(session)
    if not wait:
        return (
            session.scalar(
                text("SELECT pg_try_advisory_xact_lock_shared(:key)"), {"key": _LIMIT_POLICY_LOCK}
            )
            is True
        )
    session.execute(text("SELECT pg_advisory_xact_lock_shared(:key)"), {"key": _LIMIT_POLICY_LOCK})
    return True


def lock_wallet_debit_admission(session: Session, wallet_id: UUID, *, wait: bool = True) -> bool:
    """Serialize wallet admissions or report contention to a caller holding downstream locks."""
    require_transaction(session)
    bind = {"wallet": f"finance:wallet-debit:{wallet_id}"}
    if not wait:
        return (
            session.scalar(
                text("SELECT pg_try_advisory_xact_lock(hashtextextended(:wallet, 0))"), bind
            )
            is True
        )
    session.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:wallet, 0))"), bind)
    return True


def lock_member_wallet_for_movement(session: Session, identity_id: UUID) -> FinanceWallet:
    """Acquire debit admission before locking and rechecking the personal wallet row."""
    require_transaction(session)
    wallet_scope = (
        FinanceWallet.identity_id == identity_id,
        FinanceWallet.organization_id.is_(None),
        FinanceWallet.purpose == "personal",
        FinanceWallet.state == "active",
        FinanceWallet.currency == "KES",
    )
    wallet_id = session.scalar(select(FinanceWallet.id).where(*wallet_scope))
    if wallet_id is None:
        raise ValueError("finance_wallet_unavailable")
    lock_wallet_debit_admission(session, wallet_id)
    wallet = session.scalar(
        select(FinanceWallet)
        .where(FinanceWallet.id == wallet_id, *wallet_scope)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if wallet is None:
        raise ValueError("finance_wallet_unavailable")
    return wallet


def active_debit_limit_policy(session: Session) -> FinanceDebitLimitPolicy | None:
    return session.scalar(
        select(FinanceDebitLimitPolicy)
        .where(FinanceDebitLimitPolicy.published_at.is_not(None))
        .order_by(FinanceDebitLimitPolicy.version.desc())
        .limit(1)
    )


def _boundaries(now: datetime, timezone: ZoneInfo) -> tuple[datetime, datetime]:
    local_day = now.astimezone(timezone).date()
    today = datetime.combine(local_day, time.min, tzinfo=timezone).astimezone(UTC)
    month = datetime.combine(local_day.replace(day=1), time.min, tzinfo=timezone).astimezone(UTC)
    return today, month


def _remaining_wallet_debit_limits(
    session: Session,
    *,
    source: FinanceWallet,
    environment: str,
    admitted_at: datetime | None,
    exclude_savings_funding_id: UUID | None = None,
) -> tuple[UUID, tuple[int, int, int]] | None:
    require_transaction(session)
    if environment == "production":
        raise ValueError("finance_debit_limit_policy_unavailable")
    lock_debit_limit_policy_admission(session)
    policy = active_debit_limit_policy(session)
    if policy is None:
        if environment == "staging":
            raise ValueError("finance_debit_limit_policy_unavailable")
        return None
    if source.identity_id is not None:
        transaction = policy.member_transaction_minor
        daily = policy.member_daily_minor
        monthly = policy.member_monthly_minor
    else:
        transaction = policy.organization_transaction_minor
        daily = policy.organization_daily_minor
        monthly = policy.organization_monthly_minor
    now: datetime = admitted_at or session.execute(select(func.clock_timestamp())).scalar_one()
    today, month = _boundaries(now, ZoneInfo(policy.time_zone))
    request_reserved = FinanceRequest.state.in_(_RESERVED_STATES)
    request_usage = select(
        FinanceRequest.total_debit_minor.label("amount_minor"),
        FinanceRequest.settled_at,
        request_reserved.label("reserved"),
    ).where(
        FinanceRequest.source_wallet_id == source.id,
        or_(
            request_reserved,
            (FinanceRequest.state == "posted") & (FinanceRequest.settled_at >= month),
        ),
    )
    subscription = FinanceCboSubscriptionPayment
    subscription_reserved = subscription.state == "held"
    subscription_usage = select(
        subscription.amount_minor,
        subscription.settled_at,
        subscription_reserved.label("reserved"),
    ).where(
        subscription.source_wallet_id == source.id,
        or_(
            subscription_reserved,
            (subscription.state == "settled") & (subscription.settled_at >= month),
        ),
    )
    budget = GrowMatchingBudgetIntent
    budget_posting = GrowMatchingBudgetPosting
    budget_reserved = FinanceHold.state == "active"
    sponsor_budget_usage = (
        select(
            budget.amount_minor,
            budget_posting.verified_at,
            budget_reserved.label("reserved"),
        )
        .select_from(budget)
        .join(FinanceHold, FinanceHold.id == budget.hold_id)
        .outerjoin(budget_posting, budget_posting.intent_id == budget.id)
        .where(
            budget.source_wallet_id == source.id,
            or_(budget_reserved, budget_posting.verified_at >= month),
        )
    )
    penalty = FinanceGroupPenaltyPayment
    penalty_usage = select(
        penalty.amount_minor, penalty.posted_at.label("settled_at"), false().label("reserved")
    ).where(penalty.source_wallet_id == source.id, penalty.posted_at >= month)
    savings = OrganizationSavingsWalletMovement
    savings_reserved = savings.state == "pending"
    savings_usage = select(
        savings.amount_minor, savings.finalized_at, savings_reserved.label("reserved")
    ).where(
        savings.wallet_id == source.id,
        savings.movement == "funding",
        or_(savings_reserved, (savings.state == "posted") & (savings.finalized_at >= month)),
    )
    if exclude_savings_funding_id is not None:
        savings_usage = savings_usage.where(savings.id != exclude_savings_funding_id)
    entry = FinanceJournalEntry
    batch = FinanceJournalBatch
    governed_contribution_payment = (
        select(ContributionPaymentCommand.id)
        .join(ContributionCycle, ContributionCycle.id == ContributionPaymentCommand.cycle_id)
        .join(ContributionProgram, ContributionProgram.id == ContributionCycle.program_id)
        .outerjoin(
            ContributionEscrowAccount,
            ContributionEscrowAccount.id == ContributionCycle.escrow_account_id,
        )
        .where(
            ContributionPaymentCommand.id == batch.source_id,
            ContributionPaymentCommand.state == "posted",
            ContributionPaymentCommand.journal_batch_id == batch.id,
            or_(
                ContributionProgram.program_type == "merry_go_round",
                (ContributionProgram.program_type == "personal_goal")
                & (ContributionPaymentCommand.funding_basis == "owner_wallet")
                & (ContributionPaymentCommand.source_wallet_id == source.id),
                (ContributionProgram.program_type == "organization_goal")
                & (ContributionEscrowAccount.goal_program_id == ContributionProgram.id),
            ),
        )
        .correlate(batch)
        .exists()
    )
    direct_journal_usage = (
        select(entry.amount_minor, batch.posted_at.label("settled_at"), false().label("reserved"))
        .join(batch, batch.id == entry.journal_batch_id)
        .where(
            entry.account_id == source.ledger_account_id,
            entry.direction == "debit",
            or_(
                batch.source_type.in_(
                    (
                        DISPUTE_SETTLEMENT_SOURCE,
                        LATE_PAYOUT_SETTLEMENT_SOURCE,
                        PERSONAL_SAVINGS_FUNDING_SOURCE,
                        ORGANIZATION_SAVINGS_MEMBER_FUNDING_SOURCE,
                        FIXED_DEPOSIT_FUNDING_SOURCE,
                        GROW_SAVINGS_FUNDING_SOURCE,
                        SHARE_CAPITAL_PURCHASE_SOURCE,
                        CAPITAL_REDEMPTION_RESERVE_SOURCE,
                        CAPITAL_DIVIDEND_FUNDING_SOURCE,
                        WELFARE_FUNDING_SOURCE,
                        "finance.mgr.cbo_guarantee_repayment",
                    )
                ),
                (batch.source_type == "finance.contribution.payment")
                & governed_contribution_payment,
            ),
            batch.posted_at >= month,
        )
    )
    guarantee = MerryGoRoundCboGuaranteeUse
    guarantee_usage = select(
        guarantee.principal_minor,
        guarantee.posted_at.label("settled_at"),
        false().label("reserved"),
    ).where(
        guarantee.source_wallet_id == source.id,
        guarantee.state == "posted",
        guarantee.posted_at >= month,
    )
    standalone_reservations = select(
        FinanceHold.amount_minor,
        FinanceHold.created_at.label("settled_at"),
        (FinanceHold.state == "active").label("reserved"),
    ).where(
        FinanceHold.wallet_id == source.id,
        FinanceHold.source_type.in_((CAPITAL_REDEMPTION_FUNDING_HOLD, LATE_PAYOUT_RESOURCE)),
        FinanceHold.state == "active",
    )
    usage = request_usage.union_all(
        subscription_usage,
        penalty_usage,
        sponsor_budget_usage,
        savings_usage,
        direct_journal_usage,
        guarantee_usage,
        standalone_reservations,
    ).subquery()
    daily_used, monthly_used = session.execute(
        select(
            func.coalesce(
                func.sum(
                    case(
                        (or_(usage.c.reserved, usage.c.settled_at >= today), usage.c.amount_minor),
                        else_=0,
                    )
                ),
                0,
            ),
            func.coalesce(func.sum(usage.c.amount_minor), 0),
        )
    ).one()

    return policy.id, (transaction, daily - int(daily_used), monthly - int(monthly_used))


def authorize_wallet_debit(
    session: Session,
    *,
    source: FinanceWallet,
    total_debit_minor: int,
    environment: str,
    admitted_at: datetime | None = None,
    exclude_savings_funding_id: UUID | None = None,
) -> UUID | None:
    """Requires source serialization through commit. Counts holds and posted debits once."""
    current = _remaining_wallet_debit_limits(
        session,
        source=source,
        environment=environment,
        admitted_at=admitted_at,
        exclude_savings_funding_id=exclude_savings_funding_id,
    )
    if current is None:
        return None
    policy_id, (transaction, daily, monthly) = current
    if total_debit_minor > transaction:
        raise ValueError("finance_debit_transaction_limit_exceeded")
    if total_debit_minor > daily:
        raise ValueError("finance_debit_daily_limit_exceeded")
    if total_debit_minor > monthly:
        raise ValueError("finance_debit_monthly_limit_exceeded")
    return policy_id


def wallet_debit_capacity(
    session: Session,
    *,
    source: FinanceWallet,
    maximum_minor: int,
    environment: str,
) -> tuple[UUID | None, int]:
    """Return the amount permitted up to the caller's cap under the serialized source."""
    current = _remaining_wallet_debit_limits(
        session, source=source, environment=environment, admitted_at=None
    )
    if current is None:
        return None, maximum_minor
    policy_id, limits = current
    return policy_id, max(0, min(maximum_minor, *limits))
