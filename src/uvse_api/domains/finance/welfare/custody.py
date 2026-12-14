"""Dedicated welfare liabilities and deadline closure without release of funds."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import Engine, case, func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.finance.welfare.models import WelfareFund, WelfareFundProposal


def welfare_fund_ledger_code(proposal_id: UUID) -> str:
    return f"finance:welfare:fund:{proposal_id}"


def welfare_fund_balance(session: Session, fund: WelfareFund) -> int:
    account = session.get(FinanceAccount, fund.ledger_account_id, populate_existing=True)
    wallet_id = session.scalar(
        select(FinanceWallet.id).where(FinanceWallet.ledger_account_id == fund.ledger_account_id)
    )
    if (
        account is None
        or account.code != welfare_fund_ledger_code(fund.proposal_id)
        or account.account_type != "liability"
        or account.normal_side != "credit"
        or account.currency != "KES"
        or wallet_id is not None
    ):
        raise ValueError("finance_welfare_custody_reconciliation_required")
    entry = FinanceJournalEntry
    total = session.execute(
        select(
            func.coalesce(
                func.sum(
                    case(
                        (entry.direction == "credit", entry.amount_minor),
                        else_=-entry.amount_minor,
                    )
                ),
                0,
            )
        ).where(entry.account_id == account.id)
    ).scalar_one()
    if not 0 <= total <= MAX_MINOR_UNITS:
        raise ValueError("finance_welfare_custody_reconciliation_required")
    return int(total)


def close_expired_welfare_funds(engine: Engine, *, environment: str, limit: int = 25) -> int:
    """End contribution intake at the disclosed deadline. Existing value stays restricted."""
    if environment not in {"test", "staging"} or type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("finance_welfare_closeout_unavailable")
    with Session(engine) as session, session.begin():
        now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
        records = session.execute(
            select(WelfareFund, WelfareFundProposal.group_id)
            .join(WelfareFundProposal, WelfareFundProposal.id == WelfareFund.proposal_id)
            .where(WelfareFund.closed_at.is_(None), WelfareFundProposal.closes_at <= now)
            .order_by(WelfareFundProposal.closes_at, WelfareFund.proposal_id)
            .limit(limit)
            .with_for_update(of=WelfareFund, skip_locked=True)
        ).all()
        for fund, group_id in records:
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.welfare.fund.closed",
                resource_type="finance_welfare_fund",
                resource_id=fund.proposal_id,
                scope_id=group_id,
                request_id=uuid4(),
                outcome="success",
                details={"state": "closed", "purpose": "case_specific_hold"},
            )
            fund.closed_at = now
            fund.closed_audit_id = audit.id
    return len(records)
