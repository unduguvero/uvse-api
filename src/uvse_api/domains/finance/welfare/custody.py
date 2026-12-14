"""Dedicated welfare liabilities and deadline closure without release of funds."""

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.welfare.models import WelfareFund, WelfareFundProposal


def welfare_fund_ledger_code(proposal_id: UUID) -> str:
    return f"finance:welfare:fund:{proposal_id}"


@dataclass(frozen=True, slots=True)
class WelfareCustodyAmounts:
    funded_minor: int
    balance_minor: int


def welfare_fund_amounts(session: Session, fund: WelfareFund) -> WelfareCustodyAmounts:
    row = session.execute(
        text("SELECT funded_minor, balance_minor FROM uvse_welfare_custody_amounts(:fund)"),
        {"fund": fund.proposal_id},
    ).one_or_none()
    if row is None:
        raise ValueError("finance_welfare_custody_reconciliation_required")
    return WelfareCustodyAmounts(int(row.funded_minor), int(row.balance_minor))


def welfare_fund_balance(session: Session, fund: WelfareFund) -> int:
    return welfare_fund_amounts(session, fund).balance_minor


def welfare_use_capacity(
    session: Session,
    fund: WelfareFund,
    kind: str,
    *,
    exclude_case_id: UUID | None,
) -> tuple[int, int]:
    row = session.execute(
        text(
            "SELECT funded_minor, available_minor FROM uvse_welfare_use_capacity(:fund, :kind, :excluded)"
        ),
        {"fund": fund.proposal_id, "kind": kind, "excluded": exclude_case_id},
    ).one_or_none()
    if row is None:
        raise ValueError("finance_welfare_custody_reconciliation_required")
    return int(row.funded_minor), int(row.available_minor)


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
