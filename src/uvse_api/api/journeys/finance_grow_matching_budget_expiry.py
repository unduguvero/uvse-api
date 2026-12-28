"""Expire held sponsor funding intents in the disposable local sandbox."""

import argparse

from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_grow_matching_budgets import expire_matching_budget_intent
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import get_settings
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.programs.matching_budget_models import (
    GrowMatchingBudget,
    GrowMatchingBudgetIntent,
)
from uvse_api.infrastructure.database.session import get_engine


def expire_matching_budget_funding(engine: Engine, *, environment: str, limit: int = 25) -> int:
    if environment not in {"staging", "test"} or type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("grow_matching_budget_expiry_unavailable")
    expired = 0
    with Session(engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        rows = session.execute(
            select(GrowMatchingBudget, GrowMatchingBudgetIntent.id)
            .select_from(GrowMatchingBudgetIntent)
            .join(GrowMatchingBudget, GrowMatchingBudget.id == GrowMatchingBudgetIntent.budget_id)
            .join(FinanceHold, FinanceHold.id == GrowMatchingBudgetIntent.hold_id)
            .where(FinanceHold.state == "active", GrowMatchingBudgetIntent.expires_at <= now)
            .order_by(
                GrowMatchingBudget.sponsor_id,
                GrowMatchingBudgetIntent.budget_id,
                GrowMatchingBudgetIntent.expires_at,
                GrowMatchingBudgetIntent.id,
            )
            .with_for_update(of=GrowMatchingBudget, skip_locked=True)
            .limit(limit)
        ).all()
        for budget, intent_id in rows:
            intent = session.get(
                GrowMatchingBudgetIntent, intent_id, with_for_update={"skip_locked": True}
            )
            if intent is None or intent.expires_at > now:
                continue
            expired += expire_matching_budget_intent(session, budget, intent)
    return expired


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args()
    settings = get_settings()
    if not is_local_sandbox(settings) or not 1 <= args.limit <= 100:
        parser.error("Grow matching budget expiry requires the dedicated local staging database")
    print(
        f"expired={expire_matching_budget_funding(get_engine(), environment=settings.environment, limit=args.limit)}"
    )


if __name__ == "__main__":
    main()
