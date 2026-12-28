"""Release only expired issuer reserve holds on the dedicated sandbox worker."""

import argparse
from uuid import uuid4

from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import get_settings
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import release_hold
from uvse_api.domains.finance.share_capital.redemption_funding_models import (
    CAPITAL_REDEMPTION_FUNDING_HOLD,
    CAPITAL_REDEMPTION_FUNDING_RESOURCE,
    FinanceCapitalRedemptionFunding,
)
from uvse_api.domains.finance.share_capital.redemption_models import (
    FinanceShareCapitalRedemptionQuote,
)
from uvse_api.infrastructure.database.session import get_engine


def expire_share_capital_redemption_funding(
    engine: Engine, *, environment: str, limit: int = 25
) -> int:
    if environment not in {"staging", "test"} or type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("capital_redemption_funding_expiry_unavailable")
    count = 0
    with Session(engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        work = session.execute(
            select(FinanceCapitalRedemptionFunding, FinanceShareCapitalRedemptionQuote.branch_id)
            .join(
                FinanceShareCapitalRedemptionQuote,
                FinanceShareCapitalRedemptionQuote.id == FinanceCapitalRedemptionFunding.quote_id,
            )
            .join(FinanceHold, FinanceHold.id == FinanceCapitalRedemptionFunding.hold_id)
            .where(
                FinanceHold.state == "active",
                FinanceHold.source_type == CAPITAL_REDEMPTION_FUNDING_HOLD,
                FinanceHold.source_id == FinanceCapitalRedemptionFunding.quote_id,
                FinanceCapitalRedemptionFunding.expires_at <= now,
            )
            .order_by(
                FinanceCapitalRedemptionFunding.source_wallet_id,
                FinanceCapitalRedemptionFunding.expires_at,
                FinanceCapitalRedemptionFunding.quote_id,
            )
            # Claim expiry work while permitting the receipt's foreign-key check.
            .with_for_update(of=FinanceCapitalRedemptionFunding, key_share=True, skip_locked=True)
            .limit(limit)
        )
        for intent, branch_id in work:
            if not release_hold(session, hold_id=intent.hold_id, state="expired"):
                continue
            append_audit(
                session,
                actor_type="system",
                action="finance.share_capital.redemption_funding_expired",
                resource_type=CAPITAL_REDEMPTION_FUNDING_RESOURCE,
                resource_id=intent.quote_id,
                scope_id=branch_id,
                request_id=uuid4(),
                outcome="success",
                details={"terms_sha256": f"sha256:{intent.request_sha256}"},
            )
            count += 1
    return count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args()
    settings = get_settings()
    if not is_local_sandbox(settings) or not 1 <= args.limit <= 100:
        parser.error("Issuer reserve expiry requires the dedicated local staging database")
    count = expire_share_capital_redemption_funding(
        get_engine(), environment=settings.environment, limit=args.limit
    )
    print(f"expired={count}")


if __name__ == "__main__":
    main()
