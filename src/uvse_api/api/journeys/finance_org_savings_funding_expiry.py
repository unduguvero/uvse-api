"""Release overdue collective savings wallet holds in the dedicated local sandbox."""

import argparse

from sqlalchemy.exc import SQLAlchemyError

from uvse_api.api.journeys.finance_organization_savings_notices import notify_savings_termination
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import get_settings
from uvse_api.domains.finance.savings.organization_wallet_funding import (
    expire_org_savings_wallet_funding,
)
from uvse_api.infrastructure.database.session import get_engine


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args()
    if not is_local_sandbox(get_settings()):
        parser.error("Collective savings expiry requires the dedicated local staging database")
    try:
        expired = expire_org_savings_wallet_funding(
            get_engine(), limit=args.limit, notify=notify_savings_termination
        )
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("finance_org_savings_funding_expiry_failed")
    print(f"expired={expired}")
