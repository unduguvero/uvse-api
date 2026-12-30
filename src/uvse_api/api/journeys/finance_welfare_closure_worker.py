"""Close expired welfare funds in the dedicated local sandbox."""

import argparse

from sqlalchemy.exc import SQLAlchemyError

from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import get_settings
from uvse_api.domains.finance.welfare.custody import close_expired_welfare_funds
from uvse_api.infrastructure.database.session import get_engine


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args()
    settings = get_settings()
    if not is_local_sandbox(settings):
        parser.error("Welfare closure requires the dedicated local Finance sandbox")
    try:
        closed = close_expired_welfare_funds(
            get_engine(), environment=settings.environment, limit=args.limit
        )
    except (SQLAlchemyError, RuntimeError, ValueError):
        parser.error("finance_welfare_closure_batch_failed")
    print(f"closed={closed}")
