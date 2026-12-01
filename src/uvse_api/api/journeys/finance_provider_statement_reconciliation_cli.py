"""Run one bounded batch of imported provider-statement reconciliations."""

import argparse

from sqlalchemy.exc import SQLAlchemyError

from uvse_api.api.journeys.finance_provider_statement_worker import (
    dispatch_provider_statement_reconciliation_jobs,
)
from uvse_api.core.config import get_settings
from uvse_api.infrastructure.database.session import get_engine


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args()
    settings = get_settings()
    if settings.database_url is None:
        parser.error("finance_provider_statement_database_required")
    try:
        processed = dispatch_provider_statement_reconciliation_jobs(get_engine(), limit=args.limit)
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("finance_provider_statement_batch_failed")
    print(f"processed={processed}")


if __name__ == "__main__":
    main()
