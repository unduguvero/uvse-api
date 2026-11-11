"""Run a bounded expired-rate-window cleanup against the API-owned database."""

import argparse

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.security.rate_limits import prune_expired_budgets


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=1000)
    args = parser.parse_args()
    try:
        with Session(get_engine()) as session, session.begin():
            removed = prune_expired_budgets(session, limit=args.limit)
    except (ValueError, SQLAlchemyError, RuntimeError):
        parser.error("rate_cleanup_unavailable")
    print(f"expired_windows_removed={removed}")
