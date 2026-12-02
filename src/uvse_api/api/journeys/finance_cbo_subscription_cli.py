"""Run bounded subscription obligation and overdue notice batches."""

import argparse
import sys

from sqlalchemy.exc import SQLAlchemyError

from uvse_api.api.journeys.finance_cbo_subscription_overdue import run_cbo_subscription_overdue
from uvse_api.api.journeys.finance_cbo_subscription_worker import run_cbo_subscription_scheduler
from uvse_api.core.config import get_settings
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.security.proofs import ProofProtector


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument("--obligation-limit", type=int, default=500)
    args = parser.parse_args()
    if not 1 <= args.limit <= 500:
        parser.error("finance_cbo_subscription_cbo_limit_invalid")
    if not 1 <= args.obligation_limit <= 2_000:
        parser.error("finance_cbo_subscription_obligation_limit_invalid")
    settings = get_settings()
    if (
        settings.database_url is None
        or settings.proof_encryption_key is None
        or settings.proof_integrity_key is None
    ):
        parser.error("finance_cbo_subscription_database_and_proof_keys_required")
    protector = ProofProtector(
        settings.proof_encryption_key.get_secret_value(),
        settings.proof_integrity_key.get_secret_value(),
    )
    try:
        generated = run_cbo_subscription_scheduler(
            get_engine(),
            protector,
            limit=args.limit,
            obligation_limit=args.obligation_limit,
        )
        overdue = run_cbo_subscription_overdue(get_engine(), protector, limit=args.limit)
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("finance_cbo_subscription_batch_failed")
    print(f"generated={generated}")
    print(f"overdue_notices={overdue}", file=sys.stderr)


if __name__ == "__main__":
    main()
