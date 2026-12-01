"""Run one bounded batch of immediately releasable Merry-Go-Round payouts."""

import argparse

from sqlalchemy.exc import SQLAlchemyError

from uvse_api.api.journeys.finance_merry_go_round_payout_worker import (
    dispatch_merry_go_round_payout_jobs,
)
from uvse_api.core.config import get_settings
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.security.proofs import ProofProtector


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args()
    settings = get_settings()
    if (
        settings.database_url is None
        or settings.proof_encryption_key is None
        or settings.proof_integrity_key is None
    ):
        parser.error("merry_go_round_payout_database_and_proof_keys_required")
    protector = ProofProtector(
        settings.proof_encryption_key.get_secret_value(),
        settings.proof_integrity_key.get_secret_value(),
    )
    try:
        processed = dispatch_merry_go_round_payout_jobs(get_engine(), protector, limit=args.limit)
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("merry_go_round_payout_batch_failed")
    print(f"processed={processed}")


if __name__ == "__main__":
    main()
