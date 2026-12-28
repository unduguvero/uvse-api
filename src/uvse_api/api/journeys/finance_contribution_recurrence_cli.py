"""Run one bounded recurring contribution cycle batch."""

import argparse

from sqlalchemy.exc import SQLAlchemyError

from uvse_api.api.journeys.finance_contribution_recurrence import run_recurring_cycle_scheduler
from uvse_api.api.journeys.finance_merry_go_round_enrollment_service import (
    mgr_enrollment_sandbox_enabled,
)
from uvse_api.core.config import get_settings
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.security.proofs import ProofProtector


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=50)
    args = parser.parse_args()
    if not 1 <= args.limit <= 500:
        parser.error("contribution_recurrence_limit_invalid")
    settings = get_settings()
    if (
        settings.database_url is None
        or settings.proof_encryption_key is None
        or settings.proof_integrity_key is None
    ):
        parser.error("contribution_recurrence_database_and_proof_keys_required")
    protector = ProofProtector(
        settings.proof_encryption_key.get_secret_value(),
        settings.proof_integrity_key.get_secret_value(),
    )
    try:
        processed = run_recurring_cycle_scheduler(
            get_engine(),
            protector,
            limit=args.limit,
            mgr_enrollment_enabled=mgr_enrollment_sandbox_enabled(settings),
        )
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("contribution_recurrence_batch_failed")
    print(f"processed={processed}")


if __name__ == "__main__":
    main()
