"""Run one bounded contribution reminder batch; schedule this command every minute."""

import argparse

from sqlalchemy.exc import SQLAlchemyError

from uvse_api.api.journeys.finance_contribution_cycle_reminders import (
    dispatch_contribution_cycle_reminders,
)
from uvse_api.api.journeys.finance_contribution_reminders import (
    dispatch_contribution_reminders,
)
from uvse_api.core.config import get_settings
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.security.proofs import ProofProtector


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=50)
    args = parser.parse_args()
    settings = get_settings()
    if (
        settings.database_url is None
        or settings.proof_encryption_key is None
        or settings.proof_integrity_key is None
    ):
        parser.error("finance_contribution_reminder_database_and_proof_keys_required")
    protector = ProofProtector(
        settings.proof_encryption_key.get_secret_value(),
        settings.proof_integrity_key.get_secret_value(),
    )
    try:
        engine = get_engine()
        processed = dispatch_contribution_reminders(engine, protector, limit=args.limit)
        cycle_processed = dispatch_contribution_cycle_reminders(engine, protector, limit=args.limit)
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("finance_contribution_reminder_batch_failed")
    print(f"processed={processed}")
    print(f"cycle_processed={cycle_processed}")


if __name__ == "__main__":
    main()
