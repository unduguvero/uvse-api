"""Dispatch a bounded batch of one-shot M-Pesa sandbox payout reversals."""

import argparse

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from uvse_api.api.journeys.finance_reversals import dispatch_next_reversal
from uvse_api.core.config import get_settings
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.integrations.payments.providers import configured_daraja_sandbox_provider


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()
    if not 1 <= args.limit <= 50:
        parser.error("finance_reversal_dispatch_limit_invalid")
    settings = get_settings()
    if (
        settings.database_url is None
        or settings.proof_encryption_key is None
        or settings.proof_integrity_key is None
    ):
        parser.error("finance_reversal_database_and_proof_keys_required")
    try:
        provider = configured_daraja_sandbox_provider(settings)
        if provider is None:
            parser.error("daraja_sandbox_is_disabled")
        protector = ProofProtector(
            settings.proof_encryption_key.get_secret_value(),
            settings.proof_integrity_key.get_secret_value(),
        )
        sessions = sessionmaker(get_engine(), expire_on_commit=False)
        dispatched = 0
        for _ in range(args.limit):
            if dispatch_next_reversal(sessions, provider, protector, settings=settings) is None:
                break
            dispatched += 1
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("finance_reversal_dispatch_batch_failed")
    print(f"claimed={dispatched}")


if __name__ == "__main__":
    main()
