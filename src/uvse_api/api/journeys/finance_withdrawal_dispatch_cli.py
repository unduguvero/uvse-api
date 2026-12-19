"""Recover stale handoffs and dispatch a bounded batch of M-Pesa sandbox withdrawals."""

import argparse

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from uvse_api.api.journeys.finance_payouts import (
    dispatch_next_payout,
    recover_stale_withdrawal_dispatches,
)
from uvse_api.core.config import get_settings
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.integrations.payments.providers import configured_daraja_sandbox_provider


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()
    if not 1 <= args.limit <= 50:
        parser.error("finance_payout_dispatch_limit_invalid")
    settings = get_settings()
    if (
        settings.database_url is None
        or settings.proof_encryption_key is None
        or settings.proof_integrity_key is None
    ):
        parser.error("finance_payout_database_and_proof_keys_required")
    try:
        provider = configured_daraja_sandbox_provider(settings)
        if provider is None:
            parser.error("daraja_sandbox_is_disabled")
        protector = ProofProtector(
            settings.proof_encryption_key.get_secret_value(),
            settings.proof_integrity_key.get_secret_value(),
        )
        sessions = sessionmaker(get_engine(), expire_on_commit=False)
        recovered = recover_stale_withdrawal_dispatches(sessions, protector, limit=args.limit)
        dispatched = 0
        for _ in range(args.limit):
            if dispatch_next_payout(sessions, provider, protector) is None:
                break
            dispatched += 1
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("finance_payout_dispatch_batch_failed")
    print(f"claimed={dispatched} recovered={recovered}")


if __name__ == "__main__":
    main()
