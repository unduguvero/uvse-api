"""Dispatch persisted STK deposits and hold stale provider calls for review."""

import argparse

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from uvse_api.api.journeys.finance_deposits import (
    dispatch_ready_stk_deposits,
    recover_stale_stk_deposits,
)
from uvse_api.core.config import get_settings
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.integrations.payments.providers import configured_daraja_stk_provider


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=10)
    args = parser.parse_args()
    if not 1 <= args.limit <= 50:
        parser.error("finance_deposit_recovery_limit_invalid")
    settings = get_settings()
    if (
        settings.database_url is None
        or settings.proof_encryption_key is None
        or settings.proof_integrity_key is None
    ):
        parser.error("finance_deposit_database_and_proof_keys_required")
    try:
        provider = configured_daraja_stk_provider(settings)
        if provider is None:
            parser.error("daraja_stk_is_disabled")
        protector = ProofProtector(
            settings.proof_encryption_key.get_secret_value(),
            settings.proof_integrity_key.get_secret_value(),
        )
        sessions = sessionmaker(get_engine(), expire_on_commit=False)
        held = recover_stale_stk_deposits(sessions, protector, limit=args.limit)
        dispatched = dispatch_ready_stk_deposits(sessions, provider, protector, limit=args.limit)
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("finance_deposit_recovery_batch_failed")
    print(f"dispatched={dispatched} held_for_review={held}")


if __name__ == "__main__":
    main()
