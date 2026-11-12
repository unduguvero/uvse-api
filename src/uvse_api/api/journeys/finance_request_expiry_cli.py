"""Run one bounded finance request expiry batch; schedule this command regularly."""

import argparse

from sqlalchemy.exc import SQLAlchemyError

from uvse_api.api.journeys.finance_request_expiry import expire_pending_finance_requests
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
        parser.error("finance_expiry_database_and_proof_keys_required")
    protector = ProofProtector(
        settings.proof_encryption_key.get_secret_value(),
        settings.proof_integrity_key.get_secret_value(),
    )
    try:
        expired = expire_pending_finance_requests(get_engine(), protector, limit=args.limit)
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("finance_expiry_batch_failed")
    print(f"expired={expired}")


if __name__ == "__main__":
    main()
