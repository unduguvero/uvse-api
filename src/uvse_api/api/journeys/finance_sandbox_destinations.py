"""Manage synthetic withdrawal destinations in the dedicated local Finance sandbox."""

import argparse
import os
import sys
from getpass import getpass
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import get_settings
from uvse_api.domains.finance.wallets.destinations import (
    record_sandbox_withdrawal_destination,
    revoke_withdrawal_destination,
)
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.security.proofs import ProofProtector


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    record = commands.add_parser("verify", help="record trusted synthetic ownership evidence")
    record.add_argument("wallet_id", type=UUID)
    revoke = commands.add_parser("revoke", help="revoke synthetic verification")
    revoke.add_argument("destination_id", type=UUID)
    args = parser.parse_args()
    settings = get_settings()
    if not is_local_sandbox(settings) or os.environ.get("UVSE_FINANCE_SANDBOX_SEED") != "1":
        parser.error("Finance destinations require the dedicated local fixture container")
    if args.operation == "verify" and not sys.stdin.isatty():
        parser.error("Verification requires an interactive terminal")
    encryption = settings.proof_encryption_key
    integrity = settings.proof_integrity_key
    if encryption is None or integrity is None:
        parser.error("Finance sandbox proof keys are required")
    try:
        protector = ProofProtector(encryption.get_secret_value(), integrity.get_secret_value())
        if args.operation == "verify":
            phone = getpass("Confirmed synthetic destination (Kenyan E.164): ")
            with Session(get_engine()) as session, session.begin():
                destination = record_sandbox_withdrawal_destination(
                    session, protector, wallet_id=args.wallet_id, phone=phone
                )
                destination_id = destination.id
        else:
            destination_id = args.destination_id
            with Session(get_engine()) as session, session.begin():
                revoke_withdrawal_destination(session, destination_id)
    except (EOFError, LookupError, RuntimeError, SQLAlchemyError, ValueError):
        parser.error("Finance sandbox destination operation failed")
    print(f"destination_id={destination_id}")


if __name__ == "__main__":
    main()
