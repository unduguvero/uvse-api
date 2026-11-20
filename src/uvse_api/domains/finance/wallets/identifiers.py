"""Cryptographically generated public wallet account numbers."""

import secrets
import string

_ACCOUNT_ALPHABET = string.ascii_uppercase + string.digits


def new_wallet_account_number() -> str:
    """Generate an account identifier; PostgreSQL uniqueness remains authoritative."""
    groups = ["".join(secrets.choice(_ACCOUNT_ALPHABET) for _ in range(4)) for _ in range(4)]
    return "-".join(groups)
