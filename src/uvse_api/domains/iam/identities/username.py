"""Server-generated identity usernames derived from a completed legal name."""

import re
import secrets
import string
from collections.abc import Generator

from anyascii import anyascii

_SUFFIX_ALPHABET = string.ascii_lowercase + string.digits


def username_base(first_name: str, last_name: str) -> str:
    """Return a stable ASCII base suitable for a public, non-secret username."""
    value = anyascii(f"{first_name}{last_name}").lower()
    normalized = re.sub(r"[^a-z0-9]+", "", value)
    return normalized[:32] or "member"


def username_candidates(first_name: str, last_name: str) -> Generator[str]:
    """Yield the readable base first, then secure collision-resistant suffixes."""
    base = username_base(first_name, last_name)
    yield base
    while True:
        suffix_length = secrets.randbelow(4) + 2
        suffix = "".join(secrets.choice(_SUFFIX_ALPHABET) for _ in range(suffix_length))
        yield f"{base[: 32 - suffix_length]}{suffix}"
