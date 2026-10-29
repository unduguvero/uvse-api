"""Bounded Argon2id hashing using the supported high-level library API."""

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.low_level import Type

_HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1, type=Type.ID)


def _bounded_input(password: str) -> bool:
    if not 1 <= len(password) <= 128:
        return False
    try:
        return len(password.encode("utf-8")) <= 1024
    except UnicodeEncodeError:
        return False


def validate_password(password: str) -> None:
    if len(password) < 15 or not _bounded_input(password):
        raise ValueError("invalid_password")


def hash_password(password: str) -> str:
    validate_password(password)
    return _HASHER.hash(password)


def verify_password(encoded: str, password: str) -> bool:
    # Login need not enforce the current minimum against older valid credentials.
    if not _bounded_input(password):
        return False
    try:
        return _HASHER.verify(encoded, password)
    except (VerificationError, InvalidHashError):
        return False
