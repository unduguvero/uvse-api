"""Auditable random ordering for immutable MGR rotations."""

from collections.abc import Callable
from hashlib import sha256
from secrets import SystemRandom
from uuid import UUID

MERRY_GO_ROUND_ORDERING_ALGORITHM = "secrets_system_random_shuffle_v1"


def generate_merry_go_round_order(
    membership_ids: list[UUID], *, shuffle: Callable[[list[UUID]], None] | None = None
) -> list[UUID]:
    """Return an unbiased permutation independent of caller-provided ordering."""
    ordered_membership_ids = sorted(membership_ids, key=str)
    (shuffle or SystemRandom().shuffle)(ordered_membership_ids)
    return ordered_membership_ids


def membership_order_digest(membership_ids: list[UUID]) -> str:
    """Hash a canonical membership set or sequence for audit correlation."""
    canonical = "\n".join(str(membership_id) for membership_id in membership_ids)
    return f"sha256:{sha256(canonical.encode()).hexdigest()}"
