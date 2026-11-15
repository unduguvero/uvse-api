"""Integer-only amount allocation for atomic internal transfer batches."""

from collections.abc import Sequence

MAX_TRANSFER_LEGS = 100
_BASIS_POINTS = 10_000


def _validate_total_and_keys(total_minor: int, allocations: Sequence[tuple[str, int]]) -> None:
    if isinstance(total_minor, bool) or total_minor <= 0:
        raise ValueError("finance_transfer_total_invalid")
    if not 2 <= len(allocations) <= MAX_TRANSFER_LEGS:
        raise ValueError("finance_transfer_leg_count_invalid")
    keys = [key for key, _ in allocations]
    if any(not key.strip() for key in keys) or len(set(keys)) != len(keys):
        raise ValueError("finance_transfer_allocation_key_invalid")


def allocate_by_amounts(
    total_minor: int, allocations: Sequence[tuple[str, int]]
) -> tuple[int, ...]:
    """Validate exact KES-minor-unit legs, returning them in caller order."""
    _validate_total_and_keys(total_minor, allocations)
    amounts = tuple(amount for _, amount in allocations)
    if any(isinstance(amount, bool) or amount <= 0 for amount in amounts):
        raise ValueError("finance_transfer_allocation_amount_invalid")
    if sum(amounts) != total_minor:
        raise ValueError("finance_transfer_allocation_sum_invalid")
    return amounts


def allocate_by_basis_points(
    total_minor: int, allocations: Sequence[tuple[str, int]]
) -> tuple[int, ...]:
    """Resolve 100%-conserving shares with deterministic largest remainders."""
    _validate_total_and_keys(total_minor, allocations)
    shares = tuple(share for _, share in allocations)
    if any(isinstance(share, bool) or not 1 <= share <= _BASIS_POINTS for share in shares):
        raise ValueError("finance_transfer_basis_points_invalid")
    if sum(shares) != _BASIS_POINTS:
        raise ValueError("finance_transfer_basis_points_sum_invalid")

    numerators = tuple(total_minor * share for share in shares)
    amounts = [numerator // _BASIS_POINTS for numerator in numerators]
    remainders = [numerator % _BASIS_POINTS for numerator in numerators]
    undistributed = total_minor - sum(amounts)
    order = sorted(
        range(len(allocations)),
        key=lambda index: (-remainders[index], allocations[index][0]),
    )
    for index in order[:undistributed]:
        amounts[index] += 1
    if any(amount <= 0 for amount in amounts):
        raise ValueError("finance_transfer_allocation_amount_invalid")
    return tuple(amounts)
