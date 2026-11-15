"""Exact, deterministic multi-wallet allocation rules."""

import pytest

from uvse_api.domains.finance.transfers.allocation import (
    allocate_by_amounts,
    allocate_by_basis_points,
)


def test_amount_allocations_must_conserve_total_minor_units() -> None:
    assert allocate_by_amounts(1_000, (("member-a", 275), ("member-b", 725))) == (275, 725)
    with pytest.raises(ValueError, match="sum"):
        allocate_by_amounts(1_000, (("member-a", 250), ("member-b", 749)))


def test_percentage_allocation_conserves_total_with_stable_remainder_ties() -> None:
    assert allocate_by_basis_points(
        101, (("wallet-c", 3334), ("wallet-b", 3333), ("wallet-a", 3333))
    ) == (34, 33, 34)


@pytest.mark.parametrize(
    ("total", "allocations"),
    [
        (1, (("a", 5000), ("b", 5000))),
        (100, (("a", 5000), ("b", 4999), ("c", 1))),
        (100, (("a", 10000),)),
    ],
)
def test_percentage_allocations_reject_zero_minor_legs_or_invalid_basis_points(
    total: int, allocations: tuple[tuple[str, int], ...]
) -> None:
    with pytest.raises(ValueError):
        allocate_by_basis_points(total, allocations)
