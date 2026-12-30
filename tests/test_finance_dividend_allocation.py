"""The approved class budget is allocated once in exact KES minor units."""

from uuid import UUID

import pytest

from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.share_capital.dividend_allocation import allocate_gross_dividend_minor

FIRST = UUID(int=1)
SECOND = UUID(int=2)
THIRD = UUID(int=3)


def test_dividend_remainder_goes_to_largest_fraction_then_immutable_entitlement_id() -> None:
    assert allocate_gross_dividend_minor(10, {THIRD: 2, SECOND: 2, FIRST: 2}) == {
        FIRST: 4,
        SECOND: 3,
        THIRD: 3,
    }
    assert allocate_gross_dividend_minor(1, {FIRST: 1, SECOND: 2, THIRD: 5}) == {
        FIRST: 0,
        SECOND: 0,
        THIRD: 1,
    }
    assert allocate_gross_dividend_minor(11, {FIRST: 1, SECOND: 2, THIRD: 3}) == {
        FIRST: 2,
        SECOND: 4,
        THIRD: 5,
    }


def test_dividend_allocation_preserves_full_signed_64_bit_budget() -> None:
    expected = {FIRST: MAX_MINOR_UNITS // 2 + 1, SECOND: MAX_MINOR_UNITS // 2}
    assert (
        allocate_gross_dividend_minor(
            MAX_MINOR_UNITS, {SECOND: MAX_MINOR_UNITS, FIRST: MAX_MINOR_UNITS}
        )
        == expected
    )


@pytest.mark.parametrize(
    ("budget", "weights", "error"),
    [
        (0, {FIRST: 1}, "capital_dividend_budget_invalid"),
        (MAX_MINOR_UNITS + 1, {FIRST: 1}, "capital_dividend_budget_invalid"),
        (1, {}, "capital_dividend_entitlement_units_invalid"),
        (1, {FIRST: 0}, "capital_dividend_entitlement_units_invalid"),
        (1, {FIRST: -1}, "capital_dividend_entitlement_units_invalid"),
    ],
)
def test_dividend_allocation_requires_a_valid_budget_and_paid_up_entitlements(
    budget: int, weights: dict[UUID, int], error: str
) -> None:
    with pytest.raises(ValueError, match=error):
        allocate_gross_dividend_minor(budget, weights)
