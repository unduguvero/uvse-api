from datetime import UTC, datetime, timedelta

import pytest

from uvse_api.domains.finance.contributions.service import (
    remaining_amount_minor,
    split_merry_go_round_minor,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS


@pytest.mark.parametrize(
    ("amount_minor", "split"),
    (
        (3, (1, 1, 1)),
        (4, (2, 1, 1)),
        (50_000, (25_000, 12_500, 12_500)),
        (50_001, (25_001, 12_500, 12_500)),
        (50_002, (25_001, 12_500, 12_501)),
        (50_003, (25_001, 12_501, 12_501)),
        (
            MAX_MINOR_UNITS,
            (4_611_686_018_427_387_903, 2_305_843_009_213_693_952, 2_305_843_009_213_693_952),
        ),
    ),
)
def test_merry_go_round_split_conserves_cents(
    amount_minor: int, split: tuple[int, int, int]
) -> None:
    assert split_merry_go_round_minor(amount_minor) == split
    assert sum(split) == amount_minor


@pytest.mark.parametrize("amount_minor", (-1, 0, 2, MAX_MINOR_UNITS + 1))
def test_merry_go_round_split_requires_a_valid_obligation(amount_minor: int) -> None:
    with pytest.raises(ValueError, match="merry_go_round_allocation_rounding_policy_unavailable"):
        split_merry_go_round_minor(amount_minor)


def test_remaining_amount_keeps_partial_funding_exact() -> None:
    assert remaining_amount_minor(target_minor=10_001, paid_minor=4_333) == 5_668


def test_remaining_amount_rejects_overpayment_instead_of_clamping() -> None:
    with pytest.raises(ValueError, match="finance_contribution_overpaid"):
        remaining_amount_minor(target_minor=5_000, paid_minor=5_001)


def test_late_penalty_is_full_default_after_deadline_even_when_partially_paid() -> None:
    from uvse_api.domains.finance.contributions.service import calculate_late_penalty_minor

    deadline = datetime(2026, 1, 1, tzinfo=UTC)

    penalty = calculate_late_penalty_minor(
        target_minor=10_000,
        paid_minor=1,
        due_at=deadline,
        assessed_at=deadline + timedelta(seconds=1),
    )

    assert penalty == 10_000


@pytest.mark.parametrize(
    ("paid_minor", "assessed_at"),
    [
        (0, datetime(2026, 1, 1, tzinfo=UTC)),
        (10_000, datetime(2026, 1, 1, 0, 0, 1, tzinfo=UTC)),
    ],
)
def test_late_penalty_is_not_assessed_before_deadline_or_after_full_payment(
    paid_minor: int, assessed_at: datetime
) -> None:
    from uvse_api.domains.finance.contributions.service import calculate_late_penalty_minor

    deadline = datetime(2026, 1, 1, tzinfo=UTC)

    assert (
        calculate_late_penalty_minor(
            target_minor=10_000,
            paid_minor=paid_minor,
            due_at=deadline,
            assessed_at=assessed_at,
        )
        is None
    )


def test_late_penalty_uses_the_supplied_effective_policy_amount() -> None:
    from uvse_api.domains.finance.contributions.service import calculate_late_penalty_minor

    deadline = datetime(2026, 1, 1, tzinfo=UTC)

    assert (
        calculate_late_penalty_minor(
            target_minor=10_000,
            paid_minor=9_999,
            due_at=deadline,
            assessed_at=deadline + timedelta(seconds=1),
            penalty_minor=12_345,
        )
        == 12_345
    )


def test_late_penalty_rejects_naive_deadline() -> None:
    from uvse_api.domains.finance.contributions.service import calculate_late_penalty_minor

    with pytest.raises(ValueError, match="finance_contribution_due_at_invalid"):
        calculate_late_penalty_minor(
            target_minor=10_000,
            paid_minor=0,
            due_at=datetime(2026, 1, 1),
            assessed_at=datetime(2026, 1, 2, tzinfo=UTC),
        )
