from datetime import UTC, datetime, timedelta

import pytest

from uvse_api.domains.finance.contributions.service import remaining_amount_minor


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
