"""Exact, policy-versioned KES calculation behavior."""

import pytest

from uvse_api.domains.finance.policies.service import (
    ApprovalTierValue,
    calculate_withdrawal_quote,
    required_source_approvals,
)


@pytest.mark.parametrize(
    ("payout_minor", "expected_fee_minor", "expected_total_minor"),
    [
        (1, 0, 1),
        (20_000, 0, 20_000),
        (20_001, 400, 20_401),
        (20_100, 402, 20_502),
        (100_000, 2_000, 102_000),
    ],
)
def test_withdrawal_fee_uses_the_full_payout_with_exact_kenyan_cent_rounding(
    payout_minor: int, expected_fee_minor: int, expected_total_minor: int
) -> None:
    quote = calculate_withdrawal_quote(
        payout_minor,
        threshold_minor=20_000,
        rate_basis_points=200,
    )

    assert quote.payout_minor == payout_minor
    assert quote.platform_fee_minor == expected_fee_minor
    assert quote.provider_charge_minor == 0
    assert quote.total_debit_minor == expected_total_minor


def test_withdrawal_fee_rounds_half_a_minor_unit_up() -> None:
    quote = calculate_withdrawal_quote(
        25,
        threshold_minor=20,
        rate_basis_points=200,
    )

    assert quote.platform_fee_minor == 1


@pytest.mark.parametrize("payout_minor", [0, -1, True])
def test_withdrawal_quote_rejects_non_positive_or_non_integer_amounts(
    payout_minor: int,
) -> None:
    with pytest.raises(ValueError, match="finance_amount_invalid"):
        calculate_withdrawal_quote(
            payout_minor,
            threshold_minor=20_000,
            rate_basis_points=200,
        )


def test_approval_policy_defaults_to_one_and_adds_distinct_source_approvals_by_tier() -> None:
    tiers = (
        ApprovalTierValue(minimum_amount_minor=100_000, additional_approvals=1),
        ApprovalTierValue(minimum_amount_minor=500_000, additional_approvals=2),
    )

    assert required_source_approvals(99_999, ()) == 1
    assert required_source_approvals(100_000, tiers) == 2
    assert required_source_approvals(499_999, tiers) == 2
    assert required_source_approvals(500_000, tiers) == 3


def test_approval_policy_rejects_bad_amount_and_non_monotonic_tiers() -> None:
    with pytest.raises(ValueError, match="finance_amount_invalid"):
        required_source_approvals(0, ())
    with pytest.raises(ValueError, match="finance_approval_tiers_invalid"):
        required_source_approvals(
            10,
            (
                ApprovalTierValue(minimum_amount_minor=100, additional_approvals=1),
                ApprovalTierValue(minimum_amount_minor=50, additional_approvals=2),
            ),
        )
