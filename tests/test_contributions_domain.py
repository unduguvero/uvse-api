import pytest

from uvse_api.domains.finance.contributions.service import remaining_amount_minor


def test_remaining_amount_keeps_partial_funding_exact() -> None:
    assert remaining_amount_minor(target_minor=10_001, paid_minor=4_333) == 5_668


def test_remaining_amount_rejects_overpayment_instead_of_clamping() -> None:
    with pytest.raises(ValueError, match="finance_contribution_overpaid"):
        remaining_amount_minor(target_minor=5_000, paid_minor=5_001)
