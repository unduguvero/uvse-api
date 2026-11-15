"""Exact arithmetic helpers for contribution obligations and installments."""

from uvse_api.domains.finance.money import MAX_MINOR_UNITS


def remaining_amount_minor(*, target_minor: int, paid_minor: int) -> int:
    """Return the open obligation amount, rejecting corrupt or overpaid totals."""
    if (
        type(target_minor) is not int
        or type(paid_minor) is not int
        or not 1 <= target_minor <= MAX_MINOR_UNITS
        or not 0 <= paid_minor <= target_minor
    ):
        raise ValueError("finance_contribution_overpaid")
    return target_minor - paid_minor
