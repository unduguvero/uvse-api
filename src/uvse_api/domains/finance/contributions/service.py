"""Exact arithmetic helpers for contribution obligations and installments."""

from datetime import datetime

from uvse_api.domains.finance.money import MAX_MINOR_UNITS

DEFAULT_LATE_PENALTY_MINOR = 10_000
MERRY_GO_ROUND_MIN_SPLIT_MINOR = 4


def split_merry_go_round_minor(amount_minor: int) -> tuple[int, int, int]:
    """Allocate full obligations by largest remainder, with tied cents going to the pot."""
    if (
        type(amount_minor) is not int
        or not MERRY_GO_ROUND_MIN_SPLIT_MINOR <= amount_minor <= MAX_MINOR_UNITS
    ):
        raise ValueError("merry_go_round_allocation_rounding_policy_unavailable")
    quarter, remainder = divmod(amount_minor, 4)
    share_capital = amount_minor // 2 + int(remainder == 1)
    cbo_savings = quarter + int(remainder == 3)
    cycle_pot = quarter + int(remainder >= 2)
    return share_capital, cbo_savings, cycle_pot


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


def calculate_late_penalty_minor(
    *,
    target_minor: int,
    paid_minor: int,
    due_at: datetime,
    assessed_at: datetime,
    penalty_minor: int = DEFAULT_LATE_PENALTY_MINOR,
) -> int | None:
    """Return the full configured penalty only for an unpaid obligation past its deadline."""
    if (
        not isinstance(due_at, datetime)
        or due_at.tzinfo is None
        or due_at.utcoffset() is None
        or not isinstance(assessed_at, datetime)
        or assessed_at.tzinfo is None
        or assessed_at.utcoffset() is None
    ):
        raise ValueError("finance_contribution_due_at_invalid")
    if type(penalty_minor) is not int or not 1 <= penalty_minor <= MAX_MINOR_UNITS:
        raise ValueError("finance_penalty_amount_invalid")
    outstanding_minor = remaining_amount_minor(
        target_minor=target_minor,
        paid_minor=paid_minor,
    )
    if outstanding_minor == 0 or assessed_at <= due_at:
        return None
    return penalty_minor
