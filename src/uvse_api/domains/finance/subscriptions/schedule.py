"""Calendar period arithmetic for anchored CBO subscription schedules."""

import calendar
from datetime import datetime


def advance_cbo_subscription_period(
    anchor_at: datetime, period_months: int, periods: int
) -> datetime:
    """Advance from the original UTC anchor, clamping month ends without schedule drift."""
    if (
        anchor_at.tzinfo is None
        or anchor_at.utcoffset() is None
        or type(period_months) is not int
        or period_months < 1
        or type(periods) is not int
        or periods < 1
    ):
        raise ValueError("finance_cbo_subscription_schedule_invalid")
    try:
        month_index = anchor_at.year * 12 + anchor_at.month - 1 + period_months * periods
        year, month_zero = divmod(month_index, 12)
        month = month_zero + 1
        if not 1 <= year <= 9999:
            raise ValueError
        day = min(anchor_at.day, calendar.monthrange(year, month)[1])
        return anchor_at.replace(year=year, month=month, day=day)
    except (OverflowError, ValueError):
        raise ValueError("finance_cbo_subscription_schedule_invalid") from None
