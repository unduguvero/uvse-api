from datetime import UTC, datetime, timedelta, timezone
from typing import Literal

import pytest

from uvse_api.domains.finance.programs.contracts import (
    GrowProgramRecurringContribution,
    grow_program_recurring_from_storage,
    grow_program_terms_digest,
)


def test_month_end_is_anchored_to_original_utc_date_across_installments() -> None:
    local = timezone(timedelta(hours=3))
    start = datetime(2028, 1, 31, 10, tzinfo=local)
    plan = GrowProgramRecurringContribution(5000, "monthly", start, 4)
    assert [plan.due_at(number) for number in range(1, 5)] == [
        datetime(2028, 1, 31, 7, tzinfo=UTC),
        datetime(2028, 2, 29, 7, tzinfo=UTC),
        datetime(2028, 3, 31, 7, tzinfo=UTC),
        datetime(2028, 4, 30, 7, tzinfo=UTC),
    ]
    assert plan.first_installment_at_or_after(start - timedelta(hours=1)) == 1
    assert plan.first_installment_at_or_after(plan.due_at(2)) == 2
    assert plan.first_installment_at_or_after(plan.due_at(2) + timedelta(microseconds=1)) == 3
    assert plan.first_installment_at_or_after(plan.due_at(4) + timedelta(seconds=1)) is None


def test_weekly_schedule_skips_installments_before_consent() -> None:
    start = datetime(2027, 12, 30, 8, tzinfo=UTC)
    plan = GrowProgramRecurringContribution(750, "weekly", start, 8)
    current = start + timedelta(weeks=2, days=1)
    assert plan.first_installment_at_or_after(current) == 4
    assert plan.due_at(4) == datetime(2028, 1, 20, 8, tzinfo=UTC)


@pytest.mark.parametrize("cadence", ["weekly", "monthly"])
def test_schedule_must_fit_representable_dates(cadence: Literal["weekly", "monthly"]) -> None:
    legacy = GrowProgramRecurringContribution(
        1, cadence, datetime(2028, 1, 1, tzinfo=UTC), 1_000_000_000
    )
    assert grow_program_recurring_from_storage(legacy.storage()) == legacy
    assert grow_program_terms_digest("Legacy terms", legacy) == grow_program_terms_digest(
        "Legacy terms", grow_program_recurring_from_storage(legacy.storage())
    )
    with pytest.raises(ValueError, match="grow_program_recurring_window_out_of_range"):
        legacy.require_supported_schedule()
