from datetime import UTC, datetime
from zoneinfo import ZoneInfo

from uvse_api.domains.finance.policies.debit_limits import _boundaries


def test_nairobi_debit_windows_cross_the_local_month_at_midnight() -> None:
    zone = ZoneInfo("Africa/Nairobi")
    assert _boundaries(datetime(2026, 11, 30, 20, 59, tzinfo=UTC), zone) == (
        datetime(2026, 11, 29, 21, tzinfo=UTC),
        datetime(2026, 10, 31, 21, tzinfo=UTC),
    )
    assert _boundaries(datetime(2026, 11, 30, 21, tzinfo=UTC), zone) == (
        datetime(2026, 11, 30, 21, tzinfo=UTC),
        datetime(2026, 11, 30, 21, tzinfo=UTC),
    )
