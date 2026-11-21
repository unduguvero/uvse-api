"""Contracts for Admin review of Client contribution proposals."""

import pytest
from pydantic import ValidationError

from uvse_api.api.journeys.finance_contribution_programs import ProgramDeclineRequest


def test_program_decline_reason_is_trimmed_before_it_is_recorded() -> None:
    decision = ProgramDeclineRequest(
        expected_version=1,
        reason="  Please revise the requested budget.  ",
    )

    assert decision.reason == "Please revise the requested budget."


@pytest.mark.parametrize("reason", ["", "short", "          ", "x" * 501])
def test_program_decline_requires_a_nonblank_reason_of_at_most_500_characters(
    reason: str,
) -> None:
    with pytest.raises(ValidationError):
        ProgramDeclineRequest(expected_version=1, reason=reason)
