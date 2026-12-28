"""Contracts for the worker commands launched by the serving HCode process."""

from pathlib import Path
from runpy import run_path

import pytest

SERVICE = Path(__file__).resolve().parents[1] / "uvse-hcode-service.py"
DOCKERFILE = SERVICE.with_name("Dockerfile")
PAYOUT_COMMAND = ("uvse-dispatch-merry-go-round-payouts", "--limit", "25")


def test_hcode_supervisor_is_in_the_runtime_image_without_changing_default_command() -> None:
    lines = DOCKERFILE.read_text().splitlines()
    commands = [line.strip() for line in lines if line.strip().startswith("CMD ")]

    assert (
        "COPY --chown=10001:10001 --chmod=0444 uvse-hcode-service.py /app/uvse-hcode-service.py"
        in lines
    )
    assert commands == ['CMD ["python", "-m", "uvse_api.server"]']


def test_hcode_supervisor_only_includes_baseline_commands_without_opt_in_profiles(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("UVSE_HCODE_CONTRIBUTIONS_ENABLED", raising=False)
    monkeypatch.delenv("UVSE_EMAIL_RESEND_ENABLED", raising=False)

    commands = run_path(str(SERVICE))["command_list"]()

    assert commands == [
        ("uvse-expire-finance-requests",),
        ("uvse-prune-rate-limits",),
    ]


def test_hcode_contribution_profile_dispatches_merry_go_round_payouts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("UVSE_HCODE_CONTRIBUTIONS_ENABLED", "true")
    monkeypatch.setenv("UVSE_EMAIL_RESEND_ENABLED", "true")
    commands = run_path(str(SERVICE))["command_list"]()
    assert commands.count(PAYOUT_COMMAND) == 1
    assert commands.index(("uvse-schedule-contribution-cycles", "--limit", "100")) < commands.index(
        PAYOUT_COMMAND
    )
    assert commands.index(PAYOUT_COMMAND) < commands.index(
        ("uvse-dispatch-contribution-reminders", "--limit", "200")
    )
    assert any(command[0] == "uvse-dispatch-email" for command in commands)


@pytest.mark.parametrize("configured", [None, "false"])
def test_hcode_does_not_dispatch_contribution_payouts_without_the_existing_profile(
    configured: str | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    if configured is None:
        monkeypatch.delenv("UVSE_HCODE_CONTRIBUTIONS_ENABLED", raising=False)
    else:
        monkeypatch.setenv("UVSE_HCODE_CONTRIBUTIONS_ENABLED", configured)
    monkeypatch.setenv("UVSE_EMAIL_RESEND_ENABLED", "true")
    commands = run_path(str(SERVICE))["command_list"]()
    assert all(command[0] != PAYOUT_COMMAND[0] for command in commands)
    assert any(command[0] == "uvse-dispatch-email" for command in commands)
