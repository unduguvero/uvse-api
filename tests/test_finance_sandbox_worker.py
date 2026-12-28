import subprocess
from threading import Event

import pytest

from uvse_api.api.journeys import finance_sandbox_worker
from uvse_api.core.config import Settings


def test_local_worker_keeps_processing_other_jobs_after_one_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def run(
        command: tuple[str, ...],
        *,
        check: bool,
        timeout: int,
        stdin: int,
        stdout: int | None,
        stderr: int | None,
    ) -> subprocess.CompletedProcess[str]:
        assert not check and timeout == 60 and stdin == subprocess.DEVNULL
        assert stdout is None and stderr is None
        calls.append(command[0])
        return subprocess.CompletedProcess(command, int(len(calls) == 1))

    monkeypatch.setattr(finance_sandbox_worker.subprocess, "run", run)
    assert not finance_sandbox_worker.run_batch(Event())
    assert calls.count("uvse-expire-capital-redemption-funding") == 1
    assert (
        calls.index("uvse-schedule-contribution-cycles")
        < calls.index("uvse-schedule-grow-contribution-obligations")
        < calls.index("uvse-dispatch-contribution-reminders")
    )
    assert calls.index("uvse-fund-grow-program-savings") == (
        calls.index("uvse-schedule-grow-contribution-obligations") + 1
    )
    assert "uvse-schedule-cbo-subscriptions" in calls
    assert "uvse-refund-ended-activation-fees" in calls
    assert calls.index("uvse-assess-group-penalties") < calls.index(
        "uvse-notify-mgr-overdue-recovery"
    )
    assert (
        calls.index("uvse-notify-mgr-overdue-recovery")
        < calls.index("uvse-recover-overdue-mgr-wallet")
        < calls.index("uvse-collect-merry-go-round-wallet")
    )
    assert calls.index("uvse-recover-overdue-mgr-wallet") < calls.index(
        "uvse-notify-mgr-discipline"
    )
    assert "uvse-dispatch-merry-go-round-payouts" in calls
    assert calls.index("uvse-collect-merry-go-round-wallet") < calls.index(
        "uvse-dispatch-merry-go-round-payouts"
    )
    assert "uvse-reconcile-provider-statements" in calls
    assert "uvse-close-welfare-funds" in calls
    assert "uvse-dispatch-finance-payouts" not in calls
    assert "uvse-dispatch-email" not in calls


def test_presentation_stops_and_redacts_output_after_failed_job(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    def run(command: tuple[str, ...], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert kwargs["stdout"] == kwargs["stderr"] == subprocess.DEVNULL
        calls.append(command[0])
        return subprocess.CompletedProcess(command, 1)

    monkeypatch.setenv("UVSE_HCODE_PRESENTATION", "SYNTHETIC_KES_STAGING_ONLY")
    monkeypatch.setattr(finance_sandbox_worker.subprocess, "run", run)
    assert not finance_sandbox_worker.run_batch(Event())
    assert calls == ["uvse-expire-finance-requests"]


def test_requested_stop_prevents_starting_another_job(monkeypatch: pytest.MonkeyPatch) -> None:
    stop = Event()
    stop.set()

    def run(*_args: object, **_kwargs: object) -> None:
        pytest.fail("No new command may start once the worker has received a stop")

    monkeypatch.setattr(finance_sandbox_worker.subprocess, "run", run)
    assert finance_sandbox_worker.run_batch(stop)


@pytest.mark.parametrize(
    ("environment", "database"),
    (
        ("production", "uvse_finance_sandbox"),
        ("staging", "uvse_e2e"),
        ("staging", "uvse_localprod"),
    ),
)
def test_local_worker_rejects_other_environments_or_data(environment: str, database: str) -> None:
    settings = Settings.model_validate(
        {
            "environment": environment,
            "database_url": f"postgresql+psycopg://fixture@postgres:5432/{database}",
        }
    )
    assert not finance_sandbox_worker.is_local_sandbox(settings)
