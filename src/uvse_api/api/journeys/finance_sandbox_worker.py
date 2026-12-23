"""Run the database-only Finance jobs against the local sandbox."""

import argparse
import os
import signal
import subprocess
from threading import Event

from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from uvse_api.core.config import Settings, get_settings
from uvse_api.infrastructure.database.presentation import is_presentation_database

_COMMANDS = (
    "uvse-expire-finance-requests",
    "uvse-expire-grow-matching-funding",
    "uvse-expire-capital-redemption-funding",
    "uvse-expire-org-savings-wallet-funding",
    "uvse-schedule-contribution-cycles",
    "uvse-schedule-grow-contribution-obligations",
    "uvse-fund-grow-program-savings",
    "uvse-schedule-cbo-subscriptions",
    "uvse-dispatch-contribution-reminders",
    "uvse-refund-ended-activation-fees",
    "uvse-assess-group-penalties",
    "uvse-notify-mgr-overdue-recovery",
    "uvse-recover-overdue-mgr-wallet",
    "uvse-recover-overdue-mgr-savings",
    "uvse-notify-mgr-discipline",
    "uvse-collect-merry-go-round-wallet",
    "uvse-dispatch-merry-go-round-payouts",
    "uvse-settle-fixed-deposit-maturities",
    "uvse-close-welfare-funds",
    "uvse-reconcile-provider-statements",
)


def is_local_sandbox(settings: Settings) -> bool:
    if os.environ.get("UVSE_HCODE_PRESENTATION"):
        return is_presentation_database(settings)
    if (
        settings.environment != "staging"
        or not settings.database_url
        or any(
            os.environ.get(name)
            for name in ("PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGSYSCONFDIR")
        )
    ):
        return False
    try:
        url = make_url(settings.database_url)
    except (ArgumentError, ValueError):
        return False
    return (
        url.drivername == "postgresql+psycopg"
        and url.host == "postgres"
        and url.port == 5432
        and url.database == "uvse_finance_sandbox"
        and not url.query
    )


def run_batch(stop: Event) -> bool:
    successful = True
    is_presentation = bool(os.environ.get("UVSE_HCODE_PRESENTATION"))
    private_output = subprocess.DEVNULL if is_presentation else None
    for command in _COMMANDS:
        if stop.is_set():
            break
        try:
            result = subprocess.run(
                (command, "--limit", "25"),
                check=False,
                timeout=60,
                stdin=subprocess.DEVNULL,
                stdout=private_output,
                stderr=private_output,
            )
        except (OSError, subprocess.TimeoutExpired):
            print(f"{command}: execution failed", flush=True)
            successful = False
        else:
            print(f"{command}: exit={result.returncode}", flush=True)
            successful = successful and result.returncode == 0
        if is_presentation and not successful:
            break
    return successful


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="run one batch, then exit")
    args = parser.parse_args()
    if not is_local_sandbox(get_settings()):
        parser.error("Finance sandbox worker requires the dedicated local staging database")

    stop = Event()

    def request_stop(_signal: int, _frame: object) -> None:
        stop.set()

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    while not stop.is_set():
        successful = run_batch(stop)
        if args.once or (os.environ.get("UVSE_HCODE_PRESENTATION") and not successful):
            raise SystemExit(0 if successful else 1)
        stop.wait(60)


if __name__ == "__main__":
    main()
