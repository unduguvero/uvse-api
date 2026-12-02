"""Supervise the assigned-port service and bounded workers for HCode."""

import os
import signal
import subprocess
import sys
import time
from threading import Event

MINUTE = 60
WORKER_MAX_SECONDS = 45
halt = Event()


def shutdown(_signum, _frame):
    halt.set()


def command_list():
    commands = [
        ("uvse-expire-finance-requests",),
        ("uvse-prune-rate-limits",),
    ]
    if os.environ.get("UVSE_HCODE_CONTRIBUTIONS_ENABLED", "false").lower() == "true":
        commands += [
            ("uvse-schedule-contribution-cycles", "--limit", "100"),
            ("uvse-dispatch-merry-go-round-payouts", "--limit", "25"),
            ("uvse-dispatch-contribution-reminders", "--limit", "200"),
        ]
    if os.environ.get("UVSE_EMAIL_RESEND_ENABLED", "false").lower() == "true":
        commands.append(
            (
                "uvse-dispatch-email",
                "--provider",
                "resend",
                "--limit",
                "25",
                "--lease-seconds",
                "60",
                "--max-attempts",
                "5",
            )
        )
    return commands


def stop_child(process, timeout=5):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def run_workers(api):
    for args in command_list():
        if halt.is_set() or api.poll() is not None:
            break
        try:
            # CLI diagnostics may include internal runtime data. Record job result only.
            with subprocess.Popen(
                args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            ) as worker:
                deadline = time.monotonic() + WORKER_MAX_SECONDS
                while worker.poll() is None and api.poll() is None and not halt.wait(0.25):
                    if time.monotonic() >= deadline:
                        break
                stop_child(worker, timeout=2)
                print(f"uvse_worker command={args[0]} exit={worker.returncode}", flush=True)
        except OSError:
            print(f"uvse_worker command={args[0]} unavailable", flush=True)


def main():
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, shutdown)
    with subprocess.Popen([sys.executable, "-m", "uvse_api.server"]) as api:
        try:
            while api.poll() is None and not halt.is_set():
                started_at = time.monotonic()
                run_workers(api)
                while api.poll() is None and not halt.is_set():
                    remaining = MINUTE - (time.monotonic() - started_at)
                    if remaining <= 0:
                        break
                    halt.wait(min(remaining, 1))
        finally:
            stop_child(api)
    return 0 if halt.is_set() else api.returncode


if __name__ == "__main__":
    sys.exit(main())
