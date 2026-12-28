"""Read-only backlog and optional threshold checks for scheduled workers."""

from __future__ import annotations

import argparse
import json
import subprocess
from datetime import datetime
from typing import Literal, TypedDict

from sqlalchemy import func, select

from uvse_api.core.config import get_settings
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleReminder,
)
from uvse_api.domains.finance.contributions.models import ContributionReminder
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.jobs.monitoring import JobTypeMetrics, read_durable_job_metrics


class WorkerBacklog(TypedDict):
    reminders_due: int
    cycle_reminders_due: int
    cycle_starts_due: int
    active_cycles_past_deadline: int
    queued_email_count: int
    oldest_queued_email_seconds: int
    durable_jobs_by_type: dict[str, JobTypeMetrics]
    durable_jobs_oldest_due_age_seconds: int
    durable_jobs_oldest_active_heartbeat_age_seconds: int
    durable_jobs_oldest_expired_lease_age_seconds: int
    durable_jobs_oldest_schedule_lag_seconds: int
    durable_jobs_dead_letter_count: int


type DurableLimitMetric = Literal[
    "durable_jobs_oldest_due_age_seconds",
    "durable_jobs_oldest_active_heartbeat_age_seconds",
    "durable_jobs_oldest_expired_lease_age_seconds",
    "durable_jobs_oldest_schedule_lag_seconds",
    "durable_jobs_dead_letter_count",
]

_DURABLE_LIMITS: dict[str, DurableLimitMetric] = {
    "max-durable-due-seconds": "durable_jobs_oldest_due_age_seconds",
    "max-durable-heartbeat-seconds": "durable_jobs_oldest_active_heartbeat_age_seconds",
    "max-durable-expired-lease-seconds": "durable_jobs_oldest_expired_lease_age_seconds",
    "max-durable-schedule-lag-seconds": "durable_jobs_oldest_schedule_lag_seconds",
    "max-durable-dead-letters": "durable_jobs_dead_letter_count",
}


def _unit_state(unit: str) -> str:
    try:
        result = subprocess.run(
            ["systemctl", "is-active", unit],
            capture_output=True,
            check=False,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"
    return "active" if result.returncode == 0 else result.stdout.strip() or "inactive"


def _database_backlog() -> WorkerBacklog:
    with get_engine().connect() as connection:
        with connection.begin():
            connection.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            now = connection.scalar(select(func.clock_timestamp()))
            if not isinstance(now, datetime):
                raise RuntimeError("database_clock_unavailable")
            reminders_due = connection.scalar(
                select(func.count())
                .select_from(ContributionReminder)
                .where(
                    ContributionReminder.state == "pending",
                    ContributionReminder.scheduled_at <= now,
                )
            )
            cycle_reminders_due = connection.scalar(
                select(func.count())
                .select_from(ContributionCycleReminder)
                .where(
                    ContributionCycleReminder.state == "pending",
                    ContributionCycleReminder.scheduled_at <= now,
                )
            )
            cycle_starts_due = connection.scalar(
                select(func.count())
                .select_from(ContributionCycle)
                .where(
                    ContributionCycle.state == "scheduled",
                    ContributionCycle.starts_at.is_not(None),
                    ContributionCycle.starts_at <= now,
                )
            )
            active_cycles_past_deadline = connection.scalar(
                select(func.count())
                .select_from(ContributionCycle)
                .where(
                    ContributionCycle.state.in_(("active", "extension_requested")),
                    ContributionCycle.due_at <= now,
                )
            )
            queued_email_count = connection.scalar(
                select(func.count())
                .select_from(EmailDelivery)
                .where(EmailDelivery.state == "queued")
            )
            oldest_email = connection.scalar(
                select(func.min(EmailDelivery.created_at)).where(EmailDelivery.state == "queued")
            )
            age = int((now - oldest_email).total_seconds()) if oldest_email is not None else 0
            durable_jobs = read_durable_job_metrics(connection, now=now)
    return {
        "reminders_due": int(reminders_due or 0),
        "cycle_reminders_due": int(cycle_reminders_due or 0),
        "cycle_starts_due": int(cycle_starts_due or 0),
        "active_cycles_past_deadline": int(active_cycles_past_deadline or 0),
        "queued_email_count": int(queued_email_count or 0),
        "oldest_queued_email_seconds": max(age, 0),
        "durable_jobs_by_type": durable_jobs["by_type"],
        "durable_jobs_oldest_due_age_seconds": durable_jobs["oldest_due_age_seconds"],
        "durable_jobs_oldest_active_heartbeat_age_seconds": durable_jobs[
            "oldest_active_heartbeat_age_seconds"
        ],
        "durable_jobs_oldest_expired_lease_age_seconds": durable_jobs[
            "oldest_expired_lease_age_seconds"
        ],
        "durable_jobs_oldest_schedule_lag_seconds": durable_jobs["oldest_schedule_lag_seconds"],
        "durable_jobs_dead_letter_count": sum(
            metrics["dead_letter_count"] for metrics in durable_jobs["by_type"].values()
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database-only", action="store_true")
    parser.add_argument("--max-reminders-due", type=int, default=0)
    parser.add_argument("--max-cycle-reminders-due", type=int, default=0)
    parser.add_argument("--max-cycle-starts-due", type=int, default=0)
    parser.add_argument("--max-past-deadline-cycles", type=int, default=0)
    parser.add_argument("--max-oldest-email-seconds", type=int, default=900)
    for option, metric in _DURABLE_LIMITS.items():
        parser.add_argument(
            f"--{option}", type=int, help=f"Fail the check when {metric} exceeds this value"
        )
    args = parser.parse_args()
    durable_limits = {
        metric: limit
        for option, metric in _DURABLE_LIMITS.items()
        if (limit := getattr(args, option.replace("-", "_"))) is not None
    }
    if any(
        value < 0
        for value in (
            args.max_reminders_due,
            args.max_cycle_reminders_due,
            args.max_cycle_starts_due,
            args.max_past_deadline_cycles,
            args.max_oldest_email_seconds,
            *durable_limits.values(),
        )
    ):
        parser.error("worker_monitor_threshold_invalid")

    settings = get_settings()
    if settings.database_url is None:
        parser.error("worker_monitor_database_required")
    try:
        backlog = _database_backlog()
    except Exception:
        parser.error("worker_monitor_database_unavailable")

    print("database=available")
    for name, value in backlog.items():
        rendered = (
            json.dumps(value, sort_keys=True, separators=(",", ":"))
            if isinstance(value, dict)
            else value
        )
        print(f"{name}={rendered}")

    unhealthy = (
        backlog["reminders_due"] > args.max_reminders_due
        or backlog["cycle_reminders_due"] > args.max_cycle_reminders_due
        or backlog["cycle_starts_due"] > args.max_cycle_starts_due
        or backlog["active_cycles_past_deadline"] > args.max_past_deadline_cycles
        or backlog["oldest_queued_email_seconds"] > args.max_oldest_email_seconds
    )
    breached = [metric for metric, limit in durable_limits.items() if backlog[metric] > limit]
    if durable_limits:
        print(f"durable_jobs_thresholds={'unhealthy' if breached else 'healthy'}")
        if breached:
            print(f"durable_jobs_threshold_breaches={','.join(breached)}")
    else:
        print("durable_jobs_thresholds=not_configured")
    unhealthy = unhealthy or bool(breached)
    if not args.database_only:
        units = {
            "contribution_timer": "uvse-contribution-workers.timer",
            "email_timer": "uvse-email-outbox.timer",
        }
        states = {name: _unit_state(unit) for name, unit in units.items()}
        for name, state in states.items():
            print(f"{name}={state}")
        unhealthy = unhealthy or any(state != "active" for state in states.values())
    print("durable_jobs_runtime=not_checked")
    print(
        "status_scope=database_backlog"
        if args.database_only
        else "status_scope=backlog_and_legacy_timers"
    )
    print(f"status={'unhealthy' if unhealthy else 'healthy'}")
    if unhealthy:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
