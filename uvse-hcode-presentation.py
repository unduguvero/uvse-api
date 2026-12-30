"""Start an isolated HCode stage with PostgreSQL-backed jobs and private Redis."""

import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from multiprocessing import get_context
from multiprocessing.connection import Connection
from pathlib import Path
from threading import Event

REDIS_URL = "redis://127.0.0.1:6379/0"
MEMORY_CGROUP = Path("/sys/fs/cgroup")
DATABASE_STARTUP_TIMEOUT_SECONDS = 300
halt = Event()


class BindingProbeHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health/live":
            self.send_response(200)
            body = b'{"status":"binding_probe"}'
        else:
            self.send_response(503)
            body = b'{"status":"not_ready"}'
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


def run_binding_probe() -> int:
    """Inspect the platform attachment without opening any database connection."""
    from sqlalchemy.engine import make_url

    from uvse_api.core.config import Settings
    from uvse_api.infrastructure.database.presentation import CONFIRMATION
    from uvse_api.server import get_port

    settings = Settings()
    if (
        settings.environment != "staging"
        or os.environ.get("UVSE_HCODE_PRESENTATION") != CONFIRMATION
        or not settings.database_url
        or os.environ.get("UVSE_PRESENTATION_INITIALISE")
    ):
        return 1
    url = make_url(settings.database_url)
    print(
        "presentation_attachment="
        + json.dumps(
            {
                "driver": url.drivername,
                "private_host": url.host,
                "port": url.port or 5432,
                "database": url.database,
                "login_role": url.username,
                "option_names": sorted(url.query),
                "sslmode": url.query.get("sslmode"),
            },
            ensure_ascii=True,
        ),
        flush=True,
    )
    with ThreadingHTTPServer(("0.0.0.0", get_port()), BindingProbeHandler) as probe:
        probe.timeout = 0.5
        while not halt.is_set():
            probe.handle_request()
    return 0


def initialise_database() -> str:
    from alembic.config import Config
    from sqlalchemy import create_engine, literal, text

    from alembic import command
    from uvse_api.core.config import Settings
    from uvse_api.infrastructure.database.presentation import (
        ALEMBIC_HEAD,
        presentation_binding,
        read_database_marker,
    )

    url, expected_marker = presentation_binding(Settings())
    assert url.username is not None and url.database is not None
    database_url = url.render_as_string(hide_password=False)
    os.environ["DATABASE_URL"] = database_url
    engine = create_engine(url, connect_args={"connect_timeout": 10})
    try:
        with engine.begin() as connection:
            connection.execute(text("SELECT pg_catalog.pg_advisory_xact_lock(5660045723515992)"))
            marker = read_database_marker(connection, url.username, url.database)
            if marker is None:
                grant = os.environ.get("UVSE_PRESENTATION_INITIALISE")
                if grant != os.environ["UVSE_PRESENTATION_DEPLOYMENT_NONCE"]:
                    raise ValueError("Explicit one-time presentation bootstrap grant is required")
                occupied = connection.scalar(
                    text(
                        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_class c "
                        "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
                        "WHERE n.nspname <> 'information_schema' "
                        "AND n.nspname !~ '^pg_' AND c.relkind IN ('r','p','v','m','f','S'))"
                    )
                )
                if occupied:
                    raise ValueError("Unmarked presentation database already contains data")
                escaped_marker = literal(expected_marker).compile(
                    dialect=connection.dialect, compile_kwargs={"literal_binds": True}
                )
                database_name = connection.dialect.identifier_preparer.quote(url.database)
                connection.exec_driver_sql(
                    f"COMMENT ON DATABASE {database_name} IS {escaped_marker}"
                )
            elif marker != expected_marker:
                raise ValueError("Presentation database belongs to a different deployment")
            config = Config("/app/alembic.ini")
            config.attributes["connection"] = connection
            command.upgrade(config, "head")
            if connection.execute(
                text("SELECT version_num FROM public.alembic_version")
            ).scalars().all() != [ALEMBIC_HEAD]:
                raise ValueError("Presentation database migration did not reach the pinned head")
    finally:
        engine.dispose()
    print("presentation database guard and migrations passed", flush=True)
    return database_url


def prepare_database(output: Connection) -> None:
    with output:
        try:
            output.send(initialise_database())
        except Exception as exc:
            print(f"presentation database startup denied: {type(exc).__name__}", flush=True)
            raise SystemExit(1) from None


def validated_database_url() -> str | None:
    """Keep migration imports and their retained memory out of the supervisor."""
    context = get_context("spawn")
    receive, send = context.Pipe(duplex=False)
    timed_out = False
    with receive, send:
        child = context.Process(target=prepare_database, args=(send,))
        child.start()
        send.close()
        deadline = time.monotonic() + DATABASE_STARTUP_TIMEOUT_SECONDS
        try:
            while not halt.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                if receive.poll(min(0.25, remaining)):
                    try:
                        value = receive.recv()
                    except EOFError:
                        break
                    remaining = deadline - time.monotonic()
                    if halt.is_set():
                        break
                    if remaining <= 0:
                        timed_out = True
                        break
                    child.join(timeout=min(6, remaining))
                    remaining = deadline - time.monotonic()
                    if halt.is_set():
                        break
                    if remaining <= 0:
                        timed_out = True
                        break
                    if child.exitcode == 0 and isinstance(value, str):
                        return value
                    break
        finally:
            if child.is_alive():
                child.terminate()
                child.join(timeout=6)
                if child.is_alive():
                    child.kill()
                    child.join()
            child.close()
    if timed_out:
        print("presentation database startup timed out", file=sys.stderr, flush=True)
    return None


def stop_processes(processes: Sequence[subprocess.Popen[bytes]]) -> None:
    for process in reversed(processes):
        if process.poll() is None:
            process.terminate()
    for process in reversed(processes):
        try:
            process.wait(timeout=6)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def wait_for_redis(process: subprocess.Popen[bytes]) -> bool:
    import redis

    with redis.Redis.from_url(REDIS_URL, socket_connect_timeout=1, socket_timeout=1) as client:
        for _ in range(20):
            if halt.is_set() or process.poll() is not None:
                return False
            try:
                return bool(client.ping())
            except (redis.ConnectionError, redis.TimeoutError):
                halt.wait(0.25)
    return False


def memory_diagnostics() -> dict[str, int]:
    """Report numeric container memory counters when cgroup v2 exposes them."""
    counters: dict[str, int] = {}
    for field in ("current", "peak", "max"):
        try:
            counters[field] = int((MEMORY_CGROUP / f"memory.{field}").read_text().strip())
        except (OSError, ValueError):
            continue
    try:
        events = (MEMORY_CGROUP / "memory.events").read_text().splitlines()
    except OSError:
        return counters
    for event in events:
        key, _, value = event.partition(" ")
        if key in {"oom", "oom_kill", "oom_group_kill"} and value.isdecimal():
            counters[key] = int(value)
    return counters


def main() -> int:
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: halt.set())
    os.environ.update(
        {
            "REDIS_URL": REDIS_URL,
            "DARAJA_SANDBOX_ENABLED": "false",
            "DARAJA_STK_ENABLED": "false",
            "UVSE_EMAIL_RESEND_ENABLED": "false",
            "FINANCE_SANDBOX_FIXED_DEPOSIT_INTEREST_ENABLED": "false",
        }
    )
    try:
        if os.environ.get("UVSE_PRESENTATION_MODE") == "inspect-binding":
            return run_binding_probe()
        database_url = validated_database_url()
    except Exception as exc:
        print(f"presentation database startup denied: {type(exc).__name__}", flush=True)
        return 1
    if database_url is None:
        return 0 if halt.is_set() else 1
    os.environ["DATABASE_URL"] = database_url
    os.environ.pop("UVSE_PRESENTATION_INITIALISE", None)

    if halt.is_set():
        return 0
    processes: dict[str, subprocess.Popen[bytes]] = {}
    try:
        cache = subprocess.Popen(
            [
                "redis-server",
                "--bind",
                "127.0.0.1",
                "--protected-mode",
                "yes",
                "--save",
                "",
                "--appendonly",
                "no",
                "--maxmemory",
                "64mb",
                "--maxmemory-policy",
                "noeviction",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        processes["redis"] = cache
        if not wait_for_redis(cache):
            print("presentation private Redis failed to start", flush=True)
            return 1
        processes["api"] = subprocess.Popen([sys.executable, "-m", "uvse_api.server"])
        processes["sandbox_worker"] = subprocess.Popen(
            [sys.executable, "-m", "uvse_api.api.journeys.finance_sandbox_worker"]
        )
        while not halt.wait(0.5):
            exits = {
                name: code
                for name, process in processes.items()
                if (code := process.poll()) is not None
            }
            if exits:
                print("presentation child exited", flush=True)
                print(
                    "presentation child diagnostics="
                    + json.dumps(
                        {
                            "exit_codes": exits,
                            "memory_cgroup_bytes_and_events": memory_diagnostics(),
                        }
                    ),
                    flush=True,
                )
                return 1
        return 0
    finally:
        stop_processes(tuple(processes.values()))


if __name__ == "__main__":
    sys.exit(main())
