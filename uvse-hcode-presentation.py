"""Start an isolated HCode stage with PostgreSQL-backed jobs and private Redis."""

import json
import os
import signal
import subprocess
import sys
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event

import redis
from alembic.config import Config
from sqlalchemy import create_engine, literal, text
from sqlalchemy.engine import make_url

from alembic import command
from uvse_api.core.config import Settings
from uvse_api.infrastructure.database.presentation import (
    ALEMBIC_HEAD,
    CONFIRMATION,
    presentation_binding,
    read_database_marker,
)
from uvse_api.server import get_port

REDIS_URL = "redis://127.0.0.1:6379/0"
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


def run_binding_probe(settings: Settings) -> int:
    """Inspect the platform attachment without opening any database connection."""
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


def initialise_database() -> None:
    url, expected_marker = presentation_binding(Settings())
    assert url.username is not None and url.database is not None
    os.environ["DATABASE_URL"] = url.render_as_string(hide_password=False)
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
    with redis.Redis.from_url(REDIS_URL, socket_connect_timeout=1, socket_timeout=1) as client:
        for _ in range(20):
            if halt.is_set() or process.poll() is not None:
                return False
            try:
                return bool(client.ping())
            except (redis.ConnectionError, redis.TimeoutError):
                halt.wait(0.25)
    return False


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
            return run_binding_probe(Settings())
        initialise_database()
    except Exception as exc:
        print(f"presentation database startup denied: {type(exc).__name__}", flush=True)
        return 1
    os.environ.pop("UVSE_PRESENTATION_INITIALISE", None)

    if halt.is_set():
        return 0
    processes: list[subprocess.Popen[bytes]] = []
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
        processes.append(cache)
        if not wait_for_redis(cache):
            print("presentation private Redis failed to start", flush=True)
            return 1
        for module in ("uvse_api.server", "uvse_api.api.journeys.finance_sandbox_worker"):
            processes.append(subprocess.Popen([sys.executable, "-m", module]))
        while not halt.wait(0.5):
            if any(process.poll() is not None for process in processes):
                print("presentation child exited", flush=True)
                return 1
        return 0
    finally:
        stop_processes(processes)


if __name__ == "__main__":
    sys.exit(main())
