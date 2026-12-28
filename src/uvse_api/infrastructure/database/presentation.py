"""Guard the dedicated HCode presentation database before enabling sandbox operations."""

import os
import re
from functools import lru_cache
from ipaddress import ip_address
from time import monotonic
from uuid import UUID

from psycopg import Connection as PsycopgConnection
from psycopg import Error as PsycopgError
from sqlalchemy import URL, Connection, Engine, create_engine, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DisconnectionError, SQLAlchemyError

from uvse_api.core.config import Settings

CONFIRMATION = "SYNTHETIC_KES_STAGING_ONLY"
DATABASE_NAME = "uvse_staging"
HCODE_DATABASE_NAME = "db_uvse-staging"
ALEMBIC_HEAD = "0188_welfare_proposal_evidence"
_READ_IDENTITY = (
    "SELECT current_database(), current_user, session_user, "
    "pg_catalog.shobj_description(oid, 'pg_database'), "
    "current_setting('server_version_num')::integer / 10000, "
    "current_setting('session_replication_role'), pg_catalog.inet_server_addr()::text "
    "FROM pg_catalog.pg_database WHERE datname = current_database()"
)
_PRODUCTION_LABEL = re.compile(r"(^|[-_.])prod(uction)?($|[-_.])", re.IGNORECASE)
_NUMERIC_HOST = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+))*")
_ROUTING_ENV = (
    "PGDATABASE",
    "PGHOST",
    "PGHOSTADDR",
    "PGOPTIONS",
    "PGPORT",
    "PGSERVICE",
    "PGSERVICEFILE",
    "PGSYSCONFDIR",
    "PGUSER",
    "UVSE_MIGRATION_DATABASE_URL",
    "UVSE_RUNTIME_DATABASE_URL",
)


def _is_private_target(host: str) -> bool:
    try:
        address = ip_address(host)
    except ValueError:
        name = host.lower().rstrip(".")
        return bool(
            re.fullmatch(r"[a-z0-9.-]+", name)
            and not _NUMERIC_HOST.fullmatch(name)
            and not _PRODUCTION_LABEL.search(name)
            and name != "localhost"
            and not name.endswith(".localhost")
        )
    return _is_private_address(str(address))


def _is_private_address(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        address = ip_address(value.partition("/")[0])
    except ValueError:
        return False
    return (
        address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_unspecified
        and not address.is_reserved
    )


def presentation_binding(settings: Settings) -> tuple[URL, str]:
    if (
        settings.environment != "staging"
        or os.environ.get("UVSE_HCODE_PRESENTATION") != CONFIRMATION
        or not settings.database_url
        or any(os.environ.get(name) for name in _ROUTING_ENV)
    ):
        raise ValueError("Dedicated staging configuration is required")
    url = make_url(settings.database_url)
    host = os.environ["UVSE_PRESENTATION_DATABASE_HOST"]
    port = int(os.environ["UVSE_PRESENTATION_DATABASE_PORT"])
    role = os.environ["UVSE_PRESENTATION_DATABASE_ROLE"]
    database_name = os.environ.get("UVSE_PRESENTATION_DATABASE_NAME", DATABASE_NAME)
    sslmode = url.query.get("sslmode", "")
    # HCode provisions the managed name under this exact private PostgreSQL
    # identifier and injects sslmode=disable. Let libpq negotiate TLS instead.
    hcode_private_attachment = (
        database_name == HCODE_DATABASE_NAME
        and url.drivername == "postgres"
        and url.query == {"sslmode": "disable"}
    )
    if (
        url.drivername not in ("postgres", "postgresql", "postgresql+psycopg")
        or not _is_private_target(host)
        or port == 5546
        or not 1 <= port <= 65535
        or url.host != host
        or (url.port or 5432) != port
        or database_name not in (DATABASE_NAME, HCODE_DATABASE_NAME)
        or url.database != database_name
        or not role
        or _PRODUCTION_LABEL.search(role)
        or url.username != role
        or not url.password
        or set(url.query) - {"sslmode"}
        or (sslmode not in ("", "verify-full") and not hcode_private_attachment)
    ):
        raise ValueError("Presentation database connection does not match its binding")
    project = UUID(os.environ["UVSE_PRESENTATION_PROJECT_ID"])
    database = UUID(os.environ["UVSE_PRESENTATION_DATABASE_ID"])
    nonce = UUID(os.environ["UVSE_PRESENTATION_DEPLOYMENT_NONCE"])
    stage_ids = {project, database, nonce}
    protected_ids = {
        UUID(value) for value in os.environ["UVSE_PRESENTATION_PROTECTED_IDS"].split(",")
    }
    if (
        len(stage_ids) != 3
        or len(protected_ids) < 2
        or stage_ids & protected_ids
        or any(item.int == 0 for item in stage_ids | protected_ids)
    ):
        raise ValueError("Invalid presentation resource identity")
    marker = f"unduguvero:staging-presentation:{project}:{database}:{nonce}"
    if hcode_private_attachment:
        url = url.difference_update_query(("sslmode",))
    return url.set(drivername="postgresql+psycopg", port=port), marker


def read_database_marker(connection: Connection, role: str, expected_database: str) -> str | None:
    database, effective_role, login_role, marker, major, replication, address = connection.execute(
        text(_READ_IDENTITY)
    ).one()
    if (
        (database, effective_role, login_role) != (expected_database, role, role)
        or major not in (16, 17)
        or replication != "origin"
        or not _is_private_address(address)
    ):
        raise ValueError("Connected database identity does not match the presentation")
    if marker is not None and not isinstance(marker, str):
        raise ValueError("Invalid presentation database marker")
    return marker


def enforce_pool_binding(engine: Engine, url: URL, marker: str) -> None:
    role = url.username
    database = url.database

    def validate_checkout(
        connection: PsycopgConnection[tuple[object, ...]], _record: object, _proxy: object
    ) -> None:
        try:
            with connection.cursor() as cursor:
                cursor.execute(_READ_IDENTITY)
                identity = cursor.fetchone()
                if (
                    identity is None
                    or identity[:6]
                    not in (
                        (database, role, role, marker, 16, "origin"),
                        (database, role, role, marker, 17, "origin"),
                    )
                    or not _is_private_address(identity[6])
                ):
                    raise DisconnectionError("Presentation database identity check failed")
                cursor.execute("SELECT version_num FROM public.alembic_version")
                if cursor.fetchall() != [(ALEMBIC_HEAD,)]:
                    raise DisconnectionError("Presentation database migration check failed")
        except PsycopgError:
            raise DisconnectionError("Presentation database verification failed") from None
        finally:
            try:
                connection.rollback()
            except PsycopgError:
                raise DisconnectionError("Presentation database connection failed") from None

    event.listen(engine, "checkout", validate_checkout)


@lru_cache(maxsize=1)
def _verify_marker(url: URL, expected_marker: str, time_window: int) -> bool:
    del time_window
    engine = create_engine(url, connect_args={"connect_timeout": 3})
    try:
        role = url.username
        database = url.database
        if role is None or database is None:
            raise ValueError("Presentation database identity is required")
        with engine.connect() as connection:
            if read_database_marker(connection, role, database) != expected_marker:
                raise ValueError("Presentation database marker is missing or changed")
    finally:
        engine.dispose()
    return True


def is_presentation_database(settings: Settings) -> bool:
    if os.environ.get("UVSE_HCODE_PRESENTATION") != CONFIRMATION:
        return False
    try:
        url, marker = presentation_binding(settings)
        return _verify_marker(url, marker, int(monotonic() // 15))
    except (ValueError, KeyError, OSError, SQLAlchemyError):
        return False
