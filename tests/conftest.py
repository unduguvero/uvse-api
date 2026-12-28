"""Disposable owned databases only; never connect to application or historical data."""

import os
import re
from collections.abc import Iterator, Sequence
from pathlib import Path
from secrets import token_hex

import pytest
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, Engine, create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

from alembic import command

ROOT = Path(__file__).resolve().parents[1]
_WORKER_ID_PATTERN = r"(?:master|gw[0-9]{1,3})"
_DATABASE_NAME_PATTERN = rf"uvse_foundation_(?:template|test)_{_WORKER_ID_PATTERN}_[0-9a-f]{{16}}"
_MIGRATION_TEST_FILES = {"test_foundation_migrations.py", "test_refresh_migrations.py"}


def _markers_for_test(fixture_names: Sequence[str], path: Path, node_name: str) -> tuple[str, ...]:
    if "pg_engine" not in fixture_names:
        return ()
    markers = ["database"]
    if path.name in _MIGRATION_TEST_FILES or "migration" in node_name.lower():
        markers.append("migration")
    return tuple(markers)


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Mark database requirements by fixture closure so unit tiers cannot skip them silently."""
    for item in items:
        fixture_names = getattr(item, "fixturenames", ())
        if not isinstance(fixture_names, list) or not all(
            isinstance(name, str) for name in fixture_names
        ):
            continue
        for marker_name in _markers_for_test(fixture_names, Path(item.path), item.name):
            item.add_marker(getattr(pytest.mark, marker_name))


def checked_test_url(raw: str) -> str:
    if any(
        os.environ.get(name)
        for name in ("PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGSYSCONFDIR")
    ):
        raise ValueError("Test database refuses environment routing overrides")
    url = make_url(raw)
    if (
        url.get_backend_name() != "postgresql"
        or url.host not in {"localhost", "127.0.0.1"}
        or url.database != "uvse_foundation_test"
        or url.query
    ):
        raise ValueError("Tests require localhost/uvse_foundation_test without query overrides")
    return raw


def migrate(engine: Engine, target: str = "head") -> None:
    config = migration_config()
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, target)


def migration_config() -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.set_main_option("script_location", str(ROOT / "alembic"))
    return config


def migration_head() -> str:
    """Return the current single migration head for history-retention assertions."""
    head = ScriptDirectory.from_config(migration_config()).get_current_head()
    if head is None:
        raise RuntimeError("Finance API migrations have no current head")
    return head


def downgrade_migration_step(connection: Connection, revision_id: str) -> None:
    """Exercise an older guard in a disposable transaction without bypassing it in Alembic."""
    revision = ScriptDirectory.from_config(migration_config()).get_revision(revision_id)
    assert revision is not None
    with Operations.context(MigrationContext.configure(connection)):
        revision.module.downgrade()


def _worker_id(config: pytest.Config) -> str:
    worker_input = getattr(config, "workerinput", None) or {}
    worker_id = worker_input.get("workerid", "master")
    if not isinstance(worker_id, str) or re.fullmatch(_WORKER_ID_PATTERN, worker_id) is None:
        raise ValueError("pytest-xdist supplied an unsafe worker identifier")
    return worker_id


def _database_name(kind: str, worker_id: str) -> str:
    if kind not in {"template", "test"}:
        raise ValueError("unsupported disposable database kind")
    if re.fullmatch(_WORKER_ID_PATTERN, worker_id) is None:
        raise ValueError("unsafe pytest-xdist worker identifier")
    return f"uvse_foundation_{kind}_{worker_id}_{token_hex(8)}"


def _quote_database_identifier(name: str) -> str:
    if re.fullmatch(_DATABASE_NAME_PATTERN, name) is None:
        raise ValueError("refusing to operate on a database outside the disposable test namespace")
    return f'"{name}"'


def _create_database(admin: Engine, name: str, template: str) -> None:
    target = _quote_database_identifier(name)
    source = "template0" if template == "template0" else _quote_database_identifier(template)
    with admin.connect() as connection:
        connection.exec_driver_sql(f"CREATE DATABASE {target} TEMPLATE {source}")


def _drop_database(admin: Engine, name: str) -> None:
    with admin.connect() as connection:
        connection.exec_driver_sql(f"DROP DATABASE {_quote_database_identifier(name)}")


@pytest.fixture(scope="session")
def pg_admin_engine() -> Iterator[Engine]:
    raw = os.environ.get("UVSE_TEST_DATABASE_URL")
    if not raw:
        pytest.skip("Set UVSE_TEST_DATABASE_URL for disposable PostgreSQL tests")
    checked_test_url(raw)
    admin = create_engine(
        make_url(raw).set(database="postgres"),
        poolclass=NullPool,
        isolation_level="AUTOCOMMIT",
    )
    try:
        yield admin
    finally:
        admin.dispose()


@pytest.fixture(scope="session")
def pg_migrated_template(pg_admin_engine: Engine, pytestconfig: pytest.Config) -> Iterator[str]:
    raw = os.environ.get("UVSE_TEST_DATABASE_URL")
    if not raw:
        pytest.skip("Set UVSE_TEST_DATABASE_URL for disposable PostgreSQL tests")
    checked_test_url(raw)
    template = _database_name("template", _worker_id(pytestconfig))
    created = False
    migration_engine: Engine | None = None
    try:
        _create_database(pg_admin_engine, template, "template0")
        created = True
        migration_engine = create_engine(make_url(raw).set(database=template), poolclass=NullPool)
        migrate(migration_engine)
        migration_engine.dispose()
        migration_engine = None
        yield template
    finally:
        if migration_engine is not None:
            migration_engine.dispose()
        if created:
            _drop_database(pg_admin_engine, template)


@pytest.fixture
def pg_engine(
    pg_admin_engine: Engine,
    pg_migrated_template: str,
    pytestconfig: pytest.Config,
) -> Iterator[Engine]:
    raw = os.environ.get("UVSE_TEST_DATABASE_URL")
    if not raw:
        pytest.skip("Set UVSE_TEST_DATABASE_URL for disposable PostgreSQL tests")
    checked_test_url(raw)
    database = _database_name("test", _worker_id(pytestconfig))
    created = False
    engine: Engine | None = None
    try:
        _create_database(pg_admin_engine, database, pg_migrated_template)
        created = True
        engine = create_engine(make_url(raw).set(database=database), poolclass=NullPool)
        yield engine
    finally:
        if engine is not None:
            engine.dispose()
        if created:
            _drop_database(pg_admin_engine, database)
