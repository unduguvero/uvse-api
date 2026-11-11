"""Disposable owned schemas only; never connect to application or historical data."""

import os
from collections.abc import Iterator
from pathlib import Path
from secrets import token_hex

import pytest
from alembic.config import Config
from sqlalchemy import Engine, create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

from alembic import command

ROOT = Path(__file__).resolve().parents[1]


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


@pytest.fixture
def pg_engine() -> Iterator[Engine]:
    raw = os.environ.get("UVSE_TEST_DATABASE_URL")
    if not raw:
        pytest.skip("Set UVSE_TEST_DATABASE_URL for disposable PostgreSQL tests")
    checked_test_url(raw)
    schema = f"uvse_foundation_{token_hex(8)}"
    admin = create_engine(raw, poolclass=NullPool)
    created = False
    engine: Engine | None = None
    try:
        with admin.begin() as connection:
            connection.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
            created = True
        engine = create_engine(
            raw, poolclass=NullPool, connect_args={"options": f"-csearch_path={schema}"}
        )
        migrate(engine)
        yield engine
    finally:
        if engine is not None:
            engine.dispose()
        if created:
            with admin.begin() as connection:
                connection.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
        admin.dispose()
