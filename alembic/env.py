"""Alembic only sees and compares formally owned FastAPI tables."""

from sqlalchemy import Connection, create_engine, pool

from alembic import context
from uvse_api.core.config import get_settings
from uvse_api.infrastructure.database import models  # noqa: F401
from uvse_api.infrastructure.database.base import Base
from uvse_api.infrastructure.database.ownership import (
    owned_table_names,
    table_name_in_scope,
    validate_owned_metadata,
)

target_metadata = Base.metadata
approved_tables = owned_table_names()
validate_owned_metadata(target_metadata, approved_tables)


def include_name(name: str | None, type_: str, parent_names: object) -> bool:
    del parent_names
    return table_name_in_scope(name, type_, approved_tables)


def database_url() -> str:
    url = get_settings().database_url
    if not url:
        raise RuntimeError("DATABASE_URL is required for Alembic migrations")
    return url


def run_migrations_offline() -> None:
    context.configure(
        url=database_url(),
        target_metadata=target_metadata,
        include_name=include_name,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def migrate_connection(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        include_name=include_name,
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    supplied = context.config.attributes.get("connection")
    if supplied is not None:
        migrate_connection(supplied)
        return
    engine = create_engine(database_url(), poolclass=pool.NullPool)
    try:
        with engine.connect() as connection:
            migrate_connection(connection)
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
