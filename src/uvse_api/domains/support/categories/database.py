"""Read-only connection to a *separate* legacy database copy."""

from collections.abc import Iterator
from functools import lru_cache
from typing import Annotated

from fastapi import Depends
from sqlalchemy import Connection, Engine, create_engine

from uvse_api.core.config import get_settings
from uvse_api.domains.support.categories.access import require_pilot_access


@lru_cache
def get_legacy_engine() -> Engine:
    url = get_settings().legacy_read_only_database_url
    if url is None:
        raise RuntimeError("No legacy read-only connection configured")
    return create_engine(url, pool_pre_ping=True)


def get_pilot_connection(
    _authorized: Annotated[None, Depends(require_pilot_access)],
) -> Iterator[Connection]:
    # Authorization is a dependency of the connection: reject before connecting.
    with get_legacy_engine().connect() as connection:
        if connection.dialect.name == "postgresql":
            connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        yield connection
