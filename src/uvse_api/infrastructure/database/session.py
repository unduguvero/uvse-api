"""Request-scoped sessions; no database connection is opened on import."""

from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session

from uvse_api.core.config import get_settings


@lru_cache
def get_engine() -> Engine:
    """Register all owned mappings before creating a runtime database engine."""
    from uvse_api.infrastructure.database import models as model_registry

    if not model_registry.__all__:
        raise RuntimeError("The owned database model registry is empty")
    database_url = get_settings().database_url
    if not database_url:
        raise RuntimeError("DATABASE_URL is required for database access")
    return create_engine(database_url, pool_pre_ping=True)


def get_session() -> Iterator[Session]:
    with Session(get_engine()) as session:
        yield session
