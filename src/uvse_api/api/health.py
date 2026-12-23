"""Basic health endpoints; errors do not expose internal connection details."""

import os

import redis
from fastapi import APIRouter, Response, status
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from uvse_api.core.config import get_settings
from uvse_api.infrastructure.database.presentation import is_presentation_database
from uvse_api.infrastructure.database.session import get_engine

router = APIRouter(tags=["Health"])


@router.get("/health/live")
def live() -> dict[str, str]:
    return {"status": "alive"}


@router.get("/health/ready")
def ready(response: Response) -> dict[str, str]:
    settings = get_settings()
    if not settings.database_url or (
        os.environ.get("UVSE_HCODE_PRESENTATION") and not is_presentation_database(settings)
    ):
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "not_ready"}
    try:
        with get_engine().connect() as connection:
            connection.execute(text("SELECT 1"))
        with redis.Redis.from_url(settings.redis_url, socket_connect_timeout=2) as client:
            if not client.ping():
                raise RuntimeError("Redis unavailable")
    except (SQLAlchemyError, redis.RedisError, OSError, RuntimeError, ValueError):
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "not_ready"}
    return {"status": "ready"}
