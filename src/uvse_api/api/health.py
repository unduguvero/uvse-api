"""Basic health endpoints; errors do not expose internal connection details."""

import asyncio
import logging
import os
from concurrent.futures import Future
from threading import Lock, Thread
from time import monotonic

import redis
from fastapi import APIRouter, Response, status
from redis.backoff import NoBackoff
from redis.retry import Retry
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from uvse_api.core.config import Settings, get_settings
from uvse_api.infrastructure.database.presentation import is_presentation_database
from uvse_api.infrastructure.database.session import get_engine

router = APIRouter(tags=["Health"])
logger = logging.getLogger(__name__)
READINESS_TIMEOUT_SECONDS = 4.0
READINESS_WAIT_INTERVAL_SECONDS = 0.025
_readiness_lock = Lock()
_readiness_probe: tuple[Future[bool], float] | None = None


@router.get("/health/live")
async def live() -> dict[str, str]:
    return {"status": "alive"}


def _check_dependencies(settings: Settings) -> bool:
    try:
        if os.environ.get("UVSE_HCODE_PRESENTATION") and not is_presentation_database(settings):
            return False
        with get_engine().connect() as connection:
            connection.execute(text("SELECT 1"))
        pool = redis.ConnectionPool.from_url(settings.redis_url)
        # Bound this probe independently of Redis settings for application traffic.
        pool.connection_kwargs.update(
            socket_connect_timeout=2,
            socket_timeout=1,
            retry=Retry(NoBackoff(), 0),
            retry_on_error=[],
            retry_on_timeout=False,
            health_check_interval=0,
        )
        with redis.Redis.from_pool(pool) as client:
            return bool(client.ping())
    except (SQLAlchemyError, redis.RedisError, OSError, RuntimeError, ValueError):
        return False


def _complete_probe(settings: Settings, result: Future[bool]) -> None:
    try:
        ready = _check_dependencies(settings)
    except Exception as error:
        logger.error("Unexpected dependency check failure (%s)", type(error).__name__)
        ready = False
    result.set_result(ready)


def _start_or_join_probe(settings: Settings) -> tuple[Future[bool], float]:
    global _readiness_probe
    with _readiness_lock:
        if _readiness_probe is None or _readiness_probe[0].done():
            result: Future[bool] = Future()
            deadline = monotonic() + READINESS_TIMEOUT_SECONDS
            Thread(
                target=_complete_probe,
                args=(settings, result),
                name="uvse-readiness-probe",
                daemon=True,
            ).start()
            _readiness_probe = result, deadline
        return _readiness_probe


@router.get("/health/ready")
async def ready(response: Response) -> dict[str, str]:
    settings = get_settings()
    if settings.database_url:
        try:
            result, deadline = _start_or_join_probe(settings)
            remaining = deadline - monotonic()
            if remaining > 0:
                # Poll the shared result without retaining a waiter for each timed-out request.
                async with asyncio.timeout(remaining):
                    while not result.done():
                        await asyncio.sleep(READINESS_WAIT_INTERVAL_SECONDS)
                    if monotonic() < deadline and result.result():
                        return {"status": "ready"}
        except (TimeoutError, RuntimeError):
            # Keep at most one blocked dependency check per API process.
            pass
    response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return {"status": "not_ready"}
