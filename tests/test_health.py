"""No external services are required to run smoke tests."""

from concurrent.futures import Future, ThreadPoolExecutor
from threading import Event
from unittest.mock import patch

import pytest
import redis
from fastapi.testclient import TestClient
from sqlalchemy.exc import ArgumentError

from uvse_api.api import health
from uvse_api.core.config import Settings
from uvse_api.main import create_app

client = TestClient(create_app())


def test_liveness() -> None:
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "alive"}


@pytest.mark.parametrize("database_url", [None, ""])
def test_readiness_without_database_skips_dependency_checks(database_url: str | None) -> None:
    with (
        patch("uvse_api.api.health.get_settings", return_value=Settings(database_url=database_url)),
        patch("uvse_api.api.health.get_engine") as get_engine,
        patch("uvse_api.api.health.redis.Redis.from_pool") as redis_from_pool,
    ):
        response = client.get("/health/ready")

    assert response.status_code == 503
    assert response.json() == {"status": "not_ready"}
    assert client.get("/health/live").status_code == 200
    get_engine.assert_not_called()
    redis_from_pool.assert_not_called()


def test_readiness_redacts_database_error(caplog: pytest.LogCaptureFixture) -> None:
    settings = Settings(database_url="synthetic-invalid-dsn")
    with (
        patch("uvse_api.api.health.get_settings", return_value=settings),
        patch(
            "uvse_api.api.health.get_engine",
            side_effect=ArgumentError("invalid database URL: synthetic-invalid-dsn"),
        ),
        patch("uvse_api.api.health.redis.Redis.from_pool") as redis_from_pool,
    ):
        response = client.get("/health/ready")

    assert response.status_code == 503
    assert response.json() == {"status": "not_ready"}
    assert "synthetic-invalid-dsn" not in caplog.text
    redis_from_pool.assert_not_called()


def test_readiness_requires_both_database_and_redis(caplog: pytest.LogCaptureFixture) -> None:
    settings = Settings(database_url="postgresql+psycopg://db.example/app")
    with (
        patch("uvse_api.api.health.get_settings", return_value=settings),
        patch("uvse_api.api.health.get_engine") as get_engine,
        patch("uvse_api.api.health.redis.Redis.from_pool") as redis_from_pool,
    ):
        redis_client = redis_from_pool.return_value.__enter__.return_value
        connection = get_engine.return_value.connect.return_value.__enter__.return_value
        redis_client.ping.return_value = True
        response = client.get("/health/ready")
        assert response.status_code == 200
        assert response.json() == {"status": "ready"}
        connection.execute.assert_called_once()

        redis_client.ping.side_effect = redis.ConnectionError("synthetic-redis-error")
        response = client.get("/health/ready")
        assert response.status_code == 503
        assert response.json() == {"status": "not_ready"}
        assert "synthetic-redis-error" not in caplog.text
        assert client.get("/health/live").status_code == 200


def test_readiness_bounds_the_redis_probe_despite_url_options(
    caplog: pytest.LogCaptureFixture,
) -> None:
    settings = Settings(
        database_url="postgresql+psycopg://db.example/app",
        redis_url=(
            "rediss://redis.example/3?socket_connect_timeout=60&socket_timeout=60"
            "&retry_on_timeout=yes&retry_on_error=TimeoutError&health_check_interval=30"
        ),
    )
    with (
        patch("uvse_api.api.health.get_settings", return_value=settings),
        patch("uvse_api.api.health.get_engine"),
        patch("uvse_api.api.health.redis.Redis.from_pool") as redis_from_pool,
    ):
        redis_client = redis_from_pool.return_value.__enter__.return_value
        redis_client.ping.side_effect = redis.TimeoutError("synthetic-redis-timeout")
        response = client.get("/health/ready")

    pool = redis_from_pool.call_args.args[0]
    assert pool.connection_class is redis.SSLConnection
    assert pool.connection_kwargs["db"] == 3
    assert pool.connection_kwargs["socket_connect_timeout"] == 2
    assert pool.connection_kwargs["socket_timeout"] == 1
    assert pool.connection_kwargs["retry"].get_retries() == 0
    assert pool.connection_kwargs["retry_on_error"] == []
    assert not pool.connection_kwargs["retry_on_timeout"]
    assert pool.connection_kwargs["health_check_interval"] == 0
    redis_client.ping.assert_called_once_with()
    assert response.status_code == 503
    assert response.json() == {"status": "not_ready"}
    assert "synthetic-redis-timeout" not in caplog.text
    assert client.get("/health/live").status_code == 200


@pytest.mark.parametrize("blocked_stage", ["presentation binding", "database query"])
def test_readiness_times_out_and_reuses_a_stalled_probe(
    blocked_stage: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = Settings(database_url="postgresql+psycopg://db.example/app")
    monkeypatch.setattr(health, "READINESS_TIMEOUT_SECONDS", 0.2)
    monkeypatch.delenv("UVSE_HCODE_PRESENTATION", raising=False)
    if blocked_stage == "presentation binding":
        monkeypatch.setenv("UVSE_HCODE_PRESENTATION", "SYNTHETIC_KES_STAGING_ONLY")
    started, release = Event(), Event()

    def wait_for_database(*_args: object) -> bool:
        started.set()
        assert release.wait(timeout=8)
        return True

    with (
        patch.object(health, "get_settings", return_value=settings),
        patch.object(health, "get_engine") as get_engine,
        patch.object(health, "is_presentation_database") as verify_binding,
        patch.object(health.redis.Redis, "from_pool") as redis_from_pool,
        TestClient(create_app()) as probe_client,
        ThreadPoolExecutor(max_workers=6) as callers,
    ):
        execute = get_engine.return_value.connect.return_value.__enter__.return_value.execute
        stalled = verify_binding if blocked_stage == "presentation binding" else execute
        stalled.side_effect = wait_for_database
        redis_from_pool.return_value.__enter__.return_value.ping.return_value = True
        try:
            requests = [callers.submit(probe_client.get, "/health/ready") for _ in range(5)]
            assert started.wait(timeout=2)
            liveness = callers.submit(probe_client.get, "/health/live").result(timeout=2)
            assert liveness.status_code == 200
            for request in requests:
                response = request.result(timeout=2)
                assert response.status_code == 503
                assert response.json() == {"status": "not_ready"}
            assert probe_client.get("/health/ready").status_code == 503
            stalled.assert_called_once()
            redis_from_pool.assert_not_called()
            probe = health._readiness_probe
            assert probe is not None
            pending, _deadline = probe
            assert not pending.done()
        finally:
            release.set()

        assert pending.result(timeout=2) is True
        recovered = probe_client.get("/health/ready")
        assert recovered.status_code == 200
        assert recovered.json() == {"status": "ready"}
        assert stalled.call_count == 2


def test_expired_probe_cannot_return_an_old_success(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = Settings(database_url="postgresql+psycopg://db.example/app")
    monkeypatch.setattr(health, "READINESS_TIMEOUT_SECONDS", 0.2)
    monkeypatch.delenv("UVSE_HCODE_PRESENTATION", raising=False)
    release_redis, joined = Event(), Event()
    original_probe = health._start_or_join_probe

    def observe_probe(settings: Settings) -> tuple[Future[bool], float]:
        result = original_probe(settings)
        joined.set()
        return result

    with (
        patch.object(health, "get_settings", return_value=settings),
        patch.object(health, "get_engine") as get_engine,
        patch.object(health, "_start_or_join_probe", side_effect=observe_probe),
        patch.object(health.redis.Redis, "from_pool") as redis_from_pool,
        TestClient(create_app()) as probe_client,
        ThreadPoolExecutor(max_workers=1) as callers,
    ):
        ping = redis_from_pool.return_value.__enter__.return_value.ping
        ping.side_effect = lambda: release_redis.wait(timeout=8)
        try:
            response = probe_client.get("/health/ready")
            assert response.status_code == 503
            ping.assert_called_once()
            expired = health._readiness_probe
            assert expired is not None and not expired[0].done()
            get_engine.return_value.connect.side_effect = ArgumentError("synthetic outage")

            joined.clear()
            later = callers.submit(probe_client.get, "/health/ready")
            assert joined.wait(timeout=2)
        finally:
            release_redis.set()

        assert expired[0].result(timeout=2) is True
        assert later.result(timeout=2).status_code == 503
        assert probe_client.get("/health/ready").status_code == 503
        ping.assert_called_once()


def test_domain_catalog_distinguishes_partial_implementation_from_planned_domains() -> None:
    response = client.get("/api/v1/platform/domains")
    assert response.status_code == 200
    modules = response.json()["domains"]
    assert {domain["slug"] for domain in modules} >= {"iam", "finance", "notifications"}
    statuses = {domain["slug"]: domain["status"] for domain in modules}
    assert {slug for slug, status in statuses.items() if status == "partial"} == {
        "iam",
        "compliance",
        "organizations",
        "finance",
        "notifications",
        "support",
    }
    assert {slug for slug, status in statuses.items() if status == "planned"} == {
        "communications",
        "analytics",
    }
    assert "active" not in statuses.values()


def test_unmigrated_finance_is_not_exposed() -> None:
    assert client.post("/api/v1/finance/transactions").status_code == 404
