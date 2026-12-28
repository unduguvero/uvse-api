"""No external services are required to run smoke tests."""

from unittest.mock import patch

import pytest
import redis
from fastapi.testclient import TestClient
from sqlalchemy.exc import ArgumentError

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
