"""No external services are required to run smoke tests."""

from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi import Response
from fastapi.testclient import TestClient

from uvse_api.api import health
from uvse_api.core.config import Settings
from uvse_api.main import create_app

client = TestClient(create_app())


def test_liveness() -> None:
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "alive"}


def test_readiness_accepts_hcode_database_setting(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(
        "UVSE_RUNTIME_DATABASE_URL",
        "postgresql+psycopg://user:password@localhost/uvse_test",
    )
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://standard@localhost/uvse_test")
    assert Settings().database_url == ("postgresql+psycopg://standard@localhost/uvse_test")
    monkeypatch.delenv("DATABASE_URL")
    settings = Settings()
    connection = MagicMock()
    engine = MagicMock()
    engine.connect.return_value.__enter__.return_value = connection
    redis_client = MagicMock()
    redis_client.ping.return_value = True
    redis_client.__enter__.return_value = redis_client
    monkeypatch.setattr(health, "get_settings", lambda: settings)
    monkeypatch.setattr(health, "get_engine", lambda: engine)
    monkeypatch.setattr(
        health.redis.Redis,
        "from_url",
        lambda url, **kwargs: redis_client,
    )

    response = Response()
    result = health.ready(response)

    assert settings.database_url == "postgresql+psycopg://user:password@localhost/uvse_test"
    assert response.status_code == 200
    assert result == {"status": "ready"}
    connection.execute.assert_called_once()
    redis_client.ping.assert_called_once_with()


def test_domain_catalog_distinguishes_partial_signup_from_deferred_domains() -> None:
    response = client.get("/api/v1/platform/domains")
    assert response.status_code == 200
    modules = response.json()["domains"]
    assert {domain["slug"] for domain in modules} >= {"iam", "finance", "notifications"}
    statuses = {domain["slug"]: domain["status"] for domain in modules}
    assert {slug for slug, status in statuses.items() if status == "partial"} == {
        "iam",
        "compliance",
        "notifications",
    }
    assert statuses["finance"] == "planned"
    assert "active" not in statuses.values()


def test_unmigrated_finance_is_not_exposed() -> None:
    assert client.post("/api/v1/finance/transactions").status_code == 404
