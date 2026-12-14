"""The foundation runs without historical authentication or storage adapters."""

import os
import subprocess
import sys
from pathlib import Path
from textwrap import dedent

import pytest
from fastapi.testclient import TestClient

from uvse_api.core.config import Settings, get_settings
from uvse_api.main import create_app


def test_old_pilot_environment_cannot_restore_probe(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    old_database = tmp_path / "historical.sqlite"
    monkeypatch.setenv("ENVIRONMENT", "test")
    monkeypatch.setenv("SUPPORT_PILOT_ENABLED", "true")
    monkeypatch.setenv("SUPPORT_PILOT_KEY", "obsolete-test-key-at-least-32-characters")
    monkeypatch.setenv("LEGACY_READ_ONLY_DATABASE_URL", f"sqlite+pysqlite:///{old_database}")
    get_settings.cache_clear()
    try:
        client = TestClient(create_app(), raise_server_exceptions=False)
        response = client.get(
            "/internal/migration/support/categories",
            headers={"X-UVSE-Migration-Key": "obsolete-test-key-at-least-32-characters"},
        )
        assert response.status_code == 404
        assert not old_database.exists()
        assert (
            "/internal/migration/support/categories"
            not in client.get("/openapi.json").json()["paths"]
        )
    finally:
        get_settings.cache_clear()


def test_obsolete_settings_are_ignored(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)  # No .env file; retain the public typed Settings constructor.
    obsolete = {
        "support_pilot_enabled": True,
        "support_pilot_key": "obsolete-key",
        "legacy_read_only_database_url": "sqlite+pysqlite://",
    }
    settings = Settings(**obsolete)
    assert obsolete.keys().isdisjoint(settings.model_dump())


def test_hcode_runtime_database_url_is_accepted_without_dropping_default_name(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)  # No .env file.
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("UVSE_RUNTIME_DATABASE_URL", "postgresql+psycopg://db.example/app")
    assert Settings().database_url == "postgresql+psycopg://db.example/app"

    # A configured canonical value takes precedence over the hosted fallback.
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://default.example/app")
    assert Settings().database_url == "postgresql+psycopg://default.example/app"

    assert Settings(database_url="postgresql+psycopg://constructor.example/app").database_url == (
        "postgresql+psycopg://constructor.example/app"
    )

    # An invalid canonical binding must not silently redirect to the other database.
    monkeypatch.setenv("DATABASE_URL", "")
    assert Settings().database_url == ""
    monkeypatch.delenv("UVSE_RUNTIME_DATABASE_URL")
    monkeypatch.delenv("DATABASE_URL")
    assert Settings().database_url is None


def test_app_serves_foundation_without_historical_imports(tmp_path: Path) -> None:
    script = dedent(
        """
        import sys

        class RejectHistoricalImports:
            def find_spec(self, fullname, *args):
                blocked = (
                    "django",
                    "jwt",
                    "uvse_api.domains.iam.authentication.jwt_decoder",
                    "uvse_api.domains.iam.authentication.legacy_policy",
                    "uvse_api.domains.iam.authentication.legacy_request",
                    "uvse_api.domains.iam.authentication.legacy_routes",
                    "uvse_api.domains.iam.authentication.session_reader",
                    "uvse_api.domains.support.categories",
                )
                if any(fullname == name or fullname.startswith(name + ".") for name in blocked):
                    raise AssertionError("Historical import attempted: " + fullname)

        sys.meta_path.insert(0, RejectHistoricalImports())

        from fastapi.testclient import TestClient
        from uvse_api.main import create_app

        with TestClient(create_app()) as client:
            live = client.get("/health/live")
            assert live.status_code == 200
            assert live.json() == {"status": "alive"}
            catalog = client.get("/api/v1/platform/domains")
            assert catalog.status_code == 200
            assert {entry["slug"] for entry in catalog.json()["domains"]} >= {"iam", "finance"}
        """
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env=os.environ.copy(),
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("get", "/api/client/member/me"),
        ("get", "/api/admin/workspaces/current"),
        ("get", "/api/users/profiles/me"),
        ("post", "/api/token/pair"),
        ("post", "/api/token/refresh"),
        ("get", "/api/helpdesk/categories"),
        ("get", "/internal/migration/support/categories"),
    ],
)
def test_no_historical_auth_or_business_routes(method: str, path: str) -> None:
    with TestClient(create_app()) as client:
        assert client.request(method, path).status_code == 404
        assert path not in client.get("/openapi.json").json()["paths"]
