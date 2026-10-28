"""Shadow-query tests use disposable SQLite, never the real Django database."""

from collections.abc import Iterator
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.pool import StaticPool

from uvse_api.core.config import Settings
from uvse_api.domains.support.categories import access, database
from uvse_api.main import create_app

KEY = "local-test-key-at-least-thirty-two-characters"
PATH = "/internal/migration/support/categories"


@pytest.fixture
def legacy_engine() -> Iterator[Engine]:
    engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE helpdesk_ticketcategory "
                "(id TEXT PRIMARY KEY, name TEXT, description TEXT, is_active BOOLEAN)"
            )
        )
        conn.execute(
            text(
                "INSERT INTO helpdesk_ticketcategory (id, name, description, is_active) "
                "VALUES (:id, :name, :description, :is_active)"
            ),
            [
                {
                    "id": "00000000-0000-0000-0000-000000000001",
                    "name": "Technical",
                    "description": "Technical support",
                    "is_active": True,
                },
                {
                    "id": "00000000-0000-0000-0000-000000000002",
                    "name": "Billing",
                    "description": "",
                    "is_active": True,
                },
                {
                    "id": "00000000-0000-0000-0000-000000000003",
                    "name": "Hidden",
                    "description": "Inactive",
                    "is_active": False,
                },
            ],
        )
    yield engine
    engine.dispose()


def configure(
    monkeypatch: pytest.MonkeyPatch,
    *,
    enabled: bool,
    key: str | None = KEY,
    url: str | None = "sqlite+pysqlite://",
) -> None:
    monkeypatch.setattr(
        access,
        "get_settings",
        lambda: Settings(
            _env_file=None,
            support_pilot_enabled=enabled,
            support_pilot_key=key,
            legacy_read_only_database_url=url,
        ),
    )


def test_disabled_pilot_returns_404(monkeypatch: pytest.MonkeyPatch) -> None:
    configure(monkeypatch, enabled=False)
    assert TestClient(create_app()).get(PATH).status_code == 404


def test_misconfigured_pilot_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    configure(monkeypatch, enabled=True, key=None)
    assert TestClient(create_app()).get(PATH).status_code == 503


def test_credentials_are_required_and_query_parity(
    monkeypatch: pytest.MonkeyPatch,
    legacy_engine: Engine,
) -> None:
    configure(monkeypatch, enabled=True)
    monkeypatch.setattr(database, "get_legacy_engine", lambda: legacy_engine)
    client = TestClient(create_app())
    assert client.get(PATH).status_code == 401
    assert client.get(PATH, headers={"X-UVSE-Migration-Key": "wrong"}).status_code == 401
    response = client.get(PATH, headers={"X-UVSE-Migration-Key": KEY})
    assert response.status_code == 200
    assert response.json() == [
        {
            "id": "00000000-0000-0000-0000-000000000002",
            "name": "Billing",
            "description": "",
        },
        {
            "id": "00000000-0000-0000-0000-000000000001",
            "name": "Technical",
            "description": "Technical support",
        },
    ]
    assert UUID(response.json()[0]["id"]).int == 2


def test_probe_excluded_from_openapi() -> None:
    schema = TestClient(create_app()).get("/openapi.json").json()
    assert PATH not in schema["paths"]


def test_pilot_never_runs_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        access,
        "get_settings",
        lambda: Settings(
            _env_file=None,
            environment="production",
            support_pilot_enabled=True,
            support_pilot_key=KEY,
            legacy_read_only_database_url="sqlite+pysqlite://",
        ),
    )
    response = TestClient(create_app()).get(
        PATH, headers={"X-UVSE-Migration-Key": KEY}
    )
    assert response.status_code == 404
