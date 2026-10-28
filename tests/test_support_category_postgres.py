"""Opt-in test against a *dedicated disposable* PostgreSQL database only."""

import os
from collections.abc import Iterator
from secrets import token_hex
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import make_url

from uvse_api.core.config import Settings
from uvse_api.domains.support.categories import access, database
from uvse_api.main import create_app


@pytest.fixture
def legacy_postgres_reader() -> Iterator[Engine]:
    admin_url = os.environ.get("UVSE_PILOT_TEST_ADMIN_URL")
    if not admin_url:
        pytest.skip("Set UVSE_PILOT_TEST_ADMIN_URL to run disposable PostgreSQL tests")

    parsed = make_url(admin_url)
    if (
        parsed.get_backend_name() != "postgresql"
        or parsed.host not in {"127.0.0.1", "localhost"}
        or parsed.database != "uvse_pilot_test"
    ):
        pytest.fail("Refusing PostgreSQL fixture outside localhost/uvse_pilot_test")

    # All object names and password strings are generated locally, not user input.
    role = f"uvse_test_reader_{token_hex(6)}"
    password = token_hex(20)
    admin = create_engine(admin_url, isolation_level="AUTOCOMMIT")
    reader: Engine | None = None
    role_created = False
    table_created = False

    try:
        with admin.connect() as connection:
            already_exists = connection.execute(
                text("SELECT to_regclass('public.helpdesk_ticketcategory')")
            ).scalar()
            if already_exists is not None:
                pytest.fail("Test table already exists; refusing to replace it")

            connection.exec_driver_sql(
                f'CREATE ROLE "{role}" LOGIN PASSWORD \'{password}\''
            )
            role_created = True
            connection.exec_driver_sql(
                "CREATE TABLE public.helpdesk_ticketcategory ("
                "id UUID PRIMARY KEY, name VARCHAR(100) NOT NULL UNIQUE, "
                "description TEXT NOT NULL DEFAULT '', is_active BOOLEAN NOT NULL)"
            )
            table_created = True
            connection.execute(
                text(
                    "INSERT INTO public.helpdesk_ticketcategory (id, name, description, is_active)"
                    " VALUES (:id, :name, :description, :active)"
                ),
                [
                    {
                        "id": UUID("00000000-0000-0000-0000-000000000001"),
                        "name": "Technical",
                        "description": "Technical support",
                        "active": True,
                    },
                    {
                        "id": UUID("00000000-0000-0000-0000-000000000002"),
                        "name": "Billing",
                        "description": "",
                        "active": True,
                    },
                    {
                        "id": UUID("00000000-0000-0000-0000-000000000003"),
                        "name": "Hidden",
                        "description": "",
                        "active": False,
                    },
                ],
            )
            connection.exec_driver_sql(f'GRANT USAGE ON SCHEMA public TO "{role}"')
            connection.exec_driver_sql(
                f'GRANT SELECT ON public.helpdesk_ticketcategory TO "{role}"'
            )

        reader_url = parsed.set(username=role, password=password)
        reader = create_engine(reader_url, pool_pre_ping=True)
        yield reader
    finally:
        if reader is not None:
            reader.dispose()
        with admin.connect() as connection:
            if table_created:
                connection.exec_driver_sql("DROP TABLE public.helpdesk_ticketcategory")
            if role_created:
                connection.exec_driver_sql(f'REVOKE USAGE ON SCHEMA public FROM "{role}"')
                connection.exec_driver_sql(f'DROP ROLE "{role}"')
        admin.dispose()


@pytest.mark.postgres
def test_real_postgres_reader_enforces_acl_and_http_contract(
    monkeypatch: pytest.MonkeyPatch, legacy_postgres_reader: Engine
) -> None:
    reader = legacy_postgres_reader
    with reader.connect() as connection:
        privileges = connection.execute(
            text(
                "SELECT "
                "has_table_privilege(current_user, 'public.helpdesk_ticketcategory', 'SELECT'), "
                "has_table_privilege(current_user, 'public.helpdesk_ticketcategory', 'INSERT'), "
                "has_table_privilege(current_user, 'public.helpdesk_ticketcategory', 'UPDATE'), "
                "has_table_privilege(current_user, 'public.helpdesk_ticketcategory', 'DELETE')"
            )
        ).one()
        assert tuple(privileges) == (True, False, False, False)

    key = "test-ephemeral-postgres-probe-key-at-least-32"
    monkeypatch.setattr(
        access,
        "get_settings",
        lambda: Settings(
            _env_file=None,
            support_pilot_enabled=True,
            support_pilot_key=key,
            legacy_read_only_database_url=reader.url.render_as_string(hide_password=False),
        ),
    )
    monkeypatch.setattr(database, "get_legacy_engine", lambda: reader)

    client = TestClient(create_app())
    response = client.get(
        "/internal/migration/support/categories",
        headers={"X-UVSE-Migration-Key": key},
    )
    assert response.status_code == 200
    assert [item["name"] for item in response.json()] == ["Billing", "Technical"]
    assert len(response.json()) == 2
    assert sorted(response.json()[0]) == ["description", "id", "name"]
