from __future__ import annotations

import re

import pytest
from conftest import _quote_database_identifier
from sqlalchemy import Engine, text


def test_disposable_database_guard_rejects_overlong_worker_identifier() -> None:
    name = f"uvse_foundation_test_gw{'1' * 100}_{'a' * 16}"

    with pytest.raises(ValueError, match="disposable test namespace"):
        _quote_database_identifier(name)


@pytest.mark.postgres
def test_pg_engine_is_a_migrated_worker_specific_disposable_database(
    pg_engine: Engine, request: pytest.FixtureRequest
) -> None:
    worker_input = getattr(request.config, "workerinput", {})
    worker_id = worker_input.get("workerid", "master")

    with pg_engine.connect() as connection:
        database_name = connection.scalar(text("SELECT current_database()"))
        schema_name = connection.scalar(text("SELECT current_schema()"))
        migration_count = connection.scalar(text("SELECT count(*) FROM alembic_version"))
        audit_count = connection.scalar(text("SELECT count(*) FROM uvse_audit_record"))

    assert isinstance(database_name, str)
    assert re.fullmatch(
        rf"uvse_foundation_test_{re.escape(worker_id)}_[0-9a-f]{{16}}", database_name
    )
    assert schema_name == "public"
    assert migration_count == 1
    assert audit_count == 0
