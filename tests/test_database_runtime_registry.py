"""Runtime database entry points register every owned ORM table."""

import os
import subprocess
import sys


def test_get_engine_registers_owned_models_before_database_work() -> None:
    script = """
from uvse_api.infrastructure.database.base import Base
from uvse_api.infrastructure.database.session import get_engine

engine = get_engine()
assert "uvse_finance_request" in Base.metadata.tables
assert "uvse_organization" in Base.metadata.tables
assert "uvse_durable_job" in Base.metadata.tables
assert "uvse_durable_schedule" in Base.metadata.tables
assert "uvse_finance_eligibility_policy" in Base.metadata.tables
engine.dispose()
"""
    environment = os.environ.copy()
    environment["DATABASE_URL"] = "postgresql+psycopg://postgres@127.0.0.1:5544/registry_probe"
    environment.pop("ENV_FILE", None)
    subprocess.run(
        [sys.executable, "-c", script],
        check=True,
        cwd=os.getcwd(),
        env=environment,
        capture_output=True,
        text=True,
    )
