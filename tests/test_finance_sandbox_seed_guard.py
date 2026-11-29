import runpy
from pathlib import Path

import pytest

seed_target = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "scripts/e2e/seed_database.py")
)
validate_seed_target = seed_target.get("validate_seed_target")
sandbox_url = "postgresql+psycopg://uvse_localprod:test@postgres:5432/uvse_finance_sandbox"


def test_finance_sandbox_seed_target_accepts_only_local_staging_with_explicit_opt_in() -> None:
    assert callable(validate_seed_target)
    validate_seed_target("staging", sandbox_url, finance_sandbox=True, allow_sandbox_seed=True)


@pytest.mark.parametrize(
    ("environment", "url", "opt_in"),
    [
        ("production", sandbox_url, True),
        ("staging", sandbox_url, False),
        ("staging", sandbox_url.replace("postgres:5432", "db.example.invalid:5432"), True),
        ("staging", sandbox_url.replace("uvse_finance_sandbox", "uvse_localprod"), True),
        ("staging", sandbox_url.replace("uvse_finance_sandbox", "uvse_e2e"), True),
        ("staging", sandbox_url + "?host=somewhere-else", True),
    ],
)
def test_finance_sandbox_seed_target_rejects_other_databases_and_environment(
    environment: str, url: str, opt_in: bool
) -> None:
    assert callable(validate_seed_target)
    with pytest.raises(SystemExit, match="Refusing to seed"):
        validate_seed_target(environment, url, finance_sandbox=True, allow_sandbox_seed=opt_in)
