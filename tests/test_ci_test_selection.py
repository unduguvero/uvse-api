from __future__ import annotations

import runpy
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from conftest import _markers_for_test

ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = runpy.run_path(str(ROOT / "scripts" / "ci_test_selection.py"))
classify_changes: Callable[..., Any] = _SCRIPT["classify_changes"]
checked_test_database_url: Callable[..., Any] = _SCRIPT["checked_test_database_url"]
write_github_output: Callable[..., Any] = _SCRIPT["_write_github_output"]


@pytest.mark.parametrize(
    ("paths", "mode", "tests", "compatibility"),
    [
        (["docs/operations/runbook.md", "README.md"], "fast", [], False),
        (
            ["src/uvse_api/api/health.py"],
            "affected",
            ["tests/test_health.py"],
            False,
        ),
        (
            ["tests/test_health.py"],
            "affected",
            ["tests/test_health.py"],
            False,
        ),
    ],
)
def test_safe_changes_select_the_smallest_verified_scope(
    paths: list[str], mode: str, tests: list[str], compatibility: bool
) -> None:
    selection = classify_changes(paths)

    assert selection.mode == mode
    assert selection.test_paths == tests
    assert selection.run_compatibility == compatibility


@pytest.mark.parametrize(
    "path",
    [
        "alembic/versions/2026_add_index.py",
        "src/uvse_api/domains/iam/sessions/service.py",
        "src/uvse_api/domains/finance/ledger/service.py",
        "src/uvse_api/core/settings.py",
        "src/uvse_api/infrastructure/security/tokens.py",
    ],
)
def test_sensitive_and_shared_changes_require_full_regression(path: str) -> None:
    selection = classify_changes([path])

    assert selection.mode == "full-regression"


@pytest.mark.parametrize(
    "path",
    [
        "alembic/versions/2026_add_index.py",
        "src/uvse_api/api/journeys/signup.py",
        "uv.lock",
    ],
)
def test_database_and_backend_contract_changes_run_postgres_compatibility(path: str) -> None:
    selection = classify_changes([path])

    assert selection.mode == "full-regression"
    assert selection.run_compatibility is True


@pytest.mark.parametrize("paths", [[], ["unclassified/tooling/change.py"]])
def test_missing_or_unknown_changes_fail_closed(paths: list[str]) -> None:
    selection = classify_changes(paths)

    assert selection.mode == "full-regression"
    assert selection.reason


def test_user_requested_mode_can_only_broaden_automatic_selection() -> None:
    selection = classify_changes(["docs/operations/runbook.md"], requested_mode="integration")

    assert selection.mode == "integration"
    assert selection.run_compatibility is True

    protected = classify_changes(
        ["src/uvse_api/domains/finance/ledger/service.py"], requested_mode="fast"
    )
    assert protected.mode == "full-regression"


def test_release_candidate_runs_full_supported_database_versions(tmp_path: Path) -> None:
    selection = classify_changes(["docs/runbook.md"], release_candidate=True)

    assert selection.mode == "release-candidate"
    assert selection.run_compatibility is False
    output = tmp_path / "github-output.txt"
    write_github_output(selection, str(output))
    flags = set(output.read_text(encoding="utf-8").splitlines())
    assert "run_release_candidate=true" in flags
    assert "run_full_regression=false" in flags


def test_classifier_outputs_keep_compatibility_matrix_explicit(tmp_path: Path) -> None:
    selection = classify_changes(["docs/runbook.md"], requested_mode="integration")
    output = tmp_path / "github-output.txt"

    write_github_output(selection, str(output))

    assert "mode=integration" in output.read_text(encoding="utf-8")
    assert 'compatibility_versions=["16","17"]' in output.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "raw",
    [
        "postgresql+psycopg://user@remote/uvse_foundation_test",
        "postgresql+psycopg://user@localhost/application",
        "postgresql+psycopg://user@localhost/uvse_foundation_test?host=remote",
    ],
)
def test_cli_database_guard_rejects_unsafe_targets(raw: str) -> None:
    with pytest.raises(ValueError, match="localhost/uvse_foundation_test"):
        checked_test_database_url(raw)


def test_fixture_closure_marks_database_and_migration_requirements() -> None:
    assert _markers_for_test(
        ["setup", "pg_engine"], Path("tests/test_refresh.py"), "test_refresh"
    ) == ("database",)
    assert _markers_for_test(
        ["pg_engine"], Path("tests/test_refresh_migrations.py"), "test_upgrade"
    ) == ("database", "migration")
    assert _markers_for_test(
        ["pg_engine"], Path("tests/test_onboarding_binding.py"), "test_actual_migration_upgrade"
    ) == ("database", "migration")
    assert _markers_for_test([], Path("tests/test_refresh_migrations.py"), "test_guard") == ()
