"""Conservative API test selection and local CI runners."""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from time import monotonic
from typing import Literal

ROOT = Path(__file__).resolve().parents[1]
MODES = ("fast", "affected", "integration", "full-regression", "release-candidate")
VerificationMode = Literal[
    "fast", "affected", "integration", "full-regression", "release-candidate"
]
LocalCommand = Literal[
    "test-unit",
    "test-postgres",
    "test-migrations",
    "test-failed",
    "test-affected",
    "test-full",
    "benchmark-tests",
    "verify-release",
]
_MODE_RANK: dict[VerificationMode, int] = {
    "fast": 0,
    "affected": 1,
    "integration": 2,
    "full-regression": 3,
    "release-candidate": 4,
}
_CI_CHECKS = {
    "affected": ("AFFECTED_EXPECTED", "AFFECTED_RESULT"),
    "compatibility": ("COMPATIBILITY_EXPECTED", "COMPATIBILITY_RESULT"),
    "full regression": ("FULL_EXPECTED", "FULL_RESULT"),
    "release regression": ("RELEASE_EXPECTED", "RELEASE_RESULT"),
}
_HEALTH_PATHS = {"src/uvse_api/api/health.py", "tests/test_health.py"}
_HEALTH_TEST = "tests/test_health.py"
_COMPATIBILITY_PREFIXES = (
    "src/uvse_api/",
    "alembic/",
)
_COMPATIBILITY_FILES = {
    ".github/workflows/ci.yml",
    "alembic.ini",
    "pyproject.toml",
    "uv.lock",
    "tests/test_foundation_migrations.py",
    "tests/test_refresh_migrations.py",
    "tests/test_signup_http.py",
}
_MIGRATION_TESTS = (
    "tests/test_foundation_migrations.py",
    "tests/test_refresh_migrations.py",
    "tests/test_onboarding_binding.py::test_actual_migration_backfills_only_one_proved_original_source",
)
_COMPATIBILITY_TESTS = (
    "tests/test_foundation_migrations.py",
    "tests/test_signup_http.py",
)


@dataclass(frozen=True, slots=True)
class Selection:
    mode: VerificationMode
    test_paths: list[str]
    run_compatibility: bool
    reason: str


def validate_ci_results(
    classify_result: str,
    scope_mode: str,
    fast_result: str,
    expected: dict[str, str],
    results: dict[str, str],
) -> list[str]:
    """Validate the classifier-selected jobs and reject unexpected executed failures."""
    failures: list[str] = []
    if classify_result != "success":
        failures.append(f"Scope classification result: {classify_result}")
    if scope_mode not in MODES:
        failures.append(f"Invalid or missing verification mode: {scope_mode}")
    if fast_result != "success":
        failures.append(f"Fast checks result: {fast_result}")

    for label, (expected_key, result_key) in _CI_CHECKS.items():
        selected = expected.get(expected_key)
        result = results.get(result_key)
        if selected not in {"true", "false"}:
            failures.append(f"Missing or invalid required-check selection: {selected}")
        elif selected == "true" and result != "success":
            failures.append(f"{label} was required but finished as {result}")
        elif selected == "false" and result not in {"success", "skipped"}:
            failures.append(f"Unselected {label} finished unexpectedly as {result}")
    return failures


def _verify_command() -> int:
    expected = {key: os.environ.get(key, "") for key, _ in _CI_CHECKS.values()}
    results = {key: os.environ.get(key, "") for _, key in _CI_CHECKS.values()}
    failures = validate_ci_results(
        os.environ.get("CLASSIFY_RESULT", ""),
        os.environ.get("SCOPE_MODE", ""),
        os.environ.get("FAST_RESULT", ""),
        expected,
        results,
    )
    if failures:
        print("\n".join(failures), file=sys.stderr)
        return 1
    print("Classifier-selected verification jobs completed successfully.")
    return 0


def _normalize_paths(paths: Sequence[str]) -> list[str]:
    return sorted({path.replace("\\", "/").removeprefix("./") for path in paths if path})


def _is_documentation(path: str) -> bool:
    if path.startswith("docs/"):
        return True
    return path in {"README.md", "CHANGELOG.md", "CONTRIBUTING.md"} or path.startswith(
        ("README.", "CHANGELOG.", "CONTRIBUTING.")
    )


def _requires_compatibility(paths: Sequence[str]) -> bool:
    if paths and set(paths) <= _HEALTH_PATHS:
        return False
    return any(
        path in _COMPATIBILITY_FILES or path.startswith(_COMPATIBILITY_PREFIXES) for path in paths
    )


def classify_changes(
    paths: Sequence[str],
    requested_mode: VerificationMode | None = None,
    release_candidate: bool = False,
) -> Selection:
    """Choose the smallest scope with known coverage; unknown paths select full regression."""
    normalized = _normalize_paths(paths)
    compatibility = _requires_compatibility(normalized)

    if release_candidate:
        automatic: VerificationMode = "release-candidate"
        reason = "release candidate requires complete PostgreSQL 16 and 17 evidence"
        compatibility = False
    elif not normalized:
        automatic = "full-regression"
        reason = "no changed paths were available; fail closed"
    elif all(_is_documentation(path) for path in normalized):
        automatic = "fast"
        reason = "documentation-only change; run fast deterministic checks"
    elif set(normalized) <= _HEALTH_PATHS:
        automatic = "affected"
        reason = "isolated health endpoint change expands to its smoke tests"
    else:
        automatic = "full-regression"
        reason = "runtime, test, shared, or unclassified change requires full regression"

    selected = automatic
    if requested_mode is not None:
        if requested_mode not in _MODE_RANK:
            raise ValueError(f"unsupported verification mode: {requested_mode}")
        if _MODE_RANK[requested_mode] > _MODE_RANK[selected]:
            selected = requested_mode
            reason = f"operator requested broader {requested_mode} verification"

    if selected == "integration":
        compatibility = True
    if selected == "release-candidate":
        compatibility = False

    test_paths = [_HEALTH_TEST] if selected == "affected" else []
    return Selection(selected, test_paths, compatibility, reason)


def checked_test_database_url(raw: str) -> str:
    """Reject non-disposable targets before the local runner opens a connection."""
    from sqlalchemy.engine import make_url

    if any(
        os.environ.get(name)
        for name in ("PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGSYSCONFDIR")
    ):
        raise ValueError("test database refuses environment routing overrides")
    url = make_url(raw)
    if (
        url.get_backend_name() != "postgresql"
        or url.host not in {"localhost", "127.0.0.1"}
        or url.database != "uvse_foundation_test"
        or url.query
    ):
        raise ValueError(
            "test database must be localhost/uvse_foundation_test without query overrides"
        )
    return raw


def _postgres_major(raw: str) -> int:
    from sqlalchemy import create_engine, text
    from sqlalchemy.pool import NullPool

    checked_test_database_url(raw)
    engine = create_engine(raw, poolclass=NullPool, connect_args={"connect_timeout": 5})
    try:
        with engine.connect() as connection:
            version = connection.scalar(text("SELECT current_setting('server_version_num')"))
    finally:
        engine.dispose()
    if not isinstance(version, str) or not version.isdigit():
        raise ValueError("could not identify disposable PostgreSQL server version")
    return int(version) // 10000


def _pytest_command(
    *,
    paths: Sequence[str] = (),
    marker: str | None = None,
    workers: int | None = None,
    dist: str = "load",
    last_failed: bool = False,
) -> list[str]:
    command = [sys.executable, "-m", "pytest", "-q"]
    worker_count = workers
    if worker_count is None:
        worker_count = int(os.environ.get("UVSE_PYTEST_WORKERS", "2"))
    if worker_count < 0:
        raise ValueError("pytest worker count must be zero or greater")
    if worker_count:
        command.extend(["-n", str(worker_count), "--dist", dist])
    if marker is not None:
        command.extend(["-m", marker])
    if last_failed:
        command.append("--lf")
    junit_path = os.environ.get("UVSE_PYTEST_JUNIT")
    if junit_path:
        command.append(f"--junitxml={junit_path}")
    command.extend(paths)
    return command


def _run_pytest(
    *,
    paths: Sequence[str] = (),
    marker: str | None = None,
    workers: int | None = None,
    dist: str = "load",
    last_failed: bool = False,
    database_url: str | None = None,
) -> int:
    command = _pytest_command(
        paths=paths, marker=marker, workers=workers, dist=dist, last_failed=last_failed
    )
    environment = os.environ.copy()
    if database_url is not None:
        environment["UVSE_TEST_DATABASE_URL"] = checked_test_database_url(database_url)
    print(f"$ {shlex.join(command)}", flush=True)
    return subprocess.run(command, cwd=ROOT, env=environment, check=False).returncode


def _required_database_url() -> str:
    raw = os.environ.get("UVSE_TEST_DATABASE_URL")
    if not raw:
        raise ValueError(
            "UVSE_TEST_DATABASE_URL is required; use only a fresh disposable localhost database"
        )
    return checked_test_database_url(raw)


def _git_changed_paths(
    base: str | None,
    head: str | None,
    three_dot: bool,
    include_worktree: bool = False,
) -> list[str]:
    if not base or not head:
        return []
    if include_worktree:
        result = subprocess.run(
            ["git", "diff", "--name-only", base, "--"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        untracked = subprocess.run(
            ["git", "ls-files", "--others", "--exclude-standard"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode or untracked.returncode:
            return []
        return sorted(set(result.stdout.splitlines()) | set(untracked.stdout.splitlines()))
    separator = "..." if three_dot else ".."
    result = subprocess.run(
        ["git", "diff", "--name-only", f"{base}{separator}{head}"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode:
        return []
    return result.stdout.splitlines()


def _write_github_output(selection: Selection, output_file: str | None) -> None:
    if output_file is None:
        return
    # The release matrix runs the full suite on each supported PostgreSQL version.
    full = selection.mode == "full-regression"
    candidate = selection.mode == "release-candidate"
    affected = selection.mode == "affected"
    compatibility_versions = ["16", "17"] if selection.mode == "integration" else ["16"]
    summary = selection.reason.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    lines = [
        f"mode={selection.mode}",
        f"run_affected={str(affected).lower()}",
        f"run_compatibility={str(selection.run_compatibility).lower()}",
        f"run_full_regression={str(full).lower()}",
        f"run_release_candidate={str(candidate).lower()}",
        f"compatibility_versions={json.dumps(compatibility_versions, separators=(',', ':'))}",
        f"reason={summary}",
        f"test_paths_json={json.dumps(selection.test_paths, separators=(',', ':'))}",
        f"selection_json={json.dumps(asdict(selection), separators=(',', ':'))}",
    ]
    with Path(output_file).open("a", encoding="utf-8") as output:
        output.write("\n".join(lines) + "\n")


def _classify_command(arguments: argparse.Namespace) -> int:
    paths = _git_changed_paths(arguments.base, arguments.head, arguments.three_dot)
    if not paths and arguments.paths_file is not None:
        paths = Path(arguments.paths_file).read_text(encoding="utf-8").splitlines()
    requested = arguments.requested_mode
    selection = classify_changes(
        paths,
        requested_mode=requested,
        release_candidate=arguments.release_candidate,
    )
    print(json.dumps(asdict(selection), indent=2))
    _write_github_output(selection, arguments.output)
    return 0


def _run_mode(mode: VerificationMode, workers: int | None, dist: str) -> int:
    print(f"Verification mode: {mode}", flush=True)
    if mode == "fast":
        return _run_pytest(marker="not database and not migration", workers=workers, dist=dist)
    if mode == "affected":
        selected_tests = os.environ.get("UVSE_AFFECTED_TESTS_JSON")
        if selected_tests is not None:
            decoded = json.loads(selected_tests)
            if not isinstance(decoded, list) or any(
                not isinstance(path, str) or path != _HEALTH_TEST for path in decoded
            ):
                raise ValueError("affected test paths must come from the safe selection allowlist")
            selection = Selection(
                "affected", decoded, False, "using the classifier's expanded test-path output"
            )
        else:
            base = os.environ.get("UVSE_AFFECTED_BASE", "origin/develop")
            head = os.environ.get("UVSE_AFFECTED_HEAD", "HEAD")
            paths = _git_changed_paths(base, head, three_dot=True, include_worktree=True)
            selection = classify_changes(paths)
        print(f"Selection: {selection.reason}", flush=True)
        if selection.mode == "fast":
            print("Documentation-only change; no tests selected.", flush=True)
            return 0
        if selection.mode == "affected":
            if not selection.test_paths:
                raise ValueError("affected selection produced no explicit test paths")
            return _run_pytest(paths=selection.test_paths, workers=workers, dist=dist)
        if selection.run_compatibility and selection.mode == "integration":
            return _run_mode("integration", workers, dist)
        print("Fail-closed selection requires full PostgreSQL regression.", flush=True)
        return _run_mode("full-regression", workers, dist)
    if mode == "integration":
        return _run_pytest(
            paths=_COMPATIBILITY_TESTS,
            marker="postgres",
            workers=workers,
            dist=dist,
            database_url=_required_database_url(),
        )
    if mode == "full-regression":
        return _run_pytest(workers=workers, dist=dist, database_url=_required_database_url())
    if mode == "release-candidate":
        urls = {
            16: os.environ.get("UVSE_TEST_DATABASE_URL_PG16"),
            17: os.environ.get("UVSE_TEST_DATABASE_URL_PG17"),
        }
        for version, raw in urls.items():
            if not raw:
                raise ValueError(
                    f"UVSE_TEST_DATABASE_URL_PG{version} is required for release verification"
                )
            actual = _postgres_major(raw)
            if actual != version:
                raise ValueError(
                    f"expected PostgreSQL {version}; disposable target is PostgreSQL {actual}"
                )
        for version in (16, 17):
            print(f"Full warning-strict regression on PostgreSQL {version}", flush=True)
            result = _run_pytest(
                workers=workers,
                dist=dist,
                database_url=urls[version],
            )
            if result:
                return result
        return 0
    raise ValueError(f"unsupported verification mode: {mode}")


def _run_command(arguments: argparse.Namespace) -> int:
    mode: LocalCommand = arguments.mode
    if mode == "test-unit":
        return _run_pytest(marker="not database and not migration", workers=arguments.workers)
    if mode == "test-postgres":
        return _run_pytest(
            marker="database",
            workers=arguments.workers,
            database_url=_required_database_url(),
        )
    if mode == "test-migrations":
        return _run_pytest(
            paths=_MIGRATION_TESTS,
            marker="migration",
            workers=arguments.workers,
            database_url=_required_database_url(),
        )
    if mode == "test-failed":
        return _run_pytest(last_failed=True, workers=arguments.workers)
    if mode == "test-affected":
        os.environ["UVSE_AFFECTED_BASE"] = arguments.base or "origin/develop"
        os.environ["UVSE_AFFECTED_HEAD"] = arguments.head or "HEAD"
        return _run_mode("affected", arguments.workers, "load")
    if mode == "test-full":
        return _run_mode("full-regression", arguments.workers, "load")
    if mode == "verify-release":
        return _run_mode("release-candidate", arguments.workers, "load")
    if mode == "benchmark-tests":
        raw = _required_database_url()
        for worker_count in (0, 2, 4):
            started = monotonic()
            result = _run_pytest(
                paths=_COMPATIBILITY_TESTS,
                marker="postgres",
                workers=worker_count,
                dist="load",
                database_url=raw,
            )
            elapsed = monotonic() - started
            print(
                json.dumps(
                    {
                        "workers": worker_count,
                        "elapsed_seconds": round(elapsed, 2),
                        "exit_code": result,
                    }
                ),
                flush=True,
            )
            if result:
                return result
        return 0
    raise ValueError(f"unsupported local command: {mode}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    classify = subparsers.add_parser("classify", help="classify a git change into a CI tier")
    classify.add_argument("--base")
    classify.add_argument("--head")
    classify.add_argument("--three-dot", action="store_true")
    classify.add_argument("--paths-file")
    classify.add_argument("--requested-mode", choices=MODES)
    classify.add_argument("--release-candidate", action="store_true")
    classify.add_argument("--output")
    run = subparsers.add_parser("run", help="run a local CI test-selection mode")
    run.add_argument("mode", choices=MODES)
    run.add_argument("--workers", type=int)
    run.add_argument("--dist", default="load")
    local = subparsers.add_parser("local", help="run a named developer command")
    local.add_argument(
        "mode",
        choices=(
            "test-unit",
            "test-postgres",
            "test-migrations",
            "test-failed",
            "test-affected",
            "test-full",
            "benchmark-tests",
            "verify-release",
        ),
    )
    local.add_argument("--base")
    local.add_argument("--head")
    local.add_argument("--workers", type=int)
    subparsers.add_parser("verify", help="validate classifier-selected GitHub Actions jobs")
    return parser


def main() -> int:
    arguments = build_parser().parse_args()
    try:
        if arguments.command == "classify":
            return _classify_command(arguments)
        if arguments.command == "run":
            mode: VerificationMode = arguments.mode
            return _run_mode(mode, arguments.workers, arguments.dist)
        if arguments.command == "local":
            return _run_command(arguments)
        if arguments.command == "verify":
            return _verify_command()
        raise ValueError(f"unsupported command: {arguments.command}")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"CI selection error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
