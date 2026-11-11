"""Exercise configured linters against real deprecated and modern examples."""

import json
import subprocess
import sys
from pathlib import Path
from textwrap import dedent

ROOT = Path(__file__).resolve().parents[1]


def test_ruff_rejects_only_decorated_iterator_context_managers() -> None:
    source = dedent("""\
        from collections.abc import AsyncIterator, Iterator
        from contextlib import asynccontextmanager, contextmanager


        @contextmanager
        def managed() -> Iterator[int]:
            yield 1

        @asynccontextmanager
        async def async_managed() -> AsyncIterator[int]:
            yield 1

        def plain_iterator() -> Iterator[int]:
            yield 1
    """)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--config",
            str(ROOT / "pyproject.toml"),
            "--stdin-filename",
            str(ROOT / "policy_probe.py"),
            "--output-format",
            "json",
            "-",
        ],
        input=source,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    diagnostics = json.loads(result.stdout)
    assert result.returncode == 1, result.stderr
    assert [(item["code"], item["location"]["row"]) for item in diagnostics] == [
        ("UP052", 6),
        ("UP052", 10),
    ]


def test_ruff_accepts_modern_context_managers_and_plain_iterators() -> None:
    source = dedent("""\
        from collections.abc import AsyncGenerator, AsyncIterator, Generator, Iterator
        from contextlib import asynccontextmanager, contextmanager


        @contextmanager
        def managed() -> Generator[int]:
            yield 1

        @asynccontextmanager
        async def async_managed() -> AsyncGenerator[int]:
            yield 1

        def plain_iterator() -> Iterator[int]:
            yield 1

        async def plain_async_iterator() -> AsyncIterator[int]:
            yield 1
    """)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--config",
            str(ROOT / "pyproject.toml"),
            "--stdin-filename",
            str(ROOT / "policy_probe.py"),
            "--output-format",
            "json",
            "-",
        ],
        input=source,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(result.stdout) == []


def test_pyright_treats_deprecated_api_calls_as_errors(tmp_path: Path) -> None:
    probe = tmp_path / "deprecation_probe.py"
    probe.write_text(
        dedent("""\
        from warnings import deprecated

        @deprecated("Use current_api instead")
        def old_api() -> int:
            return 1

        result = old_api()
    """),
        encoding="utf-8",
    )
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pyright",
            "--project",
            str(ROOT / "pyproject.toml"),
            "--pythonpath",
            sys.executable,
            "--outputjson",
            str(probe),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    diagnostics = json.loads(result.stdout)
    assert result.returncode == 1, result.stderr
    errors = diagnostics["generalDiagnostics"]
    assert len(errors) == 1, errors
    assert errors[0]["rule"] == "reportDeprecated"
    assert errors[0]["severity"] == "error"
