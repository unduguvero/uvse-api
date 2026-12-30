import runpy
from pathlib import Path
from unittest.mock import MagicMock, Mock, call

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory

from uvse_api.core.config import Settings
from uvse_api.infrastructure.database.presentation import ALEMBIC_HEAD, presentation_binding


def test_presentation_binding_pins_exact_migration_head() -> None:
    config = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    assert ScriptDirectory.from_config(config).get_heads() == [ALEMBIC_HEAD]


def test_presentation_memory_diagnostics_ignore_missing_or_unbounded_counters(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    entrypoint = Path(__file__).resolve().parents[1] / "uvse-hcode-presentation.py"
    report = runpy.run_path(str(entrypoint))["memory_diagnostics"]
    monkeypatch.setitem(report.__globals__, "MEMORY_CGROUP", tmp_path)
    assert report() == {}

    (tmp_path / "memory.peak").write_text("536870912\n")
    (tmp_path / "memory.max").write_text("max\n")
    (tmp_path / "memory.events").write_text("oom 1\noom_kill 0\nmax 42\n")
    assert report() == {"peak": 536870912, "oom": 1, "oom_kill": 0}


def test_presentation_does_not_use_a_url_from_a_stalled_migration_child(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entrypoint = Path(__file__).resolve().parents[1] / "uvse-hcode-presentation.py"
    validated_url = runpy.run_path(str(entrypoint))["validated_database_url"]
    receive, send = MagicMock(), MagicMock()
    receive.poll.return_value = True
    receive.recv.return_value = (
        "postgresql+psycopg://demo:synthetic@postgres-stage:5432/uvse_staging"
    )
    child = Mock(exitcode=None)
    child.is_alive.side_effect = [True, False]
    context = Mock()
    context.Pipe.return_value = receive, send
    context.Process.return_value = child
    monkeypatch.setitem(validated_url.__globals__, "get_context", Mock(return_value=context))

    assert validated_url() is None
    assert child.join.call_args_list == [call(timeout=6), call(timeout=6)]
    child.terminate.assert_called_once_with()
    child.close.assert_called_once_with()


def test_presentation_times_out_and_reaps_a_child_that_never_sends(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    entrypoint = Path(__file__).resolve().parents[1] / "uvse-hcode-presentation.py"
    validated_url = runpy.run_path(str(entrypoint))["validated_database_url"]
    receive, send = MagicMock(), MagicMock()
    receive.poll.return_value = False
    child = Mock(exitcode=None)
    child.is_alive.side_effect = [True, False]
    context = Mock()
    context.Pipe.return_value = receive, send
    context.Process.return_value = child
    monkeypatch.setitem(validated_url.__globals__, "get_context", Mock(return_value=context))
    monkeypatch.setitem(validated_url.__globals__, "DATABASE_STARTUP_TIMEOUT_SECONDS", 1)
    monotonic = Mock(side_effect=[100, 100.8, 101.2])
    monkeypatch.setitem(validated_url.__globals__, "time", Mock(monotonic=monotonic))

    assert validated_url() is None

    receive.poll.assert_called_once_with(pytest.approx(0.2))
    child.terminate.assert_called_once_with()
    assert child.join.call_args_list == [call(timeout=6)]
    child.close.assert_called_once_with()
    assert capsys.readouterr().err == "presentation database startup timed out\n"


def test_presentation_accepts_database_url_after_successful_child_exit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entrypoint = Path(__file__).resolve().parents[1] / "uvse-hcode-presentation.py"
    validated_url = runpy.run_path(str(entrypoint))["validated_database_url"]
    expected_url = "postgresql+psycopg://demo:synthetic@postgres-stage:5432/uvse_staging"
    receive, send = MagicMock(), MagicMock()
    receive.poll.return_value = True
    receive.recv.return_value = expected_url
    child = Mock(exitcode=0, is_alive=Mock(return_value=False))
    context = Mock()
    context.Pipe.return_value = receive, send
    context.Process.return_value = child
    monkeypatch.setitem(validated_url.__globals__, "get_context", Mock(return_value=context))
    monkeypatch.setitem(validated_url.__globals__, "DATABASE_STARTUP_TIMEOUT_SECONDS", 1)
    monkeypatch.setitem(validated_url.__globals__, "time", Mock(monotonic=Mock(return_value=100)))

    assert validated_url() == expected_url

    child.join.assert_called_once_with(timeout=1)
    child.terminate.assert_not_called()
    child.close.assert_called_once_with()


def test_presentation_does_not_accept_database_url_at_startup_deadline(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    entrypoint = Path(__file__).resolve().parents[1] / "uvse-hcode-presentation.py"
    validated_url = runpy.run_path(str(entrypoint))["validated_database_url"]
    receive, send = MagicMock(), MagicMock()
    receive.poll.return_value = True
    receive.recv.return_value = (
        "postgresql+psycopg://demo:synthetic@postgres-stage:5432/uvse_staging"
    )
    child = Mock(exitcode=0, is_alive=Mock(return_value=False))
    context = Mock()
    context.Pipe.return_value = receive, send
    context.Process.return_value = child
    monkeypatch.setitem(validated_url.__globals__, "get_context", Mock(return_value=context))
    monkeypatch.setitem(validated_url.__globals__, "DATABASE_STARTUP_TIMEOUT_SECONDS", 1)
    monotonic = Mock(side_effect=[100, 100.8, 100.81, 101])
    monkeypatch.setitem(validated_url.__globals__, "time", Mock(monotonic=monotonic))

    assert validated_url() is None

    child.join.assert_called_once_with(timeout=pytest.approx(0.19))
    child.close.assert_called_once_with()
    child.terminate.assert_not_called()
    assert capsys.readouterr().err == "presentation database startup timed out\n"


def test_presentation_does_not_accept_database_url_after_shutdown(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    entrypoint = Path(__file__).resolve().parents[1] / "uvse-hcode-presentation.py"
    validated_url = runpy.run_path(str(entrypoint))["validated_database_url"]
    receive, send = MagicMock(), MagicMock()
    receive.poll.return_value = True
    receive.recv.return_value = (
        "postgresql+psycopg://demo:synthetic@postgres-stage:5432/uvse_staging"
    )
    child = Mock(exitcode=0, is_alive=Mock(return_value=False))
    context = Mock()
    context.Pipe.return_value = receive, send
    context.Process.return_value = child
    monkeypatch.setitem(validated_url.__globals__, "get_context", Mock(return_value=context))
    monkeypatch.setitem(validated_url.__globals__, "DATABASE_STARTUP_TIMEOUT_SECONDS", 1)
    monkeypatch.setitem(validated_url.__globals__, "time", Mock(monotonic=Mock(return_value=100)))
    monkeypatch.setitem(
        validated_url.__globals__, "halt", Mock(is_set=Mock(side_effect=[False, True]))
    )

    assert validated_url() is None

    child.join.assert_not_called()
    child.close.assert_called_once_with()
    child.terminate.assert_not_called()
    assert capsys.readouterr().err == ""


@pytest.fixture
def binding(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    for name, value in {
        "UVSE_HCODE_PRESENTATION": "SYNTHETIC_KES_STAGING_ONLY",
        "UVSE_PRESENTATION_DATABASE_HOST": "postgres-stage",
        "UVSE_PRESENTATION_DATABASE_PORT": "5432",
        "UVSE_PRESENTATION_DATABASE_ROLE": "demo",
        "UVSE_PRESENTATION_PROJECT_ID": "a58e319c-fac3-4634-a96a-ee520334dd84",
        "UVSE_PRESENTATION_DATABASE_ID": "9b747ce2-077f-4cb7-9c5f-c4d9fd5319a5",
        "UVSE_PRESENTATION_DEPLOYMENT_NONCE": "47219aa1-d32a-4dbc-b792-88ef6caebd6a",
        "UVSE_PRESENTATION_PROTECTED_IDS": (
            "4b16f530-2459-436a-981d-fb1e4e0ce655,17256c15-cb1c-4796-b0bf-88982badd4a6"
        ),
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("UVSE_PRESENTATION_DATABASE_NAME", raising=False)
    return monkeypatch


def test_hcode_private_attachment_normalizes_without_changing_its_target(
    binding: pytest.MonkeyPatch,
) -> None:
    binding.setenv("UVSE_PRESENTATION_DATABASE_NAME", "db_uvse-staging")
    settings = Settings(
        environment="staging",
        database_url="postgres://demo:synthetic@postgres-stage:5432/db_uvse-staging?sslmode=disable",
    )
    url, marker = presentation_binding(settings)
    assert (url.drivername, url.host, url.port, url.database, url.username, url.query) == (
        "postgresql+psycopg",
        "postgres-stage",
        5432,
        "db_uvse-staging",
        "demo",
        {},
    )
    assert marker.startswith("unduguvero:staging-presentation:")


@pytest.mark.parametrize(
    ("database_name", "driver", "query"),
    (
        ("db_uvse-staging-other", "postgres", ""),
        ("uvse_staging", "postgres", "?sslmode=disable"),
        ("db_uvse-staging", "postgres", "?sslmode=disable&hostaddr=127.0.0.1"),
        ("db_uvse-staging", "postgresql", "?sslmode=disable"),
    ),
)
def test_target_binding_rejects_unexpected_database_and_options(
    binding: pytest.MonkeyPatch, database_name: str, driver: str, query: str
) -> None:
    binding.setenv("UVSE_PRESENTATION_DATABASE_NAME", database_name)
    settings = Settings(
        environment="staging",
        database_url=f"{driver}://demo:synthetic@postgres-stage:5432/{database_name}{query}",
    )
    with pytest.raises(ValueError, match="does not match its binding"):
        presentation_binding(settings)


def test_target_binding_denies_protected_resource_identity(binding: pytest.MonkeyPatch) -> None:
    binding.setenv("UVSE_PRESENTATION_PROJECT_ID", "4b16f530-2459-436a-981d-fb1e4e0ce655")
    settings = Settings(
        environment="staging",
        database_url="postgresql+psycopg://demo:synthetic@postgres-stage:5432/uvse_staging",
    )
    with pytest.raises(ValueError, match="Invalid presentation resource identity"):
        presentation_binding(settings)
