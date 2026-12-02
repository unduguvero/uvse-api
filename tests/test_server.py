import pytest

from uvse_api import server


def test_server_binds_the_platform_port_without_logging_callback_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PORT", "8198")
    calls: list[tuple[str, str, int, bool]] = []

    def run(app: str, *, host: str, port: int, access_log: bool) -> None:
        calls.append((app, host, port, access_log))

    monkeypatch.setattr(server.uvicorn, "run", run)
    server.main()
    assert calls == [("uvse_api.main:app", "0.0.0.0", 8198, False)]


def test_server_preserves_the_local_compose_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PORT", raising=False)
    assert server.get_port() == 8000


@pytest.mark.parametrize("value", ("0", "65536", "８０００", " 8000", "-1", "", "9" * 5000))
def test_server_rejects_invalid_assigned_ports(value: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PORT", value)
    with pytest.raises(ValueError, match="PORT must be an integer from 1 through 65535"):
        server.get_port()
