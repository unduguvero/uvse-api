"""Migrated IAM HTTP routes are intentionally not registered by this stage."""

from fastapi.testclient import TestClient

from uvse_api.main import create_app


def test_no_legacy_authentication_routes_on_new_api() -> None:
    client = TestClient(create_app())
    assert client.get("/api/client/member/me").status_code == 404
    assert client.get("/api/admin/workspaces/current").status_code == 404
    assert client.get("/api/users/profiles/me").status_code == 404


def test_no_legacy_business_routes_in_openapi() -> None:
    routes = TestClient(create_app()).get("/openapi.json").json()["paths"]
    assert "/api/client/member/me" not in routes
    assert "/api/admin/workspaces/current" not in routes
    assert "/api/users/profiles/me" not in routes
