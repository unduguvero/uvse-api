"""No external services are required to run smoke tests."""

from fastapi.testclient import TestClient

from uvse_api.main import create_app

client = TestClient(create_app())


def test_liveness() -> None:
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "alive"}


def test_planned_domains() -> None:
    response = client.get("/api/v1/platform/domains")
    assert response.status_code == 200
    modules = response.json()["domains"]
    assert {domain["slug"] for domain in modules} >= {"iam", "finance", "notifications"}
    assert all(domain["status"] == "planned" for domain in modules)


def test_unmigrated_finance_is_not_exposed() -> None:
    assert client.post("/api/v1/finance/transactions").status_code == 404
