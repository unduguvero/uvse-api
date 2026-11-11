"""No external services are required to run smoke tests."""

from fastapi.testclient import TestClient

from uvse_api.main import create_app

client = TestClient(create_app())


def test_liveness() -> None:
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "alive"}


def test_domain_catalog_distinguishes_partial_signup_from_deferred_domains() -> None:
    response = client.get("/api/v1/platform/domains")
    assert response.status_code == 200
    modules = response.json()["domains"]
    assert {domain["slug"] for domain in modules} >= {"iam", "finance", "notifications"}
    statuses = {domain["slug"]: domain["status"] for domain in modules}
    assert {slug for slug, status in statuses.items() if status == "partial"} == {
        "iam",
        "compliance",
        "notifications",
    }
    assert statuses["finance"] == "planned"
    assert "active" not in statuses.values()


def test_unmigrated_finance_is_not_exposed() -> None:
    assert client.post("/api/v1/finance/transactions").status_code == 404
