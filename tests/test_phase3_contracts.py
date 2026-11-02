"""The versioned signup surface is independent and never exposes business issuance."""

from fastapi.testclient import TestClient

from uvse_api.main import create_app


def test_phase3_exports_signup_contracts_without_business_token_issuance() -> None:
    with TestClient(create_app()) as client:
        paths = client.get("/openapi.json").json()["paths"]
    assert {
        "/api/v1/legal/current",
        "/api/v1/invitations/resolve",
        "/api/v1/auth/register",
        "/api/v1/auth/onboarding/resume",
        "/api/v1/onboarding/{audience}/state",
        "/api/v1/onboarding/{audience}/consent",
        "/api/v1/onboarding/{audience}/email-verification",
        "/api/v1/onboarding/{audience}/email-verification/confirm",
        "/api/v1/admin/invitations",
    } <= paths.keys()
    assert "/api/v1/auth/login" not in paths
    assert "/api/v1/auth/refresh" not in paths


def test_registration_validation_never_echoes_password_or_proof() -> None:
    password = "private-unvalidated-password"
    proof = "private-unvalidated-proof"
    with TestClient(create_app()) as client:
        response = client.post(
            "/api/v1/auth/register",
            json={"password": password, "invitation_proof": proof, "audience": "wrong"},
        )
    assert response.status_code == 422
    assert password not in response.text and proof not in response.text
    assert response.json()["error"]["code"] == "request_invalid"
    assert response.headers["cache-control"] == "no-store"
