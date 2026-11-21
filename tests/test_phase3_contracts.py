"""Restricted signup and returning proof contracts stay separate from business issuance."""

from fastapi.testclient import TestClient

from uvse_api.main import create_app


def test_signup_exports_restricted_setup_and_separate_returning_proofs() -> None:
    with TestClient(create_app()) as client:
        schema = client.get("/openapi.json").json()
    paths = schema["paths"]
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
    assert {
        "/api/v1/auth/login",
        "/api/v1/auth/login/totp",
        "/api/v1/auth/login/contexts",
        "/api/v1/auth/login/complete",
    } <= paths.keys()
    models = schema["components"]["schemas"]
    assert models["ContinuationResponse"]["properties"]["purpose"]["const"] == "onboarding"
    for name, purpose in (
        ("LoginChallengeResponse", "login_totp"),
        ("LoginProofResponse", "login_selection"),
    ):
        properties = models[name]["properties"]
        assert properties["purpose"]["const"] == purpose
        assert "access_token" not in properties and "refresh_token" not in properties
    business = models["AuthenticatedSessionResponse"]["properties"]
    assert business["purpose"]["const"] == "business" and "access_token" in business
    assert "receipt_id" not in business and "refresh_token" in business
    assert "/api/v1/auth/refresh" in paths


def test_finance_contract_exports_audience_scoped_minor_unit_reads() -> None:
    with TestClient(create_app()) as client:
        schema = client.get("/openapi.json").json()
    paths = schema["paths"]
    assert "/api/v1/client/finance" in paths
    assert "/api/v1/admin/finance" in paths
    client_parameters = {
        parameter["name"] for parameter in paths["/api/v1/client/finance"]["get"]["parameters"]
    }
    admin_parameters = {
        parameter["name"] for parameter in paths["/api/v1/admin/finance"]["get"]["parameters"]
    }
    assert {"cursor", "limit"} <= client_parameters
    assert {"organization_id", "cursor", "limit"} <= admin_parameters
    models = schema["components"]["schemas"]
    wallet = models["FinanceWalletView"]["properties"]
    assert wallet["currency"]["const"] == "KES"
    for field in ("posted_minor", "held_minor", "available_minor"):
        assert wallet[field]["type"] == "string"


def test_private_kyc_upload_contract_documents_supported_file_media_types() -> None:
    with TestClient(create_app()) as client:
        schema = client.get("/openapi.json").json()
    for path in (
        "/api/v1/onboarding/{audience}/kyc/documents/{document_type}",
        "/api/v1/kyc/{audience}/documents/{document_type}",
    ):
        content = schema["paths"][path]["put"]["requestBody"]["content"]
        assert {"image/jpeg", "image/png", "application/pdf"} <= content.keys()
        assert "application/octet-stream" not in content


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
