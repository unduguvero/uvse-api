"""Grow program terms and wallet debit authority are separate durable records."""

from datetime import UTC, datetime, timedelta
from hmac import digest
from secrets import token_urlsafe

import pytest
from fastapi import FastAPI
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_grow_program_catalogue_http import _published_grow_program
from test_signup_http import Setup, _seed_contribution_client_member
from test_signup_http import setup as setup

from uvse_api.api.journeys.finance_grow_contribution_mandates import router
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.wallet_pin.models import WalletPin


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


@pytest.mark.postgres
def test_recurring_mandate_requires_accepted_terms_own_wallet_and_explicit_proof(
    setup: Setup, pg_engine: Engine
) -> None:
    app = setup.client.app
    assert isinstance(app, FastAPI)
    app.include_router(router, prefix="/api/v1")
    _, program_id = _published_grow_program(
        setup,
        pg_engine,
        mode="open",
        capacity=None,
        recurring_contribution={
            "amount_minor": "120000",
            "frequency": "weekly",
            "first_due_at": (datetime.now(UTC) + timedelta(days=2)).isoformat(),
            "installments": 4,
        },
    )
    owner_headers, owner_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="recurring-mandate-owner@example.test"
    )
    other_headers, other_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="recurring-mandate-other@example.test"
    )
    with Session(pg_engine) as session, session.begin():
        pin_digest = digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + owner_id.bytes + b"\0" + b"123456", "sha256"
        ).hex()
        session.add(
            WalletPin(
                user_id=owner_id,
                password_hash=hash_password(pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet_id = ensure_personal_wallet(session, identity_id=owner_id).id
        other_wallet_id = ensure_personal_wallet(session, identity_id=other_id).id

    base = f"/api/v1/client/grow/program-catalogue/{program_id}"
    enrollment = setup.client.post(f"{base}/enroll", headers=_key(owner_headers))
    assert enrollment.status_code == 201, enrollment.text
    offered = enrollment.json()
    path = f"{base}/contribution-mandates"
    body = {
        "authorize_recurring_debit": True,
        "version_id": offered["version_id"],
        "terms_sha256": offered["terms_sha256"],
        "wallet_id": str(wallet_id),
        "wallet_pin": "123456",
    }
    denied = setup.client.post(path, headers=_key(owner_headers), json=body)
    assert denied.status_code == 403, denied.text
    assert denied.json()["error"]["code"] == "mfa_recent_proof_required"
    _add_recent_totp_proof(pg_engine, owner_headers)
    missing_terms = setup.client.post(path, headers=_key(owner_headers), json=body)
    assert missing_terms.status_code == 409, missing_terms.text
    assert missing_terms.json()["error"]["code"] == "grow_program_terms_acceptance_required"
    accepted = setup.client.post(
        f"{base}/terms/accept",
        headers=_key(owner_headers),
        json={
            "accepted": True,
            "version_id": offered["version_id"],
            "terms_sha256": offered["terms_sha256"],
        },
    )
    assert accepted.status_code == 201, accepted.text
    assert setup.client.get(path, headers=owner_headers).status_code == 404

    denied = setup.client.post(
        path, headers=_key(owner_headers), json={**body, "authorize_recurring_debit": False}
    )
    assert denied.status_code == 422, denied.text
    denied = setup.client.post(
        path, headers=_key(owner_headers), json={**body, "wallet_id": str(other_wallet_id)}
    )
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "finance_wallet_unavailable"
    proof = _key(owner_headers)
    granted = setup.client.post(path, headers=proof, json=body)
    assert granted.status_code == 201, granted.text
    assert granted.headers["cache-control"] == "no-store"
    mandate = granted.json()
    assert mandate["state"] == "authorized" and mandate["wallet_id"] == str(wallet_id)
    assert "wallet_pin" not in mandate
    assert setup.client.post(path, headers=proof, json=body).json() == mandate
    assert setup.client.post(path, headers=_key(owner_headers), json=body).status_code == 409
    assert setup.client.get(path, headers=owner_headers).json() == mandate

    exact = f"{path}/{mandate['mandate_id']}"
    assert setup.client.get(exact, headers=other_headers).status_code == 404
    assert setup.client.delete(exact, headers=other_headers).status_code == 404
    revoked = setup.client.delete(exact, headers=owner_headers)
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["state"] == "revoked"
    assert setup.client.delete(exact, headers=owner_headers).json() == revoked.json()
    retry = setup.client.post(path, headers=proof, json=body)
    assert retry.status_code == 201 and retry.json() == revoked.json()
    replacement = setup.client.post(path, headers=_key(owner_headers), json=body)
    assert replacement.status_code == 201, replacement.text
    assert replacement.json()["mandate_id"] != mandate["mandate_id"]

    with pg_engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_journal_batch")) == 0
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_hold")) == 0
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM uvse_audit_record WHERE resource_type='finance_grow_contribution_mandate'"
                )
            )
            == 3
        )
    with (
        pytest.raises(DBAPIError, match="single revocation"),
        pg_engine.begin() as connection,
    ):
        connection.execute(
            text(
                "UPDATE uvse_finance_grow_contribution_mandate SET terms_sha256 = :hash WHERE id = :id"
            ),
            {"id": mandate["mandate_id"], "hash": "a" * 64},
        )
