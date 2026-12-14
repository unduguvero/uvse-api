"""Grow program terms and wallet debit authority are separate durable records."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from hmac import digest
from secrets import token_urlsafe
from threading import Event

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_fixed_deposits import _publish_kyc_requirement
from test_finance_lending_api import _add_recent_totp_proof
from test_grow_program_catalogue_http import _published_grow_program
from test_signup_http import Setup, _seed_contribution_client_member
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_grow_contribution_mandates, finance_requests
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.models import Membership


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


@pytest.mark.postgres
def test_recurring_mandate_requires_accepted_terms_own_wallet_and_explicit_proof(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    _, program_id = _published_grow_program(
        setup,
        pg_engine,
        mode="open",
        capacity=None,
        eligible_organization_ids=(setup.group_id,),
        recurring_contribution={
            "amount_minor": "120000",
            "frequency": "weekly",
            "first_due_at": (datetime.now(UTC) + timedelta(days=2)).isoformat(),
            "installments": 4,
        },
    )
    owner_headers, owner_id, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="recurring-mandate-owner@example.test", group_id=setup.group_id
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

    with Session(pg_engine) as session, session.begin():
        membership = session.get_one(Membership, membership_id)
        membership.group_id = None
        membership.group_parent_id = None
    wrong_cohort = setup.client.post(path, headers=_key(owner_headers), json=body)
    assert wrong_cohort.status_code == 403, wrong_cohort.text
    assert wrong_cohort.json()["error"]["code"] == "grow_program_contribution_scope_denied"
    with Session(pg_engine) as session, session.begin():
        membership = session.get_one(Membership, membership_id)
        membership.group_id = setup.group_id
        membership.group_parent_id = setup.cbo_id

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
    replacement_path = f"{path}/{replacement.json()['mandate_id']}"
    assert setup.client.delete(replacement_path, headers=owner_headers).status_code == 200

    waiting = Event()
    proceed = Event()
    original_enqueue = finance_grow_contribution_mandates.enqueue

    def pause_at_effect(session, **values):
        if values["event_type"] == "finance.grow.program_contribution_mandate.authorized":
            waiting.set()
            assert proceed.wait(5)
        return original_enqueue(session, **values)

    monkeypatch.setattr(finance_grow_contribution_mandates, "enqueue", pause_at_effect)
    with ThreadPoolExecutor(max_workers=1) as pool:
        in_flight = pool.submit(setup.client.post, path, headers=_key(owner_headers), json=body)
        try:
            assert waiting.wait(5)
            with Session(pg_engine) as session, session.begin():
                now = session.execute(select(func.clock_timestamp())).scalar_one()
                _publish_kyc_requirement(session, setup, published_at=now, notice_effective_at=now)
        finally:
            proceed.set()
        changed_policy = in_flight.result(timeout=5)
    assert changed_policy.status_code == 403, changed_policy.text
    assert changed_policy.json()["error"]["code"] == "finance_member_restricted"
    historical = setup.client.get(replacement_path, headers=owner_headers)
    assert historical.status_code == 200 and historical.json()["state"] == "revoked"

    with pg_engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_journal_batch")) == 0
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_hold")) == 0
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM uvse_audit_record WHERE resource_type='finance_grow_contribution_mandate'"
                )
            )
            == 4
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
