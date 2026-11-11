"""Manual factor recovery keeps photo-ID proof outside KYC and session authority."""

from io import BytesIO

import pyotp
import pytest
from PIL import Image
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from test_returning_login_http import completed, current_totp
from test_signup_http import Setup, kyc_reviewer, private_secret
from test_signup_http import setup as setup

from uvse_api.api.journeys import application
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.recovery.models import (
    FactorRecoveryCase,
    FactorRecoveryEvidence,
    FactorRecoveryReview,
)
from uvse_api.integrations.private_storage.cipher import PrivateAssetCipher


def test_email_proof_and_encrypted_photo_id_create_a_manual_review_case(
    setup: Setup, pg_engine
) -> None:
    completed(setup, pg_engine, "client", "member")
    started = setup.client.post(
        "/api/v1/auth/factor-recovery/start",
        json={
            "email": "new@example.com",
            "password": "correct private password 123",
            "audience": "client",
        },
    )
    invalid = setup.client.post(
        "/api/v1/auth/factor-recovery/start",
        json={"email": "new@example.com", "password": "wrong password", "audience": "client"},
    )
    assert started.status_code == 200, started.text
    assert invalid.status_code == 200 and invalid.json().keys() == started.json().keys()
    assert "new@example.com" not in started.text

    with Session(pg_engine) as session:
        user_id = session.scalar(select(Identity.id).where(Identity.email == "new@example.com"))
        assert user_id is not None
        case = session.scalar(
            select(FactorRecoveryCase).where(
                FactorRecoveryCase.user_id == user_id,
                FactorRecoveryCase.state == "requested",
            )
        )
        assert case is not None
        assert started.json()["request_token"] != case.request_token_digest
        case_id = case.id
    code = private_secret(pg_engine, setup.crypto, str(case_id))

    verified = setup.client.post(
        "/api/v1/auth/factor-recovery/verify-email",
        json={"request_token": started.json()["request_token"], "code": code},
    )
    assert verified.status_code == 200, verified.text
    upload_token = verified.json()["upload_token"]

    image_bytes = BytesIO()
    Image.new("RGB", (2, 2), color=(20, 80, 140)).save(image_bytes, format="JPEG")
    raw_image = image_bytes.getvalue()
    uploaded = setup.client.post(
        "/api/v1/auth/factor-recovery/evidence",
        headers={
            "Authorization": f"Bearer {upload_token}",
            "Content-Type": "image/jpeg",
        },
        content=raw_image,
    )
    assert uploaded.status_code == 202, uploaded.text
    assert uploaded.json()["state"] == "under_review"
    assert raw_image not in uploaded.content
    assert "ciphertext" not in uploaded.text and "sha256" not in uploaded.text

    # Upload expiry only closes the unauthenticated evidence capability. It
    # must not erase or duplicate a case already waiting for manual review.
    duplicate = setup.client.post(
        "/api/v1/auth/factor-recovery/start",
        json={
            "email": "new@example.com",
            "password": "correct private password 123",
            "audience": "client",
        },
    )
    assert duplicate.status_code == 200
    assert duplicate.json().keys() == started.json().keys()

    queue = setup.client.get(
        "/api/v1/admin/factor-recovery/pending",
        params={"organization_id": str(setup.cbo_id)},
        headers=setup.admin_headers,
    )
    assert queue.status_code == 200, queue.text
    assert [item["case_id"] for item in queue.json()["cases"]] == [str(case_id)]
    group_leader, _ = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
    )
    denied_queue = setup.client.get(
        "/api/v1/admin/factor-recovery/pending",
        params={"organization_id": str(setup.cbo_id)},
        headers=group_leader,
    )
    assert denied_queue.status_code == 403, denied_queue.text
    evidence_response = setup.client.get(
        f"/api/v1/admin/factor-recovery/{case_id}/evidence", headers=setup.admin_headers
    )
    assert evidence_response.status_code == 200, evidence_response.text
    assert evidence_response.headers["cache-control"] == "no-store"
    assert Image.open(BytesIO(evidence_response.content)).size == (2, 2)
    reviewed = setup.client.post(
        f"/api/v1/admin/factor-recovery/{case_id}/review",
        headers=setup.admin_headers,
        json={
            "expected_version": queue.json()["cases"][0]["version"],
            "decision": "approved",
            "reason_code": "identity_document_verified",
        },
    )
    assert reviewed.status_code == 200, reviewed.text
    assert reviewed.json()["version"] == queue.json()["cases"][0]["version"] + 1
    stale = setup.client.post(
        f"/api/v1/admin/factor-recovery/{case_id}/review",
        headers=setup.admin_headers,
        json={
            "expected_version": queue.json()["cases"][0]["version"],
            "decision": "rejected",
            "reason_code": "documents_invalid",
        },
    )
    assert stale.status_code == 409, stale.text

    reset_proof = private_secret(pg_engine, setup.crypto, str(case_id))
    enrollment = setup.client.post(
        "/api/v1/auth/factor-recovery/enrollment",
        json={"reset_proof": reset_proof},
    )
    assert enrollment.status_code == 200, enrollment.text
    assert "secret" in enrollment.json() and "enrollment_token" in enrollment.json()
    replacement_secret = enrollment.json()["secret"]
    from uvse_api.domains.iam.mfa.models import MfaFactor

    with Session(pg_engine) as session:
        identity = session.scalar(select(Identity).where(Identity.email == "new@example.com"))
        assert identity is not None
        replacement_factor = session.scalar(
            select(MfaFactor).where(MfaFactor.user_id == identity.id)
        )
        assert replacement_factor is not None and replacement_factor.state == "cancelled"
        assert identity.security_version > 1

    verified_factor = setup.client.post(
        "/api/v1/auth/factor-recovery/enrollment/verify",
        json={
            "enrollment_token": enrollment.json()["enrollment_token"],
            "code": pyotp.TOTP(replacement_secret).now(),
        },
    )
    assert verified_factor.status_code == 200, verified_factor.text
    assert len(verified_factor.json()["recovery_codes"]) == 10
    assert "recovery_codes" not in reviewed.text
    challenge = setup.client.post(
        "/api/v1/auth/login",
        json={
            "email": "new@example.com",
            "password": "correct private password 123",
            "audience": "client",
        },
    )
    assert challenge.status_code == 200, challenge.text
    login_proof = setup.client.post(
        "/api/v1/auth/login/totp",
        json={
            "audience": "client",
            "challenge_token": challenge.json()["challenge_token"],
            "code": current_totp(pg_engine, replacement_secret),
        },
    )
    assert login_proof.status_code == 200, login_proof.text
    locked_login = setup.client.post(
        "/api/v1/auth/login/complete",
        json={
            "audience": "client",
            "proof_token": login_proof.json()["proof_token"],
            "context": login_proof.json()["preview"]["contexts"][0]["reference"],
        },
    )
    assert locked_login.status_code == 403, locked_login.text
    acknowledged = setup.client.post(
        "/api/v1/auth/factor-recovery/enrollment/acknowledge",
        json={
            "enrollment_token": enrollment.json()["enrollment_token"],
            "bundle_id": verified_factor.json()["bundle_id"],
        },
    )
    assert acknowledged.status_code == 200, acknowledged.text

    with Session(pg_engine) as session:
        case = session.scalar(select(FactorRecoveryCase).where(FactorRecoveryCase.id == case_id))
        evidence = session.scalar(
            select(FactorRecoveryEvidence).where(FactorRecoveryEvidence.case_id == case_id)
        )
        assert case is not None and case.state == "completed"
        assert (
            session.scalar(
                select(FactorRecoveryCase.id).where(
                    FactorRecoveryCase.user_id == user_id,
                    FactorRecoveryCase.id != case_id,
                    FactorRecoveryCase.state == "requested",
                )
            )
            is None
        )
        assert evidence is not None and evidence.ciphertext is not None
        assert evidence.created_at is not None
        review = session.scalar(
            select(FactorRecoveryReview).where(FactorRecoveryReview.case_id == case_id)
        )
        assert review is not None
        assert review.reviewer_id != user_id
        assert review.decision == "approved"
        with pytest.raises(SQLAlchemyError):
            session.execute(text("UPDATE uvse_factor_recovery_review SET reason_code = 'tampered'"))
        session.rollback()
        key = application.get_settings().private_asset_encryption_key
        assert key is not None
        cipher = PrivateAssetCipher(key)
        image = cipher.open_recovery(evidence.ciphertext, asset_id=evidence.id, user_id=user_id)
        assert image != raw_image
        with pytest.raises(ValueError, match="private_document_unavailable"):
            cipher.open_recovery(
                evidence.ciphertext, asset_id=evidence.id, user_id=setup.foundation_id
            )
