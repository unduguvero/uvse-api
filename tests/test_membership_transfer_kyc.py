"""A governed move preserves owner KYC privacy and current financial verification."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from io import BytesIO
from secrets import token_urlsafe
from uuid import UUID

import pytest
from PIL import Image
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_finance_fixed_deposits import _publish_kyc_requirement
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_share_capital_issuer_terms import _key
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.compliance.kyc.models import KycCase
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import Organization


@pytest.mark.postgres
def test_verified_kyc_is_usable_after_same_foundation_transfer_without_sharing_documents(
    setup: Setup, pg_engine: Engine
) -> None:
    owner, owner_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="member-kyc-transfer@example.test"
    )
    origin, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    _add_recent_totp_proof(pg_engine, owner)
    _add_recent_totp_proof(pg_engine, origin)
    image = BytesIO()
    Image.new("RGB", (10, 10), "red").save(image, format="PNG")
    kyc = "/api/v1/kyc/client"
    uploaded = setup.client.put(
        f"{kyc}/documents/passport?expected_revision=0",
        headers={**owner, "Content-Type": "image/png"},
        content=image.getvalue(),
    )
    assert uploaded.status_code == 200, uploaded.text
    asset_id = uploaded.json()["documents"][0]["id"]
    submitted = setup.client.post(
        f"{kyc}/submit",
        headers=owner,
        json={
            "document_set_type": "passport",
            "passport_number": "X1234567",
            "expected_revision": uploaded.json()["revision"],
            "confirm_combined_sides": False,
        },
    )
    assert submitted.status_code == 200, submitted.text
    reviewed = setup.client.post(
        f"/api/v1/admin/kyc/{owner_id}/review",
        headers=origin,
        json={
            "decision": "verified",
            "expected_revision": submitted.json()["revision"],
            "reason_code": "documents_match",
        },
    )
    assert reviewed.status_code == 200 and reviewed.json()["status"] == "verified", reviewed.text
    with Session(pg_engine) as session, session.begin():
        branch = Organization(
            kind="branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
            name="Synthetic destination Branch",
        )
        session.add(branch)
        session.flush()
        branch_id = branch.id
        cbo = Organization(
            kind="cbo", parent_id=branch_id, parent_kind="branch", name="Synthetic destination CBO"
        )
        session.add(cbo)
        session.flush()
        cbo_id = cbo.id
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        _publish_kyc_requirement(
            session,
            replace(setup, branch_id=branch_id),
            published_at=now - timedelta(days=2),
            notice_effective_at=now - timedelta(days=1),
        )
    destination, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=branch_id, kind="branch"
    )
    _add_recent_totp_proof(pg_engine, destination)
    opened = setup.client.post(
        "/api/v1/client/community/membership-transfers",
        headers=_key(owner),
        json={
            "destination_cbo_id": str(cbo_id),
            "expected_source_version": 1,
            "confirm_existing_ownership": True,
        },
    )
    assert opened.status_code == 201, opened.text
    case = opened.json()
    path = f"/api/v1/admin/community/membership-transfers/{case['transfer_id']}/review"
    decision = {"terms_sha256": case["terms_sha256"], "decision": "approved"}
    assert setup.client.post(path, headers=origin, json=decision).status_code == 200
    moved = setup.client.post(path, headers=destination, json=decision)
    assert moved.status_code == 200 and moved.json()["state"] == "approved", moved.text
    token = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        session.add(
            IdentitySession(
                user_id=owner_id,
                audience="client",
                purpose="business",
                security_version=1,
                membership_id=UUID(moved.json()["destination_membership_id"]),
                token_digest=sha256(token.encode()).hexdigest(),
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
    current = {"Authorization": f"Bearer {token}"}
    read = setup.client.get(kyc, headers=current)
    assert read.status_code == 200 and read.json()["status"] == "verified", read.text
    assert (
        setup.client.get(f"{kyc}/documents/{asset_id}", headers=current).content == image.getvalue()
    )
    hidden = setup.client.get(f"/api/v1/kyc/admin/documents/{asset_id}", headers=destination)
    assert hidden.status_code in {403, 404}
    eligibility = "/api/v1/client/finance/eligibility"
    allowed = setup.client.get(eligibility, headers=current)
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["kyc_required"] and allowed.json()["kyc_satisfied"]
    assert not allowed.json()["restricted"]
    with Session(pg_engine) as session, session.begin():
        session.get_one(KycCase, owner_id).state = "needs_changes"
    restricted = setup.client.get(eligibility, headers=current)
    assert restricted.status_code == 200, restricted.text
    assert restricted.json()["restricted"] and restricted.json()["blockers"] == ["kyc"]
    correction = setup.client.get(kyc, headers=current).json()
    assert correction["status"] == "needs_changes"
    resubmitted = setup.client.post(
        f"{kyc}/submit",
        headers=current,
        json={
            "document_set_type": "passport",
            "passport_number": "X1234567",
            "expected_revision": correction["revision"],
            "confirm_combined_sides": False,
        },
    )
    assert resubmitted.status_code == 200, resubmitted.text
    decision = {
        "decision": "verified",
        "expected_revision": resubmitted.json()["revision"],
        "reason_code": "documents_match",
    }
    review = f"/api/v1/admin/kyc/{owner_id}/review"
    assert setup.client.post(review, headers=destination, json=decision).status_code in {403, 404}
    restored = setup.client.post(review, headers=origin, json=decision)
    assert restored.status_code == 200, restored.text
    assert setup.client.get(eligibility, headers=current).json()["kyc_satisfied"]
