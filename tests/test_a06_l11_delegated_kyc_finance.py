"""Branch KYC requirements, delegated CBO review, and finance eligibility integration."""

from datetime import timedelta
from io import BytesIO
from uuid import UUID, uuid4

import pytest
from PIL import Image
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.policies.models import (
    FinanceEligibilityMemberSnapshot,
    FinanceEligibilityPolicy,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.models import Organization


@pytest.mark.postgres
def test_branch_kyc_requirement_cbo_admin_review_clears_exact_member_finance_blocker(
    setup: Setup, pg_engine: Engine
) -> None:
    member_headers, member_id, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="a06-l11-kyc-subject@example.test"
    )
    member_uuid = UUID(str(member_id))

    image = BytesIO()
    Image.new("RGB", (10, 10), "blue").save(image, format="PNG")
    uploaded = setup.client.put(
        "/api/v1/kyc/client/documents/passport?expected_revision=0",
        headers={**member_headers, "Content-Type": "image/png"},
        content=image.getvalue(),
    )
    assert uploaded.status_code == 200, uploaded.text
    submitted = setup.client.post(
        "/api/v1/kyc/client/submit",
        headers=member_headers,
        json={
            "document_set_type": "passport",
            "passport_number": "SYNTHETIC-PASSPORT-001",
            "expected_revision": uploaded.json()["revision"],
            "confirm_combined_sides": False,
        },
    )
    assert submitted.status_code == 200, submitted.text
    assert submitted.json()["status"] == "pending_verification"

    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        administrator = session.scalars(
            select(Identity).where(Identity.email == "admin@example.com")
        ).one()
        policy_id = uuid4()
        created_audit = append_audit(
            session,
            actor_type="user",
            actor_id=administrator.id,
            action="finance.eligibility_policy.draft.created",
            resource_type="finance_eligibility_policy",
            resource_id=policy_id,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "a06_l11_delegated_kyc_regression"},
        )
        published_at = now - timedelta(days=3)
        notice_effective_at = now - timedelta(days=2)
        published_audit = append_audit(
            session,
            actor_type="user",
            actor_id=administrator.id,
            action="finance.eligibility_policy.published",
            resource_type="finance_eligibility_policy",
            resource_id=policy_id,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "a06_l11_delegated_kyc_regression"},
        )
        session.add(
            FinanceEligibilityPolicy(
                id=policy_id,
                branch_organization_id=setup.branch_id,
                version=1,
                state="published",
                kyc_required=True,
                activation_fee_required=False,
                grace_period_seconds=0,
                notice_effective_at=notice_effective_at,
                created_by=administrator.id,
                created_audit_record_id=created_audit.id,
                published_audit_record_id=published_audit.id,
                published_at=published_at,
                effective_at=notice_effective_at,
            )
        )
        notice_id = NotificationInboxService(session).enqueue(
            NotificationEvent(
                event_id=published_audit.id,
                recipient_id=member_uuid,
                audience=Audience.CLIENT,
                notice_kind="finance.policy.changed",
                resource_type="finance_eligibility_policy",
                resource_id=policy_id,
                organization_id=setup.branch_id,
            ),
            audit_record_id=published_audit.id,
        )
        session.add(
            FinanceEligibilityMemberSnapshot(
                policy_id=policy_id,
                branch_organization_id=setup.branch_id,
                membership_id=membership_id,
                member_user_id=member_uuid,
                cbo_organization_id=setup.cbo_id,
                kyc_required=True,
                activation_fee_required=False,
                grace_period_seconds=0,
                notice_effective_at=notice_effective_at,
                effective_at=notice_effective_at,
                notified_at=published_at,
                notification_inbox_item_id=notice_id,
            )
        )
        sibling_cbo = Organization(
            kind="cbo",
            parent_id=setup.branch_id,
            parent_kind="branch",
            name="Synthetic sibling CBO for KYC scope test",
        )
        session.add(sibling_cbo)
        session.flush()
        sibling_cbo_id = sibling_cbo.id

    eligibility_before = setup.client.get(
        "/api/v1/client/finance/eligibility", headers=member_headers
    )
    assert eligibility_before.status_code == 200, eligibility_before.text
    assert eligibility_before.json()["restricted"] is True
    assert eligibility_before.json()["blockers"] == ["kyc"]

    sibling_admin, _ = kyc_reviewer(
        pg_engine, role="cbo_admin", organization_id=sibling_cbo_id, kind="cbo"
    )
    denied = setup.client.post(
        f"/api/v1/admin/kyc/{member_id}/review",
        headers=sibling_admin,
        json={
            "decision": "verified",
            "expected_revision": submitted.json()["revision"],
            "reason_code": "documents_match",
        },
    )
    assert denied.status_code == 403, denied.text
    assert denied.json()["error"]["code"] == "access_denied"

    cbo_admin, _ = kyc_reviewer(
        pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo"
    )
    reviewed = setup.client.post(
        f"/api/v1/admin/kyc/{member_id}/review",
        headers=cbo_admin,
        json={
            "decision": "verified",
            "expected_revision": submitted.json()["revision"],
            "reason_code": "documents_match",
        },
    )
    assert reviewed.status_code == 200, reviewed.text
    assert reviewed.json()["status"] == "verified"
    assert reviewed.json()["revision"] == submitted.json()["revision"] + 1

    eligibility_after = setup.client.get(
        "/api/v1/client/finance/eligibility", headers=member_headers
    )
    assert eligibility_after.status_code == 200, eligibility_after.text
    assert eligibility_after.json()["restricted"] is False
    assert eligibility_after.json()["blockers"] == []

    replay = setup.client.post(
        f"/api/v1/admin/kyc/{member_id}/review",
        headers=cbo_admin,
        json={
            "decision": "verified",
            "expected_revision": submitted.json()["revision"],
            "reason_code": "documents_match",
        },
    )
    assert replay.status_code == 409, replay.text
    assert replay.json()["error"]["code"] == "kyc_revision_conflict"
    assert "SYNTHETIC-PASSPORT-001" not in reviewed.text
    assert "ciphertext" not in reviewed.text
