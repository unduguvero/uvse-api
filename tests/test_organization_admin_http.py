"""Scoped organization changes preserve lifecycle and audit invariants."""

from sqlalchemy import select
from sqlalchemy.orm import Session
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.organizations.models import Organization


def test_admin_updates_organization_with_revision_and_idempotency(setup: Setup, pg_engine) -> None:
    key = "organization-update-group-key-01"
    body = {
        "expected_version": 1,
        "name": "Mwangaza Group",
        "contact_name": "Community Desk",
        "contact_email": "community@example.com",
        "contact_phone": "+254700000001",
        "contact_public": True,
    }
    path = f"/api/v1/admin/organizations/{setup.group_id}"
    response = setup.client.patch(
        path,
        headers={**setup.admin_headers, "Idempotency-Key": key},
        json=body,
    )
    replay = setup.client.patch(
        path,
        headers={**setup.admin_headers, "Idempotency-Key": key},
        json=body,
    )

    assert response.status_code == 200, response.text
    assert replay.status_code == 200 and replay.json() == response.json()
    assert response.json()["name"] == "Mwangaza Group"
    assert response.json()["version"] == 2
    assert response.json()["contact_public"] is True
    stale = setup.client.patch(
        path,
        headers={**setup.admin_headers, "Idempotency-Key": "organization-update-stale-01"},
        json={**body, "expected_version": 1, "name": "Stale write"},
    )
    assert (
        stale.status_code == 409
        and stale.json()["error"]["code"] == "organization_revision_conflict"
    )
    with Session(pg_engine) as session:
        group = session.get(Organization, setup.group_id)
        assert group is not None and group.name == "Mwangaza Group" and group.version == 2
        assert (
            session.scalar(
                select(AuditRecord.id).where(
                    AuditRecord.action == "organizations.update.group",
                    AuditRecord.resource_id == setup.group_id,
                )
            )
            is not None
        )


def test_archive_returns_scoped_blockers_and_leaf_archive_is_audited(
    setup: Setup, pg_engine
) -> None:
    blocked = setup.client.post(
        f"/api/v1/admin/organizations/{setup.cbo_id}/archive",
        headers={**setup.admin_headers, "Idempotency-Key": "organization-archive-cbo-01"},
        json={"expected_version": 1},
    )
    assert blocked.status_code == 409
    assert blocked.json()["error"]["code"] == "organization_archive_blocked"
    assert blocked.json()["error"]["blockers"] == ["active_child_organizations"]

    archived = setup.client.post(
        f"/api/v1/admin/organizations/{setup.group_id}/archive",
        headers={**setup.admin_headers, "Idempotency-Key": "organization-archive-group-01"},
        json={"expected_version": 1},
    )
    assert archived.status_code == 200, archived.text
    assert archived.json()["state"] == "inactive" and archived.json()["version"] == 2
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(AuditRecord.id).where(
                    AuditRecord.action == "organizations.archive.group",
                    AuditRecord.resource_id == setup.group_id,
                )
            )
            is not None
        )


def test_archive_is_blocked_by_an_unexpired_pending_invitation(setup: Setup) -> None:
    invitation = setup.client.post(
        "/api/v1/admin/invitations",
        headers=setup.admin_headers,
        json={
            "recipient_email": "prospective@example.com",
            "target_role": "member",
            "organization_id": str(setup.group_id),
        },
    )
    assert invitation.status_code == 201, invitation.text
    response = setup.client.post(
        f"/api/v1/admin/organizations/{setup.group_id}/archive",
        headers={**setup.admin_headers, "Idempotency-Key": "organization-archive-pending-01"},
        json={"expected_version": 1},
    )
    assert response.status_code == 409
    assert response.json()["error"]["blockers"] == ["pending_invitations"]
