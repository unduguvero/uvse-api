"""Scoped organization changes preserve lifecycle and audit invariants."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.models import AdminAssignment, Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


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


def test_archive_is_blocked_while_an_organization_wallet_has_funds(setup: Setup, pg_engine) -> None:
    with Session(pg_engine) as session, session.begin():
        scope = SqlOrganizationAuthority(session).scope(setup.group_id)
        assert scope is not None
        wallet = ensure_organization_wallet(session, scope=scope)
        cash_account_id = ensure_account(
            session,
            code=f"test:organization-archive-cash:{scope.organization_id}",
            name="Organization archive test cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.organization_wallet_funded",
            resource_type="finance_wallet",
            resource_id=wallet.id,
            scope_id=scope.organization_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.organization_archive_funding",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(account_id=cash_account_id, direction="debit", amount_minor=7_500),
                JournalLine(
                    account_id=wallet.ledger_account_id,
                    direction="credit",
                    amount_minor=7_500,
                ),
            ),
        )

    response = setup.client.post(
        f"/api/v1/admin/organizations/{setup.group_id}/archive",
        headers={**setup.admin_headers, "Idempotency-Key": "organization-archive-wallet-funds"},
        json={"expected_version": 1},
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "organization_archive_blocked"
    assert response.json()["error"]["blockers"] == ["outstanding_wallet_balance"]
    with Session(pg_engine) as session:
        group = session.get(Organization, setup.group_id)
        assert group is not None and group.state == "active" and group.version == 1


def test_archive_allows_an_organization_with_a_zero_balance_wallet(setup: Setup, pg_engine) -> None:
    with Session(pg_engine) as session, session.begin():
        scope = SqlOrganizationAuthority(session).scope(setup.group_id)
        assert scope is not None
        wallet = ensure_organization_wallet(session, scope=scope)
        balance = session.get(FinanceWalletBalance, wallet.id)
        assert balance is not None and balance.posted_minor == 0 and balance.held_minor == 0

    response = setup.client.post(
        f"/api/v1/admin/organizations/{setup.group_id}/archive",
        headers={**setup.admin_headers, "Idempotency-Key": "organization-archive-zero-wallet"},
        json={"expected_version": 1},
    )

    assert response.status_code == 200, response.text
    assert response.json()["state"] == "inactive" and response.json()["version"] == 2


def test_archive_fails_closed_when_an_organization_wallet_balance_is_missing(
    setup: Setup, pg_engine
) -> None:
    with Session(pg_engine) as session, session.begin():
        scope = SqlOrganizationAuthority(session).scope(setup.group_id)
        assert scope is not None
        wallet = ensure_organization_wallet(session, scope=scope)
        balance = session.get(FinanceWalletBalance, wallet.id)
        assert balance is not None
        session.delete(balance)

    response = setup.client.post(
        f"/api/v1/admin/organizations/{setup.group_id}/archive",
        headers={
            **setup.admin_headers,
            "Idempotency-Key": "organization-archive-missing-wallet-balance",
        },
        json={"expected_version": 1},
    )

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "organization_archive_blocked"
    assert response.json()["error"]["blockers"] == ["outstanding_wallet_balance"]


def test_scoped_staff_listing_and_versioned_revocation(setup: Setup, pg_engine) -> None:
    with Session(pg_engine) as session, session.begin():
        identity = Identity(
            email="staff@example.com",
            status="active",
            security_version=1,
            activated_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        session.add(identity)
        session.flush()
        assignment = AdminAssignment(
            user_id=identity.id,
            organization_id=setup.group_id,
            scope_kind="group",
            role="group_leader",
            state="active",
            starts_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        session.add(assignment)
        session.flush()
        assignment_id = assignment.id
        current_admin = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert current_admin is not None
        self_assignment = AdminAssignment(
            user_id=current_admin.id,
            organization_id=setup.group_id,
            scope_kind="group",
            role="group_leader",
            state="active",
            starts_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        session.add(self_assignment)
        session.flush()
        self_assignment_id = self_assignment.id

    page = setup.client.get(
        "/api/v1/admin/community/staff",
        params={"organization_id": str(setup.cbo_id)},
        headers=setup.admin_headers,
    )
    assert page.status_code == 200, page.text
    item = next(
        row for row in page.json()["assignments"] if row["assignment_id"] == str(assignment_id)
    )
    assert item["email"] == "staff@example.com"
    assert item["role"] == "group_leader" and item["version"] == 1

    path = f"/api/v1/admin/community/staff/{assignment_id}/revoke"
    headers = {
        **setup.admin_headers,
        "Idempotency-Key": "staff-revoke-assignment-key-01",
    }
    body = {"expected_version": 1}
    revoked = setup.client.post(path, headers=headers, json=body)
    replay = setup.client.post(path, headers=headers, json=body)
    stale = setup.client.post(
        path,
        headers={**setup.admin_headers, "Idempotency-Key": "staff-revoke-assignment-key-02"},
        json=body,
    )
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["state"] == "revoked" and revoked.json()["version"] == 2
    assert replay.status_code == 200 and replay.json() == revoked.json()
    assert stale.status_code == 409
    self_revoke = setup.client.post(
        f"/api/v1/admin/community/staff/{self_assignment_id}/revoke",
        headers={**setup.admin_headers, "Idempotency-Key": "staff-self-revoke-key-01"},
        json={"expected_version": 1},
    )
    assert self_revoke.status_code == 403
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(AuditRecord.id).where(
                    AuditRecord.action == "assignments.revoke.group_leader",
                    AuditRecord.resource_id == assignment_id,
                )
            )
            is not None
        )
