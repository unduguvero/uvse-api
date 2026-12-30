"""Scoped organization changes preserve lifecycle and audit invariants."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.orm import Session
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.savings.service import ensure_organization_savings_account
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.outbox.models import OutboxEvent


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


def test_group_leader_updates_only_their_assigned_group(setup: Setup, pg_engine) -> None:
    sibling = setup.client.post(
        "/api/v1/admin/organizations",
        headers={**setup.admin_headers, "Idempotency-Key": f"org-group-sibling-{uuid4().hex}"},
        json={"kind": "group", "name": "Another Group", "parent_id": str(setup.cbo_id)},
    )
    assert sibling.status_code == 201, sibling.text
    sibling_id = UUID(sibling.json()["id"])
    group_leader, _ = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
    )
    body = {
        "expected_version": 1,
        "name": "Leader Managed Group",
        "contact_name": "Group Desk",
        "contact_email": "group@example.test",
        "contact_phone": "+254700000002",
        "contact_public": True,
    }

    updated = setup.client.patch(
        f"/api/v1/admin/organizations/{setup.group_id}",
        headers={**group_leader, "Idempotency-Key": f"group-leader-update-{uuid4().hex}"},
        json=body,
    )
    denied = setup.client.patch(
        f"/api/v1/admin/organizations/{sibling_id}",
        headers={**group_leader, "Idempotency-Key": f"group-leader-sibling-{uuid4().hex}"},
        json={**body, "name": "Unauthorized sibling edit"},
    )

    assert updated.status_code == 200, updated.text
    assert updated.json()["name"] == body["name"]
    assert updated.json()["contact_public"] is True
    assert updated.json()["version"] == 2
    assert denied.status_code == 403, denied.text
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(AuditRecord.id).where(
                    AuditRecord.action == "organizations.update.group",
                    AuditRecord.resource_id == setup.group_id,
                )
            )
            is not None
        )
        sibling_row = session.get(Organization, sibling_id)
        assert sibling_row is not None and sibling_row.name == "Another Group"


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


def test_group_restore_uses_active_cbo_authority_and_replays_exact_revision(
    setup: Setup, pg_engine
) -> None:
    created = setup.client.post(
        "/api/v1/admin/organizations",
        headers={**setup.admin_headers, "Idempotency-Key": f"restore-group-create-{uuid4().hex}"},
        json={"kind": "group", "name": "Restorable Group", "parent_id": str(setup.cbo_id)},
    )
    assert created.status_code == 201, created.text
    target_group_id = UUID(created.json()["id"])

    with Session(pg_engine) as session, session.begin():
        platform_identity = session.scalars(
            select(Identity).where(Identity.email == "admin@example.com")
        ).one()
        clock = datetime.now(UTC)
        stale_assignment = AdminAssignment(
            user_id=platform_identity.id,
            organization_id=target_group_id,
            scope_kind="group",
            role="group_leader",
            state="revoked",
            starts_at=clock - timedelta(days=2),
            revoked_at=clock - timedelta(days=1),
            version=2,
        )
        scheduled_assignment = AdminAssignment(
            user_id=platform_identity.id,
            organization_id=target_group_id,
            scope_kind="group",
            role="group_leader",
            state="active",
            starts_at=clock + timedelta(days=1),
        )
        member_identity = Identity(
            email=f"scheduled-{uuid4().hex}@example.test",
            status="active",
            security_version=1,
            activated_at=clock - timedelta(seconds=1),
        )
        session.add(member_identity)
        session.flush()
        scheduled_membership = Membership(
            user_id=member_identity.id,
            cbo_id=setup.cbo_id,
            cbo_kind="cbo",
            group_id=target_group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=clock + timedelta(days=1),
        )
        session.add(stale_assignment)
        session.add(scheduled_assignment)
        session.add(scheduled_membership)
        session.flush()
        stale_assignment_id = stale_assignment.id
        scheduled_assignment_id = scheduled_assignment.id
        scheduled_membership_id = scheduled_membership.id

    cbo_admin, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
    )
    archived = setup.client.post(
        f"/api/v1/admin/organizations/{target_group_id}/archive",
        headers={**setup.admin_headers, "Idempotency-Key": f"restore-archive-{uuid4().hex}"},
        json={"expected_version": 1},
    )
    assert archived.status_code == 200, archived.text
    assert archived.json()["state"] == "inactive" and archived.json()["version"] == 2

    # Simulate both scheduled grants becoming current while the target is archived.
    with Session(pg_engine) as session, session.begin():
        scheduled_assignment = session.get(AdminAssignment, scheduled_assignment_id)
        scheduled_membership = session.get(Membership, scheduled_membership_id)
        assert scheduled_assignment is not None and scheduled_membership is not None
        scheduled_assignment.starts_at = datetime.now(UTC) - timedelta(seconds=1)
        scheduled_membership.starts_at = datetime.now(UTC) - timedelta(seconds=1)

    group_leader, _ = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
    )
    wrong_role = setup.client.post(
        f"/api/v1/admin/organizations/{target_group_id}/restore",
        headers={**group_leader, "Idempotency-Key": f"restore-wrong-role-{uuid4().hex}"},
        json={"expected_version": 2},
    )
    assert wrong_role.status_code == 403, wrong_role.text

    path = f"/api/v1/admin/organizations/{target_group_id}/restore"
    lifecycle_blocked = setup.client.post(
        path,
        headers={**cbo_admin, "Idempotency-Key": f"restore-lifecycle-blocked-{uuid4().hex}"},
        json={"expected_version": 2},
    )
    assert lifecycle_blocked.status_code == 409
    assert lifecycle_blocked.json()["error"]["code"] == "organization_restore_blocked"
    assert lifecycle_blocked.json()["error"]["blockers"] == [
        "unresolved_staff_assignments",
        "unresolved_memberships",
    ]

    with Session(pg_engine) as session, session.begin():
        scheduled_assignment = session.get(AdminAssignment, scheduled_assignment_id)
        assert scheduled_assignment is not None and scheduled_assignment.state == "active"
        scheduled_assignment.state = "revoked"
        scheduled_assignment.revoked_at = datetime.now(UTC)
        scheduled_assignment.version += 1
    membership_blocked = setup.client.post(
        path,
        headers={**cbo_admin, "Idempotency-Key": f"restore-membership-blocked-{uuid4().hex}"},
        json={"expected_version": 2},
    )
    assert membership_blocked.status_code == 409
    assert membership_blocked.json()["error"]["code"] == "organization_restore_blocked"
    assert membership_blocked.json()["error"]["blockers"] == ["unresolved_memberships"]

    with Session(pg_engine) as session, session.begin():
        scheduled_membership = session.get(Membership, scheduled_membership_id)
        assert scheduled_membership is not None and scheduled_membership.state == "active"
        scheduled_membership.state = "revoked"
        scheduled_membership.revoked_at = datetime.now(UTC)
        scheduled_membership.version += 1

    stale = setup.client.post(
        path,
        headers={**cbo_admin, "Idempotency-Key": f"restore-stale-{uuid4().hex}"},
        json={"expected_version": 1},
    )
    assert stale.status_code == 409
    assert stale.json()["error"]["code"] == "organization_revision_conflict"

    key = f"organization-restore-{uuid4().hex}"
    response = setup.client.post(
        path,
        headers={**cbo_admin, "Idempotency-Key": key},
        json={"expected_version": 2},
    )
    replay = setup.client.post(
        path,
        headers={**cbo_admin, "Idempotency-Key": key},
        json={"expected_version": 2},
    )
    assert response.status_code == 200, response.text
    assert response.json()["state"] == "active" and response.json()["version"] == 3
    assert replay.status_code == 200 and replay.json() == response.json()

    with Session(pg_engine) as session:
        assignment = session.get(AdminAssignment, stale_assignment_id)
        assert assignment is not None and assignment.state == "revoked" and assignment.version == 2
        scheduled = session.get(AdminAssignment, scheduled_assignment_id)
        membership = session.get(Membership, scheduled_membership_id)
        assert scheduled is not None and scheduled.state == "revoked" and scheduled.version == 2
        assert membership is not None and membership.state == "revoked" and membership.version == 2
        audit = session.scalars(
            select(AuditRecord).where(
                AuditRecord.action == "organizations.restore.group",
                AuditRecord.resource_id == target_group_id,
            )
        ).one()
        event = session.scalars(
            select(OutboxEvent).where(
                OutboxEvent.audit_record_id == audit.id,
                OutboxEvent.event_type == "organization.restored",
                OutboxEvent.resource_id == target_group_id,
            )
        ).one()
        assert event.status == "pending"


def test_restore_waits_for_active_ancestors_and_never_restores_descendants(
    setup: Setup, pg_engine
) -> None:
    def create(kind: str, parent_id: UUID | None, key: str) -> UUID:
        response = setup.client.post(
            "/api/v1/admin/organizations",
            headers={**setup.admin_headers, "Idempotency-Key": key},
            json={
                "kind": kind,
                "name": f"Restore {kind}",
                "parent_id": str(parent_id) if parent_id else None,
            },
        )
        assert response.status_code == 201, response.text
        return UUID(response.json()["id"])

    branch_id = create("branch", setup.foundation_id, f"restore-chain-{uuid4().hex}")
    cbo_id = create("cbo", branch_id, f"restore-chain-{uuid4().hex}")
    group_id = create("group", cbo_id, f"restore-chain-{uuid4().hex}")
    for organization_id, key in (
        (group_id, f"restore-chain-{uuid4().hex}"),
        (cbo_id, f"restore-chain-{uuid4().hex}"),
        (branch_id, f"restore-chain-{uuid4().hex}"),
    ):
        response = setup.client.post(
            f"/api/v1/admin/organizations/{organization_id}/archive",
            headers={**setup.admin_headers, "Idempotency-Key": key},
            json={"expected_version": 1},
        )
        assert response.status_code == 200, response.text

    for organization_id in (cbo_id, group_id):
        blocked = setup.client.post(
            f"/api/v1/admin/organizations/{organization_id}/restore",
            headers={
                **setup.admin_headers,
                "Idempotency-Key": f"restore-parent-inactive-{uuid4().hex}",
            },
            json={"expected_version": 2},
        )
        assert blocked.status_code == 409
        assert blocked.json()["error"]["code"] == "organization_restore_blocked"
        assert blocked.json()["error"]["blockers"] == ["inactive_ancestor_organizations"]

    foundation_admin, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    branch_restore = setup.client.post(
        f"/api/v1/admin/organizations/{branch_id}/restore",
        headers={**foundation_admin, "Idempotency-Key": f"restore-branch-{uuid4().hex}"},
        json={"expected_version": 2},
    )
    assert branch_restore.status_code == 200, branch_restore.text

    with Session(pg_engine) as session, session.begin():
        group = session.get(Organization, group_id)
        assert group is not None
        group.state = "active"
    active_descendant = setup.client.post(
        f"/api/v1/admin/organizations/{cbo_id}/restore",
        headers={
            **setup.admin_headers,
            "Idempotency-Key": f"restore-active-descendant-{uuid4().hex}",
        },
        json={"expected_version": 2},
    )
    assert active_descendant.status_code == 409
    assert active_descendant.json()["error"]["code"] == "organization_restore_blocked"
    assert active_descendant.json()["error"]["blockers"] == ["active_descendant_organizations"]
    with Session(pg_engine) as session, session.begin():
        group = session.get(Organization, group_id)
        assert group is not None
        group.state = "inactive"

    branch_admin, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=branch_id,
        kind="branch",
    )
    cbo_restore = setup.client.post(
        f"/api/v1/admin/organizations/{cbo_id}/restore",
        headers={**branch_admin, "Idempotency-Key": f"restore-cbo-{uuid4().hex}"},
        json={"expected_version": 2},
    )
    assert cbo_restore.status_code == 200, cbo_restore.text

    with Session(pg_engine) as session:
        branch = session.get(Organization, branch_id)
        cbo = session.get(Organization, cbo_id)
        group = session.get(Organization, group_id)
        assert branch is not None and (branch.state, branch.version) == ("active", 3)
        assert cbo is not None and (cbo.state, cbo.version) == ("active", 3)
        assert group is not None and (group.state, group.version) == ("inactive", 2)

    cbo_admin, _ = kyc_reviewer(pg_engine, role="cbo_admin", organization_id=cbo_id, kind="cbo")
    group_restore = setup.client.post(
        f"/api/v1/admin/organizations/{group_id}/restore",
        headers={**cbo_admin, "Idempotency-Key": f"restore-group-{uuid4().hex}"},
        json={"expected_version": 2},
    )
    assert group_restore.status_code == 200, group_restore.text
    assert group_restore.json()["version"] == 3


def test_platform_grant_restores_foundation_but_scoped_admin_cannot(
    setup: Setup, pg_engine
) -> None:
    created = setup.client.post(
        "/api/v1/admin/organizations",
        headers={
            **setup.admin_headers,
            "Idempotency-Key": f"restore-foundation-create-{uuid4().hex}",
        },
        json={"kind": "foundation", "name": "Restorable Foundation"},
    )
    assert created.status_code == 201, created.text
    foundation_id = UUID(created.json()["id"])
    child = setup.client.post(
        "/api/v1/admin/organizations",
        headers={
            **setup.admin_headers,
            "Idempotency-Key": f"restore-foundation-child-{uuid4().hex}",
        },
        json={"kind": "branch", "name": "Archived Child Branch", "parent_id": str(foundation_id)},
    )
    assert child.status_code == 201, child.text
    child_id = UUID(child.json()["id"])
    child_archived = setup.client.post(
        f"/api/v1/admin/organizations/{child_id}/archive",
        headers={
            **setup.admin_headers,
            "Idempotency-Key": f"restore-foundation-child-archive-{uuid4().hex}",
        },
        json={"expected_version": 1},
    )
    assert child_archived.status_code == 200, child_archived.text
    archived = setup.client.post(
        f"/api/v1/admin/organizations/{foundation_id}/archive",
        headers={
            **setup.admin_headers,
            "Idempotency-Key": f"restore-foundation-archive-{uuid4().hex}",
        },
        json={"expected_version": 1},
    )
    assert archived.status_code == 200, archived.text

    scoped_admin, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    denied = setup.client.post(
        f"/api/v1/admin/organizations/{foundation_id}/restore",
        headers={**scoped_admin, "Idempotency-Key": f"restore-foundation-denied-{uuid4().hex}"},
        json={"expected_version": 2},
    )
    assert denied.status_code == 403, denied.text

    restored = setup.client.post(
        f"/api/v1/admin/organizations/{foundation_id}/restore",
        headers={**setup.admin_headers, "Idempotency-Key": f"restore-foundation-{uuid4().hex}"},
        json={"expected_version": 2},
    )
    assert restored.status_code == 200, restored.text
    assert restored.json()["state"] == "active" and restored.json()["version"] == 3
    with Session(pg_engine) as session:
        child_row = session.get(Organization, child_id)
        assert child_row is not None and (child_row.state, child_row.version) == ("inactive", 2)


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


def _fund_dedicated_savings_for_archive_check(
    session: Session, organization_id: UUID
) -> tuple[UUID, UUID, UUID]:
    savings = ensure_organization_savings_account(
        session, authority=SqlOrganizationAuthority(session), organization_id=organization_id
    )
    sandbox_cash_id = ensure_account(
        session,
        code=f"test:organization-archive-savings:{organization_id}",
        name="Synthetic organization savings funding source",
        account_type="asset",
        normal_side="debit",
    )
    funding_audit = append_audit(
        session,
        actor_type="system",
        action="finance.test.organization_savings_funded",
        resource_type="finance_savings_account",
        resource_id=savings.id,
        scope_id=organization_id,
        request_id=uuid4(),
        outcome="success",
    )
    post_journal(
        session,
        source_type="test.organization_archive_savings_funding",
        source_id=uuid4(),
        audit_record_id=funding_audit.id,
        lines=(
            JournalLine(account_id=sandbox_cash_id, direction="debit", amount_minor=7_500),
            JournalLine(
                account_id=savings.ledger_account_id, direction="credit", amount_minor=7_500
            ),
        ),
    )
    return savings.id, savings.ledger_account_id, sandbox_cash_id


def test_archive_waits_for_the_dedicated_organization_savings_balance_to_clear(
    setup: Setup, pg_engine
) -> None:
    with Session(pg_engine) as session, session.begin():
        scope = SqlOrganizationAuthority(session).scope(setup.group_id)
        assert scope is not None
        general_wallet = ensure_organization_wallet(session, scope=scope)
        projection = session.get(FinanceWalletBalance, general_wallet.id)
        assert projection is not None and projection.posted_minor == projection.held_minor == 0
        savings_id, savings_account_id, sandbox_cash_id = _fund_dedicated_savings_for_archive_check(
            session, setup.group_id
        )

    path = f"/api/v1/admin/organizations/{setup.group_id}/archive"
    refused = setup.client.post(
        path,
        headers={**setup.admin_headers, "Idempotency-Key": "organization-archive-savings-funded"},
        json={"expected_version": 1},
    )
    assert refused.status_code == 409, refused.text
    assert refused.json()["error"]["blockers"] == ["outstanding_wallet_balance"]
    with Session(pg_engine) as session, session.begin():
        group = session.get(Organization, setup.group_id)
        assert group is not None and group.state == "active" and group.version == 1
        assert (
            session.scalar(
                select(AuditRecord.id).where(
                    AuditRecord.resource_id == setup.group_id,
                    AuditRecord.action == "organizations.archive.group",
                    AuditRecord.outcome == "success",
                )
            )
            is None
        )
        settlement_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.organization_savings_cleared",
            resource_type="finance_savings_account",
            resource_id=savings_id,
            scope_id=setup.group_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.organization_archive_savings_clearance",
            source_id=uuid4(),
            audit_record_id=settlement_audit.id,
            lines=(
                JournalLine(account_id=savings_account_id, direction="debit", amount_minor=7_500),
                JournalLine(account_id=sandbox_cash_id, direction="credit", amount_minor=7_500),
            ),
        )

    archived = setup.client.post(
        path,
        headers={**setup.admin_headers, "Idempotency-Key": "organization-archive-savings-cleared"},
        json={"expected_version": 1},
    )
    assert archived.status_code == 200, archived.text
    assert archived.json()["state"] == "inactive" and archived.json()["version"] == 2


def test_archive_observes_a_savings_credit_committed_by_an_in_flight_writer(
    setup: Setup, pg_engine
) -> None:
    path = f"/api/v1/admin/organizations/{setup.group_id}/archive"
    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as session, session.begin():
            _fund_dedicated_savings_for_archive_check(session, setup.group_id)
            funding_backend = session.scalar(text("SELECT pg_backend_pid()"))
            attempt = executor.submit(
                setup.client.post,
                path,
                headers={
                    **setup.admin_headers,
                    "Idempotency-Key": "organization-archive-savings-in-flight",
                },
                json={"expected_version": 1},
            )
            blocker_query = text(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity "
                "WHERE datname = current_database() "
                "AND :funding_backend = ANY (pg_blocking_pids(pid)))"
            )
            deadline = monotonic() + 10
            waiting = False
            with pg_engine.connect().execution_options(isolation_level="AUTOCOMMIT") as monitor:
                while not attempt.done() and monotonic() < deadline:
                    if monitor.scalar(blocker_query, {"funding_backend": funding_backend}):
                        waiting = True
                        break
                    sleep(0.05)
        response = attempt.result(timeout=10)

    assert waiting, "Archive did not wait for the in-flight savings writer"
    assert response.status_code == 409, response.text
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
        staff_user_id = identity.id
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
        notice_rows = list(
            session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.recipient_id == staff_user_id,
                    NotificationInboxItem.audience == "admin",
                    NotificationInboxItem.notice_kind == "community.assignment.revoked",
                    NotificationInboxItem.resource_type == "admin_assignment",
                    NotificationInboxItem.resource_id == assignment_id,
                )
            )
        )
        email_rows = list(
            session.scalars(
                select(EmailDelivery).where(
                    EmailDelivery.resource_type == "admin_assignment",
                    EmailDelivery.resource_id == assignment_id,
                    EmailDelivery.audience == "admin",
                    EmailDelivery.template == "notification",
                )
            )
        )
        assert len(notice_rows) == 1
        assert len(email_rows) == 1


def test_staff_role_change_updates_scope_atomically_with_audit_and_idempotency(
    setup: Setup, pg_engine
) -> None:
    with Session(pg_engine) as session, session.begin():
        actor_identity = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert actor_identity is not None
        actor_assignment = AdminAssignment(
            user_id=actor_identity.id,
            organization_id=setup.foundation_id,
            scope_kind="foundation",
            role="foundation_admin",
            state="active",
            starts_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        session.add(actor_assignment)
        session.flush()
        actor_session = session.scalar(
            select(IdentitySession).where(IdentitySession.user_id == actor_identity.id)
        )
        assert actor_session is not None
        actor_session.assignment_id = actor_assignment.id
        actor_session.platform_grant_id = None

        identity = Identity(
            email="role-change@example.com",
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
        target_user_id = identity.id

    path = f"/api/v1/admin/community/staff/{assignment_id}/role-change"
    key = "staff-role-change-key-01"
    body = {
        "expected_version": 1,
        "organization_id": str(setup.cbo_id),
        "role": "cbo_admin",
    }
    headers = {**setup.admin_headers, "Idempotency-Key": key}
    response = setup.client.post(path, headers=headers, json=body)
    replay = setup.client.post(path, headers=headers, json=body)
    stale = setup.client.post(
        path,
        headers={**setup.admin_headers, "Idempotency-Key": "staff-role-change-stale-01"},
        json=body,
    )

    assert response.status_code == 200, response.text
    assert replay.status_code == 200 and replay.json() == response.json()
    assert response.json() == {
        "assignment_id": str(assignment_id),
        "user_id": str(target_user_id),
        "organization_id": str(setup.cbo_id),
        "role": "cbo_admin",
        "state": "active",
        "version": 2,
    }
    assert stale.status_code == 409
    assert stale.json()["error"]["code"] == "assignment_revision_conflict"

    with Session(pg_engine) as session:
        changed = session.get(AdminAssignment, assignment_id)
        assert changed is not None
        assert changed.organization_id == setup.cbo_id
        assert changed.scope_kind == "cbo"
        assert changed.role == "cbo_admin" and changed.version == 2
        audit = session.scalar(
            select(AuditRecord).where(
                AuditRecord.action == "assignments.role_changed",
                AuditRecord.resource_id == assignment_id,
            )
        )
        assert audit is not None
        assert audit.scope_id == setup.group_id
        assert audit.details == {
            "from_organization_id": str(setup.group_id),
            "from_role": "group_leader",
            "state": "active",
            "to_organization_id": str(setup.cbo_id),
            "to_role": "cbo_admin",
            "version": 2,
        }
        notices = list(
            session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.recipient_id == changed.user_id,
                    NotificationInboxItem.notice_kind == "community.assignment.role_changed",
                )
            )
        )
        assert len(notices) == 1
        assert notices[0].audit_record_id == audit.id
        assert notices[0].organization_id == setup.group_id
        assert notices[0].audience == "admin"
        emails = list(
            session.scalars(
                select(EmailDelivery).where(
                    EmailDelivery.resource_type == "admin_assignment",
                    EmailDelivery.resource_id == assignment_id,
                    EmailDelivery.audience == "admin",
                    EmailDelivery.template == "notification",
                )
            )
        )
        assert len(emails) == 1


def test_staff_changes_preserve_a_current_foundation_admin(setup: Setup, pg_engine) -> None:
    now = datetime.now(UTC)
    _, sole_admin_id = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    assert sole_admin_id is not None

    # These assignments must not satisfy the safeguard: none currently grants
    # eligible Foundation Admin authority to an active identity.
    with Session(pg_engine) as session, session.begin():
        ineligible: list[AdminAssignment] = []
        cases = (
            ("future", "active", "active", now + timedelta(days=1), None, None),
            ("pending", "active", "pending", now - timedelta(days=1), None, None),
            (
                "expired",
                "active",
                "active",
                now - timedelta(days=2),
                now - timedelta(days=1),
                None,
            ),
            (
                "revoked",
                "active",
                "revoked",
                now - timedelta(days=2),
                None,
                now - timedelta(days=1),
            ),
            ("inactive-identity", "suspended", "active", now - timedelta(days=1), None, None),
        )
        for suffix, identity_status, assignment_state, starts_at, expires_at, revoked_at in cases:
            identity = Identity(
                email=f"last-admin-{suffix}-{uuid4().hex}@example.test",
                status=identity_status,
                security_version=1,
                activated_at=now - timedelta(days=2),
            )
            session.add(identity)
            session.flush()
            assignment = AdminAssignment(
                user_id=identity.id,
                organization_id=setup.foundation_id,
                scope_kind="foundation",
                role="foundation_admin",
                state=assignment_state,
                starts_at=starts_at,
                expires_at=expires_at,
                revoked_at=revoked_at,
            )
            session.add(assignment)
            ineligible.append(assignment)
        session.flush()

    revoke = setup.client.post(
        f"/api/v1/admin/community/staff/{sole_admin_id}/revoke",
        headers={**setup.admin_headers, "Idempotency-Key": f"last-admin-revoke-{uuid4().hex}"},
        json={"expected_version": 1},
    )
    role_change = setup.client.post(
        f"/api/v1/admin/community/staff/{sole_admin_id}/role-change",
        headers={**setup.admin_headers, "Idempotency-Key": f"last-admin-change-{uuid4().hex}"},
        json={
            "expected_version": 1,
            "organization_id": str(setup.branch_id),
            "role": "branch_admin",
        },
    )

    assert revoke.status_code == 409, revoke.text
    assert revoke.json()["error"]["code"] == "last_foundation_admin_required"
    assert role_change.status_code == 409, role_change.text
    assert role_change.json()["error"]["code"] == "last_foundation_admin_required"
    with Session(pg_engine) as session:
        preserved = session.get(AdminAssignment, sole_admin_id)
        assert preserved is not None
        assert preserved.role == "foundation_admin" and preserved.state == "active"
        assert preserved.version == 1
        assert (
            session.scalar(
                select(AuditRecord.id).where(
                    AuditRecord.resource_id == sole_admin_id,
                    AuditRecord.action.in_(
                        ["assignments.revoke.foundation_admin", "assignments.role_changed"]
                    ),
                )
            )
            is None
        )


def test_foundation_admin_change_allowed_when_another_current_admin_remains(
    setup: Setup, pg_engine
) -> None:
    _, first_admin_id = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
        email=f"two-admin-first-{uuid4().hex}@example.com",
    )
    _, remaining_admin_id = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
        email=f"two-admin-remaining-{uuid4().hex}@example.com",
    )
    assert first_admin_id is not None and remaining_admin_id is not None

    changed = setup.client.post(
        f"/api/v1/admin/community/staff/{first_admin_id}/role-change",
        headers={**setup.admin_headers, "Idempotency-Key": f"two-admin-change-{uuid4().hex}"},
        json={
            "expected_version": 1,
            "organization_id": str(setup.branch_id),
            "role": "branch_admin",
        },
    )
    last_revoke = setup.client.post(
        f"/api/v1/admin/community/staff/{remaining_admin_id}/revoke",
        headers={**setup.admin_headers, "Idempotency-Key": f"two-admin-revoke-{uuid4().hex}"},
        json={"expected_version": 1},
    )

    assert changed.status_code == 200, changed.text
    assert last_revoke.status_code == 409, last_revoke.text
    assert last_revoke.json()["error"]["code"] == "last_foundation_admin_required"
    with Session(pg_engine) as session:
        demoted = session.get(AdminAssignment, first_admin_id)
        preserved = session.get(AdminAssignment, remaining_admin_id)
        assert demoted is not None and demoted.role == "branch_admin"
        assert preserved is not None
        assert preserved.role == "foundation_admin" and preserved.state == "active"


def test_concurrent_foundation_admin_removals_leave_one_current_admin(
    setup: Setup, pg_engine
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    first_headers, first_admin_id = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
        email=f"parallel-first-{uuid4().hex}@example.com",
    )
    second_headers, second_admin_id = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
        email=f"parallel-second-{uuid4().hex}@example.com",
    )
    assert first_admin_id is not None and second_admin_id is not None
    start = Barrier(2)

    def revoke(headers: dict[str, str], assignment_id: UUID) -> int:
        start.wait(timeout=10)
        response = setup.client.post(
            f"/api/v1/admin/community/staff/{assignment_id}/revoke",
            headers={**headers, "Idempotency-Key": f"parallel-admin-revoke-{uuid4().hex}"},
            json={"expected_version": 1},
        )
        return response.status_code

    with ThreadPoolExecutor(max_workers=2) as workers:
        first = workers.submit(revoke, first_headers, second_admin_id)
        second = workers.submit(revoke, second_headers, first_admin_id)
        statuses = [first.result(timeout=20), second.result(timeout=20)]

    assert sorted(statuses) == [200, 403]
    with Session(pg_engine) as session:
        current_admin_ids = list(
            session.scalars(
                select(AdminAssignment.id)
                .join(Identity, Identity.id == AdminAssignment.user_id)
                .where(
                    AdminAssignment.organization_id == setup.foundation_id,
                    AdminAssignment.role == "foundation_admin",
                    AdminAssignment.scope_kind == "foundation",
                    AdminAssignment.state == "active",
                    AdminAssignment.starts_at <= datetime.now(UTC),
                    (AdminAssignment.expires_at.is_(None))
                    | (AdminAssignment.expires_at > datetime.now(UTC)),
                    Identity.status == "active",
                    Identity.activated_at.is_not(None),
                    Identity.activated_at <= datetime.now(UTC),
                )
            )
        )
        assert len(current_admin_ids) == 1


def test_scoped_admin_cannot_change_roles_without_both_assignment_permissions(
    setup: Setup, pg_engine
) -> None:
    with Session(pg_engine) as session, session.begin():
        identity = session.scalar(select(Identity).where(Identity.email == "admin@example.com"))
        assert identity is not None
        actor_assignment = AdminAssignment(
            user_id=identity.id,
            organization_id=setup.branch_id,
            scope_kind="branch",
            role="branch_admin",
            state="active",
            starts_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        session.add(actor_assignment)
        session.flush()
        actor_session = session.scalar(
            select(IdentitySession).where(IdentitySession.user_id == identity.id)
        )
        assert actor_session is not None
        actor_session.assignment_id = actor_assignment.id
        actor_session.platform_grant_id = None

        target = Identity(
            email="foundation-staff@example.com",
            status="active",
            security_version=1,
            activated_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        session.add(target)
        session.flush()
        target_assignment = AdminAssignment(
            user_id=target.id,
            organization_id=setup.foundation_id,
            scope_kind="foundation",
            role="foundation_admin",
            state="active",
            starts_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        session.add(target_assignment)
        session.flush()
        target_assignment_id = target_assignment.id

    headers = {"Authorization": f"Bearer {setup.admin_token}"}
    response = setup.client.post(
        f"/api/v1/admin/community/staff/{target_assignment_id}/role-change",
        headers={**headers, "Idempotency-Key": "branch-change-foundation-role-01"},
        json={
            "expected_version": 1,
            "organization_id": str(setup.branch_id),
            "role": "branch_admin",
        },
    )

    assert response.status_code == 403
    with Session(pg_engine) as session:
        target_assignment = session.get(AdminAssignment, target_assignment_id)
        assert target_assignment is not None
        assert target_assignment.organization_id == setup.foundation_id
        assert target_assignment.role == "foundation_admin" and target_assignment.version == 1


def test_staff_role_change_rejects_role_scope_mismatch_without_mutation(
    setup: Setup, pg_engine
) -> None:
    with Session(pg_engine) as session, session.begin():
        identity = Identity(
            email="role-mismatch@example.com",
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

    response = setup.client.post(
        f"/api/v1/admin/community/staff/{assignment_id}/role-change",
        headers={**setup.admin_headers, "Idempotency-Key": "staff-role-mismatch-key-01"},
        json={
            "expected_version": 1,
            "organization_id": str(setup.group_id),
            "role": "cbo_admin",
        },
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "assignment_role_scope_invalid"
    with Session(pg_engine) as session:
        assignment = session.get(AdminAssignment, assignment_id)
        assert assignment is not None
        assert assignment.organization_id == setup.group_id
        assert assignment.role == "group_leader" and assignment.version == 1


def test_staff_role_change_rejects_duplicate_current_assignment_without_mutation(
    setup: Setup, pg_engine
) -> None:
    with Session(pg_engine) as session, session.begin():
        identity = Identity(
            email="role-duplicate@example.com",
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
        existing = AdminAssignment(
            user_id=identity.id,
            organization_id=setup.cbo_id,
            scope_kind="cbo",
            role="cbo_admin",
            state="active",
            starts_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        session.add_all([assignment, existing])
        session.flush()
        assignment_id = assignment.id
        existing_id = existing.id

    response = setup.client.post(
        f"/api/v1/admin/community/staff/{assignment_id}/role-change",
        headers={**setup.admin_headers, "Idempotency-Key": "staff-role-duplicate-key-01"},
        json={
            "expected_version": 1,
            "organization_id": str(setup.cbo_id),
            "role": "cbo_admin",
        },
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "assignment_conflict"
    with Session(pg_engine) as session:
        assignment = session.get(AdminAssignment, assignment_id)
        existing = session.get(AdminAssignment, existing_id)
        assert assignment is not None and existing is not None
        assert assignment.organization_id == setup.group_id
        assert assignment.role == "group_leader" and assignment.version == 1
        assert existing.organization_id == setup.cbo_id
        assert existing.role == "cbo_admin" and existing.version == 1


def test_staff_role_change_rejects_expired_assignment_and_self_change(
    setup: Setup, pg_engine
) -> None:
    with Session(pg_engine) as session, session.begin():
        expired_identity = Identity(
            email="role-expired@example.com",
            status="active",
            security_version=1,
            activated_at=datetime.now(UTC) - timedelta(days=2),
        )
        session.add(expired_identity)
        session.flush()
        expired_assignment = AdminAssignment(
            user_id=expired_identity.id,
            organization_id=setup.group_id,
            scope_kind="group",
            role="group_leader",
            state="active",
            starts_at=datetime.now(UTC) - timedelta(days=2),
            expires_at=datetime.now(UTC) - timedelta(days=1),
        )
        session.add(expired_assignment)

        actor_identity = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert actor_identity is not None
        actor_assignment = AdminAssignment(
            user_id=actor_identity.id,
            organization_id=setup.foundation_id,
            scope_kind="foundation",
            role="foundation_admin",
            state="active",
            starts_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        session.add(actor_assignment)
        session.flush()
        actor_session = session.scalar(
            select(IdentitySession).where(IdentitySession.user_id == actor_identity.id)
        )
        assert actor_session is not None
        actor_session.assignment_id = actor_assignment.id
        actor_session.platform_grant_id = None
        expired_id = expired_assignment.id
        self_id = actor_assignment.id

    expired = setup.client.post(
        f"/api/v1/admin/community/staff/{expired_id}/role-change",
        headers={**setup.admin_headers, "Idempotency-Key": "staff-expired-role-change-01"},
        json={
            "expected_version": 1,
            "organization_id": str(setup.cbo_id),
            "role": "cbo_admin",
        },
    )
    self_change = setup.client.post(
        f"/api/v1/admin/community/staff/{self_id}/role-change",
        headers={**setup.admin_headers, "Idempotency-Key": "staff-self-role-change-01"},
        json={
            "expected_version": 1,
            "organization_id": str(setup.branch_id),
            "role": "branch_admin",
        },
    )
    assert expired.status_code == 409
    assert expired.json()["error"]["code"] == "assignment_unavailable"
    assert self_change.status_code == 403
    with Session(pg_engine) as session:
        expired_assignment = session.get(AdminAssignment, expired_id)
        actor_assignment = session.get(AdminAssignment, self_id)
        assert expired_assignment is not None and expired_assignment.version == 1
        assert actor_assignment is not None
        assert actor_assignment.organization_id == setup.foundation_id
        assert actor_assignment.role == "foundation_admin" and actor_assignment.version == 1


@pytest.mark.parametrize(
    (
        "actor_role",
        "actor_organization",
        "target_role",
        "target_organization",
        "role",
        "organization",
    ),
    [
        (
            "branch_admin",
            "branch_id",
            "group_leader",
            "group_id",
            "foundation_admin",
            "foundation_id",
        ),
        ("cbo_admin", "cbo_id", "cbo_admin", "cbo_id", "group_leader", "group_id"),
    ],
)
def test_staff_role_change_requires_source_revoke_and_destination_grant_authority(
    setup: Setup,
    pg_engine,
    actor_role: str,
    actor_organization: str,
    target_role: str,
    target_organization: str,
    role: str,
    organization: str,
) -> None:
    organization_ids = {
        "branch_id": setup.branch_id,
        "cbo_id": setup.cbo_id,
        "foundation_id": setup.foundation_id,
        "group_id": setup.group_id,
    }
    with Session(pg_engine) as session, session.begin():
        actor_identity = session.scalar(
            select(Identity).where(Identity.email == "admin@example.com")
        )
        assert actor_identity is not None
        actor_assignment = AdminAssignment(
            user_id=actor_identity.id,
            organization_id=organization_ids[actor_organization],
            scope_kind=actor_organization.removesuffix("_id"),
            role=actor_role,
            state="active",
            starts_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        target_identity = Identity(
            email=f"role-change-target-{actor_role}@example.com",
            status="active",
            security_version=1,
            activated_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        session.add_all([actor_assignment, target_identity])
        session.flush()
        target_assignment = AdminAssignment(
            user_id=target_identity.id,
            organization_id=organization_ids[target_organization],
            scope_kind=target_organization.removesuffix("_id"),
            role=target_role,
            state="active",
            starts_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        session.add(target_assignment)
        session.flush()
        actor_session = session.scalar(
            select(IdentitySession).where(IdentitySession.user_id == actor_identity.id)
        )
        assert actor_session is not None
        actor_session.assignment_id = actor_assignment.id
        actor_session.platform_grant_id = None
        target_assignment_id = target_assignment.id

    response = setup.client.post(
        f"/api/v1/admin/community/staff/{target_assignment_id}/role-change",
        headers={
            **setup.admin_headers,
            "Idempotency-Key": f"role-change-authority-{actor_role}-01",
        },
        json={
            "expected_version": 1,
            "organization_id": str(organization_ids[organization]),
            "role": role,
        },
    )
    assert response.status_code == 403
    with Session(pg_engine) as session:
        target_assignment = session.get(AdminAssignment, target_assignment_id)
        assert target_assignment is not None and target_assignment.version == 1
        assert target_assignment.role == target_role


def test_organization_changes_follow_the_admin_role_scope_matrix(setup: Setup, pg_engine) -> None:
    def create(headers: dict[str, str], kind: str, name: str, parent_id: UUID | None):
        return setup.client.post(
            "/api/v1/admin/organizations",
            headers={**headers, "Idempotency-Key": f"org-role-{uuid4().hex}"},
            json={"kind": kind, "name": name, "parent_id": str(parent_id) if parent_id else None},
        )

    sibling_foundation_response = create(
        setup.admin_headers, "foundation", "Sibling foundation", None
    )
    assert sibling_foundation_response.status_code == 201, sibling_foundation_response.text
    sibling_foundation_id = UUID(sibling_foundation_response.json()["id"])

    foundation_admin, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    sibling_branch_response = create(
        foundation_admin, "branch", "Sibling branch", setup.foundation_id
    )
    assert sibling_branch_response.status_code == 201, sibling_branch_response.text
    sibling_branch_id = UUID(sibling_branch_response.json()["id"])
    sibling_cbo_response = create(foundation_admin, "cbo", "Sibling CBO", sibling_branch_id)
    assert sibling_cbo_response.status_code == 201, sibling_cbo_response.text
    sibling_cbo_id = UUID(sibling_cbo_response.json()["id"])
    forbidden_branch = create(
        foundation_admin, "branch", "Out of foundation branch", sibling_foundation_id
    )
    assert forbidden_branch.status_code == 403

    branch_admin, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    branch_cbo_response = create(branch_admin, "cbo", "Branch managed CBO", setup.branch_id)
    assert branch_cbo_response.status_code == 201, branch_cbo_response.text
    branch_cbo_id = UUID(branch_cbo_response.json()["id"])
    forbidden_cbo = create(branch_admin, "cbo", "Out of scope CBO", sibling_branch_id)
    assert forbidden_cbo.status_code == 403
    branch_update = setup.client.patch(
        f"/api/v1/admin/organizations/{branch_cbo_id}",
        headers={**branch_admin, "Idempotency-Key": f"org-role-{uuid4().hex}"},
        json={"expected_version": 1, "name": "Branch managed CBO updated"},
    )
    assert branch_update.status_code == 200, branch_update.text

    cbo_admin, _ = kyc_reviewer(
        pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo"
    )
    group_response = create(cbo_admin, "group", "CBO managed Group", setup.cbo_id)
    assert group_response.status_code == 201, group_response.text
    group_id = UUID(group_response.json()["id"])
    forbidden_group = create(cbo_admin, "group", "Out of scope Group", sibling_cbo_id)
    assert forbidden_group.status_code == 403
    group_update = setup.client.patch(
        f"/api/v1/admin/organizations/{group_id}",
        headers={**cbo_admin, "Idempotency-Key": f"org-role-{uuid4().hex}"},
        json={"expected_version": 1, "name": "CBO managed Group updated"},
    )
    assert group_update.status_code == 200, group_update.text
    group_archive = setup.client.post(
        f"/api/v1/admin/organizations/{group_id}/archive",
        headers={**cbo_admin, "Idempotency-Key": f"org-role-{uuid4().hex}"},
        json={"expected_version": 2},
    )
    assert group_archive.status_code == 200, group_archive.text

    group_leader, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    leader_update = setup.client.patch(
        f"/api/v1/admin/organizations/{setup.group_id}",
        headers={**group_leader, "Idempotency-Key": f"org-role-{uuid4().hex}"},
        json={"expected_version": 1, "name": "Leader updated Group"},
    )
    assert leader_update.status_code == 200, leader_update.text
    leader_archive = setup.client.post(
        f"/api/v1/admin/organizations/{setup.group_id}/archive",
        headers={**group_leader, "Idempotency-Key": f"org-role-{uuid4().hex}"},
        json={"expected_version": leader_update.json()["version"]},
    )
    assert leader_archive.status_code == 403

    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")
    member_create = create(member, "group", "Member created Group", setup.cbo_id)
    assert member_create.status_code in {401, 403}


def test_organization_archive_rejects_sibling_and_foreign_scopes(setup: Setup, pg_engine) -> None:
    def create(kind: str, name: str, parent_id: UUID | None) -> UUID:
        response = setup.client.post(
            "/api/v1/admin/organizations",
            headers={**setup.admin_headers, "Idempotency-Key": f"archive-scope-{uuid4().hex}"},
            json={"kind": kind, "name": name, "parent_id": str(parent_id) if parent_id else None},
        )
        assert response.status_code == 201, response.text
        return UUID(response.json()["id"])

    foreign_foundation_id = create("foundation", "Foreign archive foundation", None)
    foreign_branch_id = create("branch", "Foreign archive branch", foreign_foundation_id)
    sibling_branch_id = create("branch", "Sibling archive branch", setup.foundation_id)
    foreign_branch_cbo_id = create("cbo", "Foreign branch archive CBO", sibling_branch_id)
    sibling_cbo_id = create("cbo", "Sibling archive CBO", setup.branch_id)
    foreign_cbo_group_id = create("group", "Foreign CBO archive Group", sibling_cbo_id)
    sibling_group_id = create("group", "Sibling archive Group", setup.cbo_id)

    assignments = (
        (
            "foundation_admin",
            setup.foundation_id,
            "foundation",
            foreign_branch_id,
        ),
        ("branch_admin", setup.branch_id, "branch", foreign_branch_cbo_id),
        ("cbo_admin", setup.cbo_id, "cbo", foreign_cbo_group_id),
        ("group_leader", setup.group_id, "group", sibling_group_id),
        ("member", setup.cbo_id, "cbo", setup.group_id),
    )
    expected_states: dict[UUID, tuple[str, int]] = {
        foreign_branch_id: ("active", 1),
        foreign_branch_cbo_id: ("active", 1),
        foreign_cbo_group_id: ("active", 1),
        sibling_group_id: ("active", 1),
        setup.group_id: ("active", 1),
    }

    for role, scope_id, kind, target_id in assignments:
        headers, _ = kyc_reviewer(pg_engine, role=role, organization_id=scope_id, kind=kind)
        response = setup.client.post(
            f"/api/v1/admin/organizations/{target_id}/archive",
            headers={**headers, "Idempotency-Key": f"archive-denied-{role}-{uuid4().hex}"},
            json={"expected_version": 1},
        )
        expected_statuses = {401, 403} if role == "member" else {403}
        assert response.status_code in expected_statuses, f"{role}: {response.text}"

    with Session(pg_engine) as session:
        for organization_id, (state, version) in expected_states.items():
            organization = session.get(Organization, organization_id)
            assert organization is not None
            assert (organization.state, organization.version) == (state, version)
            assert (
                session.scalar(
                    select(AuditRecord.id).where(
                        AuditRecord.action.like("organizations.archive.%"),
                        AuditRecord.resource_id == organization_id,
                    )
                )
                is None
            )


def test_platform_admin_manages_foundation_roots_but_scoped_admins_do_not(
    setup: Setup, pg_engine
) -> None:
    created = setup.client.post(
        "/api/v1/admin/organizations",
        headers={**setup.admin_headers, "Idempotency-Key": f"foundation-root-{uuid4().hex}"},
        json={"kind": "foundation", "name": "Independent Foundation"},
    )
    assert created.status_code == 201, created.text
    foundation_id = UUID(created.json()["id"])

    roots = setup.client.get(
        "/api/v1/admin/community",
        params={"kind": "foundation", "limit": 100},
        headers=setup.admin_headers,
    )
    assert roots.status_code == 200, roots.text
    root_ids = {UUID(item["id"]) for item in roots.json()["organizations"]}
    assert {setup.foundation_id, foundation_id} <= root_ids

    updated = setup.client.patch(
        f"/api/v1/admin/organizations/{foundation_id}",
        headers={**setup.admin_headers, "Idempotency-Key": f"foundation-update-{uuid4().hex}"},
        json={"expected_version": 1, "name": "Updated Independent Foundation"},
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["name"] == "Updated Independent Foundation"
    assert updated.json()["version"] == 2

    foundation_admin, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    denied = setup.client.patch(
        f"/api/v1/admin/organizations/{setup.foundation_id}",
        headers={**foundation_admin, "Idempotency-Key": f"foundation-root-deny-{uuid4().hex}"},
        json={"expected_version": 1, "name": "Unauthorized Foundation edit"},
    )
    assert denied.status_code == 403, denied.text

    denied_archive = setup.client.post(
        f"/api/v1/admin/organizations/{setup.foundation_id}/archive",
        headers={
            **foundation_admin,
            "Idempotency-Key": f"foundation-root-archive-deny-{uuid4().hex}",
        },
        json={"expected_version": 1},
    )
    assert denied_archive.status_code == 403, denied_archive.text

    archived = setup.client.post(
        f"/api/v1/admin/organizations/{foundation_id}/archive",
        headers={**setup.admin_headers, "Idempotency-Key": f"foundation-archive-{uuid4().hex}"},
        json={"expected_version": 2},
    )
    assert archived.status_code == 200, archived.text
    assert archived.json()["state"] == "inactive"


def test_organization_updates_reject_wrong_role_and_foreign_scope(setup: Setup, pg_engine) -> None:
    sibling = setup.client.post(
        "/api/v1/admin/organizations",
        headers={**setup.admin_headers, "Idempotency-Key": f"org-sibling-{uuid4().hex}"},
        json={"kind": "foundation", "name": "Separate Foundation"},
    )
    assert sibling.status_code == 201, sibling.text
    sibling_id = UUID(sibling.json()["id"])

    foundation_admin, _ = kyc_reviewer(
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
        kind="foundation",
    )
    branch_admin, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    cbo_admin, _ = kyc_reviewer(
        pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo"
    )
    group_leader, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    member, _ = kyc_reviewer(pg_engine, role="member", organization_id=setup.cbo_id, kind="cbo")

    denied_updates = (
        ("foundation_admin", foundation_admin, sibling_id),
        ("branch_admin", branch_admin, setup.group_id),
        ("cbo_admin", cbo_admin, setup.cbo_id),
        ("group_leader", group_leader, setup.cbo_id),
        ("member", member, setup.group_id),
    )
    for role, headers, organization_id in denied_updates:
        response = setup.client.patch(
            f"/api/v1/admin/organizations/{organization_id}",
            headers={**headers, "Idempotency-Key": f"org-denied-update-{uuid4().hex}"},
            json={"expected_version": 1, "name": "Unauthorized update"},
        )
        expected_statuses = {401, 403} if role == "member" else {403}
        assert response.status_code in expected_statuses, f"{role}: {response.text}"


def test_foundation_branch_and_cbo_admins_can_archive_empty_descendants(
    setup: Setup, pg_engine
) -> None:
    def create(kind: str, name: str, parent_id: UUID) -> UUID:
        response = setup.client.post(
            "/api/v1/admin/organizations",
            headers={**setup.admin_headers, "Idempotency-Key": f"org-archive-{uuid4().hex}"},
            json={"kind": kind, "name": name, "parent_id": str(parent_id)},
        )
        assert response.status_code == 201, response.text
        return UUID(response.json()["id"])

    branch_id = create("branch", "Archive matrix branch", setup.foundation_id)
    cbo_id = create("cbo", "Archive matrix CBO", setup.branch_id)
    group_id = create("group", "Archive matrix Group", setup.cbo_id)
    roles = (
        ("foundation_admin", setup.foundation_id, "foundation", branch_id),
        ("branch_admin", setup.branch_id, "branch", cbo_id),
        ("cbo_admin", setup.cbo_id, "cbo", group_id),
    )

    for role, scope_id, kind, organization_id in roles:
        headers, _ = kyc_reviewer(pg_engine, role=role, organization_id=scope_id, kind=kind)
        response = setup.client.post(
            f"/api/v1/admin/organizations/{organization_id}/archive",
            headers={**headers, "Idempotency-Key": f"org-archive-role-{uuid4().hex}"},
            json={"expected_version": 1},
        )
        assert response.status_code == 200, response.text
        assert response.json()["state"] == "inactive"
