"""Community reads must follow the authenticated exact membership or assignment."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256
from secrets import token_urlsafe
from uuid import UUID, uuid4

from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_returning_login_http import completed, current_totp, fresh_totp
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy
from uvse_api.domains.finance.contributions.models import (
    ContributionObligation,
    ContributionSubscription,
)
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.models import (
    AdminAssignment,
    ExecutiveAppointment,
    GroupPlacementRequest,
    Membership,
    Organization,
)
from uvse_api.infrastructure.outbox.models import OutboxEvent


def client_business_headers(setup: Setup, engine) -> dict[str, str]:
    factor_secret = completed(setup, engine, "client", "member")
    headers, _ = client_business_login(setup, current_totp(engine, factor_secret))
    return headers


def client_business_login(setup: Setup, code: str) -> tuple[dict[str, str], str]:
    challenge = setup.client.post(
        "/api/v1/auth/login",
        json={
            "email": "new@example.com",
            "password": "correct private password 123",
            "audience": "client",
        },
    )
    assert challenge.status_code == 200, challenge.text
    proof = setup.client.post(
        "/api/v1/auth/login/totp",
        json={
            "audience": "client",
            "challenge_token": challenge.json()["challenge_token"],
            "code": code,
        },
    )
    assert proof.status_code == 200, proof.text
    context = proof.json()["preview"]["contexts"][0]["reference"]
    completed_login = setup.client.post(
        "/api/v1/auth/login/complete",
        json={
            "audience": "client",
            "proof_token": proof.json()["proof_token"],
            "context": context,
        },
    )
    assert completed_login.status_code == 200, completed_login.text
    return (
        {"Authorization": f"Bearer {completed_login.json()['access_token']}"},
        completed_login.json()["refresh_token"],
    )


def scoped_admin_headers(
    setup: Setup, engine, *, role: str, organization_id: UUID
) -> dict[str, str]:
    token = token_urlsafe(32)
    with Session(engine) as session, session.begin():
        identity = Identity(
            email=f"{role}-{organization_id}@example.com",
            status="active",
            security_version=1,
            activated_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        session.add(identity)
        session.flush()
        organization = session.get(Organization, organization_id)
        assert organization is not None
        assignment = AdminAssignment(
            user_id=identity.id,
            organization_id=organization_id,
            scope_kind=organization.kind,
            role=role,
            state="active",
            starts_at=datetime.now(UTC) - timedelta(minutes=1),
        )
        session.add(assignment)
        session.flush()
        session.add(
            IdentitySession(
                user_id=identity.id,
                token_digest=sha256(token.encode()).hexdigest(),
                audience="admin",
                purpose="business",
                security_version=1,
                assignment_id=assignment.id,
                created_at=datetime.now(UTC) - timedelta(minutes=1),
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
        )
        legal = get_legal_policy(session)
        legal.record_consents(
            identity.id,
            tuple(
                AcceptedLegalReference(
                    doc.id, doc.document_type, doc.version, doc.content_hash, True
                )
                for doc in legal.current_documents()
            ),
            UUID(int=1),
        )
    return {"Authorization": f"Bearer {token}"}


def test_direct_cbo_member_receives_explicit_no_group_without_private_fields(
    setup: Setup, pg_engine
) -> None:
    headers = client_business_headers(setup, pg_engine)
    response = setup.client.get("/api/v1/client/community", headers=headers)

    assert response.status_code == 200, response.text
    body = response.json()
    assert body["membership_state"] == "active"
    assert body["cbo"]["id"] == str(setup.cbo_id)
    assert body["group"] is None
    assert body["member_directory_state"] == "not_in_group"
    assert body["members"] == [] and body["next_cursor"] is None
    assert set(body) == {
        "cbo",
        "group",
        "membership_state",
        "cbo_executive_office",
        "group_executive_office",
        "member_directory_state",
        "members",
        "next_cursor",
    }
    assert "phone" not in response.text and "email" not in response.text
    assert "document" not in response.text and "kyc" not in response.text


def test_client_community_only_exposes_contacts_marked_public(setup: Setup, pg_engine) -> None:
    headers = client_business_headers(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        owner = session.scalars(select(Identity).where(Identity.email == "new@example.com")).one()
        membership = session.scalars(select(Membership).where(Membership.user_id == owner.id)).one()
        membership.group_id = setup.group_id
        membership.group_parent_id = setup.cbo_id
        cbo = session.get(Organization, setup.cbo_id)
        assert cbo is not None
        cbo.contact_name = "Community Desk"
        cbo.contact_email = "desk@example.com"
        cbo.contact_phone = "+254700000001"
        cbo.contact_public = False
        group = session.get(Organization, setup.group_id)
        assert group is not None
        group.contact_name = "Group Desk"
        group.contact_email = "group@example.com"
        group.contact_phone = "+254700000002"
        group.contact_public = True

    response = setup.client.get("/api/v1/client/community", headers=headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["cbo"]["public_contact"] is None
    assert body["group"]["public_contact"] == {
        "name": "Group Desk",
        "email": "group@example.com",
        "phone": "+254700000002",
    }
    assert "desk@example.com" not in response.text


def test_group_directory_lists_only_active_fellows_with_allowlisted_names(
    setup: Setup, pg_engine
) -> None:
    headers = client_business_headers(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        now = datetime.now(UTC) - timedelta(seconds=1)
        owner = session.scalars(select(Identity).where(Identity.email == "new@example.com")).one()
        membership = session.scalars(select(Membership).where(Membership.user_id == owner.id)).one()
        membership.group_id = setup.group_id
        membership.group_parent_id = setup.cbo_id
        peer = Identity(
            id=UUID(int=10_001),
            email="peer@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(peer)
        session.flush()
        session.add(
            Profile(
                user_id=peer.id,
                first_name="Nia",
                middle_name="Wanjiku",
                last_name="Peer",
                phone="+254712345679",
                revision=1,
            )
        )
        session.add(
            Membership(
                id=UUID(int=20_001),
                user_id=peer.id,
                cbo_id=setup.cbo_id,
                group_id=setup.group_id,
                group_parent_id=setup.cbo_id,
                state="active",
                starts_at=now,
            )
        )
        future_peer = Identity(
            id=UUID(int=10_003),
            email="future-peer@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(future_peer)
        session.flush()
        session.add(
            Membership(
                id=UUID(int=20_002),
                user_id=future_peer.id,
                cbo_id=setup.cbo_id,
                group_id=setup.group_id,
                group_parent_id=setup.cbo_id,
                state="active",
                starts_at=datetime.now(UTC) + timedelta(days=1),
            )
        )
        later_peer = Identity(
            id=UUID(int=10_004),
            email="later-peer@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(later_peer)
        session.flush()
        session.add(
            Profile(
                user_id=later_peer.id,
                first_name="Asha",
                middle_name=None,
                last_name="Later",
                phone="+254712345680",
                revision=1,
            )
        )
        session.add(
            Membership(
                id=UUID(int=20_003),
                user_id=later_peer.id,
                cbo_id=setup.cbo_id,
                group_id=setup.group_id,
                group_parent_id=setup.cbo_id,
                state="active",
                starts_at=now,
            )
        )
        inactive = Identity(
            email="inactive-peer@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(inactive)
        session.flush()
        session.add(
            Membership(
                user_id=inactive.id,
                cbo_id=setup.cbo_id,
                group_id=setup.group_id,
                group_parent_id=setup.cbo_id,
                state="revoked",
                revoked_at=datetime.now(UTC),
                starts_at=now - timedelta(seconds=1),
            )
        )

    response = setup.client.get("/api/v1/client/community?limit=1", headers=headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["cbo"]["id"] == str(setup.cbo_id)
    assert body["group"]["id"] == str(setup.group_id)
    assert body["member_directory_state"] == "available"
    assert len(body["members"]) == 1
    assert body["members"][0]["display_name"] == "Nia Wanjiku Peer"
    assert body["next_cursor"] == body["members"][0]["membership_id"]
    assert set(body["members"][0]) == {"membership_id", "display_name"}
    assert "peer@example.com" not in response.text
    assert "+254712345679" not in response.text
    assert "inactive-peer@example.com" not in response.text
    assert "future-peer@example.com" not in response.text
    second_page = setup.client.get(
        "/api/v1/client/community",
        params={"limit": 1, "cursor": body["next_cursor"]},
        headers=headers,
    )
    assert second_page.status_code == 200, second_page.text
    assert [item["display_name"] for item in second_page.json()["members"]] == ["Asha Later"]
    assert second_page.json()["next_cursor"] is None

    foreign_cursor = setup.client.get(
        "/api/v1/client/community",
        params={"limit": 1, "cursor": "00000000-0000-0000-0000-000000000123"},
        headers=headers,
    )
    assert foreign_cursor.status_code == 422
    assert "peer@example.com" not in foreign_cursor.text


def test_admin_community_is_limited_to_selected_assignment_descendants(
    setup: Setup, pg_engine
) -> None:
    token = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        identity = session.scalars(
            select(Identity).where(Identity.email == "admin@example.com")
        ).one()
        cbo = session.get(Organization, setup.cbo_id)
        assert cbo is not None
        # Use the fixture hierarchy's Branch as the assigned scope.
        assigned_branch = session.get(Organization, cbo.parent_id)
        assert assigned_branch is not None
        sibling_branch = Organization(
            kind="branch",
            name="Sibling Branch",
            parent_id=assigned_branch.parent_id,
            parent_kind="foundation",
        )
        session.add(sibling_branch)
        session.flush()
        sibling_cbo = Organization(
            kind="cbo", name="Other CBO", parent_id=sibling_branch.id, parent_kind="branch"
        )
        session.add(sibling_cbo)
        session.flush()
        assignment = AdminAssignment(
            user_id=identity.id,
            organization_id=assigned_branch.id,
            scope_kind="branch",
            role="branch_admin",
            state="active",
            starts_at=datetime.now(UTC) - timedelta(seconds=1),
        )
        session.add(assignment)
        session.flush()
        sibling_assignment = AdminAssignment(
            user_id=identity.id,
            organization_id=sibling_branch.id,
            scope_kind="branch",
            role="branch_admin",
            state="active",
            starts_at=datetime.now(UTC) - timedelta(seconds=1),
        )
        session.add(sibling_assignment)
        session.flush()
        session.add(
            IdentitySession(
                user_id=identity.id,
                token_digest=sha256(token.encode()).hexdigest(),
                audience="admin",
                purpose="business",
                security_version=identity.security_version,
                assignment_id=assignment.id,
                created_at=datetime.now(UTC) - timedelta(seconds=1),
                expires_at=datetime.now(UTC) + timedelta(minutes=15),
            )
        )
        expected_branch = assigned_branch.id
        expected_sibling_branch = sibling_branch.id
        expected_sibling_cbo = sibling_cbo.id

    response = setup.client.get(
        "/api/v1/admin/community", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["role"] == "branch_admin"
    assert body["scope"]["id"] == str(expected_branch)
    ids = {row["id"] for row in body["organizations"]}
    assert str(expected_branch) in ids
    assert str(setup.cbo_id) in ids
    assert str(expected_sibling_branch) not in ids
    assert str(expected_sibling_cbo) not in ids

    staff = setup.client.get(
        "/api/v1/admin/community/staff",
        params={"organization_id": str(expected_branch)},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert staff.status_code == 200, staff.text
    assert [item["organization_id"] for item in staff.json()["assignments"]] == [
        str(expected_branch)
    ]
    forbidden_staff = setup.client.get(
        "/api/v1/admin/community/staff",
        params={"organization_id": str(expected_sibling_branch)},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert forbidden_staff.status_code == 403
    forbidden_people = setup.client.get(
        "/api/v1/admin/community/people",
        params={"organization_id": str(expected_sibling_branch)},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert forbidden_people.status_code == 403

    page = setup.client.get(
        "/api/v1/admin/community?limit=1",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert page.status_code == 200, page.text
    assert len(page.json()["organizations"]) == 1
    assert page.json()["next_cursor"] is not None
    next_page = setup.client.get(
        "/api/v1/admin/community",
        params={"limit": 1, "cursor": page.json()["next_cursor"]},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert next_page.status_code == 200, next_page.text
    assert len(next_page.json()["organizations"]) == 1
    assert next_page.json()["organizations"][0]["id"] != page.json()["organizations"][0]["id"]
    filtered = setup.client.get(
        "/api/v1/admin/community",
        params={"kind": "cbo", "search": "CBO"},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert filtered.status_code == 200, filtered.text
    assert all(item["kind"] == "cbo" for item in filtered.json()["organizations"])
    assert all("cbo" in item["name"].lower() for item in filtered.json()["organizations"])
    foreign_cursor = setup.client.get(
        "/api/v1/admin/community",
        params={"cursor": str(expected_sibling_cbo)},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert foreign_cursor.status_code == 422
    assert foreign_cursor.json()["error"]["code"] == "community_cursor_invalid"


def test_admin_people_directory_and_membership_end_are_scoped_and_revision_checked(
    setup: Setup, pg_engine
) -> None:
    now = datetime.now(UTC) - timedelta(minutes=1)
    with Session(pg_engine) as session, session.begin():
        person = Identity(
            email="community-person@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(person)
        session.flush()
        session.add(
            Profile(
                user_id=person.id,
                first_name="Nia",
                middle_name=None,
                last_name="Member",
                phone="+254712345678",
                revision=1,
            )
        )
        membership = Membership(
            user_id=person.id,
            cbo_id=setup.cbo_id,
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        membership_id = membership.id

    page = setup.client.get(
        "/api/v1/admin/community/people",
        params={"organization_id": str(setup.cbo_id)},
        headers=setup.admin_headers,
    )
    assert page.status_code == 200, page.text
    item = page.json()["memberships"][0]
    assert item == {
        "membership_id": str(membership_id),
        "display_name": "Nia Member",
        "cbo_id": str(setup.cbo_id),
        "cbo_name": "Cbo",
        "group_id": str(setup.group_id),
        "organization_name": "Group",
        "state": "active",
        "version": 1,
        "starts_at": item["starts_at"],
        "expires_at": None,
        "executive_appointment_id": None,
        "executive_office": None,
        "executive_version": None,
    }
    assert "community-person@example.com" not in page.text
    assert "+254712345678" not in page.text

    with Session(pg_engine) as session, session.begin():
        direct_person = Identity(
            email="community-direct-person@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        sibling_person = Identity(
            email="community-sibling-person@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        sibling_group = Organization(
            kind="group",
            name="Private Sibling Group Name",
            parent_id=setup.cbo_id,
            parent_kind="cbo",
        )
        session.add_all([direct_person, sibling_person, sibling_group])
        session.flush()
        direct_membership = Membership(
            user_id=direct_person.id,
            cbo_id=setup.cbo_id,
            group_id=None,
            group_parent_id=None,
            state="active",
            starts_at=now,
        )
        sibling_membership = Membership(
            user_id=sibling_person.id,
            cbo_id=setup.cbo_id,
            group_id=sibling_group.id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add_all([direct_membership, sibling_membership])
        session.flush()
        direct_membership_id = direct_membership.id
        sibling_membership_id = sibling_membership.id
        sibling_group_id = sibling_group.id

    all_members = setup.client.get(
        "/api/v1/admin/community/people",
        params={"organization_id": str(setup.cbo_id)},
        headers=setup.admin_headers,
    )
    assert all_members.status_code == 200, all_members.text
    by_id = {item["membership_id"]: item for item in all_members.json()["memberships"]}
    direct_member = by_id[str(direct_membership_id)]
    assert direct_member["cbo_id"] == str(setup.cbo_id)
    assert direct_member["cbo_name"] == "Cbo"
    assert direct_member["group_id"] is None
    assert direct_member["organization_name"] == "Cbo"
    sibling_member = by_id[str(sibling_membership_id)]
    assert sibling_member["cbo_name"] == "Cbo"
    assert sibling_member["organization_name"] == "Private Sibling Group Name"

    with Session(pg_engine) as session, session.begin():
        cbo = session.get(Organization, setup.cbo_id)
        assert cbo is not None
        cbo.name = "Renamed CBO"

    renamed = setup.client.get(
        "/api/v1/admin/community/people",
        params={"organization_id": str(setup.cbo_id)},
        headers=setup.admin_headers,
    )
    assert renamed.status_code == 200, renamed.text
    renamed_by_id = {item["membership_id"]: item for item in renamed.json()["memberships"]}
    assert renamed_by_id[str(membership_id)]["organization_name"] == "Group"
    assert renamed_by_id[str(membership_id)]["cbo_name"] == "Renamed CBO"
    assert renamed_by_id[str(direct_membership_id)]["organization_name"] == "Renamed CBO"
    assert renamed_by_id[str(direct_membership_id)]["cbo_name"] == "Renamed CBO"

    group_leader_headers = scoped_admin_headers(
        setup, pg_engine, role="group_leader", organization_id=setup.group_id
    )
    group_members = setup.client.get(
        "/api/v1/admin/community/people",
        params={"organization_id": str(setup.group_id)},
        headers=group_leader_headers,
    )
    assert group_members.status_code == 200, group_members.text
    group_items = group_members.json()["memberships"]
    assert [item["membership_id"] for item in group_items] == [str(membership_id)]
    assert group_items[0]["cbo_name"] == "Renamed CBO"
    assert group_items[0]["organization_name"] == "Group"
    assert str(direct_membership_id) not in group_members.text
    assert str(sibling_membership_id) not in group_members.text
    assert str(sibling_group_id) not in group_members.text
    assert "Private Sibling Group Name" not in group_members.text

    filtered = setup.client.get(
        "/api/v1/admin/community/people",
        params={"organization_id": str(setup.cbo_id), "search": " nia mem "},
        headers=setup.admin_headers,
    )
    assert filtered.status_code == 200, filtered.text
    assert [item["membership_id"] for item in filtered.json()["memberships"]] == [
        str(membership_id)
    ]

    email_search = setup.client.get(
        "/api/v1/admin/community/people",
        params={"organization_id": str(setup.cbo_id), "search": "community-person@example.com"},
        headers=setup.admin_headers,
    )
    assert email_search.status_code == 200, email_search.text
    assert email_search.json()["memberships"] == []

    wildcard_search = setup.client.get(
        "/api/v1/admin/community/people",
        params={"organization_id": str(setup.cbo_id), "search": "%"},
        headers=setup.admin_headers,
    )
    assert wildcard_search.status_code == 200, wildcard_search.text
    assert wildcard_search.json()["memberships"] == []

    invalid_search = setup.client.get(
        "/api/v1/admin/community/people",
        params={"organization_id": str(setup.cbo_id), "search": "x" * 121},
        headers=setup.admin_headers,
    )
    assert invalid_search.status_code == 422

    path = f"/api/v1/admin/community/people/{membership_id}/end"
    headers = {
        **setup.admin_headers,
        "Idempotency-Key": "community-membership-end-key-01",
    }
    body = {"expected_version": 1}
    ended = setup.client.post(path, headers=headers, json=body)
    replay = setup.client.post(path, headers=headers, json=body)
    stale = setup.client.post(
        path,
        headers={**setup.admin_headers, "Idempotency-Key": "community-membership-end-key-02"},
        json=body,
    )
    assert ended.status_code == 200, ended.text
    assert ended.json()["state"] == "revoked" and ended.json()["version"] == 2
    assert replay.status_code == 200 and replay.json() == ended.json()
    assert stale.status_code == 409
    with Session(pg_engine) as session:
        member_user_id = session.scalar(
            select(Membership.user_id).where(Membership.id == membership_id)
        )
        assert member_user_id is not None
        notice_rows = list(
            session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.recipient_id == member_user_id,
                    NotificationInboxItem.audience == "client",
                    NotificationInboxItem.notice_kind == "community.membership.ended",
                    NotificationInboxItem.resource_type == "membership",
                    NotificationInboxItem.resource_id == membership_id,
                )
            )
        )
        email_rows = list(
            session.scalars(
                select(EmailDelivery).where(
                    EmailDelivery.resource_type == "membership",
                    EmailDelivery.resource_id == membership_id,
                    EmailDelivery.audience == "client",
                    EmailDelivery.template == "notification",
                )
            )
        )
        assert len(notice_rows) == 1
        assert len(email_rows) == 1


def test_membership_suspension_revokes_sessions_and_preserves_financial_obligations(
    setup: Setup, pg_engine: Engine
) -> None:
    secret = completed(setup, pg_engine, "client", "member")
    original_headers, _ = client_business_login(setup, current_totp(pg_engine, secret))
    with Session(pg_engine) as session, session.begin():
        member = session.scalars(select(Identity).where(Identity.email == "new@example.com")).one()
        member_user_id = member.id
        membership = session.scalars(
            select(Membership).where(Membership.user_id == member.id)
        ).one()
        admin = session.scalars(select(Identity).where(Identity.email == "admin@example.com")).one()
        membership_id = membership.id
        membership_version = membership.version

        placement = GroupPlacementRequest(
            membership_id=membership.id,
            user_id=membership.user_id,
            group_id=setup.group_id,
            source_group_id=None,
            cbo_id=setup.cbo_id,
            state="pending",
        )
        appointment = ExecutiveAppointment(
            membership_id=membership.id,
            member_user_id=membership.user_id,
            organization_id=setup.cbo_id,
            organization_kind="cbo",
            office="treasurer",
            state="active",
            appointed_by=admin.id,
        )
        obligation_id = uuid4()
        obligation_audit = append_audit(
            session,
            actor_type="user",
            actor_id=admin.id,
            action="contribution.obligation.created",
            resource_type="contribution_obligation",
            resource_id=obligation_id,
            scope_id=setup.cbo_id,
            request_id=uuid4(),
            outcome="success",
            details={"state": "open", "version": 1},
        )
        obligation = ContributionObligation(
            id=obligation_id,
            organization_id=setup.cbo_id,
            organization_kind="cbo",
            created_by=admin.id,
            title="Monthly savings commitment",
            description=None,
            target_minor=50_000,
            due_at=datetime.now(UTC) + timedelta(days=14),
            state="open",
            version=1,
            created_audit_id=obligation_audit.id,
        )
        session.add_all([placement, appointment, obligation])
        session.flush()
        subscription_id = uuid4()
        subscription_audit = append_audit(
            session,
            actor_type="user",
            actor_id=admin.id,
            action="contribution.subscription.accepted",
            resource_type="contribution_subscription",
            resource_id=subscription_id,
            scope_id=setup.cbo_id,
            request_id=uuid4(),
            outcome="success",
            details={"state": "active", "version": 1},
        )
        session.add(
            ContributionSubscription(
                id=subscription_id,
                obligation_id=obligation.id,
                member_id=member.id,
                state="active",
                assigned_amount_minor=5_000,
                invited_by=None,
                invitation_audit_id=None,
                decision_audit_id=subscription_audit.id,
            )
        )
        session.flush()

        sessions = list(
            session.scalars(
                select(IdentitySession).where(
                    IdentitySession.membership_id == membership.id,
                    IdentitySession.audience == "client",
                    IdentitySession.purpose == "business",
                )
            )
        )
        assert sessions
        session_ids = [row.id for row in sessions]
        placement_id, appointment_id = placement.id, appointment.id

    assert setup.client.get("/api/v1/client/community", headers=original_headers).status_code == 200
    suspend_path = f"/api/v1/admin/community/people/{membership_id}/suspend"
    suspend_headers = {
        **setup.admin_headers,
        "Idempotency-Key": "membership-suspend-command-01",
    }
    body = {"expected_version": membership_version}
    group_leader = scoped_admin_headers(
        setup, pg_engine, role="group_leader", organization_id=setup.group_id
    )
    denied = setup.client.post(
        suspend_path,
        headers={**group_leader, "Idempotency-Key": "membership-suspend-group-leader"},
        json=body,
    )
    assert denied.status_code == 403, denied.text
    suspended = setup.client.post(suspend_path, headers=suspend_headers, json=body)
    replay = setup.client.post(suspend_path, headers=suspend_headers, json=body)
    stale = setup.client.post(
        suspend_path,
        headers={**setup.admin_headers, "Idempotency-Key": "membership-suspend-command-02"},
        json=body,
    )
    assert suspended.status_code == 200, suspended.text
    assert suspended.json() == {
        "membership_id": str(membership_id),
        "state": "suspended",
        "version": membership_version + 1,
    }
    assert replay.status_code == 200 and replay.json() == suspended.json()
    assert stale.status_code == 409
    assert setup.client.get("/api/v1/client/community", headers=original_headers).status_code == 401
    with Session(pg_engine) as session:
        session.scalars(
            select(NotificationInboxItem).where(
                NotificationInboxItem.recipient_id == member_user_id,
                NotificationInboxItem.audience == "client",
                NotificationInboxItem.notice_kind == "community.membership.suspended",
                NotificationInboxItem.resource_type == "membership",
                NotificationInboxItem.resource_id == membership_id,
            )
        ).one()
        suspension_email = session.scalars(
            select(EmailDelivery).where(
                EmailDelivery.resource_type == "membership",
                EmailDelivery.resource_id == membership_id,
                EmailDelivery.audience == "client",
                EmailDelivery.template == "notification",
            )
        ).all()
        assert len(suspension_email) == 1

    directory = setup.client.get(
        "/api/v1/admin/community/people",
        params={"organization_id": str(setup.cbo_id)},
        headers=setup.admin_headers,
    )
    assert directory.status_code == 200, directory.text
    member_view = next(
        item
        for item in directory.json()["memberships"]
        if item["membership_id"] == str(membership_id)
    )
    assert member_view["state"] == "suspended"

    with Session(pg_engine) as session:
        member = session.scalars(select(Membership).where(Membership.id == membership_id)).one()
        assert member.state == "suspended" and member.revoked_at is None
        assert all(
            row.revoked_at is not None
            for row in session.scalars(
                select(IdentitySession).where(IdentitySession.id.in_(session_ids))
            )
        )
        families = list(
            session.scalars(select(RefreshFamily).where(RefreshFamily.session_id.in_(session_ids)))
        )
        assert families and all(row.revoked_at is not None for row in families)
        assert all(row.revocation_reason == "security_changed" for row in families)
        placement = session.get(GroupPlacementRequest, placement_id)
        appointment = session.get(ExecutiveAppointment, appointment_id)
        assert placement is not None and placement.state == "pending"
        assert appointment is not None and appointment.state == "active"
        subscription = session.get(ContributionSubscription, subscription_id)
        obligation = session.get(ContributionObligation, obligation_id)
        assert subscription is not None and obligation is not None
        assert subscription.state == "active" and subscription.assigned_amount_minor == 5_000
        assert obligation.state == "open" and obligation.target_minor == 50_000
        assert (
            session.scalar(
                select(func.count(AuditRecord.id)).where(
                    AuditRecord.action == "memberships.suspend",
                    AuditRecord.resource_id == membership_id,
                )
            )
            == 1
        )

    reactivate_path = f"/api/v1/admin/community/people/{membership_id}/reactivate"
    reactivate_headers = {
        **setup.admin_headers,
        "Idempotency-Key": "membership-reactivate-command-01",
    }
    reactivated = setup.client.post(
        reactivate_path,
        headers=reactivate_headers,
        json={"expected_version": membership_version + 1},
    )
    replay_reactivation = setup.client.post(
        reactivate_path,
        headers=reactivate_headers,
        json={"expected_version": membership_version + 1},
    )
    stale_reactivation = setup.client.post(
        reactivate_path,
        headers={**setup.admin_headers, "Idempotency-Key": "membership-reactivate-command-02"},
        json={"expected_version": membership_version + 1},
    )
    assert reactivated.status_code == 200, reactivated.text
    assert reactivated.json()["state"] == "active"
    assert reactivated.json()["version"] == membership_version + 2
    assert replay_reactivation.status_code == 200
    assert replay_reactivation.json() == reactivated.json()
    assert stale_reactivation.status_code == 409
    assert setup.client.get("/api/v1/client/community", headers=original_headers).status_code == 401
    with Session(pg_engine) as session:
        session.scalars(
            select(NotificationInboxItem).where(
                NotificationInboxItem.recipient_id == member_user_id,
                NotificationInboxItem.audience == "client",
                NotificationInboxItem.notice_kind == "community.membership.reactivated",
                NotificationInboxItem.resource_type == "membership",
                NotificationInboxItem.resource_id == membership_id,
            )
        ).one()
        notice_kinds = set(
            session.scalars(
                select(NotificationInboxItem.notice_kind).where(
                    NotificationInboxItem.recipient_id == member_user_id,
                    NotificationInboxItem.resource_id == membership_id,
                )
            )
        )
        lifecycle_emails = list(
            session.scalars(
                select(EmailDelivery).where(
                    EmailDelivery.resource_type == "membership",
                    EmailDelivery.resource_id == membership_id,
                    EmailDelivery.audience == "client",
                    EmailDelivery.template == "notification",
                )
            )
        )
        assert notice_kinds == {
            "community.membership.suspended",
            "community.membership.reactivated",
        }
        assert len(lifecycle_emails) == 2

    new_headers, _ = client_business_login(setup, fresh_totp(pg_engine, secret))
    assert setup.client.get("/api/v1/client/community", headers=new_headers).status_code == 200
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(func.count(AuditRecord.id)).where(
                    AuditRecord.action == "memberships.reactivate",
                    AuditRecord.resource_id == membership_id,
                )
            )
            == 1
        )


def test_membership_suspension_permissions_follow_admin_scope_matrix(
    setup: Setup, pg_engine: Engine
) -> None:
    now = datetime.now(UTC) - timedelta(minutes=1)
    with Session(pg_engine) as session, session.begin():
        member = Identity(
            email="lifecycle-matrix-member@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(member)
        session.flush()
        membership = Membership(
            user_id=member.id,
            cbo_id=setup.cbo_id,
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        membership_id = membership.id
        membership_version = membership.version

    foundation_admin = scoped_admin_headers(
        setup,
        pg_engine,
        role="foundation_admin",
        organization_id=setup.foundation_id,
    )
    branch_admin = scoped_admin_headers(
        setup,
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
    )
    cbo_admin = scoped_admin_headers(
        setup,
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
    )
    group_leader = scoped_admin_headers(
        setup,
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
    )
    member_headers = client_business_headers(setup, pg_engine)

    branch_response = setup.client.post(
        "/api/v1/admin/organizations",
        headers={**setup.admin_headers, "Idempotency-Key": f"lifecycle-branch-{uuid4().hex}"},
        json={
            "kind": "branch",
            "name": "Lifecycle sibling branch",
            "parent_id": str(setup.foundation_id),
        },
    )
    assert branch_response.status_code == 201, branch_response.text
    foreign_branch_admin = scoped_admin_headers(
        setup,
        pg_engine,
        role="branch_admin",
        organization_id=UUID(branch_response.json()["id"]),
    )

    suspend_path = f"/api/v1/admin/community/people/{membership_id}/suspend"
    reactivate_path = f"/api/v1/admin/community/people/{membership_id}/reactivate"
    version = membership_version
    for headers in (setup.admin_headers, foundation_admin, branch_admin, cbo_admin):
        suspended = setup.client.post(
            suspend_path,
            headers={**headers, "Idempotency-Key": f"lifecycle-suspend-{uuid4().hex}"},
            json={"expected_version": version},
        )
        assert suspended.status_code == 200, suspended.text
        version += 1
        assert suspended.json()["version"] == version

        reactivated = setup.client.post(
            reactivate_path,
            headers={**headers, "Idempotency-Key": f"lifecycle-reactivate-{uuid4().hex}"},
            json={"expected_version": version},
        )
        assert reactivated.status_code == 200, reactivated.text
        version += 1
        assert reactivated.json()["version"] == version

    for headers in (group_leader, foreign_branch_admin, member_headers):
        suspended = setup.client.post(
            suspend_path,
            headers={**headers, "Idempotency-Key": f"lifecycle-denied-suspend-{uuid4().hex}"},
            json={"expected_version": version},
        )
        assert suspended.status_code in {401, 403}, suspended.text
        reactivated = setup.client.post(
            reactivate_path,
            headers={**headers, "Idempotency-Key": f"lifecycle-denied-reactivate-{uuid4().hex}"},
            json={"expected_version": version},
        )
        assert reactivated.status_code in {401, 403}, reactivated.text

    with Session(pg_engine) as session:
        row = session.get(Membership, membership_id)
        assert row is not None and row.state == "active" and row.version == version


def test_cbo_admin_appoints_and_demotes_member_executive_with_client_visibility(
    setup: Setup, pg_engine
) -> None:
    client_headers = client_business_headers(setup, pg_engine)
    with Session(pg_engine) as session:
        member = session.scalars(select(Identity).where(Identity.email == "new@example.com")).one()
        membership = session.scalars(
            select(Membership).where(Membership.user_id == member.id)
        ).one()
        membership_id = membership.id
        membership_version = membership.version

    admin_headers = scoped_admin_headers(
        setup, pg_engine, role="cbo_admin", organization_id=setup.cbo_id
    )
    path = f"/api/v1/admin/community/organizations/{setup.cbo_id}/executives/{membership_id}"
    platform_denied = setup.client.put(
        path,
        headers={**setup.admin_headers, "Idempotency-Key": "executive-platform-denied-01"},
        json={"office": "chairperson"},
    )
    client_denied = setup.client.put(
        path,
        headers={**client_headers, "Idempotency-Key": "executive-client-denied-01"},
        json={"office": "chairperson"},
    )
    assert platform_denied.status_code == 403
    assert client_denied.status_code in {401, 403}

    assignment = setup.client.put(
        path,
        headers={**admin_headers, "Idempotency-Key": "executive-appoint-key-001"},
        json={"office": "chairperson"},
    )
    assert assignment.status_code == 200, assignment.text
    first = assignment.json()
    assert first["office"] == "chairperson" and first["state"] == "active"

    now = datetime.now(UTC) - timedelta(minutes=1)
    with Session(pg_engine) as session, session.begin():
        other = Identity(
            email="executive-contender@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(other)
        session.flush()
        other_membership = Membership(
            user_id=other.id, cbo_id=setup.cbo_id, state="active", starts_at=now
        )
        session.add(other_membership)
        session.flush()
        other_membership_id = other_membership.id
    occupied_office = setup.client.put(
        f"/api/v1/admin/community/organizations/{setup.cbo_id}/executives/{other_membership_id}",
        headers={**admin_headers, "Idempotency-Key": "executive-office-occupied-01"},
        json={"office": "chairperson"},
    )
    assert occupied_office.status_code == 409
    replay = setup.client.put(
        path,
        headers={**admin_headers, "Idempotency-Key": "executive-appoint-key-001"},
        json={"office": "chairperson"},
    )
    assert replay.status_code == 200 and replay.json() == first

    client_view = setup.client.get("/api/v1/client/community", headers=client_headers)
    assert client_view.status_code == 200, client_view.text
    assert client_view.json()["cbo_executive_office"] == "chairperson"
    assert client_view.json()["group_executive_office"] is None

    people = setup.client.get(
        "/api/v1/admin/community/people",
        params={"organization_id": str(setup.cbo_id)},
        headers=admin_headers,
    )
    listed = next(
        item for item in people.json()["memberships"] if item["membership_id"] == str(membership_id)
    )
    assert listed["executive_appointment_id"] == first["appointment_id"]
    assert listed["executive_office"] == "chairperson"
    assert listed["executive_version"] == 1

    demoted = setup.client.post(
        f"/api/v1/admin/community/executives/{first['appointment_id']}/demote",
        headers={**admin_headers, "Idempotency-Key": "executive-demote-key-001"},
        json={"expected_version": 1},
    )
    assert demoted.status_code == 200, demoted.text
    assert demoted.json()["state"] == "revoked" and demoted.json()["version"] == 2
    assert (
        setup.client.get("/api/v1/client/community", headers=client_headers).json()[
            "cbo_executive_office"
        ]
        is None
    )
    second = setup.client.put(
        path,
        headers={**admin_headers, "Idempotency-Key": "executive-appoint-key-002"},
        json={"office": "secretary"},
    )
    assert second.status_code == 200, second.text
    ended = setup.client.post(
        f"/api/v1/admin/community/people/{membership_id}/end",
        headers={**admin_headers, "Idempotency-Key": "executive-membership-end-01"},
        json={"expected_version": membership_version},
    )
    assert ended.status_code == 200, ended.text
    with Session(pg_engine) as session:
        history = session.scalars(
            select(ExecutiveAppointment).where(ExecutiveAppointment.membership_id == membership_id)
        ).all()
        assert len(history) == 2 and all(row.state == "revoked" for row in history)
        actions = session.scalars(
            select(AuditRecord.action).where(
                AuditRecord.resource_type == "executive_appointment",
                AuditRecord.resource_id.in_([row.id for row in history]),
            )
        ).all()
        event_count = session.scalar(
            select(func.count())
            .select_from(OutboxEvent)
            .where(
                OutboxEvent.resource_type == "executive_appointment",
                OutboxEvent.resource_id.in_([row.id for row in history]),
            )
        )
        assert "executives.appointed" in actions
        assert "executives.demoted" in actions
        assert event_count == 4


def test_group_leader_assigns_group_executive_but_cannot_assign_cbo_office(
    setup: Setup, pg_engine
) -> None:
    client_headers = client_business_headers(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        member = session.scalars(select(Identity).where(Identity.email == "new@example.com")).one()
        membership = session.scalars(
            select(Membership).where(Membership.user_id == member.id)
        ).one()
        membership.group_id = setup.group_id
        membership.group_parent_id = setup.cbo_id
        membership_id = membership.id

    admin_headers = scoped_admin_headers(
        setup, pg_engine, role="group_leader", organization_id=setup.group_id
    )
    group_appointment = setup.client.put(
        f"/api/v1/admin/community/organizations/{setup.group_id}/executives/{membership_id}",
        headers={**admin_headers, "Idempotency-Key": "group-executive-appoint-01"},
        json={"office": "treasurer"},
    )
    assert group_appointment.status_code == 200, group_appointment.text
    cbo_headers = scoped_admin_headers(
        setup, pg_engine, role="cbo_admin", organization_id=setup.cbo_id
    )
    cbo_appointment = setup.client.put(
        f"/api/v1/admin/community/organizations/{setup.cbo_id}/executives/{membership_id}",
        headers={**cbo_headers, "Idempotency-Key": "cbo-executive-appoint-01"},
        json={"office": "chairperson"},
    )
    assert cbo_appointment.status_code == 200, cbo_appointment.text
    member_view = setup.client.get("/api/v1/client/community", headers=client_headers)
    assert member_view.status_code == 200, member_view.text
    assert member_view.json()["cbo_executive_office"] == "chairperson"
    assert member_view.json()["group_executive_office"] == "treasurer"

    wrong_scope = setup.client.put(
        f"/api/v1/admin/community/organizations/{setup.cbo_id}/executives/{membership_id}",
        headers={**admin_headers, "Idempotency-Key": "group-executive-wrong-scope-01"},
        json={"office": "secretary"},
    )
    assert wrong_scope.status_code == 403


def test_concurrent_cbo_appointments_cannot_occupy_one_office_twice(
    setup: Setup, pg_engine
) -> None:
    from concurrent.futures import ThreadPoolExecutor

    client_business_headers(setup, pg_engine)
    now = datetime.now(UTC) - timedelta(minutes=1)
    with Session(pg_engine) as session, session.begin():
        first = session.scalars(select(Identity).where(Identity.email == "new@example.com")).one()
        first_membership = session.scalars(
            select(Membership).where(Membership.user_id == first.id)
        ).one()
        second = Identity(
            email="concurrent-executive@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(second)
        session.flush()
        second_membership = Membership(
            user_id=second.id, cbo_id=setup.cbo_id, state="active", starts_at=now
        )
        session.add(second_membership)
        session.flush()
        membership_ids = [first_membership.id, second_membership.id]

    admin_headers = scoped_admin_headers(
        setup, pg_engine, role="cbo_admin", organization_id=setup.cbo_id
    )

    def appoint(membership_id: UUID, suffix: str) -> int:
        response = setup.client.put(
            f"/api/v1/admin/community/organizations/{setup.cbo_id}/executives/{membership_id}",
            headers={**admin_headers, "Idempotency-Key": f"executive-race-key-{suffix}"},
            json={"office": "treasurer"},
        )
        return response.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(lambda item: appoint(*item), zip(membership_ids, ("001", "002"))))
    assert sorted(statuses) == [200, 409]
    with Session(pg_engine) as session:
        winners = session.scalars(
            select(ExecutiveAppointment).where(
                ExecutiveAppointment.organization_id == setup.cbo_id,
                ExecutiveAppointment.office == "treasurer",
                ExecutiveAppointment.state == "active",
            )
        ).all()
        assert len(winners) == 1


def test_membership_approval_queue_and_decision_are_scoped_revision_checked_and_idempotent(
    setup: Setup, pg_engine
) -> None:
    now = datetime.now(UTC) - timedelta(minutes=1)
    with Session(pg_engine) as session, session.begin():
        person = Identity(
            email="approval-person@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(person)
        session.flush()
        pending = Membership(user_id=person.id, cbo_id=setup.cbo_id, state="pending", starts_at=now)
        session.add(pending)
        session.flush()
        membership_id = pending.id

    queue = setup.client.get(
        "/api/v1/admin/community/approvals",
        params={"organization_id": str(setup.cbo_id)},
        headers=setup.admin_headers,
    )
    assert queue.status_code == 200, queue.text
    assert [item["membership_id"] for item in queue.json()["memberships"]] == [str(membership_id)]
    assert queue.json()["memberships"][0]["decision_type"] == "cbo_admission"

    path = f"/api/v1/admin/community/approvals/{membership_id}/decision"
    headers = {**setup.admin_headers, "Idempotency-Key": "community-approve-key-0001"}
    body = {"decision": "approve", "expected_version": 1}
    approved = setup.client.post(path, headers=headers, json=body)
    replay = setup.client.post(path, headers=headers, json=body)
    stale = setup.client.post(
        path,
        headers={**setup.admin_headers, "Idempotency-Key": "community-approve-key-0002"},
        json=body,
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["state"] == "active" and approved.json()["version"] == 2
    assert replay.status_code == 200 and replay.json() == approved.json()
    assert stale.status_code == 409
    assert (
        setup.client.get(
            "/api/v1/admin/community/approvals",
            params={"organization_id": str(setup.cbo_id)},
            headers=setup.admin_headers,
        ).json()["memberships"]
        == []
    )


def test_group_leader_can_decide_only_pending_group_placements(setup: Setup, pg_engine) -> None:
    now = datetime.now(UTC) - timedelta(minutes=1)
    token = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        person = Identity(
            email="placement-person@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        direct_person = Identity(
            email="direct-placement-person@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        member = Identity(
            email="group-leader@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add_all([person, direct_person, member])
        session.flush()
        pending = Membership(
            user_id=person.id,
            cbo_id=setup.cbo_id,
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="pending",
            starts_at=now,
        )
        session.add(pending)
        direct_member = Membership(
            user_id=direct_person.id,
            cbo_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(direct_member)
        session.flush()
        placement_request = GroupPlacementRequest(
            membership_id=direct_member.id,
            user_id=direct_person.id,
            group_id=setup.group_id,
            cbo_id=setup.cbo_id,
        )
        session.add(placement_request)
        assignment = AdminAssignment(
            user_id=member.id,
            organization_id=setup.group_id,
            scope_kind="group",
            role="group_leader",
            state="active",
            starts_at=now,
        )
        session.add(assignment)
        session.flush()
        session.add(
            IdentitySession(
                user_id=member.id,
                token_digest=sha256(token.encode()).hexdigest(),
                audience="admin",
                purpose="business",
                security_version=member.security_version,
                assignment_id=assignment.id,
                created_at=now,
                expires_at=now + timedelta(hours=1),
            )
        )
        from uvse_api.domains.compliance.contracts import AcceptedLegalReference, get_legal_policy

        legal = get_legal_policy(session)
        legal.record_consents(
            member.id,
            tuple(
                AcceptedLegalReference(
                    document.id,
                    document.document_type,
                    document.version,
                    document.content_hash,
                    True,
                )
                for document in legal.current_documents()
            ),
            UUID(int=17),
        )
        membership_id = pending.id
        placement_request_id = placement_request.id

    headers = {"Authorization": f"Bearer {token}"}
    group_queue = setup.client.get(
        "/api/v1/admin/community/approvals",
        params={"organization_id": str(setup.group_id)},
        headers=headers,
    )
    cbo_queue = setup.client.get(
        "/api/v1/admin/community/approvals",
        params={"organization_id": str(setup.cbo_id)},
        headers=headers,
    )
    assert group_queue.status_code == 200, group_queue.text
    assert group_queue.json()["memberships"][0]["decision_type"] == "group_placement"
    assert {item["request_id"] for item in group_queue.json()["placement_requests"]} == {
        str(placement_request_id)
    }
    assert cbo_queue.status_code == 403

    decision = setup.client.post(
        f"/api/v1/admin/community/approvals/{membership_id}/decision",
        headers={**headers, "Idempotency-Key": "group-placement-review-0001"},
        json={"decision": "approve", "expected_version": 1},
    )
    assert decision.status_code == 200, decision.text
    assert decision.json()["state"] == "active"

    placement_decision_path = (
        f"/api/v1/admin/community/placement-requests/{placement_request_id}/decision"
    )
    placement_headers = {
        **headers,
        "Idempotency-Key": "group-placement-request-approve-01",
    }
    placement_body = {"decision": "approve", "expected_version": 1}
    placement_decision = setup.client.post(
        placement_decision_path, headers=placement_headers, json=placement_body
    )
    placement_replay = setup.client.post(
        placement_decision_path, headers=placement_headers, json=placement_body
    )
    assert placement_decision.status_code == 200, placement_decision.text
    assert placement_decision.json() == placement_replay.json()
    assert placement_decision.json()["request_state"] == "approved"
    assert placement_decision.json()["membership_state"] == "active"
    with Session(pg_engine) as session:
        approved_membership = session.get(Membership, placement_decision.json()["membership_id"])
        approved_request = session.get(GroupPlacementRequest, placement_request_id)
        assert approved_membership is not None and approved_membership.group_id == setup.group_id
        assert approved_request is not None
        assert approved_request.decided_by is not None and approved_request.version == 2


def test_ending_direct_membership_cancels_open_group_placement_requests(
    setup: Setup, pg_engine
) -> None:
    now = datetime.now(UTC) - timedelta(minutes=1)
    with Session(pg_engine) as session, session.begin():
        person = Identity(
            email="cancel-placement-person@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add(person)
        session.flush()
        membership = Membership(
            user_id=person.id,
            cbo_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        placement_request = GroupPlacementRequest(
            membership_id=membership.id,
            user_id=person.id,
            group_id=setup.group_id,
            cbo_id=setup.cbo_id,
        )
        session.add(placement_request)
        session.flush()
        membership_id = membership.id
        placement_request_id = placement_request.id

    response = setup.client.post(
        f"/api/v1/admin/community/people/{membership_id}/end",
        headers={**setup.admin_headers, "Idempotency-Key": "cancel-open-placement-request-01"},
        json={"expected_version": 1},
    )

    assert response.status_code == 200, response.text
    with Session(pg_engine) as session:
        placement_request = session.get(GroupPlacementRequest, placement_request_id)
        assert placement_request is not None
        assert placement_request.state == "cancelled"
        assert placement_request.decided_by is not None and placement_request.version == 2


def test_cbo_admin_can_request_same_cbo_group_transfer_for_destination_leader_review(
    setup: Setup, pg_engine
) -> None:
    from uvse_api.domains.notifications.delivery.models import EmailDelivery
    from uvse_api.domains.notifications.inbox.models import NotificationInboxItem

    now = datetime.now(UTC) - timedelta(minutes=1)
    with Session(pg_engine) as session, session.begin():
        destination = Organization(
            kind="group",
            parent_id=setup.cbo_id,
            parent_kind="cbo",
            name="Transfer Destination Group",
        )
        foreign_cbo = Organization(
            kind="cbo",
            parent_id=setup.branch_id,
            parent_kind="branch",
            name="Transfer Other CBO",
        )
        person = Identity(
            email="community-transfer-person@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add_all((destination, foreign_cbo, person))
        session.flush()
        foreign_group = Organization(
            kind="group",
            parent_id=foreign_cbo.id,
            parent_kind="cbo",
            name="Transfer Other Group",
        )
        session.add(foreign_group)
        session.flush()
        membership = Membership(
            user_id=person.id,
            cbo_id=setup.cbo_id,
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        membership_id = membership.id
        destination_group_id = destination.id
        foreign_group_id = foreign_group.id

    source_group_leader = scoped_admin_headers(
        setup,
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
    )
    denied_group_leader = setup.client.post(
        f"/api/v1/admin/community/people/{membership_id}/group-transfers",
        headers={
            **source_group_leader,
            "Idempotency-Key": "community-group-transfer-source-leader-denied",
        },
        json={"destination_group_id": str(destination_group_id), "expected_version": 1},
    )
    assert denied_group_leader.status_code == 403, denied_group_leader.text

    cbo_admin = scoped_admin_headers(
        setup,
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
    )
    transfer_path = f"/api/v1/admin/community/people/{membership_id}/group-transfers"
    transfer_headers = {
        **cbo_admin,
        "Idempotency-Key": "community-group-transfer-request-0001",
    }
    transfer_body = {"destination_group_id": str(destination_group_id), "expected_version": 1}
    cross_cbo = setup.client.post(
        transfer_path,
        headers={
            **cbo_admin,
            "Idempotency-Key": "community-group-transfer-cross-cbo-denied",
        },
        json={"destination_group_id": str(foreign_group_id), "expected_version": 1},
    )
    assert cross_cbo.status_code == 422, cross_cbo.text
    no_reviewer = setup.client.post(
        transfer_path,
        headers={
            **cbo_admin,
            "Idempotency-Key": "community-group-transfer-no-reviewer-01",
        },
        json=transfer_body,
    )
    assert no_reviewer.status_code == 409, no_reviewer.text
    assert no_reviewer.json()["error"]["code"] == "group_transfer_reviewer_unavailable"
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(GroupPlacementRequest.id).where(
                    GroupPlacementRequest.membership_id == membership_id
                )
            )
            is None
        )
        assert (
            session.scalar(
                select(AuditRecord.id).where(AuditRecord.action == "group_transfer.requested")
            )
            is None
        )
        assert (
            session.scalar(
                select(OutboxEvent.id).where(
                    OutboxEvent.event_type == "group_transfer.requested",
                    OutboxEvent.resource_type == "group_placement_request",
                )
            )
            is None
        )
    group_leader = scoped_admin_headers(
        setup,
        pg_engine,
        role="group_leader",
        organization_id=destination_group_id,
    )
    transfer = setup.client.post(transfer_path, headers=transfer_headers, json=transfer_body)
    replay = setup.client.post(transfer_path, headers=transfer_headers, json=transfer_body)

    assert transfer.status_code == 201, transfer.text
    assert replay.status_code == 201 and replay.json() == transfer.json()
    assert transfer.json()["state"] == "pending"
    assert transfer.json()["membership_id"] == str(membership_id)
    assert transfer.json()["source_group_id"] == str(setup.group_id)
    assert transfer.json()["destination_group_id"] == str(destination_group_id)
    with Session(pg_engine) as session:
        membership = session.get(Membership, membership_id)
        request_row = session.get(GroupPlacementRequest, UUID(transfer.json()["request_id"]))
        assert membership is not None and membership.group_id == setup.group_id
        assert membership.version == 1
        assert request_row is not None
        assert request_row.state == "pending"
        assert request_row.source_group_id == setup.group_id
        group_leader_id = session.scalar(
            select(AdminAssignment.user_id).where(
                AdminAssignment.organization_id == destination_group_id,
                AdminAssignment.role == "group_leader",
                AdminAssignment.state == "active",
            )
        )
        assert group_leader_id is not None
        request_notice = session.scalar(
            select(NotificationInboxItem).where(
                NotificationInboxItem.recipient_id == group_leader_id,
                NotificationInboxItem.notice_kind == "community.group_transfer.requested",
                NotificationInboxItem.resource_id == request_row.id,
            )
        )
        assert request_notice is not None
        request_email = session.scalar(
            select(EmailDelivery).where(
                EmailDelivery.resource_id == request_row.id,
                EmailDelivery.template == "notification",
                EmailDelivery.audience == "admin",
            )
        )
        assert request_email is not None
    approvals = setup.client.get(
        "/api/v1/admin/community/approvals",
        params={"organization_id": str(destination_group_id)},
        headers=group_leader,
    )
    assert approvals.status_code == 200, approvals.text
    transfer_request = next(
        item
        for item in approvals.json()["placement_requests"]
        if item["request_id"] == transfer.json()["request_id"]
    )
    assert transfer_request["source_group_name"] == "Group"

    decision_path = (
        f"/api/v1/admin/community/placement-requests/{transfer.json()['request_id']}/decision"
    )
    decision_headers = {
        **group_leader,
        "Idempotency-Key": "community-group-transfer-approve-0001",
    }
    decision_body = {"decision": "approve", "expected_version": 1}
    decision = setup.client.post(decision_path, headers=decision_headers, json=decision_body)
    assert decision.status_code == 200, decision.text
    assert decision.json()["membership_state"] == "active"
    with Session(pg_engine) as session:
        membership = session.get(Membership, membership_id)
        request_row = session.get(GroupPlacementRequest, UUID(transfer.json()["request_id"]))
        assert membership is not None
        assert membership.group_id == destination_group_id
        assert membership.version == 2
        assert request_row is not None and request_row.state == "approved"
        member_notice = session.scalar(
            select(NotificationInboxItem).where(
                NotificationInboxItem.recipient_id == membership.user_id,
                NotificationInboxItem.audience == "client",
                NotificationInboxItem.notice_kind == "community.group_transfer.approved",
                NotificationInboxItem.resource_id == request_row.id,
            )
        )
        assert member_notice is not None
        member_email = session.scalar(
            select(EmailDelivery).where(
                EmailDelivery.resource_id == request_row.id,
                EmailDelivery.template == "notification",
                EmailDelivery.audience == "client",
            )
        )
        assert member_email is not None

    second_member_now = datetime.now(UTC) - timedelta(minutes=1)
    with Session(pg_engine) as session, session.begin():
        second_person = Identity(
            email="community-transfer-rejected@example.com",
            status="active",
            security_version=1,
            activated_at=second_member_now,
        )
        session.add(second_person)
        session.flush()
        second_membership = Membership(
            user_id=second_person.id,
            cbo_id=setup.cbo_id,
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=second_member_now,
        )
        session.add(second_membership)
        session.flush()
        second_membership_id = second_membership.id
        second_member_id = second_person.id
    rejected_transfer = setup.client.post(
        f"/api/v1/admin/community/people/{second_membership_id}/group-transfers",
        headers={
            **cbo_admin,
            "Idempotency-Key": "community-group-transfer-request-0002",
        },
        json={"destination_group_id": str(destination_group_id), "expected_version": 1},
    )
    assert rejected_transfer.status_code == 201, rejected_transfer.text
    rejected_decision = setup.client.post(
        f"/api/v1/admin/community/placement-requests/{rejected_transfer.json()['request_id']}/decision",
        headers={
            **group_leader,
            "Idempotency-Key": "community-group-transfer-reject-0002",
        },
        json={"decision": "reject", "expected_version": 1},
    )
    assert rejected_decision.status_code == 200, rejected_decision.text
    with Session(pg_engine) as session:
        second_membership = session.get(Membership, second_membership_id)
        rejected_request = session.get(
            GroupPlacementRequest, UUID(rejected_transfer.json()["request_id"])
        )
        assert second_membership is not None
        assert second_membership.group_id == setup.group_id
        assert second_membership.version == 1
        assert rejected_request is not None and rejected_request.state == "rejected"
        rejection_notice = session.scalar(
            select(NotificationInboxItem).where(
                NotificationInboxItem.recipient_id == second_member_id,
                NotificationInboxItem.audience == "client",
                NotificationInboxItem.notice_kind == "community.group_transfer.rejected",
                NotificationInboxItem.resource_id == rejected_request.id,
            )
        )
        assert rejection_notice is not None
        rejection_email = session.scalar(
            select(EmailDelivery).where(
                EmailDelivery.resource_id == rejected_request.id,
                EmailDelivery.template == "notification",
                EmailDelivery.audience == "client",
            )
        )
        assert rejection_email is not None


def test_group_transfer_is_blocked_while_member_has_active_mgr_commitment(
    setup: Setup, pg_engine
) -> None:
    from uvse_api.domains.finance.contribution_programs.models import ContributionProgram
    from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient

    now = datetime.now(UTC) - timedelta(minutes=1)
    with Session(pg_engine) as session, session.begin():
        destination = Organization(
            kind="group",
            parent_id=setup.cbo_id,
            parent_kind="cbo",
            name="Blocked Transfer Destination",
        )
        person = Identity(
            email="community-transfer-mgr-person@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        owner = session.scalar(select(Identity).where(Identity.email == "admin@example.com"))
        assert owner is not None
        session.add_all((destination, person))
        session.flush()
        membership = Membership(
            user_id=person.id,
            cbo_id=setup.cbo_id,
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=setup.group_id,
            scope_organization_id=setup.group_id,
            initiator_identity_id=owner.id,
            program_type="merry_go_round",
            funding_mode="rotation",
            title="Active group rotation",
            beneficiary_type="organization",
            beneficiary_organization_id=setup.group_id,
            state="proposed",
            version=1,
        )
        session.add(program)
        session.flush()
        session.add(
            MerryGoRoundRecipient(
                program_id=program.id,
                position=1,
                membership_id=membership.id,
                identity_id=person.id,
                approved_by=owner.id,
                approved_at=now,
            )
        )
        session.flush()
        program.state = "active"
        session.flush()
        membership_id = membership.id
        destination_group_id = destination.id

    cbo_admin = scoped_admin_headers(
        setup,
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
    )
    blocked = setup.client.post(
        f"/api/v1/admin/community/people/{membership_id}/group-transfers",
        headers={
            **cbo_admin,
            "Idempotency-Key": "community-group-transfer-active-mgr-001",
        },
        json={"destination_group_id": str(destination_group_id), "expected_version": 1},
    )

    assert blocked.status_code == 409, blocked.text
    with Session(pg_engine) as session:
        membership = session.get(Membership, membership_id)
        assert membership is not None and membership.group_id == setup.group_id
        assert (
            session.scalar(
                select(GroupPlacementRequest.id).where(
                    GroupPlacementRequest.membership_id == membership_id
                )
            )
            is None
        )


def test_group_transfer_is_blocked_while_member_has_open_contribution_subscription(
    setup: Setup, pg_engine
) -> None:
    from uvse_api.domains.audit.records.service import append_audit
    from uvse_api.domains.finance.contributions.models import (
        ContributionObligation,
        ContributionSubscription,
    )

    now = datetime.now(UTC) - timedelta(minutes=1)
    with Session(pg_engine) as session, session.begin():
        destination = Organization(
            kind="group",
            parent_id=setup.cbo_id,
            parent_kind="cbo",
            name="Open Contribution Transfer Destination",
        )
        person = Identity(
            email="community-transfer-contribution-person@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        owner = session.scalar(select(Identity).where(Identity.email == "admin@example.com"))
        assert owner is not None
        session.add_all((destination, person))
        session.flush()
        membership = Membership(
            user_id=person.id,
            cbo_id=setup.cbo_id,
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        obligation_id = UUID("a0d7a8b4-463c-4f44-877a-2eefea332001")
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.contribution.test.created",
            resource_type="finance_contribution_obligation",
            resource_id=obligation_id,
            scope_id=setup.group_id,
            request_id=UUID("a0d7a8b4-463c-4f44-877a-2eefea332002"),
            outcome="success",
            details={"purpose": "contribution_obligation", "state": "open"},
        )
        session.add(
            ContributionObligation(
                id=obligation_id,
                organization_id=setup.group_id,
                organization_kind="group",
                created_by=owner.id,
                title="Open group contribution",
                description=None,
                currency="KES",
                target_minor=1_000,
                due_at=now + timedelta(days=1),
                state="open",
                enrollment_required=True,
                version=1,
                created_audit_id=audit.id,
            )
        )
        session.add(
            ContributionSubscription(
                obligation_id=obligation_id,
                member_id=person.id,
                state="invited",
                assigned_amount_minor=None,
                invited_by=owner.id,
                invitation_audit_id=audit.id,
                decision_audit_id=None,
                invited_at=now,
                requested_at=None,
                responded_at=None,
                decided_at=None,
            )
        )
        session.flush()
        membership_id = membership.id
        destination_group_id = destination.id

    cbo_admin = scoped_admin_headers(
        setup,
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
    )
    blocked = setup.client.post(
        f"/api/v1/admin/community/people/{membership_id}/group-transfers",
        headers={
            **cbo_admin,
            "Idempotency-Key": "community-group-transfer-open-contribution",
        },
        json={"destination_group_id": str(destination_group_id), "expected_version": 1},
    )

    assert blocked.status_code == 409, blocked.text
    assert blocked.json()["error"]["code"] == "group_transfer_blocked"
    with Session(pg_engine) as session:
        membership = session.get(Membership, membership_id)
        assert membership is not None and membership.group_id == setup.group_id
        assert (
            session.scalar(
                select(GroupPlacementRequest.id).where(
                    GroupPlacementRequest.membership_id == membership_id
                )
            )
            is None
        )


def test_group_transfer_rechecks_source_group_office_before_approval(
    setup: Setup, pg_engine
) -> None:
    now = datetime.now(UTC) - timedelta(minutes=1)
    with Session(pg_engine) as session, session.begin():
        destination = Organization(
            kind="group",
            parent_id=setup.cbo_id,
            parent_kind="cbo",
            name="Recheck Transfer Destination",
        )
        person = Identity(
            email="community-transfer-recheck-person@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        session.add_all((destination, person))
        session.flush()
        membership = Membership(
            user_id=person.id,
            cbo_id=setup.cbo_id,
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        membership_id = membership.id
        destination_group_id = destination.id

    cbo_admin = scoped_admin_headers(
        setup,
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
    )
    destination_leader = scoped_admin_headers(
        setup,
        pg_engine,
        role="group_leader",
        organization_id=destination_group_id,
    )
    transfer = setup.client.post(
        f"/api/v1/admin/community/people/{membership_id}/group-transfers",
        headers={**cbo_admin, "Idempotency-Key": "community-group-transfer-recheck-request"},
        json={"destination_group_id": str(destination_group_id), "expected_version": 1},
    )
    assert transfer.status_code == 201, transfer.text

    with Session(pg_engine) as session, session.begin():
        membership = session.get(Membership, membership_id)
        owner = session.scalar(select(Identity).where(Identity.email == "admin@example.com"))
        assert membership is not None and owner is not None
        session.add(
            ExecutiveAppointment(
                membership_id=membership.id,
                member_user_id=membership.user_id,
                organization_id=setup.group_id,
                organization_kind="group",
                office="treasurer",
                state="active",
                appointed_by=owner.id,
                version=1,
            )
        )

    decision = setup.client.post(
        f"/api/v1/admin/community/placement-requests/{transfer.json()['request_id']}/decision",
        headers={
            **destination_leader,
            "Idempotency-Key": "community-group-transfer-recheck-approval",
        },
        json={"decision": "approve", "expected_version": 1},
    )

    assert decision.status_code == 409, decision.text
    assert decision.json()["error"]["code"] == "group_transfer_blocked"
    with Session(pg_engine) as session:
        membership = session.get(Membership, membership_id)
        assert membership is not None
        assert membership.group_id == setup.group_id
        assert membership.version == 1


def test_group_transfer_requires_source_group_executive_office_to_be_revoked_first(
    setup: Setup, pg_engine
) -> None:
    now = datetime.now(UTC) - timedelta(minutes=1)
    with Session(pg_engine) as session, session.begin():
        destination = Organization(
            kind="group",
            parent_id=setup.cbo_id,
            parent_kind="cbo",
            name="Executive Transfer Destination",
        )
        person = Identity(
            email="community-transfer-executive-person@example.com",
            status="active",
            security_version=1,
            activated_at=now,
        )
        owner = session.scalar(select(Identity).where(Identity.email == "admin@example.com"))
        assert owner is not None
        session.add_all((destination, person))
        session.flush()
        membership = Membership(
            user_id=person.id,
            cbo_id=setup.cbo_id,
            group_id=setup.group_id,
            group_parent_id=setup.cbo_id,
            state="active",
            starts_at=now,
        )
        session.add(membership)
        session.flush()
        session.add(
            ExecutiveAppointment(
                membership_id=membership.id,
                member_user_id=person.id,
                organization_id=setup.group_id,
                organization_kind="group",
                office="treasurer",
                state="active",
                appointed_by=owner.id,
                appointed_at=now,
                version=1,
            )
        )
        session.flush()
        membership_id = membership.id
        destination_group_id = destination.id

    cbo_admin = scoped_admin_headers(
        setup,
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
    )
    blocked = setup.client.post(
        f"/api/v1/admin/community/people/{membership_id}/group-transfers",
        headers={
            **cbo_admin,
            "Idempotency-Key": "community-group-transfer-executive-blocked-01",
        },
        json={"destination_group_id": str(destination_group_id), "expected_version": 1},
    )

    assert blocked.status_code == 409, blocked.text
    assert blocked.json()["error"]["code"] == "group_transfer_blocked"
