"""Authenticated Client invitation inbox and response behavior."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256
from secrets import token_urlsafe
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session
from test_community_http import client_business_headers
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.invitations.models import Invitation
from uvse_api.domains.organizations.models import GroupPlacementRequest, Membership


def insert_member_invitation(
    session: Session,
    *,
    setup: Setup,
    recipient_email: str = "new@example.com",
    organization_id: UUID | None = None,
    invitation_id: UUID | None = None,
) -> UUID:
    now = datetime.now(UTC) - timedelta(seconds=1)
    admin = session.scalars(select(Identity).where(Identity.email == "admin@example.com")).one()
    grant = session.scalar(
        select(PlatformGrant)
        .where(PlatformGrant.user_id == admin.id, PlatformGrant.status == "active")
        .limit(1)
    )
    if grant is None:
        grant = PlatformGrant(
            user_id=admin.id,
            status="active",
            starts_at=now,
        )
        session.add(grant)
        session.flush()
    secret = token_urlsafe(32)
    row = Invitation(
        recipient_email=recipient_email,
        audience="client",
        target_role="member",
        organization_id=organization_id or setup.group_id,
        organization_kind="group",
        issuer_user_id=admin.id,
        issuer_assignment_id=None,
        issuer_platform_grant_id=grant.id,
        proof_digest=sha256(secret.encode()).hexdigest(),
        revision=1,
        state="pending",
        created_at=now,
        expires_at=now + timedelta(days=3),
    )
    if invitation_id is not None:
        row.id = invitation_id
    session.add(row)
    session.flush()
    return row.id


def test_client_inbox_only_lists_addressed_pending_invitations_without_private_fields(
    setup: Setup, pg_engine
) -> None:
    headers = client_business_headers(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        own_id = insert_member_invitation(
            session, setup=setup, invitation_id=UUID("10000000-0000-4000-8000-000000000001")
        )
        next_id = insert_member_invitation(
            session, setup=setup, invitation_id=UUID("10000000-0000-4000-8000-000000000002")
        )
        insert_member_invitation(session, setup=setup, recipient_email="someone-else@example.com")

    response = setup.client.get("/api/v1/client/invitations?limit=1", headers=headers)

    assert response.status_code == 200, response.text
    body = response.json()
    assert [row["id"] for row in body["invitations"]] == [str(own_id)]
    assert body["invitations"][0]["organization_kind"] == "group"
    assert body["invitations"][0]["organization_name"]
    assert body["invitations"][0]["state"] == "pending"
    assert body["next_cursor"] == str(own_id)
    assert "new@example.com" not in response.text
    assert "someone-else@example.com" not in response.text
    assert "proof" not in response.text
    next_page = setup.client.get(
        f"/api/v1/client/invitations?limit=1&cursor={body['next_cursor']}", headers=headers
    )
    assert next_page.status_code == 200, next_page.text
    assert [row["id"] for row in next_page.json()["invitations"]] == [str(next_id)]
    assert next_page.json()["next_cursor"] is None


def test_existing_member_group_invite_acceptance_is_idempotent(setup: Setup, pg_engine) -> None:
    headers = client_business_headers(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        invitation_id = insert_member_invitation(session, setup=setup)

    body = {"action": "accept", "expected_revision": 1}
    key = "client-invitation-accept-key-01"
    first = setup.client.post(
        f"/api/v1/client/invitations/{invitation_id}/respond",
        headers={**headers, "Idempotency-Key": key},
        json=body,
    )
    retry = setup.client.post(
        f"/api/v1/client/invitations/{invitation_id}/respond",
        headers={**headers, "Idempotency-Key": key},
        json=body,
    )

    assert first.status_code == 200, first.text
    assert retry.status_code == 200 and retry.json() == first.json()
    assert first.json()["state"] == "accepted"
    assert first.json()["membership_state"] == "active"
    assert first.json()["placement_state"] == "pending_review"
    with Session(pg_engine) as session:
        invitation = session.get(Invitation, invitation_id)
        assert invitation is not None
        membership = session.scalars(
            select(Membership).where(
                Membership.user_id == invitation.accepted_by,
                Membership.cbo_id == setup.cbo_id,
            )
        ).one()
        assert invitation.state == "accepted" and invitation.revision == 2
        assert membership.group_id is None and membership.state == "active"
        placement = session.scalars(
            select(GroupPlacementRequest).where(
                GroupPlacementRequest.membership_id == membership.id
            )
        ).one()
        assert placement.group_id == setup.group_id and placement.state == "pending"
        actions = set(
            session.scalars(
                select(AuditRecord.action).where(
                    AuditRecord.actor_id == invitation.accepted_by,
                    AuditRecord.action.in_(
                        ("invitation.accepted", "invitation.group_placement_requested")
                    ),
                )
            )
        )
        assert actions == {"invitation.accepted", "invitation.group_placement_requested"}


def test_existing_direct_cbo_member_group_invite_waits_for_group_review(
    setup: Setup, pg_engine
) -> None:
    headers = client_business_headers(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        invitation_id = insert_member_invitation(session, setup=setup)

    accepted = setup.client.post(
        f"/api/v1/client/invitations/{invitation_id}/respond",
        headers={**headers, "Idempotency-Key": "existing-group-placement-key-01"},
        json={"action": "accept", "expected_revision": 1},
    )

    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["membership_state"] == "active"
    assert accepted.json()["placement_state"] == "pending_review"
    with Session(pg_engine) as session:
        identity = session.scalars(
            select(Identity).where(Identity.email == "new@example.com")
        ).one()
        membership = session.scalars(
            select(Membership).where(
                Membership.user_id == identity.id,
                Membership.cbo_id == setup.cbo_id,
            )
        ).one()
        assert membership.state == "active"
        assert membership.group_id is None
        placement = session.scalars(
            select(GroupPlacementRequest).where(
                GroupPlacementRequest.membership_id == membership.id
            )
        ).one()
        assert placement.group_id == setup.group_id
        assert placement.state == "pending" and placement.version == 1


def test_client_cannot_respond_to_an_invitation_addressed_to_another_email(
    setup: Setup, pg_engine
) -> None:
    headers = client_business_headers(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        invitation_id = insert_member_invitation(
            session, setup=setup, recipient_email="another@example.com"
        )

    response = setup.client.post(
        f"/api/v1/client/invitations/{invitation_id}/respond",
        headers={**headers, "Idempotency-Key": "client-invitation-wrong-email-01"},
        json={"action": "accept", "expected_revision": 1},
    )

    assert response.status_code == 404
    with Session(pg_engine) as session:
        invitation = session.get(Invitation, invitation_id)
        assert invitation is not None
        assert invitation.state == "pending" and invitation.accepted_by is None


def test_client_decline_and_stale_revision_do_not_create_membership(
    setup: Setup, pg_engine
) -> None:
    headers = client_business_headers(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        invitation_id = insert_member_invitation(session, setup=setup)

    conflict = setup.client.post(
        f"/api/v1/client/invitations/{invitation_id}/respond",
        headers={**headers, "Idempotency-Key": "client-invitation-stale-key-01"},
        json={"action": "accept", "expected_revision": 3},
    )
    assert conflict.status_code == 409, conflict.text

    declined = setup.client.post(
        f"/api/v1/client/invitations/{invitation_id}/respond",
        headers={**headers, "Idempotency-Key": "client-invitation-decline-key-01"},
        json={"action": "decline", "expected_revision": 1},
    )
    assert declined.status_code == 200, declined.text
    assert declined.json()["state"] == "declined"
    assert declined.json()["membership_state"] is None
    with Session(pg_engine) as session:
        invitation = session.get(Invitation, invitation_id)
        assert invitation is not None
        assert invitation.state == "declined"
        assert invitation.declined_by is not None and invitation.declined_at is not None
        assert (
            session.scalar(
                select(Membership.id).where(
                    Membership.user_id == invitation.declined_by,
                    Membership.cbo_id == setup.cbo_id,
                    Membership.group_id == setup.group_id,
                )
            )
            is None
        )
