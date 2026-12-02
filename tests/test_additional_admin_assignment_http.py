"""An existing Admin must authenticate and explicitly accept a second scoped assignment."""

from concurrent.futures import ThreadPoolExecutor
from secrets import token_urlsafe

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_returning_login_http import completed, current_totp
from test_signup_http import Setup, invite, private_secret
from test_signup_http import setup as setup

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.invitations.models import Invitation
from uvse_api.domains.organizations.models import AdminAssignment

ACCEPT = "/api/v1/admin/invitations/additional-assignment/accept"


def _business_headers(setup: Setup, engine: Engine, audience: str, role: str) -> dict[str, str]:
    secret = completed(setup, engine, audience, role)
    challenge = setup.client.post(
        "/api/v1/auth/login",
        json={
            "email": "new@example.com",
            "password": "correct private password 123",
            "audience": audience,
        },
    )
    assert challenge.status_code == 200, challenge.text
    proof = setup.client.post(
        "/api/v1/auth/login/totp",
        json={
            "audience": audience,
            "challenge_token": challenge.json()["challenge_token"],
            "code": current_totp(engine, secret),
        },
    )
    assert proof.status_code == 200, proof.text
    business = setup.client.post(
        "/api/v1/auth/login/complete",
        json={
            "audience": audience,
            "proof_token": proof.json()["proof_token"],
            "context": proof.json()["preview"]["contexts"][0]["reference"],
        },
    )
    assert business.status_code == 200, business.text
    return {"Authorization": f"Bearer {business.json()['access_token']}"}


def test_existing_admin_accepts_exact_second_scope_and_preserves_first(
    setup: Setup, pg_engine: Engine
) -> None:
    admin = _business_headers(setup, pg_engine, "admin", "foundation_admin")
    invitation_id, proof = invite(setup, pg_engine, role="branch_admin", audience="admin")
    headers = {**admin, "Idempotency-Key": token_urlsafe(24)}
    body = {"proof": proof, "expected_revision": 1}

    unknown = setup.client.post(
        ACCEPT, headers=headers, json={"proof": token_urlsafe(32), "expected_revision": 1}
    )
    assert (
        unknown.status_code == 404 and unknown.json()["error"]["code"] == "invitation_unavailable"
    )
    foreign_invitation = setup.client.post(
        "/api/v1/admin/invitations",
        headers=setup.admin_headers,
        json={
            "recipient_email": "other-admin@example.com",
            "target_role": "branch_admin",
            "organization_id": str(setup.branch_id),
        },
    )
    assert foreign_invitation.status_code == 201
    foreign = setup.client.post(
        ACCEPT,
        headers=headers,
        json={
            "proof": private_secret(pg_engine, setup.crypto, foreign_invitation.json()["id"]),
            "expected_revision": 1,
        },
    )
    assert (
        foreign.status_code == 404 and foreign.json()["error"]["code"] == "invitation_unavailable"
    )
    stale = setup.client.post(ACCEPT, headers=headers, json={**body, "expected_revision": 2})
    assert stale.status_code == 409
    assert stale.json()["error"]["code"] == "invitation_revision_conflict"

    with ThreadPoolExecutor(max_workers=2) as executor:
        left = executor.submit(setup.client.post, ACCEPT, headers=headers, json=body)
        right = executor.submit(setup.client.post, ACCEPT, headers=headers, json=body)
        granted, concurrent_replay = left.result(timeout=15), right.result(timeout=15)
    assert granted.status_code == 200, granted.text
    assert concurrent_replay.status_code == 200 and concurrent_replay.json() == granted.json()
    assert granted.json()["id"] == invitation_id
    assert granted.json()["state"] == "accepted"
    assert granted.json()["revision"] == 2
    assert granted.json()["organization_id"] == str(setup.branch_id)
    assert granted.json()["role"] == "branch_admin"
    assert proof not in granted.text

    replay = setup.client.post(ACCEPT, headers=headers, json=body)
    assert replay.status_code == 200 and replay.json() == granted.json()
    fresh_key = {**admin, "Idempotency-Key": token_urlsafe(24)}
    used = setup.client.post(ACCEPT, headers=fresh_key, json=body)
    assert used.status_code == 404

    _, duplicate_proof = invite(setup, pg_engine, role="branch_admin", audience="admin")
    duplicate = setup.client.post(
        ACCEPT, headers=fresh_key, json={**body, "proof": duplicate_proof}
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "invitation_assignment_conflict"

    workspaces = setup.client.get("/api/v1/auth/workspaces?audience=admin", headers=admin)
    assert workspaces.status_code == 200, workspaces.text
    assert {row["role"] for row in workspaces.json()["items"]} == {
        "foundation_admin",
        "branch_admin",
    }
    with Session(pg_engine) as session:
        user = session.scalars(select(Identity).where(Identity.email == "new@example.com")).one()
        assignments = session.scalars(
            select(AdminAssignment).where(AdminAssignment.user_id == user.id)
        ).all()
        assert {(item.role, item.state, item.organization_id) for item in assignments} == {
            ("foundation_admin", "active", setup.foundation_id),
            ("branch_admin", "active", setup.branch_id),
        }
        invitation = session.scalars(
            select(Invitation).where(Invitation.accepted_by == user.id)
        ).all()
        assert len(invitation) == 2
        assignment_id = next(item.id for item in assignments if item.role == "branch_admin")
        assert granted.json()["assignment_id"] == str(assignment_id)
        assert (
            len(
                session.scalars(
                    select(AuditRecord.id).where(
                        AuditRecord.action == "onboarding.placement_activated",
                        AuditRecord.resource_id == assignment_id,
                        AuditRecord.actor_id == user.id,
                    )
                ).all()
            )
            == 1
        )


def test_additional_admin_assignment_requires_admin_audience_and_recent_totp(
    setup: Setup, pg_engine: Engine
) -> None:
    client = _business_headers(setup, pg_engine, "client", "member")
    _, proof = invite(setup, pg_engine, role="branch_admin", audience="admin")
    body = {"proof": proof, "expected_revision": 1}
    denied = setup.client.post(
        ACCEPT, headers={**client, "Idempotency-Key": token_urlsafe(24)}, json=body
    )
    assert denied.status_code == 401
    platform_invitation = setup.client.post(
        "/api/v1/admin/invitations",
        headers=setup.admin_headers,
        json={
            "recipient_email": "admin@example.com",
            "target_role": "branch_admin",
            "organization_id": str(setup.branch_id),
        },
    )
    assert platform_invitation.status_code == 201
    platform_proof = private_secret(pg_engine, setup.crypto, platform_invitation.json()["id"])
    stale = setup.client.post(
        ACCEPT, headers=setup.admin_headers, json={**body, "proof": platform_proof}
    )
    assert stale.status_code == 403
    assert stale.json()["error"]["code"] == "mfa_recent_proof_required"
