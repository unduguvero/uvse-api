"""Admin and Client accounts cannot share one persistent identity."""

from datetime import UTC, datetime

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization


def _organizations(session: Session) -> tuple[Organization, Organization]:
    foundation = Organization(kind="foundation", name="Account Boundary Foundation")
    session.add(foundation)
    session.flush()
    branch = Organization(
        kind="branch",
        name="Account Boundary Branch",
        parent_id=foundation.id,
        parent_kind="foundation",
    )
    session.add(branch)
    session.flush()
    cbo = Organization(
        kind="cbo",
        name="Account Boundary CBO",
        parent_id=branch.id,
        parent_kind="branch",
    )
    session.add(cbo)
    session.flush()
    return branch, cbo


def test_client_membership_cannot_share_identity_with_admin_grants(pg_engine) -> None:
    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        branch, cbo = _organizations(session)
        member = Identity(email="client-only@example.com", status="active", activated_at=now)
        staff = Identity(email="admin-only@example.com", status="active", activated_at=now)
        platform = Identity(email="platform-only@example.com", status="active", activated_at=now)
        session.add_all([member, staff, platform])
        session.flush()
        session.add(Membership(user_id=member.id, cbo_id=cbo.id, state="active"))
        session.add(
            AdminAssignment(
                user_id=staff.id,
                organization_id=branch.id,
                scope_kind="branch",
                role="branch_admin",
                state="active",
            )
        )
        session.add(PlatformGrant(user_id=platform.id, status="active"))
        session.flush()

        with pytest.raises(IntegrityError, match="account audience"):
            with session.begin_nested():
                session.add(
                    AdminAssignment(
                        user_id=member.id,
                        organization_id=branch.id,
                        scope_kind="branch",
                        role="branch_admin",
                        state="pending",
                    )
                )
                session.flush()

        with pytest.raises(IntegrityError, match="account audience"):
            with session.begin_nested():
                session.add(Membership(user_id=staff.id, cbo_id=cbo.id, state="pending"))
                session.flush()

        with pytest.raises(IntegrityError, match="account audience"):
            with session.begin_nested():
                session.add(Membership(user_id=platform.id, cbo_id=cbo.id, state="pending"))
                session.flush()
