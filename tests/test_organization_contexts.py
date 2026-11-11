"""Current context directory pages across ineligible ancestry and locks selection."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session
from test_invitations import invitation_setup as invitation_setup

from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.contracts import get_organization_context_directory
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization


def test_directory_scans_past_inactive_ancestry_and_pages_only_own_valid_contexts(
    pg_engine: Engine, invitation_setup
) -> None:
    actor, ids, _ = invitation_setup
    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        member = Identity(email=f"{uuid4().hex}@example.test", status="active", activated_at=now)
        session.add(member)
        session.flush()
        for i in range(1, 105):
            group = Organization(
                id=UUID(int=1000 + i),
                kind="group",
                name=f"Group {i}",
                parent_id=ids[2],
                parent_kind="cbo",
                state="inactive" if i <= 101 else "active",
            )
            session.add(group)
            session.flush()
            session.add(
                Membership(
                    id=UUID(int=i),
                    user_id=member.id,
                    cbo_id=ids[2],
                    group_id=group.id,
                    group_parent_id=ids[2],
                    state="active",
                    starts_at=now,
                )
            )
        session.flush()
        directory = get_organization_context_directory(session)
        page = directory.page(user_id=member.id, kind="membership", limit=1)
        assert [item.id for item in page.contexts] == [UUID(int=102)]
        assert page.next_cursor == UUID(int=102)
        page2 = directory.page(
            user_id=member.id, kind="membership", cursor=page.next_cursor, limit=1
        )
        assert [item.id for item in page2.contexts] == [UUID(int=103)]
        assert page2.next_cursor == UUID(int=103)
        page3 = directory.page(
            user_id=member.id, kind="membership", cursor=page2.next_cursor, limit=1
        )
        assert [item.id for item in page3.contexts] == [UUID(int=104)] and page3.next_cursor is None
        assert directory.page(user_id=uuid4(), kind="membership").contexts == ()
        assert (
            directory.resolve(user_id=uuid4(), kind="membership", context_id=UUID(int=102)) is None
        )
        assert (
            directory.resolve(user_id=member.id, kind="admin_assignment", context_id=UUID(int=102))
            is None
        )
        assert all(
            item.user_id == member.id and item.scope.organization_id == UUID(int=1102)
            for item in page.contexts
        )


@pytest.mark.parametrize("limit", [0, 101, True])
def test_directory_rejects_invalid_page_bounds(
    pg_engine: Engine, invitation_setup, limit: int
) -> None:
    actor, _, _ = invitation_setup
    with Session(pg_engine) as session, session.begin(), pytest.raises(ValueError):
        get_organization_context_directory(session).page(
            user_id=actor.user_id, kind="membership", limit=limit
        )


@pytest.mark.parametrize("kind", ["membership", "admin_assignment"])
def test_directory_requires_active_ancestry_even_for_exact_own_selection(
    pg_engine: Engine, invitation_setup, kind: str
) -> None:
    actor, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        clock = datetime.now(UTC)
        member = Identity(
            email=f"{uuid4().hex}@example.test",
            status="active",
            email_verified_at=clock,
            activated_at=clock,
        )
        session.add(member)
        session.flush()
        row = (
            Membership(
                user_id=member.id, cbo_id=ids[2], state="active", starts_at=datetime.now(UTC)
            )
            if kind == "membership"
            else AdminAssignment(
                user_id=actor.user_id,
                organization_id=ids[2],
                scope_kind="cbo",
                role="cbo_admin",
                state="active",
                starts_at=datetime.now(UTC),
            )
        )
        session.add(row)
        session.flush()
        directory = get_organization_context_directory(session)
        user_id = member.id if kind == "membership" else actor.user_id
        assert directory.resolve(user_id=user_id, kind=kind, context_id=row.id) is not None
        ancestor = session.get(Organization, ids[1])
        assert ancestor is not None
        ancestor.state = "inactive"
        session.flush()
        assert directory.resolve(user_id=user_id, kind=kind, context_id=row.id) is None
