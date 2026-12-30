"""Closed identities cannot return to organization membership workflows."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from queue import Queue
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session
from test_organizations import ScopedAuthorizer, _actor
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.models import Membership
from uvse_api.domains.organizations.service import provision_membership


def _new_identity(session: Session, status: str = "active") -> Identity:
    now = datetime.now(UTC) - timedelta(minutes=1)
    row = Identity(
        email=f"membership-admission-{uuid4().hex}@example.test",
        status=status,
        security_version=1,
        activated_at=now if status != "pending" else None,
    )
    session.add(row)
    session.flush()
    return row


def _membership(session: Session, member: Identity, cbo_id: UUID, state: str) -> Membership:
    row = Membership(
        user_id=member.id,
        cbo_id=cbo_id,
        state=state,
        starts_at=datetime.now(UTC) - timedelta(minutes=1),
    )
    session.add(row)
    session.flush()
    return row


def _close(member: Identity) -> None:
    member.status = "closed"
    member.security_version += 1


def _assert_guard(error: DBAPIError, sqlstate: str = "23514") -> None:
    assert getattr(error.orig, "sqlstate", None) == sqlstate
    assert getattr(getattr(error.orig, "diag", None), "constraint_name", None) == (
        "membership_owner_admission"
    )


@pytest.mark.postgres
def test_membership_insert_checks_status_after_waiting_for_closed_identity(
    setup: Setup, pg_engine: Engine
) -> None:
    with Session(pg_engine) as session, session.begin():
        member_id = _new_identity(session).id
    staff = _actor(uuid4())
    authorizer = ScopedAuthorizer(setup.cbo_id)
    request_id = uuid4()
    provisioner_pid: Queue[int] = Queue()

    def provision() -> None:
        with Session(pg_engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '10s'"))
            pid: int = session.execute(select(func.pg_backend_pid())).scalar_one()
            provisioner_pid.put(pid)
            with pytest.raises(IntegrityError) as denial:
                provision_membership(
                    session,
                    actor=staff,
                    authorizer=authorizer,
                    request_id=request_id,
                    user_id=member_id,
                    cbo_id=setup.cbo_id,
                )
            _assert_guard(denial.value)
            assert (
                session.scalar(select(Membership.id).where(Membership.user_id == member_id)) is None
            )

    with ThreadPoolExecutor(max_workers=1) as pool:
        with Session(pg_engine) as blocker, blocker.begin():
            owner = blocker.get_one(Identity, member_id, with_for_update=True)
            blocker_pid = blocker.scalar(select(func.pg_backend_pid()))
            pending = pool.submit(provision)
            pid = provisioner_pid.get(timeout=5)
            deadline = monotonic() + 5
            while (
                blocker_pid not in blocker.execute(select(func.pg_blocking_pids(pid))).scalar_one()
            ):
                assert monotonic() < deadline and not pending.done()
                sleep(0.01)
            _close(owner)
        pending.result(timeout=10)

    with Session(pg_engine) as session, session.begin():
        assert (
            session.scalar(select(AuditRecord.id).where(AuditRecord.request_id == request_id))
            is None
        )
        closed = session.get_one(Identity, member_id)
        with pytest.raises(IntegrityError) as fresh, session.begin_nested():
            _membership(session, closed, setup.cbo_id, "pending")
        _assert_guard(fresh.value)
        assert session.scalar(select(Membership.id).where(Membership.user_id == member_id)) is None


@pytest.mark.postgres
@pytest.mark.parametrize("prior_state", ["pending", "suspended", "active"])
def test_closed_legacy_membership_cannot_gain_or_change_scope_but_can_end(
    setup: Setup, pg_engine: Engine, prior_state: str
) -> None:
    with Session(pg_engine) as session, session.begin():
        owner = _new_identity(session)
        row = _membership(session, owner, setup.cbo_id, prior_state)
        _close(owner)
        membership_id = row.id
    if prior_state == "active":
        with Session(pg_engine) as session, session.begin():
            row = session.get_one(Membership, membership_id)
            with pytest.raises(IntegrityError) as denial, session.begin_nested():
                row.group_id = setup.group_id
                row.group_parent_id = setup.cbo_id
                session.flush()
            _assert_guard(denial.value)
    else:
        path, body = (
            (f"approvals/{membership_id}/decision", {"decision": "approve", "expected_version": 1})
            if prior_state == "pending"
            else (f"people/{membership_id}/reactivate", {"expected_version": 1})
        )
        denied = setup.client.post(
            f"/api/v1/admin/community/{path}",
            headers={**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)},
            json=body,
        )
        assert denied.status_code == 409, denied.text
        assert denied.json()["error"]["code"] == "membership_owner_unavailable"

    with Session(pg_engine) as session, session.begin():
        row = session.get_one(Membership, membership_id)
        assert (row.state, row.version, row.group_id) == (prior_state, 1, None)
        assert (
            session.scalar(select(AuditRecord.id).where(AuditRecord.resource_id == membership_id))
            is None
        )
        row.state = "revoked"
        row.revoked_at = datetime.now(UTC)
        row.version += 1
    with Session(pg_engine) as session:
        history = session.get_one(Membership, membership_id)
        assert (history.state, history.version) == ("revoked", 2)


@pytest.mark.postgres
def test_membership_approval_identity_contention_is_retryable_without_losing_pending_admission(
    setup: Setup, pg_engine: Engine
) -> None:
    with Session(pg_engine) as session, session.begin():
        owner = _new_identity(session, "pending")
        member_id = owner.id
        membership_id = _membership(session, owner, setup.cbo_id, "pending").id

    path = f"/api/v1/admin/community/approvals/{membership_id}/decision"
    headers = {**setup.admin_headers, "Idempotency-Key": token_urlsafe(24)}
    body = {"decision": "approve", "expected_version": 1}
    with Session(pg_engine) as blocker, blocker.begin():
        blocker.get_one(Identity, member_id, with_for_update=True)
        busy = setup.client.post(path, headers=headers, json=body)
        assert busy.status_code == 409, busy.text
        assert busy.headers["Retry-After"] == "1"
        assert busy.json()["error"]["code"] == "membership_owner_busy"

    result = setup.client.post(path, headers=headers, json=body)
    assert result.status_code == 200, result.text
    assert (result.json()["state"], result.json()["version"]) == ("active", 2)


@pytest.mark.postgres
@pytest.mark.parametrize("previous_expiry", ["unbounded", "finite", "infinity"])
def test_only_a_strictly_shorter_expiry_can_pass_a_contended_owner(
    setup: Setup, pg_engine: Engine, previous_expiry: str
) -> None:
    now = datetime.now(UTC)
    original_end = now + timedelta(days=2)
    restricted_end = now + timedelta(days=1)
    tighter_end = now + timedelta(hours=4)
    with Session(pg_engine) as session, session.begin():
        owner = _new_identity(session)
        member_id = owner.id
        membership_id = _membership(session, owner, setup.cbo_id, "active").id
        seed = update(Membership).where(Membership.id == membership_id)
        if previous_expiry == "finite":
            session.execute(seed.values(expires_at=original_end))
        elif previous_expiry == "infinity":
            session.execute(seed.values(expires_at=text("TIMESTAMPTZ 'infinity'")))

    existing = update(Membership).where(Membership.id == membership_id)
    with Session(pg_engine) as blocker, blocker.begin():
        blocker.get_one(Identity, member_id, with_for_update=True)
        with Session(pg_engine) as restriction, restriction.begin():
            restriction.execute(text("SET LOCAL statement_timeout = '3s'"))
            restriction.execute(existing.values(expires_at=restricted_end, version=2))

        # Keep the same owner lock open while trying expiry extensions and mixed writes.
        with Session(pg_engine) as contender, contender.begin():
            for change in (
                existing.values(expires_at=original_end),
                existing.values(expires_at=None),
                existing.values(expires_at=text("TIMESTAMPTZ 'infinity'")),
                existing.values(expires_at=restricted_end),
                existing.values(expires_at=tighter_end, starts_at=now - timedelta(days=2)),
                existing.values(
                    expires_at=tighter_end, group_id=setup.group_id, group_parent_id=setup.cbo_id
                ),
                existing.values(expires_at=tighter_end, state="suspended"),
                existing.values(expires_at=tighter_end, id=uuid4()),
                existing.values(expires_at=tighter_end, version=1),
            ):
                with pytest.raises(DBAPIError) as busy, contender.begin_nested():
                    contender.execute(change)
                _assert_guard(busy.value, "55P03")

    with Session(pg_engine) as session:
        membership = session.get_one(Membership, membership_id)
        assert (membership.expires_at, membership.version) == (restricted_end, 2)
        assert (membership.user_id, membership.state, membership.group_id) == (
            member_id,
            "active",
            None,
        )


@pytest.mark.postgres
def test_closed_membership_expiry_can_shorten_without_reassigning_authority(
    setup: Setup, pg_engine: Engine
) -> None:
    end = datetime.now(UTC) + timedelta(minutes=2)
    with Session(pg_engine) as session, session.begin():
        owner = _new_identity(session)
        member_id = owner.id
        membership = _membership(session, owner, setup.cbo_id, "active")
        membership_id = membership.id
        another_owner = _new_identity(session)
        another_member_id = another_owner.id
        _close(owner)

    with Session(pg_engine) as session, session.begin():
        closed = update(Membership).where(Membership.id == membership_id)
        session.execute(closed.values(expires_at=end, version=2))
        with pytest.raises(IntegrityError) as extension, session.begin_nested():
            session.execute(closed.values(expires_at=None))
        _assert_guard(extension.value)
        admin_id = session.scalars(
            select(Identity.id).where(Identity.email == "admin@example.com")
        ).one()
        tighter_end = end - timedelta(minutes=1)
        with pytest.raises(IntegrityError) as mixed_audience, session.begin_nested():
            session.execute(closed.values(expires_at=tighter_end, user_id=admin_id))
        assert getattr(
            getattr(mixed_audience.value.orig, "diag", None), "constraint_name", None
        ) == ("ck_uvse_account_audience_exclusive")
        transferable = _membership(
            session, session.get_one(Identity, another_member_id), setup.cbo_id, "active"
        )
        with pytest.raises(IntegrityError) as transfer_to_closed, session.begin_nested():
            session.execute(
                update(Membership)
                .where(Membership.id == transferable.id)
                .values(
                    user_id=member_id,
                    expires_at=tighter_end,
                )
            )
        _assert_guard(transfer_to_closed.value)
        assert session.get_one(Membership, membership_id).expires_at == end
