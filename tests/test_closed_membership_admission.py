"""Closed identities cannot return to organization membership workflows."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from queue import Queue
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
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
