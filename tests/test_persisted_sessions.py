"""Real persisted authority; business rows are future-login fixtures, not an issuer."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from threading import Event
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from psycopg import Error
from pydantic import SecretStr
from sqlalchemy import Engine, func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from uvse_api.domains.iam.contracts import (
    Audience,
    AuthenticatedActor,
    ResourceScope,
    SessionPurpose,
)


def identity(session: Session, *, active: bool = False) -> UUID:
    from uvse_api.domains.iam.identities.models import Identity

    user_id = uuid4()
    clock = datetime.now(UTC)
    session.add(
        Identity(
            id=user_id,
            email=f"u{user_id.hex}@example.com",
            status="active" if active else "pending",
            security_version=1,
            created_at=clock - timedelta(seconds=10),
            activated_at=clock - timedelta(seconds=5) if active else None,
        )
    )
    session.flush()
    return user_id


def business_session(
    session: Session,
    user_id: UUID,
    *,
    audience: Audience = Audience.ADMIN,
    assignment_id: UUID | None = None,
    platform_grant_id: UUID | None = None,
    membership_id: UUID | None = None,
) -> AuthenticatedActor:
    """Seed future-login consumption evidence directly; never mimic live MFA."""
    from uvse_api.domains.iam.sessions.models import IdentitySession

    clock = datetime.now(UTC)
    record = IdentitySession(
        id=uuid4(),
        user_id=user_id,
        audience=audience.value,
        purpose="business",
        security_version=1,
        token_digest=hashlib.sha256(token_urlsafe(32).encode()).hexdigest(),
        created_at=clock,
        expires_at=clock + timedelta(hours=1),
        assignment_id=assignment_id,
        platform_grant_id=platform_grant_id,
        membership_id=membership_id,
    )
    session.add(record)
    session.flush()
    return AuthenticatedActor(user_id, record.id, audience, record.expires_at)


@pytest.mark.parametrize("token", ["", "forged-admin-token", "Bearer admin", "a" * 10000, "!" * 43])
def test_malformed_session_tokens_fail_without_database_access(token: str) -> None:
    from uvse_api.domains.iam.sessions.service import resolve_token

    with Session() as session:
        assert resolve_token(session, token, expected_audience=Audience.ADMIN) is None


def test_unknown_permission_fails_without_database_access() -> None:
    from uvse_api.domains.iam.policies.service import PersistedAuthorizationBackend
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    actor = AuthenticatedActor(
        uuid4(), uuid4(), Audience.ADMIN, datetime.now(UTC) + timedelta(hours=1)
    )
    with Session() as session:
        policy = PersistedAuthorizationBackend(session, SqlOrganizationAuthority(session))
        assert not policy.authorize(actor, "invented.permission", ResourceScope("organization"))


@pytest.mark.postgres
def test_continuation_is_hashed_restricted_and_audience_bound(pg_engine: Engine) -> None:
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.policies.service import PersistedAuthorizationBackend
    from uvse_api.domains.iam.sessions.models import IdentitySession
    from uvse_api.domains.iam.sessions.service import issue_onboarding_session, resolve_token
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    with Session(pg_engine) as session, session.begin():
        user_id = identity(session)
        issued = issue_onboarding_session(
            session, user_id=user_id, audience=Audience.ADMIN, request_id=uuid4()
        )
        assert isinstance(issued.token, SecretStr)
        secret = issued.token.get_secret_value()
        record = session.get(IdentitySession, issued.session_id)
        assert record is not None
        assert record.token_digest == hashlib.sha256(secret.encode()).hexdigest()
        assert secret not in repr(issued)
        actor = resolve_token(session, secret, expected_audience=Audience.ADMIN)
        assert actor is not None and actor.purpose == SessionPurpose.ONBOARDING
        assert resolve_token(session, secret, expected_audience=Audience.CLIENT) is None
        policy = PersistedAuthorizationBackend(session, SqlOrganizationAuthority(session))
        assert not policy.authorize(actor, "organizations.create", ResourceScope("organization"))
        audits = session.scalars(select(AuditRecord)).all()
        events = session.scalars(select(OutboxEvent)).all()
        assert len(audits) == len(events) == 1
        assert audits[0].resource_id == events[0].resource_id == issued.session_id
        assert secret not in repr(audits[0].details)


@pytest.mark.postgres
@pytest.mark.parametrize("change", ["revoke", "security_version", "suspend", "close"])
def test_retained_session_observes_revocation_and_identity_changes(
    pg_engine: Engine, change: str
) -> None:
    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.domains.iam.sessions.models import IdentitySession
    from uvse_api.domains.iam.sessions.service import issue_onboarding_session, resolve_token

    with Session(pg_engine, expire_on_commit=False) as cached:
        with cached.begin():
            user_id = identity(cached)
            issued = issue_onboarding_session(
                cached, user_id=user_id, audience=Audience.CLIENT, request_id=uuid4()
            )
        secret = issued.token.get_secret_value()
        assert resolve_token(cached, secret, expected_audience=Audience.CLIENT) is not None
        cached.commit()
        with Session(pg_engine) as other, other.begin():
            if change == "revoke":
                other.execute(
                    update(IdentitySession)
                    .where(IdentitySession.id == issued.session_id)
                    .values(revoked_at=datetime.now(UTC))
                )
            elif change == "security_version":
                other.execute(
                    update(Identity).where(Identity.id == user_id).values(security_version=2)
                )
            else:
                other.execute(
                    update(Identity)
                    .where(Identity.id == user_id)
                    .values(status="suspended" if change == "suspend" else "closed")
                )
        assert resolve_token(cached, secret, expected_audience=Audience.CLIENT) is None


@pytest.mark.postgres
def test_continuation_rejects_expiry_and_unknown_well_formed_token(pg_engine: Engine) -> None:
    from uvse_api.domains.iam.sessions.service import issue_onboarding_session, resolve_token

    with Session(pg_engine) as session, session.begin():
        user_id = identity(session)
        clock = datetime.now(UTC)
        issued = issue_onboarding_session(
            session,
            user_id=user_id,
            audience=Audience.CLIENT,
            request_id=uuid4(),
            now=clock,
            ttl_seconds=1,
        )
        assert (
            resolve_token(
                session,
                issued.token.get_secret_value(),
                expected_audience=Audience.CLIENT,
                now=clock + timedelta(seconds=1),
            )
            is None
        )
        assert resolve_token(session, token_urlsafe(32), expected_audience=Audience.CLIENT) is None


@pytest.mark.postgres
def test_session_revocation_is_owned_and_checks_exact_actor(pg_engine: Engine) -> None:
    from uvse_api.domains.iam.sessions.service import (
        issue_onboarding_session,
        resolve_token,
        revoke_own_session,
    )

    with Session(pg_engine) as session, session.begin():
        user_id, other_id = identity(session), identity(session)
        own = issue_onboarding_session(
            session, user_id=user_id, audience=Audience.CLIENT, request_id=uuid4()
        )
        other = issue_onboarding_session(
            session, user_id=other_id, audience=Audience.CLIENT, request_id=uuid4()
        )
        actor = resolve_token(
            session, own.token.get_secret_value(), expected_audience=Audience.CLIENT
        )
        assert actor is not None
        with pytest.raises(PermissionError):
            revoke_own_session(session, actor, session_id=other.session_id, request_id=uuid4())
        with pytest.raises(PermissionError):
            revoke_own_session(
                session,
                replace(actor, purpose=SessionPurpose.BUSINESS),
                session_id=own.session_id,
                request_id=uuid4(),
            )
        assert revoke_own_session(session, actor, session_id=own.session_id, request_id=uuid4())
        assert (
            resolve_token(session, own.token.get_secret_value(), expected_audience=Audience.CLIENT)
            is None
        )
        assert (
            resolve_token(
                session, other.token.get_secret_value(), expected_audience=Audience.CLIENT
            )
            is not None
        )


@pytest.mark.postgres
def test_session_and_evidence_rollback_together(pg_engine: Engine) -> None:
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.sessions.models import IdentitySession
    from uvse_api.domains.iam.sessions.service import issue_onboarding_session
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    with Session(pg_engine) as session, session.begin():
        user_id = identity(session)
    with pytest.raises(RuntimeError, match="rollback command"):
        with Session(pg_engine) as session, session.begin():
            issue_onboarding_session(
                session, user_id=user_id, audience=Audience.CLIENT, request_id=uuid4()
            )
            raise RuntimeError("rollback command")
    with Session(pg_engine) as session:
        for model in (IdentitySession, AuditRecord, OutboxEvent):
            assert session.scalar(select(func.count()).select_from(model)) == 0


def organization_tree(session: Session) -> dict[str, UUID]:
    from uvse_api.domains.organizations.models import Organization

    rows: dict[str, UUID] = {}
    for name, kind, parent in [
        ("foundation", "foundation", None),
        ("branch", "branch", "foundation"),
        ("cbo", "cbo", "branch"),
        ("group", "group", "cbo"),
        ("other_group", "group", "cbo"),
        ("other_cbo", "cbo", "branch"),
        ("other_branch", "branch", "foundation"),
        ("other_foundation", "foundation", None),
    ]:
        node = Organization(
            id=uuid4(),
            name=name,
            kind=kind,
            parent_id=rows[parent] if parent is not None else None,
            parent_kind={"branch": "foundation", "cbo": "branch", "group": "cbo"}.get(kind),
            state="active",
        )
        session.add(node)
        session.flush()
        rows[name] = node.id
    return rows


def assignment(session: Session, user_id: UUID, scope_id: UUID, role: str) -> UUID:
    from uvse_api.domains.organizations.models import AdminAssignment

    record = AdminAssignment(
        id=uuid4(),
        user_id=user_id,
        organization_id=scope_id,
        scope_kind={
            "foundation_admin": "foundation",
            "branch_admin": "branch",
            "cbo_admin": "cbo",
            "group_leader": "group",
        }[role],
        role=role,
        state="active",
        starts_at=datetime.now(UTC) - timedelta(seconds=10),
    )
    session.add(record)
    session.flush()
    return record.id


def policy(session: Session):
    from uvse_api.domains.iam.policies.service import PersistedAuthorizationBackend
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    return PersistedAuthorizationBackend(session, SqlOrganizationAuthority(session))


@pytest.mark.postgres
@pytest.mark.parametrize(
    ("role", "bound", "allowed", "outside"),
    [
        ("foundation_admin", "foundation", "group", "other_foundation"),
        ("branch_admin", "branch", "group", "other_branch"),
        ("cbo_admin", "cbo", "group", "other_cbo"),
        ("group_leader", "group", "group", "cbo"),
    ],
)
def test_persisted_roles_use_descendants_and_deny_outside_scope(
    pg_engine: Engine, role: str, bound: str, allowed: str, outside: str
) -> None:
    with Session(pg_engine) as session, session.begin():
        user_id = identity(session, active=True)
        tree = organization_tree(session)
        assignment_id = assignment(session, user_id, tree[bound], role)
        actor = business_session(session, user_id, assignment_id=assignment_id)
        authority = policy(session)
        for key, permitted in [(allowed, True), (outside, False)]:
            resource = ResourceScope("organization", tree[key], tree[key])
            assert authority.authorize(actor, "organizations.read", resource) is permitted
        assert not authority.authorize(
            actor,
            "organizations.read",
            ResourceScope("organization", tree[allowed], tree[allowed], uuid4()),
        )
        assert not authority.authorize(
            actor, "organizations.read", ResourceScope("organization", tree[outside], tree[allowed])
        )
        assert not authority.authorize(actor, "unknown.permission", ResourceScope("organization"))


@pytest.mark.postgres
def test_selected_workspace_cannot_borrow_another_assignment(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        user_id = identity(session, active=True)
        tree = organization_tree(session)
        selected = assignment(session, user_id, tree["branch"], "branch_admin")
        assignment(session, user_id, tree["foundation"], "foundation_admin")
        actor = business_session(session, user_id, assignment_id=selected)
        resource = ResourceScope("organization", tree["other_branch"], tree["other_branch"])
        assert not policy(session).authorize(actor, "organizations.read", resource)
        assert not policy(session).authorize(
            actor,
            "assignments.grant.branch_admin",
            ResourceScope("organization", tree["branch"], tree["branch"]),
        )


@pytest.mark.postgres
@pytest.mark.parametrize("field", ["user", "audience", "purpose", "expiry", "session"])
def test_persisted_authority_rejects_forged_actor_fields(pg_engine: Engine, field: str) -> None:
    with Session(pg_engine) as session, session.begin():
        user_id = identity(session, active=True)
        tree = organization_tree(session)
        selected = assignment(session, user_id, tree["foundation"], "foundation_admin")
        actor = business_session(session, user_id, assignment_id=selected)
        changed = {
            "user": replace(actor, user_id=uuid4()),
            "audience": replace(actor, audience=Audience.CLIENT),
            "purpose": replace(actor, purpose=SessionPurpose.ONBOARDING),
            "expiry": replace(actor, expires_at=actor.expires_at + timedelta(seconds=1)),
            "session": replace(actor, session_id=uuid4()),
        }[field]
        resource = ResourceScope("organization", tree["group"], tree["group"])
        assert policy(session).authorize(actor, "organizations.read", resource)
        assert not policy(session).authorize(changed, "organizations.read", resource)


@pytest.mark.postgres
@pytest.mark.parametrize("change", ["revoked", "expired", "inactive_ancestor"])
def test_retained_authority_observes_assignment_and_ancestor_lifecycle(
    pg_engine: Engine, change: str
) -> None:
    from uvse_api.domains.organizations.models import AdminAssignment, Organization

    with Session(pg_engine, expire_on_commit=False) as cached:
        with cached.begin():
            user_id = identity(cached, active=True)
            tree = organization_tree(cached)
            selected = assignment(cached, user_id, tree["branch"], "branch_admin")
            actor = business_session(cached, user_id, assignment_id=selected)
        authority = policy(cached)
        resource = ResourceScope("organization", tree["group"], tree["group"])
        assert authority.authorize(actor, "organizations.read", resource)
        cached.commit()
        with Session(pg_engine) as other, other.begin():
            if change == "inactive_ancestor":
                other.execute(
                    update(Organization)
                    .where(Organization.id == tree["foundation"])
                    .values(state="inactive")
                )
            elif change == "revoked":
                other.execute(
                    update(AdminAssignment)
                    .where(AdminAssignment.id == selected)
                    .values(state="revoked", revoked_at=datetime.now(UTC))
                )
            else:
                other.execute(
                    update(AdminAssignment)
                    .where(AdminAssignment.id == selected)
                    .values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
                )
        assert not authority.authorize(actor, "organizations.read", resource)


@pytest.mark.postgres
def test_pending_platform_grant_does_not_supply_authority(pg_engine: Engine) -> None:
    from uvse_api.domains.iam.grants.models import PlatformGrant

    with Session(pg_engine) as session, session.begin():
        user_id = identity(session, active=True)
        grant = PlatformGrant(id=uuid4(), user_id=user_id, status="pending")
        session.add(grant)
        session.flush()
        actor = business_session(session, user_id, platform_grant_id=grant.id)
        authority = policy(session)
        assert not authority.authorize(actor, "organizations.create", ResourceScope("organization"))
        grant.status = "active"  # Future activation fixture; no public activation path.
        session.flush()
        assert authority.authorize(actor, "organizations.create", ResourceScope("organization"))
        assert not authority.authorize(actor, "unknown.permission", ResourceScope("organization"))
        grant.status, grant.revoked_at = "revoked", datetime.now(UTC)
        session.flush()
        assert not authority.authorize(actor, "organizations.create", ResourceScope("organization"))


@pytest.mark.postgres
def test_member_owns_only_selected_membership_and_never_admin_actions(pg_engine: Engine) -> None:
    from uvse_api.domains.organizations.models import Membership

    with Session(pg_engine) as session, session.begin():
        user_id = identity(session, active=True)
        tree = organization_tree(session)
        administrator_id = identity(session, active=True)
        assignment(session, administrator_id, tree["foundation"], "foundation_admin")
        membership = Membership(
            id=uuid4(),
            user_id=user_id,
            cbo_id=tree["cbo"],
            group_id=tree["group"],
            group_parent_id=tree["cbo"],
            state="active",
        )
        session.add(membership)
        session.flush()
        actor = business_session(
            session, user_id, audience=Audience.CLIENT, membership_id=membership.id
        )
        authority = policy(session)
        own = ResourceScope("membership", membership.id, tree["group"])
        assert authority.authorize(actor, "member.home.read", own)
        assert not authority.authorize(
            actor, "member.home.read", ResourceScope("membership", uuid4(), tree["group"])
        )
        assert not authority.authorize(actor, "memberships.manage", own)
        for key, expected in [
            ("cbo", True),
            ("group", True),
            ("other_group", False),
            ("other_cbo", False),
        ]:
            assert (
                authority.authorize(
                    actor, "organizations.read", ResourceScope("organization", tree[key], tree[key])
                )
                is expected
            )


def wait_for_lock(engine: Engine, entered: Event, worker_pid: list[int]) -> None:
    assert entered.wait(timeout=5)
    deadline = monotonic() + 5
    with engine.connect() as monitor:
        while (
            monitor.scalar(
                text("SELECT wait_event_type FROM pg_stat_activity WHERE pid=:pid"),
                {"pid": worker_pid[0]},
            )
            != "Lock"
        ):
            assert monotonic() < deadline, "worker did not reach the identity lock"
            monitor.rollback()
            sleep(0.01)


@pytest.mark.postgres
def test_revocation_cannot_use_actor_expired_while_waiting_on_identity_lock(
    pg_engine: Engine,
) -> None:
    from uvse_api.domains.iam.sessions.models import IdentitySession
    from uvse_api.domains.iam.sessions.service import (
        issue_onboarding_session,
        resolve_token,
        revoke_own_session,
    )

    with Session(pg_engine) as session, session.begin():
        user_id = identity(session)
        issued = issue_onboarding_session(
            session,
            user_id=user_id,
            audience=Audience.CLIENT,
            request_id=uuid4(),
            ttl_seconds=1,
        )
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=Audience.CLIENT
        )
        assert actor is not None
    entered, worker_pid = Event(), []

    def revoke() -> bool:
        with Session(pg_engine) as session, session.begin():
            worker_pid.append(session.execute(select(func.pg_backend_pid())).scalar_one())
            entered.set()
            try:
                return revoke_own_session(
                    session, actor, session_id=issued.session_id, request_id=uuid4()
                )
            except PermissionError:
                return False

    with ThreadPoolExecutor(max_workers=1) as executor:
        with pg_engine.begin() as blocker:
            blocker.execute(
                text("SELECT id FROM uvse_identity WHERE id=:id FOR UPDATE"), {"id": user_id}
            )
            future = executor.submit(revoke)
            wait_for_lock(pg_engine, entered, worker_pid)
            blocker.execute(
                text(
                    "SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM (CAST(:expiry AS timestamptz) - clock_timestamp()))) + 0.02)"
                ),
                {"expiry": issued.expires_at},
            )
        assert future.result(timeout=5) is False
    with Session(pg_engine) as session:
        record = session.get(IdentitySession, issued.session_id)
        assert record is not None and record.revoked_at is None


@pytest.mark.postgres
def test_continuation_lifetime_starts_after_waiting_on_identity_lock(pg_engine: Engine) -> None:
    from uvse_api.domains.iam.sessions.service import (
        IssuedSession,
        issue_onboarding_session,
        resolve_token,
    )

    with Session(pg_engine) as session, session.begin():
        user_id = identity(session)
    entered, worker_pid = Event(), []

    def issue() -> IssuedSession:
        with Session(pg_engine) as session, session.begin():
            worker_pid.append(session.execute(select(func.pg_backend_pid())).scalar_one())
            entered.set()
            return issue_onboarding_session(
                session,
                user_id=user_id,
                audience=Audience.CLIENT,
                request_id=uuid4(),
                ttl_seconds=1,
            )

    with ThreadPoolExecutor(max_workers=1) as executor:
        with pg_engine.begin() as blocker:
            blocker.execute(
                text("SELECT id FROM uvse_identity WHERE id=:id FOR UPDATE"), {"id": user_id}
            )
            future = executor.submit(issue)
            wait_for_lock(pg_engine, entered, worker_pid)
            blocker.execute(text("SELECT pg_sleep(1.05)"))
            released_after: datetime = blocker.execute(select(func.clock_timestamp())).scalar_one()
        issued = future.result(timeout=5)
    assert issued.expires_at >= released_after + timedelta(seconds=1)
    with Session(pg_engine) as session:
        assert (
            resolve_token(
                session, issued.token.get_secret_value(), expected_audience=Audience.CLIENT
            )
            is not None
        )


@pytest.mark.postgres
def test_database_rejects_session_binding_to_another_users_platform_grant(
    pg_engine: Engine,
) -> None:
    from uvse_api.domains.iam.grants.models import PlatformGrant

    with pytest.raises(IntegrityError) as failure:
        with Session(pg_engine) as session, session.begin():
            own_id, other_id = identity(session, active=True), identity(session, active=True)
            grant = PlatformGrant(id=uuid4(), user_id=other_id, status="pending")
            session.add(grant)
            session.flush()
            business_session(session, own_id, platform_grant_id=grant.id)
    assert isinstance(failure.value.orig, Error)
    assert failure.value.orig.sqlstate == "23503"
    assert "platform_grant_id" in (failure.value.orig.diag.constraint_name or "")


@pytest.mark.postgres
@pytest.mark.parametrize(
    ("audience", "purpose", "version", "digest", "lifetime", "constraint"),
    [
        ("web", "onboarding", 1, "0" * 64, 60, "audience"),
        ("admin", "onboarding", 0, "0" * 64, 60, "security_version"),
        ("admin", "onboarding", 1, "z" * 64, 60, "token_digest"),
        ("admin", "onboarding", 1, "0" * 64, 0, "expiry"),
        ("admin", "business", 1, "0" * 64, 60, "authority_binding"),
    ],
)
def test_session_constraints_fail_with_otherwise_valid_identity_references(
    pg_engine: Engine,
    audience: str,
    purpose: str,
    version: int,
    digest: str,
    lifetime: int,
    constraint: str,
) -> None:
    from uvse_api.domains.iam.sessions.models import IdentitySession

    with pytest.raises(IntegrityError) as failure:
        with Session(pg_engine) as session, session.begin():
            user_id = identity(session, active=True)
            clock = datetime.now(UTC)
            session.add(
                IdentitySession(
                    user_id=user_id,
                    audience=audience,
                    purpose=purpose,
                    security_version=version,
                    token_digest=digest,
                    created_at=clock,
                    expires_at=clock + timedelta(seconds=lifetime),
                )
            )
            session.flush()
    assert isinstance(failure.value.orig, Error)
    assert failure.value.orig.sqlstate == "23514"
    assert failure.value.orig.diag.constraint_name == f"ck_uvse_session_{constraint}"


@pytest.mark.postgres
@pytest.mark.parametrize(
    ("source_purpose", "source_audience", "target_audience", "allowed"),
    [
        (SessionPurpose.ONBOARDING, Audience.CLIENT, Audience.ADMIN, False),
        (SessionPurpose.ONBOARDING, Audience.CLIENT, Audience.CLIENT, False),
        (SessionPurpose.ONBOARDING, Audience.CLIENT, None, True),
        (SessionPurpose.BUSINESS, Audience.ADMIN, Audience.ADMIN, True),
        (SessionPurpose.BUSINESS, Audience.ADMIN, Audience.CLIENT, False),
        (SessionPurpose.BUSINESS, Audience.CLIENT, Audience.CLIENT, True),
        (SessionPurpose.BUSINESS, Audience.CLIENT, Audience.ADMIN, False),
    ],
)
def test_revocation_requires_business_purpose_and_same_audience_for_other_sessions(
    pg_engine: Engine,
    source_purpose: SessionPurpose,
    source_audience: Audience,
    target_audience: Audience | None,
    allowed: bool,
) -> None:
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.grants.models import PlatformGrant
    from uvse_api.domains.iam.sessions.models import IdentitySession
    from uvse_api.domains.iam.sessions.service import (
        issue_onboarding_session,
        resolve_token,
        revoke_own_session,
    )
    from uvse_api.domains.organizations.models import Membership
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    with Session(pg_engine) as session, session.begin():
        client_user_id = identity(session, active=True)
        admin_user_id = identity(session, active=True)
        tree = organization_tree(session)
        grant = PlatformGrant(id=uuid4(), user_id=admin_user_id, status="active")
        membership = Membership(
            id=uuid4(),
            user_id=client_user_id,
            cbo_id=tree["cbo"],
            state="active",
        )
        session.add_all([grant, membership])
        session.flush()

        def future_business(audience: Audience) -> AuthenticatedActor:
            user_id = admin_user_id if audience == Audience.ADMIN else client_user_id
            return business_session(
                session,
                user_id,
                audience=audience,
                platform_grant_id=grant.id if audience == Audience.ADMIN else None,
                membership_id=membership.id if audience == Audience.CLIENT else None,
            )

        if source_purpose == SessionPurpose.ONBOARDING:
            source_user_id = admin_user_id if source_audience == Audience.ADMIN else client_user_id
            issued = issue_onboarding_session(
                session, user_id=source_user_id, audience=source_audience, request_id=uuid4()
            )
            source = resolve_token(
                session, issued.token.get_secret_value(), expected_audience=source_audience
            )
            assert source is not None
        else:
            source = future_business(source_audience)
        target = source if target_audience is None else future_business(target_audience)
        before_audit = session.execute(select(func.count()).select_from(AuditRecord)).scalar_one()
        before_outbox = session.execute(select(func.count()).select_from(OutboxEvent)).scalar_one()
        if allowed:
            assert revoke_own_session(
                session, source, session_id=target.session_id, request_id=uuid4()
            )
        else:
            with pytest.raises(PermissionError, match="Session revocation denied"):
                revoke_own_session(
                    session, source, session_id=target.session_id, request_id=uuid4()
                )
        persisted_target = session.get(IdentitySession, target.session_id)
        assert persisted_target is not None
        assert (persisted_target.revoked_at is not None) is allowed
        assert session.scalar(select(func.count()).select_from(AuditRecord)) == before_audit + int(
            allowed
        )
        assert session.scalar(select(func.count()).select_from(OutboxEvent)) == before_outbox + int(
            allowed
        )
        if not allowed:
            persisted_source = session.get(IdentitySession, source.session_id)
            assert persisted_source is not None and persisted_source.revoked_at is None
