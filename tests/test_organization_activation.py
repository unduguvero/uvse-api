"""Exact receipt placement activation, with live authority after database waits."""

from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import TypedDict
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session
from test_organizations import ScopedAuthorizer, _actor
from test_organizations import hierarchy as hierarchy
from test_organizations import subject_id as subject_id

from uvse_api.domains.organizations.contracts import OrganizationKind
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization
from uvse_api.domains.organizations.service import (
    OrganizationDenied,
    OrganizationInvalid,
    create_organization,
)


@dataclass
class ExactActivationAuthority:
    placement_id: UUID
    placement_type: str
    user_id: UUID
    organization_id: UUID
    target_role: str
    allowed: bool = True
    expires_at: datetime = field(default_factory=lambda: datetime.now(UTC) + timedelta(hours=1))

    def authorize_activation(
        self,
        *,
        placement_id: UUID,
        placement_type: str,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
    ) -> bool:
        return (
            self.allowed
            and datetime.now(UTC) < self.expires_at
            and (placement_id, placement_type, user_id, organization_id, target_role)
            == (
                self.placement_id,
                self.placement_type,
                self.user_id,
                self.organization_id,
                self.target_role,
            )
        )


def pending_placement(
    session: Session, ids: tuple[UUID, UUID, UUID, UUID, UUID], user_id: UUID, kind: str
) -> tuple[AdminAssignment | Membership, ExactActivationAuthority]:
    if kind == "membership":
        row: AdminAssignment | Membership = Membership(
            user_id=user_id,
            cbo_id=ids[2],
            group_id=ids[3],
            group_parent_id=ids[2],
            starts_at=datetime.now(UTC) - timedelta(seconds=1),
        )
        organization_id, role = ids[3], "member"
    else:
        row = AdminAssignment(
            user_id=user_id,
            organization_id=ids[2],
            scope_kind="cbo",
            role="cbo_admin",
            starts_at=datetime.now(UTC) - timedelta(seconds=1),
        )
        organization_id, role = ids[2], "cbo_admin"
    session.add(row)
    session.flush()
    return row, ExactActivationAuthority(row.id, kind, user_id, organization_id, role)


class PlacementArguments(TypedDict):
    placement_id: UUID
    placement_type: str
    user_id: UUID
    organization_id: UUID
    target_role: str


def placement_args(authority: ExactActivationAuthority) -> PlacementArguments:
    return {
        "placement_id": authority.placement_id,
        "placement_type": authority.placement_type,
        "user_id": authority.user_id,
        "organization_id": authority.organization_id,
        "target_role": authority.target_role,
    }


@pytest.mark.parametrize("kind", ["membership", "admin_assignment"])
def test_pending_snapshot_and_activation_bind_exact_original_placement(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID], subject_id: UUID, kind: str
) -> None:
    from uvse_api.domains.organizations.service import SqlOrganizationActivation

    with Session(pg_engine) as session, session.begin():
        row, authority = pending_placement(session, hierarchy, subject_id, kind)
        provider = SqlOrganizationActivation(session)
        snapshot = provider.pending(**placement_args(authority), authority=authority)
        assert snapshot.id == row.id and snapshot.user_id == subject_id
        assert snapshot.state == "pending" and snapshot.version == 1
        assert snapshot.scope.foundation_id == hierarchy[0]
        assert snapshot.target_role == ("member" if kind == "membership" else "cbo_admin")
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 0
        active = provider.activate(
            **placement_args(authority), authority=authority, expected_version=1, request_id=uuid4()
        )
        assert active.id == row.id and active.state == "active" and active.version == 2
        assert row.state == "active" and row.version == 2
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 1
        assert session.scalar(text("SELECT count(*) FROM uvse_outbox")) == 1
        session.rollback()
    with Session(pg_engine) as session:
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 0
        assert session.scalar(text("SELECT count(*) FROM uvse_outbox")) == 0


def test_cbo_membership_without_group_activates_only_exact_cbo_scope(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID], subject_id: UUID
) -> None:
    from uvse_api.domains.organizations.contracts import get_organization_activation

    with Session(pg_engine) as session, session.begin():
        row = Membership(user_id=subject_id, cbo_id=hierarchy[2])
        session.add(row)
        session.flush()
        authority = ExactActivationAuthority(
            row.id, "membership", subject_id, hierarchy[2], "member"
        )
        provider = get_organization_activation(session)
        pending = provider.pending(**placement_args(authority), authority=authority)
        assert pending.scope.organization_id == hierarchy[2]
        assert pending.scope.kind is OrganizationKind.CBO
        active = provider.activate(
            **placement_args(authority), authority=authority, expected_version=1, request_id=uuid4()
        )
        assert active.state == "active" and active.id == row.id and active.version == 2


@pytest.mark.parametrize("kind", ["membership", "admin_assignment"])
@pytest.mark.parametrize("invalid", ["user", "scope", "role", "kind", "authority", "revision"])
def test_exact_placement_activation_denies_forged_binding_and_stale_summary(
    pg_engine: Engine,
    hierarchy: tuple[UUID, UUID, UUID, UUID, UUID],
    subject_id: UUID,
    kind: str,
    invalid: str,
) -> None:
    from uvse_api.domains.organizations.service import SqlOrganizationActivation

    with Session(pg_engine) as session, session.begin():
        row, authority = pending_placement(session, hierarchy, subject_id, kind)
        supplied = replace(authority)
        if invalid == "user":
            supplied.user_id = uuid4()
        elif invalid == "scope":
            supplied.organization_id = hierarchy[4]
        elif invalid == "role":
            supplied.target_role = "foundation_admin"
        elif invalid == "kind":
            supplied.placement_type = "admin_assignment" if kind == "membership" else "membership"
        elif invalid == "authority":
            authority.allowed = False
        with pytest.raises((OrganizationDenied, OrganizationInvalid)):
            SqlOrganizationActivation(session).activate(
                **placement_args(supplied),
                authority=supplied if invalid in {"user", "scope", "role", "kind"} else authority,
                expected_version=2 if invalid == "revision" else 1,
                request_id=uuid4(),
            )
        assert row.state == "pending" and row.version == 1
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 0


def test_create_organization_rechecks_after_insert_latency_and_caught_denial_rolls_back(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID]
) -> None:
    with Session(pg_engine) as session, session.begin():
        session.execute(
            text(
                "CREATE FUNCTION uvse_test_delay_organization_insert() RETURNS trigger "
                "LANGUAGE plpgsql AS $$ BEGIN IF NEW.name='delayed_insert' THEN "
                "PERFORM pg_sleep(2); END IF; RETURN NEW; END $$"
            )
        )
        session.execute(
            text(
                "CREATE TRIGGER uvse_test_delay_insert BEFORE INSERT ON uvse_organization "
                "FOR EACH ROW EXECUTE FUNCTION uvse_test_delay_organization_insert()"
            )
        )
        actor = replace(_actor(uuid4()), expires_at=datetime.now(UTC) + timedelta(seconds=1))
        with pytest.raises(OrganizationDenied):
            create_organization(
                session,
                actor=actor,
                authorizer=ScopedAuthorizer(hierarchy[1]),
                request_id=uuid4(),
                kind=OrganizationKind.CBO,
                name="delayed_insert",
                parent_id=hierarchy[1],
            )
        session.add(Organization(kind="foundation", name="outer_work"))
        session.flush()
        assert (
            session.scalar(
                select(func.count())
                .select_from(Organization)
                .where(Organization.name == "delayed_insert")
            )
            == 0
        )
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 0
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(Organization).where(Organization.name == "outer_work"))
            is not None
        )


@pytest.mark.parametrize("kind", ["membership", "admin_assignment"])
@pytest.mark.parametrize("invalid", ["active", "revoked", "expired", "future", "scope_inactive"])
def test_exact_pending_snapshot_rejects_unavailable_placement_or_scope(
    pg_engine: Engine,
    hierarchy: tuple[UUID, UUID, UUID, UUID, UUID],
    subject_id: UUID,
    kind: str,
    invalid: str,
) -> None:
    from uvse_api.domains.organizations.contracts import get_organization_activation

    with Session(pg_engine) as session, session.begin():
        row, authority = pending_placement(session, hierarchy, subject_id, kind)
        if invalid == "active":
            row.state = "active"
        elif invalid == "revoked":
            row.state = "revoked"
            row.revoked_at = datetime.now(UTC)
        elif invalid == "expired":
            row.starts_at = datetime.now(UTC) - timedelta(seconds=10)
            row.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        elif invalid == "future":
            row.starts_at = datetime.now(UTC) + timedelta(seconds=60)
        else:
            foundation = session.get(Organization, hierarchy[0])
            assert foundation is not None
            foundation.state = "inactive"
        session.flush()
        with pytest.raises(OrganizationInvalid):
            get_organization_activation(session).pending(
                **placement_args(authority), authority=authority
            )
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 0


@pytest.mark.parametrize("kind", ["membership", "admin_assignment"])
def test_revoked_original_is_not_substituted_with_equivalent_replacement(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID], subject_id: UUID, kind: str
) -> None:
    from uvse_api.domains.organizations.contracts import get_organization_activation

    with Session(pg_engine) as session, session.begin():
        original, authority = pending_placement(session, hierarchy, subject_id, kind)
        original.state = "revoked"
        original.revoked_at = datetime.now(UTC)
        original.version += 1
        session.flush()
        replacement, _ = pending_placement(session, hierarchy, subject_id, kind)
        with pytest.raises(OrganizationInvalid, match="placement_unavailable"):
            get_organization_activation(session).activate(
                **placement_args(authority),
                authority=authority,
                expected_version=1,
                request_id=uuid4(),
            )
        assert original.state == "revoked" and replacement.state == "pending"
        assert replacement.version == 1
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 0


@pytest.mark.parametrize("kind", ["membership", "admin_assignment"])
@pytest.mark.parametrize("invalid", ["expired", "revoked", "authority_expired", "version"])
def test_activation_rechecks_exact_row_and_capability_after_actual_placement_lock_wait(
    pg_engine: Engine,
    hierarchy: tuple[UUID, UUID, UUID, UUID, UUID],
    subject_id: UUID,
    kind: str,
    invalid: str,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import monotonic, sleep

    from uvse_api.domains.organizations.contracts import get_organization_activation

    with Session(pg_engine) as session, session.begin():
        row, authority = pending_placement(session, hierarchy, subject_id, kind)
        if invalid == "expired":
            row.expires_at = datetime.now(UTC) + timedelta(seconds=2)
        elif invalid == "authority_expired":
            authority.expires_at = datetime.now(UTC) + timedelta(seconds=2)
    entered = Event()
    pids: list[int] = []
    model = Membership if kind == "membership" else AdminAssignment
    table = "uvse_membership" if kind == "membership" else "uvse_admin_assignment"

    def activate() -> bool:
        with Session(pg_engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '8s'"))
            pids.append(session.execute(select(func.pg_backend_pid())).scalar_one())
            entered.set()
            try:
                get_organization_activation(session).activate(
                    **placement_args(authority),
                    authority=authority,
                    expected_version=1,
                    request_id=uuid4(),
                )
            except (OrganizationDenied, OrganizationInvalid):
                return False
            return True

    with ThreadPoolExecutor(max_workers=1) as pool:
        with pg_engine.begin() as blocker:
            blocker.execute(
                select(model).where(model.id == authority.placement_id).with_for_update()
            )
            future = pool.submit(activate)
            assert entered.wait(timeout=5)
            deadline = monotonic() + 6
            with pg_engine.connect() as monitor:
                while True:
                    waiting = monitor.execute(
                        text("SELECT wait_event_type,query FROM pg_stat_activity WHERE pid=:pid"),
                        {"pid": pids[0]},
                    ).one()
                    if waiting[0] == "Lock" and table in waiting[1]:
                        break
                    assert monotonic() < deadline
                    monitor.rollback()
                    sleep(0.01)
                if invalid in {"expired", "authority_expired"}:
                    expiration = (
                        blocker.execute(
                            select(model.expires_at).where(model.id == authority.placement_id)
                        ).scalar_one()
                        if invalid == "expired"
                        else authority.expires_at
                    )
                    while (
                        monitor.execute(select(func.clock_timestamp())).scalar_one() <= expiration
                    ):
                        assert monotonic() < deadline
                        monitor.rollback()
                        sleep(0.01)
            if invalid == "revoked":
                blocker.execute(
                    text(
                        f"UPDATE {table} SET state='revoked',revoked_at=clock_timestamp(),version=2 WHERE id=:id"
                    ),
                    {"id": authority.placement_id},
                )
            elif invalid == "version":
                blocker.execute(
                    text(f"UPDATE {table} SET version=2 WHERE id=:id"),
                    {"id": authority.placement_id},
                )
        assert future.result(timeout=8) is False
    with Session(pg_engine) as session:
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 0
        assert session.scalar(text("SELECT count(*) FROM uvse_outbox")) == 0


@pytest.mark.parametrize("kind", ["membership", "admin_assignment"])
@pytest.mark.parametrize("failure", ["outbox", "capability_expired"])
def test_placement_activation_rolls_back_state_and_evidence_on_late_failure(
    pg_engine: Engine,
    hierarchy: tuple[UUID, UUID, UUID, UUID, UUID],
    subject_id: UUID,
    kind: str,
    failure: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from uvse_api.domains.organizations import service as module
    from uvse_api.domains.organizations.contracts import get_organization_activation

    def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("test_mandatory_outbox_failure")

    with Session(pg_engine) as session, session.begin():
        row, authority = pending_placement(session, hierarchy, subject_id, kind)
        if failure == "capability_expired":
            session.execute(
                text(
                    "CREATE FUNCTION uvse_test_delay_activation_outbox() RETURNS trigger "
                    "LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(2); RETURN NEW; END $$"
                )
            )
            session.execute(
                text(
                    "CREATE TRIGGER uvse_test_delay_outbox BEFORE INSERT ON uvse_outbox "
                    "FOR EACH ROW EXECUTE FUNCTION uvse_test_delay_activation_outbox()"
                )
            )
            authority.expires_at = datetime.now(UTC) + timedelta(seconds=1)
        with monkeypatch.context() as patch:
            if failure == "outbox":
                patch.setattr(module, "enqueue", fail)
            with pytest.raises(RuntimeError if failure == "outbox" else OrganizationDenied):
                get_organization_activation(session).activate(
                    **placement_args(authority),
                    authority=authority,
                    expected_version=1,
                    request_id=uuid4(),
                )
        assert row.state == "pending" and row.version == 1
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 0
        assert session.scalar(text("SELECT count(*) FROM uvse_outbox")) == 0


@pytest.mark.parametrize("invalidated_by", ["unchanged", "revocation", "security_version"])
def test_create_organization_rechecks_persisted_authority_after_blocked_insert(
    pg_engine: Engine,
    hierarchy: tuple[UUID, UUID, UUID, UUID, UUID],
    invalidated_by: str,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import monotonic, sleep

    from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
    from uvse_api.domains.iam.grants.models import PlatformGrant
    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.domains.iam.policies.service import PersistedAuthorizationBackend
    from uvse_api.domains.iam.sessions.models import IdentitySession
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    lock_key = uuid4().int % (2**31 - 1)
    with Session(pg_engine) as session, session.begin():
        identity = Identity(
            email=f"create-{uuid4().hex}@example.test",
            status="active",
            activated_at=datetime.now(UTC) - timedelta(seconds=1),
        )
        session.add(identity)
        session.flush()
        grant = PlatformGrant(user_id=identity.id, status="active")
        session.add(grant)
        session.flush()
        record = IdentitySession(
            user_id=identity.id,
            token_digest=uuid4().hex + uuid4().hex,
            audience="admin",
            purpose="business",
            security_version=identity.security_version,
            platform_grant_id=grant.id,
            expires_at=datetime.now(UTC) + timedelta(minutes=10),
        )
        session.add(record)
        session.flush()
        actor = AuthenticatedActor(identity.id, record.id, Audience.ADMIN, record.expires_at)
        session.execute(
            text(
                "CREATE FUNCTION uvse_test_block_organization_insert() RETURNS trigger "
                "LANGUAGE plpgsql AS $$ BEGIN IF NEW.name='blocked_insert' THEN "
                f"PERFORM pg_advisory_xact_lock({lock_key}); END IF; RETURN NEW; END $$"
            )
        )
        session.execute(
            text(
                "CREATE TRIGGER uvse_test_block_insert BEFORE INSERT ON uvse_organization "
                "FOR EACH ROW EXECUTE FUNCTION uvse_test_block_organization_insert()"
            )
        )
    entered = Event()
    pids: list[int] = []

    def create() -> bool:
        with Session(pg_engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '8s'"))
            pids.append(session.execute(select(func.pg_backend_pid())).scalar_one())
            entered.set()
            try:
                create_organization(
                    session,
                    actor=actor,
                    authorizer=PersistedAuthorizationBackend(
                        session, SqlOrganizationAuthority(session)
                    ),
                    request_id=uuid4(),
                    kind=OrganizationKind.CBO,
                    parent_id=hierarchy[1],
                    name="blocked_insert",
                )
            except OrganizationDenied:
                session.add(Organization(kind="foundation", name="unrelated_work"))
                session.flush()
                return False
            return True

    with ThreadPoolExecutor(max_workers=1) as pool:
        with pg_engine.begin() as blocker:
            blocker.execute(select(func.pg_advisory_xact_lock(lock_key)))
            future = pool.submit(create)
            assert entered.wait(timeout=5)
            deadline = monotonic() + 6
            with pg_engine.connect() as monitor:
                while True:
                    waiting = monitor.execute(
                        text("SELECT wait_event_type,query FROM pg_stat_activity WHERE pid=:pid"),
                        {"pid": pids[0]},
                    ).one()
                    if waiting[0] == "Lock" and "INSERT INTO uvse_organization" in waiting[1]:
                        break
                    assert monotonic() < deadline
                    monitor.rollback()
                    sleep(0.01)
            if invalidated_by != "unchanged":
                with Session(pg_engine) as invalidator, invalidator.begin():
                    if invalidated_by == "revocation":
                        current = invalidator.get(IdentitySession, actor.session_id)
                        assert current is not None
                        current.revoked_at = datetime.now(UTC)
                    else:
                        current_identity = invalidator.get(Identity, actor.user_id)
                        assert current_identity is not None
                        current_identity.security_version += 1
        assert future.result(timeout=8) is (invalidated_by == "unchanged")
    with Session(pg_engine) as session:
        created = session.scalar(select(Organization).where(Organization.name == "blocked_insert"))
        assert (created is not None) is (invalidated_by == "unchanged")
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == (
            1 if invalidated_by == "unchanged" else 0
        )
        assert session.scalar(text("SELECT count(*) FROM uvse_outbox")) == (
            1 if invalidated_by == "unchanged" else 0
        )
