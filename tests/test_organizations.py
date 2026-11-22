"""Typed hierarchy, live scoped authority and pending-only organization mutations."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from uvse_api.domains.iam.contracts import (
    Audience,
    AuthenticatedActor,
    ResourceScope,
    SessionPurpose,
)
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.contracts import (
    PLATFORM_PERMISSIONS,
    ROLE_PERMISSIONS,
    OrganizationKind,
    ScopedRole,
)
from uvse_api.domains.organizations.models import Organization
from uvse_api.domains.organizations.service import (
    OrganizationDenied,
    SqlOrganizationAuthority,
    create_organization,
)


@dataclass
class ScopedAuthorizer:
    scope_id: UUID | None
    allowed: bool = True
    last_scope: ResourceScope | None = None
    last_action: str | None = None

    def authorize(self, actor: AuthenticatedActor, action: str, resource: ResourceScope) -> bool:
        self.last_action = action
        self.last_scope = resource
        return self.allowed and resource.organization_id == self.scope_id


def test_explicit_role_matrix_prevents_peer_and_platform_escalation() -> None:
    assert "assignments.grant.foundation_admin" in ROLE_PERMISSIONS[ScopedRole.FOUNDATION_ADMIN]
    assert "assignments.grant.branch_admin" not in ROLE_PERMISSIONS[ScopedRole.BRANCH_ADMIN]
    assert "assignments.grant.cbo_admin" in ROLE_PERMISSIONS[ScopedRole.BRANCH_ADMIN]
    assert "assignments.grant.cbo_admin" not in ROLE_PERMISSIONS[ScopedRole.CBO_ADMIN]
    assert "assignments.grant.group_leader" in ROLE_PERMISSIONS[ScopedRole.CBO_ADMIN]
    assert "memberships.manage" in ROLE_PERMISSIONS[ScopedRole.GROUP_LEADER]
    assert "memberships.end" not in ROLE_PERMISSIONS[ScopedRole.GROUP_LEADER]
    assert "memberships.end" in ROLE_PERMISSIONS[ScopedRole.CBO_ADMIN]
    assert "memberships.suspend" not in ROLE_PERMISSIONS[ScopedRole.GROUP_LEADER]
    assert "memberships.reactivate" not in ROLE_PERMISSIONS[ScopedRole.GROUP_LEADER]
    assert "memberships.suspend" in ROLE_PERMISSIONS[ScopedRole.CBO_ADMIN]
    assert "memberships.reactivate" in ROLE_PERMISSIONS[ScopedRole.CBO_ADMIN]
    for role in (
        ScopedRole.FOUNDATION_ADMIN,
        ScopedRole.BRANCH_ADMIN,
        ScopedRole.CBO_ADMIN,
    ):
        assert "memberships.suspend" in ROLE_PERMISSIONS[role]
        assert "memberships.reactivate" in ROLE_PERMISSIONS[role]
        assert "memberships.end" in ROLE_PERMISSIONS[role]
    assert "memberships.approve" in ROLE_PERMISSIONS[ScopedRole.CBO_ADMIN]
    assert "placements.review" not in ROLE_PERMISSIONS[ScopedRole.CBO_ADMIN]
    assert "placements.review" in ROLE_PERMISSIONS[ScopedRole.GROUP_LEADER]
    assert "memberships.approve" not in ROLE_PERMISSIONS[ScopedRole.GROUP_LEADER]
    assert "finance.organization.request.approve" in ROLE_PERMISSIONS[ScopedRole.GROUP_LEADER]
    assert "finance.organization.request.approve" in ROLE_PERMISSIONS[ScopedRole.CBO_ADMIN]
    assert "finance.branch.transfer" in ROLE_PERMISSIONS[ScopedRole.BRANCH_ADMIN]
    assert "finance.branch.transfer" not in ROLE_PERMISSIONS[ScopedRole.FOUNDATION_ADMIN]
    assert "finance.branch.transfer" not in ROLE_PERMISSIONS[ScopedRole.CBO_ADMIN]
    assert "finance.branch.transfer" not in ROLE_PERMISSIONS[ScopedRole.GROUP_LEADER]
    assert all(
        {"finance.contribution.read", "finance.contribution.manage"}.issubset(permissions)
        for permissions in ROLE_PERMISSIONS.values()
    )
    assert "finance.organization.request.approve" not in ROLE_PERMISSIONS[ScopedRole.BRANCH_ADMIN]
    assert (
        "finance.organization.request.approve" not in ROLE_PERMISSIONS[ScopedRole.FOUNDATION_ADMIN]
    )
    assert not any(
        action.startswith("assignments.grant")
        for action in ROLE_PERMISSIONS[ScopedRole.GROUP_LEADER]
    )
    assert "platform.grants.manage" in PLATFORM_PERMISSIONS
    assert all(
        "platform.grants.manage" not in permissions for permissions in ROLE_PERMISSIONS.values()
    )
    assert "organizations.create.branch" in ROLE_PERMISSIONS[ScopedRole.FOUNDATION_ADMIN]
    assert "organizations.create.cbo" in ROLE_PERMISSIONS[ScopedRole.BRANCH_ADMIN]
    assert "organizations.create.group" in ROLE_PERMISSIONS[ScopedRole.CBO_ADMIN]
    assert "organizations.create.group" not in ROLE_PERMISSIONS[ScopedRole.BRANCH_ADMIN]
    assert "organizations.create.group" not in ROLE_PERMISSIONS[ScopedRole.GROUP_LEADER]
    assert "organizations.archive.group" in ROLE_PERMISSIONS[ScopedRole.CBO_ADMIN]
    assert "organizations.archive.group" not in ROLE_PERMISSIONS[ScopedRole.GROUP_LEADER]


def test_mutations_require_a_caller_owned_transaction() -> None:
    with Session() as session, pytest.raises(RuntimeError, match="explicit caller-owned"):
        create_organization(
            session,
            actor=_actor(uuid4()),
            authorizer=ScopedAuthorizer(None),
            request_id=uuid4(),
            kind=OrganizationKind.FOUNDATION,
            name="Foundation",
        )


def _actor(
    user_id: UUID, *, purpose: SessionPurpose = SessionPurpose.BUSINESS
) -> AuthenticatedActor:
    return AuthenticatedActor(
        user_id=user_id,
        session_id=uuid4(),
        audience=Audience.ADMIN,
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        purpose=purpose,
    )


@pytest.fixture
def hierarchy(pg_engine: Engine) -> tuple[UUID, UUID, UUID, UUID, UUID]:
    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name="Foundation")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch", name="Branch", parent_id=foundation.id, parent_kind="foundation"
        )
        session.add(branch)
        session.flush()
        cbo = Organization(kind="cbo", name="CBO", parent_id=branch.id, parent_kind="branch")
        session.add(cbo)
        session.flush()
        group = Organization(kind="group", name="Group", parent_id=cbo.id, parent_kind="cbo")
        sibling = Organization(kind="group", name="Sibling", parent_id=cbo.id, parent_kind="cbo")
        session.add_all([group, sibling])
        session.flush()
        return foundation.id, branch.id, cbo.id, group.id, sibling.id


def test_scope_is_self_through_root_and_reloads_changed_ancestors(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID]
) -> None:
    foundation_id, branch_id, cbo_id, group_id, _ = hierarchy
    with Session(pg_engine, expire_on_commit=False) as session:
        authority = SqlOrganizationAuthority(session)
        snapshot = authority.scope(group_id)
        assert snapshot is not None
        assert snapshot.foundation_id == foundation_id
        assert snapshot.kind is OrganizationKind.GROUP
        assert snapshot.ancestry == (group_id, cbo_id, branch_id, foundation_id)
        session.get(Organization, foundation_id)
        with Session(pg_engine) as writer, writer.begin():
            foundation = writer.get(Organization, foundation_id)
            assert foundation is not None
            foundation.state = "inactive"
        assert authority.scope(group_id) is None
        assert authority.scope(uuid4()) is None


@pytest.mark.parametrize(
    ("parent_index", "kind", "expected_action"),
    [
        (1, OrganizationKind.CBO, "organizations.create.cbo"),
        (2, OrganizationKind.GROUP, "organizations.create.group"),
    ],
)
def test_create_organization_uses_kind_specific_permission(
    pg_engine: Engine,
    hierarchy: tuple[UUID, UUID, UUID, UUID, UUID],
    parent_index: int,
    kind: OrganizationKind,
    expected_action: str,
) -> None:
    parent_id = hierarchy[parent_index]
    authorizer = ScopedAuthorizer(parent_id)
    with Session(pg_engine) as session, session.begin():
        create_organization(
            session,
            actor=_actor(uuid4()),
            authorizer=authorizer,
            request_id=uuid4(),
            kind=kind,
            name="Created by scoped role",
            parent_id=parent_id,
        )
    assert authorizer.last_action == expected_action


@pytest.mark.parametrize(
    ("kind", "parent_kind"),
    [("branch", "cbo"), ("cbo", "foundation"), ("group", "branch"), ("foundation", "cbo")],
)
def test_database_rejects_invalid_parent_kind(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID], kind: str, parent_kind: str
) -> None:
    ids: dict[str, UUID] = dict(
        zip(("foundation", "branch", "cbo", "group"), hierarchy[:4], strict=True)
    )
    with Session(pg_engine) as session, pytest.raises(IntegrityError):
        with session.begin():
            session.add(
                Organization(
                    kind=kind, name="Invalid", parent_id=ids[parent_kind], parent_kind=parent_kind
                )
            )
            session.flush()


def test_database_rejects_forged_parent_kind(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID]
) -> None:
    with Session(pg_engine) as session, pytest.raises(IntegrityError):
        with session.begin():
            session.add(
                Organization(
                    kind="branch", name="Invalid", parent_id=hierarchy[2], parent_kind="foundation"
                )
            )
            session.flush()


def test_denied_create_has_no_mutation_or_effects(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID]
) -> None:
    with Session(pg_engine) as session, session.begin():
        authorizer = ScopedAuthorizer(hierarchy[1], allowed=False)
        before = session.scalar(select(func.count()).select_from(Organization))
        with pytest.raises(OrganizationDenied):
            create_organization(
                session,
                actor=_actor(uuid4()),
                authorizer=authorizer,
                request_id=uuid4(),
                kind=OrganizationKind.CBO,
                name="Denied",
                parent_id=hierarchy[1],
            )
        assert session.scalar(select(func.count()).select_from(Organization)) == before
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 0
        assert session.scalar(text("SELECT count(*) FROM uvse_outbox")) == 0
        assert authorizer.last_scope == ResourceScope(
            resource_type="organization",
            resource_id=hierarchy[1],
            organization_id=hierarchy[1],
            tenant_id=hierarchy[0],
        )


def test_successful_create_audits_and_queues_in_same_transaction(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID]
) -> None:
    with Session(pg_engine) as session, session.begin():
        created = create_organization(
            session,
            actor=_actor(uuid4()),
            authorizer=ScopedAuthorizer(hierarchy[1]),
            request_id=uuid4(),
            kind=OrganizationKind.CBO,
            name="Created",
            parent_id=hierarchy[1],
        )
        assert created.parent_id == hierarchy[1]
        assert created.kind == "cbo"
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 1
        assert session.scalar(text("SELECT count(*) FROM uvse_outbox")) == 1
        session.rollback()
    with Session(pg_engine) as session:
        assert session.scalar(select(Organization).where(Organization.name == "Created")) is None
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 0
        assert session.scalar(text("SELECT count(*) FROM uvse_outbox")) == 0


@pytest.fixture
def subject_id(pg_engine: Engine) -> UUID:
    from uvse_api.domains.iam.identities.models import Identity

    with Session(pg_engine) as session, session.begin():
        identity = Identity(email=f"{uuid4().hex}@example.test", status="pending")
        session.add(identity)
        session.flush()
        return identity.id


def test_provisioning_remains_pending_and_records_actual_role_scope(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID], subject_id: UUID
) -> None:
    from uvse_api.domains.organizations.service import provision_assignment, provision_membership

    with Session(pg_engine) as session, session.begin():
        membership_subject = Identity(email=f"{uuid4().hex}@example.test", status="pending")
        session.add(membership_subject)
        session.flush()
        authorizer = ScopedAuthorizer(hierarchy[2])
        assignment = provision_assignment(
            session,
            actor=_actor(uuid4()),
            authorizer=authorizer,
            request_id=uuid4(),
            user_id=subject_id,
            organization_id=hierarchy[2],
            role=ScopedRole.CBO_ADMIN,
        )
        assert assignment.state == "pending"
        assert authorizer.last_action == "assignments.grant.cbo_admin"
        assert (
            SqlOrganizationAuthority(session).assignment(
                assignment.id, subject_id, now=datetime.now(UTC)
            )
            is None
        )
        group_authorizer = ScopedAuthorizer(hierarchy[3])
        membership = provision_membership(
            session,
            actor=_actor(uuid4()),
            authorizer=group_authorizer,
            request_id=uuid4(),
            user_id=membership_subject.id,
            cbo_id=hierarchy[2],
            group_id=hierarchy[3],
        )
        assert membership.state == "pending"
        assert group_authorizer.last_scope == ResourceScope(
            resource_type="organization",
            resource_id=hierarchy[3],
            organization_id=hierarchy[3],
            tenant_id=hierarchy[0],
        )
        assert (
            SqlOrganizationAuthority(session).membership(
                membership.id, membership_subject.id, now=datetime.now(UTC)
            )
            is None
        )
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 2
        assert session.scalar(text("SELECT count(*) FROM uvse_outbox")) == 2


def test_group_leader_authority_cannot_provision_sibling_or_cbo_wide_membership(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID], subject_id: UUID
) -> None:
    from uvse_api.domains.organizations.service import provision_membership

    with Session(pg_engine) as session, session.begin():
        for group_id in (hierarchy[4], None):
            with pytest.raises(OrganizationDenied):
                provision_membership(
                    session,
                    actor=_actor(uuid4()),
                    authorizer=ScopedAuthorizer(hierarchy[3]),
                    request_id=uuid4(),
                    user_id=subject_id,
                    cbo_id=hierarchy[2],
                    group_id=group_id,
                )
        assert session.scalar(text("SELECT count(*) FROM uvse_membership")) == 0
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 0


@pytest.mark.parametrize("purpose", [SessionPurpose.ONBOARDING])
def test_restricted_continuation_cannot_mutate_even_with_allowing_authorizer(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID], purpose: SessionPurpose
) -> None:
    with Session(pg_engine) as session, session.begin(), pytest.raises(OrganizationDenied):
        create_organization(
            session,
            actor=_actor(uuid4(), purpose=purpose),
            authorizer=ScopedAuthorizer(hierarchy[2]),
            request_id=uuid4(),
            kind=OrganizationKind.GROUP,
            name="Denied",
            parent_id=hierarchy[2],
        )


def test_authority_requires_subject_current_state_and_time_window(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID], subject_id: UUID
) -> None:
    from uvse_api.domains.organizations.models import AdminAssignment, Membership

    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        membership_subject = Identity(
            email=f"{uuid4().hex}@example.test", status="active", activated_at=now
        )
        session.add(membership_subject)
        session.flush()
        assignment = AdminAssignment(
            user_id=subject_id,
            organization_id=hierarchy[1],
            scope_kind="branch",
            role="branch_admin",
            state="active",
            starts_at=now - timedelta(minutes=1),
            expires_at=now + timedelta(minutes=1),
        )
        membership = Membership(
            user_id=membership_subject.id,
            cbo_id=hierarchy[2],
            group_id=hierarchy[3],
            group_parent_id=hierarchy[2],
            state="active",
            starts_at=now - timedelta(minutes=1),
            expires_at=now + timedelta(minutes=1),
        )
        session.add_all([assignment, membership])
        session.flush()
        authority = SqlOrganizationAuthority(session)
        found = authority.assignment(assignment.id, subject_id, now=now)
        member = authority.membership(membership.id, membership_subject.id, now=now)
        assert found is not None and found.role is ScopedRole.BRANCH_ADMIN
        assert member is not None and member.scope.organization_id == hierarchy[3]
        assert authority.assignment(assignment.id, uuid4(), now=now) is None
        assert authority.membership(membership.id, uuid4(), now=now) is None
        for invalid_clock in (now - timedelta(minutes=2), now + timedelta(minutes=1)):
            assert authority.assignment(assignment.id, subject_id, now=invalid_clock) is None
            assert (
                authority.membership(membership.id, membership_subject.id, now=invalid_clock)
                is None
            )
        with pytest.raises(ValueError, match="timezone-aware"):
            authority.assignment(assignment.id, subject_id, now=datetime(2026, 1, 1))
        assignment.state = "pending"
        membership.state = "pending"
        session.flush()
        assert authority.assignment(assignment.id, subject_id, now=now) is None
        assert authority.membership(membership.id, membership_subject.id, now=now) is None


def test_revocation_is_live_even_in_a_retained_session_and_is_audited_once(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID], subject_id: UUID
) -> None:
    from uvse_api.domains.organizations.models import AdminAssignment, Membership
    from uvse_api.domains.organizations.service import revoke_assignment, revoke_membership

    now = datetime.now(UTC)
    with Session(pg_engine) as setup, setup.begin():
        membership_subject = Identity(
            email=f"{uuid4().hex}@example.test", status="active", activated_at=now
        )
        setup.add(membership_subject)
        setup.flush()
        assignment = AdminAssignment(
            user_id=subject_id,
            organization_id=hierarchy[2],
            scope_kind="cbo",
            role="cbo_admin",
            state="active",
            starts_at=now - timedelta(minutes=1),
        )
        membership = Membership(
            user_id=membership_subject.id,
            cbo_id=hierarchy[2],
            state="active",
            starts_at=now - timedelta(minutes=1),
        )
        setup.add_all([assignment, membership])
        setup.flush()
        assignment_id, membership_id = assignment.id, membership.id
        membership_subject_id = membership_subject.id
    with Session(pg_engine, expire_on_commit=False) as reader:
        authority = SqlOrganizationAuthority(reader)
        assert authority.assignment(assignment_id, subject_id, now=now) is not None
        assert authority.membership(membership_id, membership_subject_id, now=now) is not None
        cached_assignment = reader.get(AdminAssignment, assignment_id)
        cached_membership = reader.get(Membership, membership_id)
        assert cached_assignment is not None and cached_membership is not None
        with Session(pg_engine) as writer, writer.begin():
            for expected_version in (1, 2):
                assignment = revoke_assignment(
                    writer,
                    actor=_actor(uuid4()),
                    authorizer=ScopedAuthorizer(hierarchy[2]),
                    request_id=uuid4(),
                    assignment_id=assignment_id,
                    expected_version=expected_version,
                )
                membership = revoke_membership(
                    writer,
                    actor=_actor(uuid4()),
                    authorizer=ScopedAuthorizer(hierarchy[2]),
                    request_id=uuid4(),
                    membership_id=membership_id,
                    expected_version=expected_version,
                )
                assert assignment.version == 2 and membership.version == 2
            assert writer.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 2
            assert writer.scalar(text("SELECT count(*) FROM uvse_outbox")) == 2
        assert authority.assignment(assignment_id, subject_id, now=datetime.now(UTC)) is None
        assert (
            authority.membership(membership_id, membership_subject_id, now=datetime.now(UTC))
            is None
        )


def test_suspended_membership_remains_current_for_unique_membership_constraint(
    pg_engine: Engine,
    hierarchy: tuple[UUID, UUID, UUID, UUID, UUID],
) -> None:
    from uvse_api.domains.organizations.models import Membership

    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        identity = Identity(email=f"{uuid4().hex}@example.test", status="active", activated_at=now)
        session.add(identity)
        session.flush()
        membership = Membership(
            user_id=identity.id,
            cbo_id=hierarchy[2],
            state="suspended",
            starts_at=now - timedelta(minutes=1),
        )
        session.add(membership)
        session.flush()
        authority = SqlOrganizationAuthority(session)
        assert authority.membership(membership.id, identity.id, now=now) is None
        duplicate = Membership(
            user_id=identity.id,
            cbo_id=hierarchy[2],
            state="active",
            starts_at=now,
        )
        session.add(duplicate)
        with pytest.raises(IntegrityError):
            session.flush()


@pytest.mark.parametrize(
    "role,kind,index", [("cbo_admin", "branch", 1), ("group_leader", "cbo", 2)]
)
def test_database_rejects_role_scope_mismatch_with_valid_subject_and_org(
    pg_engine: Engine,
    hierarchy: tuple[UUID, UUID, UUID, UUID, UUID],
    subject_id: UUID,
    role: str,
    kind: str,
    index: int,
) -> None:
    with Session(pg_engine) as session, pytest.raises(IntegrityError) as failure:
        with session.begin():
            session.execute(
                text(
                    "INSERT INTO uvse_admin_assignment "
                    "(id,user_id,organization_id,scope_kind,role,state) "
                    "VALUES (:id,:user_id,:scope_id,:kind,:role,'pending')"
                ),
                {
                    "id": uuid4(),
                    "user_id": subject_id,
                    "scope_id": hierarchy[index],
                    "kind": kind,
                    "role": role,
                },
            )
    assert "role_scope" in str(failure.value.orig)


def test_database_rejects_group_parent_null_bypass_with_valid_foreign_keys(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID], subject_id: UUID
) -> None:
    with Session(pg_engine) as session, pytest.raises(IntegrityError) as failure:
        with session.begin():
            session.execute(
                text(
                    "INSERT INTO uvse_membership (id,user_id,cbo_id,group_id,group_parent_id,state) "
                    "VALUES (:id,:user_id,:cbo_id,:group_id,NULL,'pending')"
                ),
                {
                    "id": uuid4(),
                    "user_id": subject_id,
                    "cbo_id": hierarchy[2],
                    "group_id": hierarchy[3],
                },
            )
    assert "group_parent" in str(failure.value.orig)


def test_database_deduplicates_nonrevoked_memberships_including_null_group(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID], subject_id: UUID
) -> None:
    from uvse_api.domains.organizations.models import Membership

    with Session(pg_engine) as session, session.begin():
        session.add(Membership(user_id=subject_id, cbo_id=hierarchy[2]))
    with Session(pg_engine) as session, pytest.raises(IntegrityError) as failure:
        with session.begin():
            session.add(Membership(user_id=subject_id, cbo_id=hierarchy[2]))
            session.flush()
    assert "uq_membership_current" in str(failure.value.orig)


def test_multiple_foundations_and_multiple_distinct_assignments_are_supported(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID], subject_id: UUID
) -> None:
    from uvse_api.domains.organizations.models import AdminAssignment

    with Session(pg_engine) as session, session.begin():
        second = create_organization(
            session,
            actor=_actor(uuid4()),
            authorizer=ScopedAuthorizer(None),
            request_id=uuid4(),
            kind=OrganizationKind.FOUNDATION,
            name="Second",
        )
        session.add_all(
            [
                AdminAssignment(
                    user_id=subject_id,
                    organization_id=hierarchy[0],
                    scope_kind="foundation",
                    role="foundation_admin",
                ),
                AdminAssignment(
                    user_id=subject_id,
                    organization_id=second.id,
                    scope_kind="foundation",
                    role="foundation_admin",
                ),
            ]
        )
        session.flush()
        assert session.scalar(text("SELECT count(*) FROM uvse_admin_assignment")) == 2


def test_concurrent_assignment_provision_has_one_row_and_one_effect_pair(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID], subject_id: UUID
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from uvse_api.domains.organizations.service import provision_assignment

    start = Barrier(2)

    def provision() -> str:
        start.wait(timeout=10)
        try:
            with Session(pg_engine) as session, session.begin():
                provision_assignment(
                    session,
                    actor=_actor(uuid4()),
                    authorizer=ScopedAuthorizer(hierarchy[2]),
                    request_id=uuid4(),
                    user_id=subject_id,
                    organization_id=hierarchy[2],
                    role=ScopedRole.CBO_ADMIN,
                )
            return "created"
        except IntegrityError:
            return "duplicate"

    with ThreadPoolExecutor(max_workers=2) as workers:
        outcomes = list(workers.map(lambda _: provision(), range(2)))
    assert sorted(outcomes) == ["created", "duplicate"]
    with Session(pg_engine) as session:
        assert session.scalar(text("SELECT count(*) FROM uvse_admin_assignment")) == 1
        assert session.scalar(text("SELECT count(*) FROM uvse_audit_record")) == 1
        assert session.scalar(text("SELECT count(*) FROM uvse_outbox")) == 1


def test_database_rejects_null_parent_kind_even_when_parent_exists(
    pg_engine: Engine, hierarchy: tuple[UUID, UUID, UUID, UUID, UUID]
) -> None:
    with Session(pg_engine) as session, pytest.raises(IntegrityError) as failure:
        with session.begin():
            session.execute(
                text(
                    "INSERT INTO uvse_organization (id,kind,parent_id,parent_kind,name) "
                    "VALUES (:id,'branch',:parent_id,NULL,'Invalid')"
                ),
                {"id": uuid4(), "parent_id": hierarchy[0]},
            )
    assert "hierarchy" in str(failure.value.orig)


@pytest.mark.parametrize("operation", ["assignment", "membership"])
@pytest.mark.parametrize(
    "invalidated_by", ["unchanged", "expiry", "revocation", "security_version"]
)
def test_provisioning_rechecks_authority_after_target_identity_lock_wait(
    pg_engine: Engine,
    hierarchy: tuple[UUID, UUID, UUID, UUID, UUID],
    subject_id: UUID,
    operation: str,
    invalidated_by: str,
) -> None:
    """A caught denial must roll back its insertion while preserving the outer command."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import monotonic, sleep

    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.domains.iam.policies.service import PersistedAuthorizationBackend
    from uvse_api.domains.iam.sessions.models import IdentitySession
    from uvse_api.domains.organizations.models import AdminAssignment
    from uvse_api.domains.organizations.service import provision_assignment, provision_membership

    clock = datetime.now(UTC)
    with Session(pg_engine) as setup, setup.begin():
        administrator = Identity(
            email=f"admin-{uuid4().hex}@example.test",
            status="active",
            security_version=1,
            activated_at=clock - timedelta(seconds=1),
        )
        setup.add(administrator)
        setup.flush()
        assignment = AdminAssignment(
            user_id=administrator.id,
            organization_id=hierarchy[0],
            scope_kind="foundation",
            role="foundation_admin",
            state="active",
            starts_at=clock - timedelta(seconds=1),
        )
        setup.add(assignment)
        setup.flush()
        record = IdentitySession(
            user_id=administrator.id,
            audience="admin",
            purpose="business",
            security_version=1,
            token_digest=uuid4().hex + uuid4().hex,
            assignment_id=assignment.id,
            created_at=clock,
            expires_at=clock + timedelta(seconds=2 if invalidated_by == "expiry" else 3600),
        )
        setup.add(record)
        setup.flush()
        actor = AuthenticatedActor(administrator.id, record.id, Audience.ADMIN, record.expires_at)
        resource = ResourceScope("organization", hierarchy[2], hierarchy[2], hierarchy[0])
        action = (
            "assignments.grant.cbo_admin" if operation == "assignment" else "memberships.manage"
        )
        assert PersistedAuthorizationBackend(setup, SqlOrganizationAuthority(setup)).authorize(
            actor, action, resource
        )

    entered = Event()
    worker_pid: list[int] = []
    table = "uvse_admin_assignment" if operation == "assignment" else "uvse_membership"

    def provision() -> str:
        with Session(pg_engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '8s'"))
            worker_pid.append(session.execute(select(func.pg_backend_pid())).scalar_one())
            authorizer = PersistedAuthorizationBackend(session, SqlOrganizationAuthority(session))
            entered.set()
            try:
                if operation == "assignment":
                    provision_assignment(
                        session,
                        actor=actor,
                        authorizer=authorizer,
                        request_id=uuid4(),
                        user_id=subject_id,
                        organization_id=hierarchy[2],
                        role=ScopedRole.CBO_ADMIN,
                    )
                else:
                    provision_membership(
                        session,
                        actor=actor,
                        authorizer=authorizer,
                        request_id=uuid4(),
                        user_id=subject_id,
                        cbo_id=hierarchy[2],
                    )
            except PermissionError:
                assert not authorizer.authorize(actor, action, resource)
                # The caller catches the denial, then commits unrelated outer work.
                session.add(Organization(kind="foundation", name="outer_transaction_survives"))
                session.flush()
                return "denied"
            assert authorizer.authorize(actor, action, resource)
            return "created"

    with ThreadPoolExecutor(max_workers=1) as executor:
        with pg_engine.begin() as blocker:
            blocker.execute(
                text("SELECT id FROM uvse_identity WHERE id=:id FOR UPDATE"), {"id": subject_id}
            )
            future = executor.submit(provision)
            assert entered.wait(timeout=5)
            deadline = monotonic() + 5
            with pg_engine.connect() as monitor:
                while True:
                    waiting = monitor.execute(
                        text("SELECT wait_event_type,query FROM pg_stat_activity WHERE pid=:pid"),
                        {"pid": worker_pid[0]},
                    ).one()
                    if waiting[0] == "Lock" and f"INSERT INTO {table}" in waiting[1]:
                        break
                    assert monotonic() < deadline, (
                        "worker did not reach the target identity FK wait"
                    )
                    monitor.rollback()
                    sleep(0.01)
                if invalidated_by == "expiry":
                    while (
                        monitor.execute(select(func.clock_timestamp())).scalar_one()
                        <= actor.expires_at
                    ):
                        assert monotonic() < deadline, (
                            "session did not expire before the bounded deadline"
                        )
                        monitor.rollback()
                        sleep(0.01)
            if invalidated_by not in {"expiry", "unchanged"}:
                with Session(pg_engine) as invalidator, invalidator.begin():
                    if invalidated_by == "revocation":
                        persisted = invalidator.get(IdentitySession, actor.session_id)
                        assert persisted is not None
                        persisted.revoked_at = datetime.now(UTC)
                    else:
                        persisted_identity = invalidator.get(Identity, actor.user_id)
                        assert persisted_identity is not None
                        persisted_identity.security_version += 1
        assert future.result(timeout=8) == (
            "created" if invalidated_by == "unchanged" else "denied"
        )

    expected_rows = 1 if invalidated_by == "unchanged" else 0
    with Session(pg_engine) as verify:
        if operation == "assignment":
            assert (
                verify.scalar(
                    select(func.count())
                    .select_from(AdminAssignment)
                    .where(AdminAssignment.user_id == subject_id)
                )
                == expected_rows
            )
        else:
            from uvse_api.domains.organizations.models import Membership

            assert (
                verify.scalar(
                    select(func.count())
                    .select_from(Membership)
                    .where(Membership.user_id == subject_id)
                )
                == expected_rows
            )
        assert verify.scalar(text("SELECT count(*) FROM uvse_audit_record")) == expected_rows
        assert verify.scalar(text("SELECT count(*) FROM uvse_outbox")) == expected_rows
        outer_work = verify.scalar(
            select(Organization).where(Organization.name == "outer_transaction_survives")
        )
        assert (outer_work is not None) is (invalidated_by != "unchanged")
