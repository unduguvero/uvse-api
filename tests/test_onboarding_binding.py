"""Immutable source IDs survive retries and never follow replacement authority."""

import hashlib
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session
from test_invitations import invitation_setup as invitation_setup
from test_invitations import service, user
from test_profiles import subject

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.contracts import (
    AcceptedLegalReference,
    LegalDocumentType,
    get_legal_policy,
)
from uvse_api.domains.compliance.service import publish_document
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.grants.models import BootstrapReservation, PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.iam.onboarding.binding import (
    HISTORICAL_BINDING_CANDIDATES_SQL,
    bind_registration,
    read_onboarding_source,
)
from uvse_api.domains.iam.onboarding.binding_models import OnboardingBinding
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.registration.models import RegistrationReceipt
from uvse_api.domains.iam.sessions.service import issue_onboarding_session, resolve_token
from uvse_api.domains.organizations.contracts import PlacementSnapshot, get_organization_activation
from uvse_api.domains.organizations.models import AdminAssignment, Membership
from uvse_api.domains.organizations.service import SqlOrganizationEnrollment


@dataclass
class Allows:
    allowed: bool = True

    def authorize_activation(self, **kwargs: object) -> bool:
        return self.allowed


def registered(session, administrator, organization_id, role="member"):
    actor = subject(session)
    identity = session.get(Identity, actor.user_id)
    assert identity is not None
    audience = Audience.CLIENT if role == "member" else Audience.ADMIN
    if audience == Audience.ADMIN:
        issued = issue_onboarding_session(
            session, user_id=actor.user_id, audience=audience, request_id=uuid4()
        )
        actor = resolve_token(session, issued.token.get_secret_value(), expected_audience=audience)
        assert actor is not None
    invitations, queue = service(session)
    invitation = invitations.create(
        actor=administrator,
        recipient_email=identity.email,
        target_role=role,
        organization_id=organization_id,
        expires_in_hours=48,
        request_id=uuid4(),
    )
    invitations.lock_for_acceptance(proof=queue.proofs[-1], audience=audience)
    request_id = uuid4()
    placement = invitations.accept(
        invitation,
        user_id=actor.user_id,
        enrollment=SqlOrganizationEnrollment(session),
        request_id=request_id,
    )
    session.add(
        RegistrationReceipt(
            invitation_id=invitation.id,
            user_id=actor.user_id,
            key_digest=hashlib.sha256(str(invitation.id).encode()).hexdigest(),
            request_fingerprint="a" * 64,
        )
    )
    session.flush()
    return actor, invitation, placement, request_id


def source(session: Session, actor: AuthenticatedActor, *, allowed: bool = True):
    return read_onboarding_source(
        session,
        actor,
        organizations=get_organization_activation(session),
        authority=Allows(allowed),
    )


@pytest.mark.parametrize("role,index", [("member", 3), ("cbo_admin", 2)])
def test_exact_binding_round_trip_retry_and_safe_snapshot(
    pg_engine: Engine, invitation_setup, role: str, index: int
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, invitation, placement, _ = registered(session, administrator, ids[index], role)
        binding = bind_registration(
            session,
            user_id=actor.user_id,
            invitation_id=invitation.id,
            audience=actor.audience,
            placement=placement,
        )
        retry = bind_registration(
            session,
            user_id=actor.user_id,
            invitation_id=invitation.id,
            audience=actor.audience,
            placement=placement,
        )
        assert retry.id == binding.id
        snapshot = source(session, actor)
        assert snapshot.placement_id == placement.id
        assert snapshot.placement_type == placement.placement_type
        assert snapshot.invitation_id == invitation.id
        assert snapshot.binding_evidence_id == binding.id
        assert snapshot.scope and snapshot.scope.organization_id == ids[index]
        assert snapshot.target_role == role and snapshot.placement_version == 1
        historical = session.execute(text(HISTORICAL_BINDING_CANDIDATES_SQL)).mappings().one()
        key = "membership_id" if role == "member" else "assignment_id"
        assert historical[key] == placement.id
        assert not hasattr(snapshot, "proof_digest") and not hasattr(snapshot, "recipient_email")
        assert (
            session.execute(select(func.count()).select_from(OnboardingBinding)).scalar_one() == 1
        )
        with pytest.raises(PermissionError):
            source(
                session,
                replace(actor, audience=Audience.ADMIN if role == "member" else Audience.CLIENT),
            )
        with pytest.raises(PermissionError):
            source(session, actor, allowed=False)


def test_missing_binding_never_infers_current_matching_membership(
    pg_engine: Engine, invitation_setup
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, _, _, _ = registered(session, administrator, ids[3])
        with pytest.raises(PermissionError, match="onboarding_source_unavailable"):
            source(session, actor)


@pytest.mark.parametrize("role,index", [("member", 3), ("cbo_admin", 2)])
def test_revoked_original_and_replacement_never_rebind_or_activate(
    pg_engine: Engine, invitation_setup, role: str, index: int
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, invitation, placement, _ = registered(session, administrator, ids[index], role)
        binding = bind_registration(
            session,
            user_id=actor.user_id,
            invitation_id=invitation.id,
            audience=actor.audience,
            placement=placement,
        )
        model = Membership if role == "member" else AdminAssignment
        original = session.get(model, placement.id)
        assert original is not None
        original.state = "revoked"
        original.revoked_at = datetime.now(UTC)
        original.version += 1
        session.flush()
        if role == "member":
            replacement = Membership(
                user_id=actor.user_id, cbo_id=ids[2], group_id=ids[3], group_parent_id=ids[2]
            )
        else:
            replacement = AdminAssignment(
                user_id=actor.user_id, organization_id=ids[2], scope_kind="cbo", role=role
            )
        session.add(replacement)
        session.flush()
        with pytest.raises(ValueError, match="placement_unavailable"):
            source(session, actor)
        with pytest.raises(PermissionError, match="onboarding_binding_conflict"):
            bind_registration(
                session,
                user_id=actor.user_id,
                invitation_id=invitation.id,
                audience=actor.audience,
                placement=PlacementSnapshot(replacement.id, placement.placement_type, ids[index]),
            )
        retained = session.get(OnboardingBinding, actor.user_id)
        assert retained is not None and retained.id == binding.id
        assert replacement.state == "pending"


def test_frozen_binding_rejects_changed_invitation_and_database_mutation(
    pg_engine: Engine, invitation_setup
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, invitation, placement, _ = registered(session, administrator, ids[3])
        bind_registration(
            session,
            user_id=actor.user_id,
            invitation_id=invitation.id,
            audience=actor.audience,
            placement=placement,
        )
        invitation.organization_id = ids[2]
        invitation.organization_kind = "cbo"
        session.flush()
        with pytest.raises(PermissionError, match="onboarding_source_denied"):
            source(session, actor)
        with pytest.raises(DBAPIError), session.begin_nested():
            session.execute(
                text(
                    "UPDATE uvse_onboarding_binding SET target_role = target_role WHERE user_id=:id"
                ),
                {"id": actor.user_id},
            )
        with pytest.raises(DBAPIError), session.begin_nested():
            session.execute(
                text("DELETE FROM uvse_onboarding_binding WHERE user_id=:id"), {"id": actor.user_id}
            )


def test_composite_placement_owner_fk_rejects_another_users_membership(
    pg_engine: Engine, invitation_setup
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, invitation, _, _ = registered(session, administrator, ids[3])
        other = user(session, "other@example.com")
        membership = Membership(
            user_id=other.id, cbo_id=ids[2], group_id=ids[3], group_parent_id=ids[2]
        )
        session.add(membership)
        session.flush()
        with pytest.raises(IntegrityError), session.begin_nested():
            session.add(
                OnboardingBinding(
                    user_id=actor.user_id,
                    invitation_id=invitation.id,
                    audience="client",
                    membership_id=membership.id,
                    organization_id=ids[3],
                    organization_kind="group",
                    target_role="member",
                )
            )
            session.flush()


@pytest.mark.parametrize("duplicate", [None, "invitation.accepted", "invitation.placement_created"])
def test_historical_candidate_requires_unambiguous_immutable_audit_chain(
    pg_engine: Engine, invitation_setup, duplicate: str | None
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, invitation, placement, request_id = registered(session, administrator, ids[3])
        candidates = session.execute(text(HISTORICAL_BINDING_CANDIDATES_SQL)).mappings().all()
        assert len(candidates) == 1
        assert candidates[0]["membership_id"] == placement.id
        if duplicate:
            append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action=duplicate,
                resource_type="invitation" if duplicate == "invitation.accepted" else "membership",
                resource_id=invitation.id if duplicate == "invitation.accepted" else placement.id,
                scope_id=ids[3],
                request_id=request_id,
                outcome="success",
                details={"state": "accepted" if duplicate == "invitation.accepted" else "pending"},
            )
            assert session.execute(text(HISTORICAL_BINDING_CANDIDATES_SQL)).all() == []
        else:
            original = session.get(Membership, placement.id)
            assert original is not None
            original.state = "revoked"
            original.revoked_at = datetime.now(UTC)
            session.flush()
            replacement = Membership(
                user_id=actor.user_id, cbo_id=ids[2], group_id=ids[3], group_parent_id=ids[2]
            )
            session.add(replacement)
            session.flush()
            candidate = session.execute(text(HISTORICAL_BINDING_CANDIDATES_SQL)).mappings().one()
            assert candidate["membership_id"] == placement.id != replacement.id


def test_bootstrap_source_has_exact_grant_and_truthful_absent_scope(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        actor = subject(session)
        issued = issue_onboarding_session(
            session, user_id=actor.user_id, audience=Audience.ADMIN, request_id=uuid4()
        )
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=Audience.ADMIN
        )
        assert actor is not None
        grant = PlatformGrant(user_id=actor.user_id, status="pending")
        session.add(grant)
        session.flush()
        audit = append_audit(
            session,
            actor_type="operator",
            actor_id=uuid4(),
            action="bootstrap.reserved",
            resource_type="platform_grant",
            resource_id=grant.id,
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            BootstrapReservation(
                id=1, user_id=actor.user_id, grant_id=grant.id, audit_record_id=audit.id
            )
        )
        session.flush()
        snapshot = source(session, actor)
        assert snapshot.source_type == "bootstrap" and snapshot.placement_id == grant.id
        assert snapshot.scope is None and snapshot.invitation_id is None
        assert snapshot.binding_evidence_id == audit.id
        grant.status = "revoked"
        grant.revoked_at = datetime.now(UTC)
        session.flush()
        replacement = PlatformGrant(user_id=actor.user_id, status="pending")
        session.add(replacement)
        session.flush()
        with pytest.raises(PermissionError, match="onboarding_source_denied"):
            source(session, actor)


@pytest.mark.parametrize(
    "history", ["clean", "same_request", "other_request", "changed_invitation", "original_revoked"]
)
def test_actual_migration_backfills_only_one_proved_original_source(
    pg_engine: Engine, invitation_setup, history: str
) -> None:
    from conftest import migration_config

    from alembic import command

    config = migration_config()
    # Prepare preserved invitation/audit evidence with the current application
    # before removing newer session columns. This tests the actual historical
    # migration without requiring runtime support for an obsolete schema.
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        # Migration 0046 deliberately refuses active identities without the
        # legal name needed to derive a stable username. The platform actor in
        # this historical migration fixture is synthetic, so give it an
        # explicit profile before moving the schema backward and forward.
        session.add(
            Profile(
                user_id=administrator.user_id,
                first_name="Platform",
                middle_name=None,
                last_name="Administrator",
                phone="+254700000000",
                revision=1,
            )
        )
        # This migration test downgrades past revision 0047. Keep its synthetic
        # subject free of immutable legal evidence so the legal-data guard stays
        # active and the test exercises only the historical binding backfill.
        identity = create_identity(session, email="profile@example.com", request_id=uuid4())
        identity.email_verified_at = datetime.now(UTC)
        issued = issue_onboarding_session(
            session,
            user_id=identity.id,
            audience=Audience.CLIENT,
            request_id=uuid4(),
        )
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=Audience.CLIENT
        )
        assert actor is not None
        invitations, queue = service(session)
        invitation = invitations.create(
            actor=administrator,
            recipient_email=identity.email,
            target_role="member",
            organization_id=ids[3],
            expires_in_hours=48,
            request_id=uuid4(),
        )
        invitations.lock_for_acceptance(proof=queue.proofs[-1], audience=Audience.CLIENT)
        request_id = uuid4()
        placement = invitations.accept(
            invitation,
            user_id=actor.user_id,
            enrollment=SqlOrganizationEnrollment(session),
            request_id=request_id,
        )
        session.add(
            RegistrationReceipt(
                invitation_id=invitation.id,
                user_id=actor.user_id,
                key_digest=hashlib.sha256(str(invitation.id).encode()).hexdigest(),
                request_fingerprint="a" * 64,
            )
        )
        session.flush()
        invitation_id = invitation.id
        if history in {"same_request", "other_request"}:
            duplicate_request = request_id if history == "same_request" else uuid4()
            append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="invitation.accepted",
                resource_type="invitation",
                resource_id=invitation.id,
                scope_id=ids[3],
                request_id=duplicate_request,
                outcome="success",
                details={"state": "accepted", "audience": "client", "version": invitation.revision},
            )
            if history == "other_request":
                append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="invitation.placement_created",
                    resource_type="membership",
                    resource_id=placement.id,
                    scope_id=ids[3],
                    request_id=duplicate_request,
                    outcome="success",
                    details={"state": "pending"},
                )
        elif history == "changed_invitation":
            invitation.revision += 1
        elif history == "original_revoked":
            original = session.get(Membership, placement.id)
            assert original is not None
            original.state = "revoked"
            original.revoked_at = datetime.now(UTC)
            session.flush()
            session.add(
                Membership(
                    user_id=actor.user_id, cbo_id=ids[2], group_id=ids[3], group_parent_id=ids[2]
                )
            )
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0008_security_notices")
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")
    with Session(pg_engine) as session, session.begin():
        for kind in LegalDocumentType:
            publish_document(
                session,
                document_type=kind,
                version="test-1",
                title=f"TEST {kind}",
                content=f"TEST ONLY {kind}",
                operator_id=uuid4(),
                reason_code="test_fixture",
                request_id=uuid4(),
            )
        policy = get_legal_policy(session)
        policy.record_consents(
            actor.user_id,
            tuple(
                AcceptedLegalReference(
                    document.id,
                    document.document_type,
                    document.version,
                    document.content_hash,
                    True,
                )
                for document in policy.current_documents()
            ),
            uuid4(),
        )
    with Session(pg_engine) as session, session.begin():
        binding = session.get(OnboardingBinding, actor.user_id)
        if history in {"clean", "original_revoked"}:
            assert binding is not None
            assert binding.membership_id == placement.id
            assert binding.invitation_id == invitation_id
            if history == "original_revoked":
                with pytest.raises(ValueError, match="placement_unavailable"):
                    source(session, actor)
            else:
                assert source(session, actor).placement_id == placement.id
        else:
            assert binding is None
            with pytest.raises(PermissionError, match="onboarding_source_unavailable"):
                source(session, actor)


@pytest.mark.parametrize("source_type", ["invitation", "bootstrap"])
def test_source_rechecks_session_or_grant_expiry_after_real_placement_lock(
    pg_engine: Engine, invitation_setup, source_type: str
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from datetime import timedelta
    from threading import Event
    from time import monotonic, sleep

    from uvse_api.domains.iam.sessions.models import IdentitySession

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        if source_type == "invitation":
            actor, invitation, placement, _ = registered(session, administrator, ids[3])
            bind_registration(
                session,
                user_id=actor.user_id,
                invitation_id=invitation.id,
                audience=actor.audience,
                placement=placement,
            )
            record = session.get(IdentitySession, actor.session_id)
            assert record is not None
            record.expires_at = datetime.now(UTC) + timedelta(seconds=2)
            actor = replace(actor, expires_at=record.expires_at)
            stale_at = record.expires_at
            statement = select(Membership).where(Membership.id == placement.id).with_for_update()
            table_name = "uvse_membership"
        else:
            actor = subject(session)
            issued = issue_onboarding_session(
                session, user_id=actor.user_id, audience=Audience.ADMIN, request_id=uuid4()
            )
            actor = resolve_token(
                session, issued.token.get_secret_value(), expected_audience=Audience.ADMIN
            )
            assert actor is not None
            stale_at = datetime.now(UTC) + timedelta(seconds=2)
            grant = PlatformGrant(user_id=actor.user_id, status="pending", expires_at=stale_at)
            session.add(grant)
            session.flush()
            audit = append_audit(
                session,
                actor_type="operator",
                actor_id=uuid4(),
                action="bootstrap.reserved",
                resource_type="platform_grant",
                resource_id=grant.id,
                request_id=uuid4(),
                outcome="success",
            )
            session.add(
                BootstrapReservation(
                    id=1, user_id=actor.user_id, grant_id=grant.id, audit_record_id=audit.id
                )
            )
            statement = select(PlatformGrant).where(PlatformGrant.id == grant.id).with_for_update()
            table_name = "uvse_platform_grant"
    entered = Event()
    pids: list[int] = []

    def read() -> bool:
        with Session(pg_engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '8s'"))
            pids.append(session.execute(select(func.pg_backend_pid())).scalar_one())
            entered.set()
            try:
                source(session, actor)
            except PermissionError:
                return False
            return True

    with ThreadPoolExecutor(max_workers=1) as pool:
        with pg_engine.begin() as blocker:
            blocker.execute(statement)
            future = pool.submit(read)
            assert entered.wait(timeout=5)
            deadline = monotonic() + 6
            with pg_engine.connect() as monitor:
                while True:
                    waiting = monitor.execute(
                        text("SELECT wait_event_type,query FROM pg_stat_activity WHERE pid=:pid"),
                        {"pid": pids[0]},
                    ).one()
                    if waiting[0] == "Lock" and table_name in waiting[1]:
                        break
                    assert monotonic() < deadline
                    monitor.rollback()
                    sleep(0.01)
                while monitor.execute(select(func.clock_timestamp())).scalar_one() <= stale_at:
                    assert monotonic() < deadline
                    monitor.rollback()
                    sleep(0.01)
        assert future.result(timeout=8) is False
