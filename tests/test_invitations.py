"""Invitation proofs, exact scope delegation and pending-only acceptance on PostgreSQL."""

import base64
import hashlib
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.invitations.service import (
    InvitationDenied,
    InvitationService,
    InvitationUnavailable,
)
from uvse_api.domains.iam.policies.service import PersistedAuthorizationBackend
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization
from uvse_api.domains.organizations.service import (
    OrganizationDenied,
    SqlOrganizationAuthority,
    SqlOrganizationEnrollment,
)
from uvse_api.infrastructure.security.proofs import ProofProtector


@dataclass
class CapturingQueue:
    delegate: SqlEmailQueue
    proofs: list[str] = field(default_factory=list)

    def enqueue_email(
        self,
        *,
        recipient: str,
        template: str,
        secret: SecretStr,
        resource_type: str,
        resource_id: UUID,
        audience: Audience,
        request_id: UUID,
        valid_until: datetime | None = None,
    ) -> UUID:
        self.proofs.append(secret.get_secret_value())
        return self.delegate.enqueue_email(
            recipient=recipient,
            template=template,
            secret=secret,
            resource_type=resource_type,
            resource_id=resource_id,
            audience=audience,
            request_id=request_id,
            valid_until=valid_until,
        )

    def cancel_email(self, *, resource_type: str, resource_id: UUID, request_id: UUID) -> int:
        return self.delegate.cancel_email(
            resource_type=resource_type, resource_id=resource_id, request_id=request_id
        )


def service(session: Session) -> tuple[InvitationService, CapturingQueue]:
    crypto = ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "p" * 64)
    queue = CapturingQueue(SqlEmailQueue(session, crypto))
    authority = SqlOrganizationAuthority(session)
    return InvitationService(
        session,
        authority,
        SqlOrganizationEnrollment(session),
        queue,
        PersistedAuthorizationBackend(session, authority),
    ), queue


def user(session: Session, email: str, *, active: bool = False) -> Identity:
    clock = datetime.now(UTC) - timedelta(seconds=1)
    row = Identity(
        email=email,
        status="active" if active else "pending",
        security_version=1,
        created_at=clock,
        activated_at=clock if active else None,
    )
    session.add(row)
    session.flush()
    return row


def actor(
    session: Session,
    identity: Identity,
    *,
    assignment_id: UUID | None = None,
    platform_grant_id: UUID | None = None,
) -> AuthenticatedActor:
    clock = datetime.now(UTC)
    row = IdentitySession(
        user_id=identity.id,
        token_digest=hashlib.sha256(token_urlsafe(32).encode()).hexdigest(),
        audience="admin",
        purpose="business",
        security_version=identity.security_version,
        created_at=clock,
        expires_at=clock + timedelta(hours=1),
        assignment_id=assignment_id,
        platform_grant_id=platform_grant_id,
    )
    session.add(row)
    session.flush()
    return AuthenticatedActor(identity.id, row.id, Audience.ADMIN, row.expires_at)


@pytest.fixture
def invitation_setup(pg_engine: Engine) -> tuple[AuthenticatedActor, tuple[UUID, ...], UUID]:
    with Session(pg_engine) as session, session.begin():
        ids: list[UUID] = []
        parent: Organization | None = None
        for kind in ("foundation", "branch", "cbo", "group"):
            row = Organization(
                kind=kind,
                name=kind.title(),
                parent_id=parent.id if parent else None,
                parent_kind=parent.kind if parent else None,
            )
            session.add(row)
            session.flush()
            ids.append(row.id)
            parent = row
        administrator = user(session, "platform@example.com", active=True)
        grant = PlatformGrant(user_id=administrator.id, status="active")
        session.add(grant)
        session.flush()
        administrator_actor = actor(session, administrator, platform_grant_id=grant.id)
        return administrator_actor, tuple(ids), grant.id


@pytest.mark.parametrize("proof", ["", "abc", "!" * 43, "a" * 44, "a" * 10000])
def test_invalid_proof_is_rejected_without_database(proof: str) -> None:
    with Session() as session, session.begin():
        invitations, _ = service(session)
        with pytest.raises(InvitationUnavailable, match="invitation_unavailable"):
            invitations.lock_for_acceptance(proof=proof, audience=Audience.CLIENT)


@pytest.mark.postgres
def test_invitation_acceptance_binds_email_audience_scope_and_remains_pending(
    pg_engine: Engine, invitation_setup: tuple[AuthenticatedActor, tuple[UUID, ...], UUID]
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        invitations, queue = service(session)
        invitation = invitations.create(
            actor=administrator,
            recipient_email="Member@Example.com",
            target_role="member",
            organization_id=ids[3],
            expires_in_hours=48,
            request_id=uuid4(),
        )
        proof = queue.proofs[-1]
        member = user(session, "member@example.com")
        assert len(proof) == 43
        assert invitation.proof_digest == hashlib.sha256(proof.encode()).hexdigest()
        with pytest.raises(InvitationUnavailable, match="invitation_unavailable"):
            invitations.resolve(
                proof=proof,
                audience=Audience.CLIENT,
                email="different@example.com",
            )
        assert not invitations.authorize_placement(
            invitation_id=invitation.id,
            user_id=member.id,
            organization_id=ids[3],
            target_role="member",
        )
        view = invitations.resolve(
            proof=proof,
            audience=Audience.CLIENT,
            email=" member@example.com ",
        )
        assert view.masked_email == "m***@example.com"
        assert view.scope_name == "Group"
        assert not hasattr(view, "proof_digest") and not hasattr(view, "recipient_email")
        with pytest.raises(InvitationUnavailable):
            invitations.resolve(proof=proof, audience=Audience.ADMIN)
        with pytest.raises(InvitationUnavailable):
            invitations.resolve(proof=proof.swapcase(), audience=Audience.CLIENT)
        placement = invitations.accept(
            invitation,
            user_id=member.id,
            enrollment=SqlOrganizationEnrollment(session),
            request_id=uuid4(),
        )
        assert placement.placement_type == "membership"
        row = session.get(Membership, placement.id)
        assert row is not None and row.state == "pending"
        assert (row.cbo_id, row.group_id) == (ids[2], ids[3])
        assert member.status == "pending" and member.activated_at is None
        assert invitation.state == "accepted" and invitation.accepted_by == member.id
        delivery = session.get(EmailDelivery, invitation.latest_delivery_id)
        assert (
            delivery is not None
            and delivery.state == "cancelled"
            and delivery.sealed_payload is None
        )
        with pytest.raises(InvitationUnavailable):
            invitations.resolve(proof=proof, audience=Audience.CLIENT)
        assert (
            invitations.lock_for_acceptance(
                proof=proof, audience=Audience.CLIENT, allow_accepted=True
            ).id
            == invitation.id
        )
        with pytest.raises(OrganizationDenied):
            invitations.accept(
                invitation,
                user_id=member.id,
                enrollment=SqlOrganizationEnrollment(session),
                request_id=uuid4(),
            )
        assert session.scalar(select(func.count()).select_from(Membership)) == 1


@pytest.mark.postgres
def test_known_invitation_id_cannot_replace_proof_or_accept_for_another_email(
    pg_engine: Engine, invitation_setup: tuple[AuthenticatedActor, tuple[UUID, ...], UUID]
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        creator, queue = service(session)
        invitation = creator.create(
            actor=administrator,
            recipient_email="recipient@example.com",
            target_role="member",
            organization_id=ids[2],
            expires_in_hours=1,
            request_id=uuid4(),
        )
        recipient = user(session, "recipient@example.com")
        forged, _ = service(session)
        with pytest.raises(OrganizationDenied):
            forged.accept(
                invitation,
                user_id=recipient.id,
                enrollment=SqlOrganizationEnrollment(session),
                request_id=uuid4(),
            )
        other = user(session, "other@example.com")
        creator.lock_for_acceptance(proof=queue.proofs[-1], audience=Audience.CLIENT)
        with pytest.raises(OrganizationDenied):
            creator.accept(
                invitation,
                user_id=other.id,
                enrollment=SqlOrganizationEnrollment(session),
                request_id=uuid4(),
            )
        assert session.scalar(select(func.count()).select_from(Membership)) == 0
        assert invitation.state == "pending"


@pytest.mark.postgres
@pytest.mark.parametrize(
    "restriction", ["grant_revoked", "identity_suspended", "ancestor_inactive", "grant_expired"]
)
def test_pending_proof_rechecks_durable_issuer_and_actual_hierarchy(
    pg_engine: Engine,
    invitation_setup: tuple[AuthenticatedActor, tuple[UUID, ...], UUID],
    restriction: str,
) -> None:
    administrator, ids, grant_id = invitation_setup
    with Session(pg_engine) as session, session.begin():
        invitations, queue = service(session)
        invitation = invitations.create(
            actor=administrator,
            recipient_email="recipient@example.com",
            target_role="member",
            organization_id=ids[3],
            expires_in_hours=1,
            request_id=uuid4(),
        )
        if restriction == "grant_revoked":
            grant = session.get(PlatformGrant, grant_id)
            assert grant is not None
            grant.status = "revoked"
            grant.revoked_at = datetime.now(UTC)
        elif restriction == "identity_suspended":
            identity = session.get(Identity, administrator.user_id)
            assert identity is not None
            identity.status = "suspended"
        elif restriction == "ancestor_inactive":
            foundation = session.get(Organization, ids[0])
            assert foundation is not None
            foundation.state = "inactive"
        else:
            grant = session.get(PlatformGrant, grant_id)
            assert grant is not None
            grant.starts_at = datetime.now(UTC) - timedelta(hours=2)
            grant.expires_at = datetime.now(UTC) - timedelta(hours=1)
        session.flush()
        with pytest.raises(InvitationUnavailable):
            invitations.resolve(proof=queue.proofs[-1], audience=Audience.CLIENT)
        assert invitation.state == "pending"


@pytest.mark.postgres
def test_admin_logout_does_not_invalidate_valid_durable_invitation(
    pg_engine: Engine, invitation_setup: tuple[AuthenticatedActor, tuple[UUID, ...], UUID]
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        invitations, queue = service(session)
        invitation = invitations.create(
            actor=administrator,
            recipient_email="recipient@example.com",
            target_role="member",
            organization_id=ids[2],
            expires_in_hours=24,
            request_id=uuid4(),
        )
        record = session.get(IdentitySession, administrator.session_id)
        assert record is not None
        record.revoked_at = datetime.now(UTC)
        session.flush()
        assert (
            invitations.resolve(proof=queue.proofs[-1], audience=Audience.CLIENT).id
            == invitation.id
        )


@pytest.mark.postgres
def test_reissue_rotates_proof_cancels_old_mail_and_revoke_is_idempotent(
    pg_engine: Engine, invitation_setup: tuple[AuthenticatedActor, tuple[UUID, ...], UUID]
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        invitations, queue = service(session)
        invitation = invitations.create(
            actor=administrator,
            recipient_email="recipient@example.com",
            target_role="cbo_admin",
            organization_id=ids[2],
            expires_in_hours=1,
            request_id=uuid4(),
        )
        old_proof = queue.proofs[-1]
        old_delivery_id = invitation.latest_delivery_id
        assert invitation.audience == "admin"
        invitations.reissue(
            actor=administrator,
            invitation_id=invitation.id,
            expires_in_hours=24,
            request_id=uuid4(),
        )
        new_proof = queue.proofs[-1]
        assert new_proof != old_proof and invitation.revision == 2
        assert invitation.latest_delivery_id != old_delivery_id
        old_delivery = session.get(EmailDelivery, old_delivery_id)
        assert old_delivery is not None and old_delivery.state == "cancelled"
        with pytest.raises(InvitationUnavailable):
            invitations.resolve(proof=old_proof, audience=Audience.ADMIN)
        assert invitations.resolve(proof=new_proof, audience=Audience.ADMIN).id == invitation.id
        invitations.revoke(actor=administrator, invitation_id=invitation.id, request_id=uuid4())
        invitations.revoke(actor=administrator, invitation_id=invitation.id, request_id=uuid4())
        assert invitation.state == "revoked"
        with pytest.raises(InvitationUnavailable):
            invitations.resolve(proof=new_proof, audience=Audience.ADMIN)
        with pytest.raises(InvitationUnavailable):
            invitations.reissue(
                actor=administrator,
                invitation_id=invitation.id,
                expires_in_hours=24,
                request_id=uuid4(),
            )


@pytest.mark.postgres
def test_scoped_admin_cannot_escalate_to_peer_admin_or_other_foundation(
    pg_engine: Engine, invitation_setup: tuple[AuthenticatedActor, tuple[UUID, ...], UUID]
) -> None:
    _, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        branch_admin = user(session, "branch@example.com", active=True)
        assignment = AdminAssignment(
            user_id=branch_admin.id,
            organization_id=ids[1],
            scope_kind="branch",
            role="branch_admin",
            state="active",
        )
        session.add(assignment)
        session.flush()
        branch_actor = actor(session, branch_admin, assignment_id=assignment.id)
        invitations, _ = service(session)
        with pytest.raises(InvitationDenied):
            invitations.create(
                actor=branch_actor,
                recipient_email="peer@example.com",
                target_role="branch_admin",
                organization_id=ids[1],
                expires_in_hours=24,
                request_id=uuid4(),
            )
        invited = invitations.create(
            actor=branch_actor,
            recipient_email="cbo@example.com",
            target_role="cbo_admin",
            organization_id=ids[2],
            expires_in_hours=24,
            request_id=uuid4(),
        )
        assert invited.target_role == "cbo_admin"
        other_foundation = Organization(kind="foundation", name="Other")
        session.add(other_foundation)
        session.flush()
        with pytest.raises(InvitationDenied):
            invitations.create(
                actor=branch_actor,
                recipient_email="other@example.com",
                target_role="foundation_admin",
                organization_id=other_foundation.id,
                expires_in_hours=24,
                request_id=uuid4(),
            )
        assert invitations.list(actor=branch_actor, organization_id=ids[2]) == (invited,)
        with pytest.raises(InvitationDenied):
            invitations.list(actor=branch_actor, organization_id=other_foundation.id)


@pytest.mark.postgres
@pytest.mark.parametrize("after_wait", ["suspended", "expired"])
def test_acceptance_rechecks_state_and_clock_after_waiting_for_issuer_lock(
    pg_engine: Engine,
    invitation_setup: tuple[AuthenticatedActor, tuple[UUID, ...], UUID],
    after_wait: str,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import monotonic, sleep

    from sqlalchemy import text

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        invitations, queue = service(session)
        invitation = invitations.create(
            actor=administrator,
            recipient_email="recipient@example.com",
            target_role="member",
            organization_id=ids[3],
            expires_in_hours=1,
            request_id=uuid4(),
        )
        proof = queue.proofs[-1]
        if after_wait == "expired":
            invitation.created_at = datetime.now(UTC) - timedelta(minutes=1)
            invitation.expires_at = datetime.now(UTC) + timedelta(seconds=0.5)
    started = Event()
    worker_pid: list[int] = []

    def resolve_after_wait() -> bool:
        with Session(pg_engine) as reader, reader.begin():
            worker_pid.append(reader.execute(text("SELECT pg_backend_pid()")).scalar_one())
            started.set()
            invitations, _ = service(reader)
            try:
                invitations.resolve(proof=proof, audience=Audience.CLIENT)
            except InvitationUnavailable:
                return False
            return True

    with ThreadPoolExecutor(max_workers=1) as pool:
        with Session(pg_engine) as blocker, blocker.begin():
            identity = blocker.scalar(
                select(Identity).where(Identity.id == administrator.user_id).with_for_update()
            )
            assert identity is not None
            future = pool.submit(resolve_after_wait)
            assert started.wait(5)
            deadline = monotonic() + 5
            while True:
                with pg_engine.connect() as monitor:
                    waiting = monitor.execute(
                        text("SELECT wait_event_type FROM pg_stat_activity WHERE pid = :pid"),
                        {"pid": worker_pid[0]},
                    ).scalar_one_or_none()
                if waiting == "Lock":
                    break
                assert monotonic() < deadline, "Resolver did not reach the held issuer lock"
                sleep(0.01)
            if after_wait == "suspended":
                identity.status = "suspended"
                blocker.flush()
            else:
                sleep(0.6)
            assert not future.done()
        assert future.result(timeout=5) is False


@pytest.mark.postgres
def test_expired_invitation_requires_reissue_and_invalid_role_is_rejected(
    pg_engine: Engine,
    invitation_setup: tuple[AuthenticatedActor, tuple[UUID, ...], UUID],
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        invitations, queue = service(session)
        invitation = invitations.create(
            actor=administrator,
            recipient_email="recipient@example.com",
            target_role="member",
            organization_id=ids[2],
            expires_in_hours=1,
            request_id=uuid4(),
        )
        old_proof = queue.proofs[-1]
        invitation.created_at = datetime.now(UTC) - timedelta(days=2)
        invitation.expires_at = datetime.now(UTC) - timedelta(days=1)
        session.flush()
        with pytest.raises(InvitationUnavailable):
            invitations.resolve(proof=old_proof, audience=Audience.CLIENT)
        invitations.reissue(
            actor=administrator,
            invitation_id=invitation.id,
            expires_in_hours=24,
            request_id=uuid4(),
        )
        assert (
            invitations.resolve(proof=queue.proofs[-1], audience=Audience.CLIENT).id
            == invitation.id
        )
        with pytest.raises(ValueError, match="role_scope"):
            invitations.create(
                actor=administrator,
                recipient_email="invalid@example.com",
                target_role="foundation_admin",
                organization_id=ids[2],
                expires_in_hours=1,
                request_id=uuid4(),
            )
        with pytest.raises(ValueError, match="role_scope"):
            invitations.create(
                actor=administrator,
                recipient_email="invalid@example.com",
                target_role="platform_admin",
                organization_id=ids[0],
                expires_in_hours=1,
                request_id=uuid4(),
            )


@pytest.mark.postgres
@pytest.mark.parametrize("command", ["revoke", "accept", "expired_before_placement"])
def test_queue_wait_cannot_commit_expired_command(
    pg_engine: Engine,
    invitation_setup: tuple[AuthenticatedActor, tuple[UUID, ...], UUID],
    command: str,
) -> None:
    from dataclasses import replace

    from sqlalchemy import text

    class SlowCancel(CapturingQueue):
        deadline: datetime
        called = False

        def wait_through_deadline(self) -> None:
            self.delegate.session.execute(
                text(
                    "SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM "
                    "(CAST(:deadline AS timestamptz) - clock_timestamp()))) + 0.02)"
                ),
                {"deadline": self.deadline},
            )

        def cancel_email(self, *, resource_type: str, resource_id: UUID, request_id: UUID) -> int:
            result = super().cancel_email(
                resource_type=resource_type, resource_id=resource_id, request_id=request_id
            )
            self.called = True
            self.wait_through_deadline()
            return result

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        invitations, queue = service(session)
        invitation = invitations.create(
            actor=administrator,
            recipient_email="recipient@example.com",
            target_role="member",
            organization_id=ids[3],
            expires_in_hours=1,
            request_id=uuid4(),
        )
        delivery_id = invitation.latest_delivery_id
        recipient = user(session, "recipient@example.com")
        slow_queue = SlowCancel(queue.delegate)
        invitations.email_queue = slow_queue
        if command == "revoke":
            record = session.get(IdentitySession, administrator.session_id)
            assert record is not None
            clock = session.execute(select(func.clock_timestamp())).scalar_one()
            record.expires_at = clock + timedelta(seconds=3)
            slow_queue.deadline = record.expires_at
            expiring_actor = replace(administrator, expires_at=record.expires_at)
            session.flush()
            with pytest.raises(InvitationDenied):
                invitations.revoke(
                    actor=expiring_actor, invitation_id=invitation.id, request_id=uuid4()
                )
        else:
            invitations.lock_for_acceptance(proof=queue.proofs[-1], audience=Audience.CLIENT)
            clock = session.execute(select(func.clock_timestamp())).scalar_one()
            deadline_delay = 0.05 if command == "expired_before_placement" else 3
            invitation.expires_at = clock + timedelta(seconds=deadline_delay)
            slow_queue.deadline = invitation.expires_at
            session.flush()
            if command == "expired_before_placement":
                slow_queue.wait_through_deadline()
            with pytest.raises(InvitationUnavailable):
                invitations.accept(
                    invitation,
                    user_id=recipient.id,
                    enrollment=SqlOrganizationEnrollment(session),
                    request_id=uuid4(),
                )
            assert session.scalar(select(func.count()).select_from(Membership)) == 0
        assert slow_queue.called is (command != "expired_before_placement")
        assert invitation.state == "pending"
        delivery = session.get(EmailDelivery, delivery_id)
        assert delivery is not None and delivery.state == "queued"


@pytest.mark.postgres
def test_proof_placement_capability_does_not_survive_its_transaction(
    pg_engine: Engine,
    invitation_setup: tuple[AuthenticatedActor, tuple[UUID, ...], UUID],
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine, expire_on_commit=False) as session:
        with session.begin():
            invitations, queue = service(session)
            invitation = invitations.create(
                actor=administrator,
                recipient_email="recipient@example.com",
                target_role="member",
                organization_id=ids[2],
                expires_in_hours=1,
                request_id=uuid4(),
            )
            recipient = user(session, "recipient@example.com")
            proof = queue.proofs[-1]
            invitations.lock_for_acceptance(proof=proof, audience=Audience.CLIENT)
        with session.begin():
            with pytest.raises(OrganizationDenied):
                invitations.accept(
                    invitation,
                    user_id=recipient.id,
                    enrollment=SqlOrganizationEnrollment(session),
                    request_id=uuid4(),
                )
            assert session.scalar(select(func.count()).select_from(Membership)) == 0
            invitations.lock_for_acceptance(proof=proof, audience=Audience.CLIENT)
            invitations.accept(
                invitation,
                user_id=recipient.id,
                enrollment=SqlOrganizationEnrollment(session),
                request_id=uuid4(),
            )
            assert invitation.state == "accepted"
