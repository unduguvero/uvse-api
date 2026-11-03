"""Returning proof inspection preserves the original actual evidence and deadline."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pyotp
import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_authentication import issue_proof
from test_authentication import protector as protector
from test_invitations import invitation_setup as invitation_setup
from test_onboarding_activation import activation_service, ready_subject

from uvse_api.domains.iam.authentication.models import LoginChallenge
from uvse_api.domains.iam.authentication.service import LoginChallengeService
from uvse_api.domains.iam.authentication.workspaces import ContextReference, ReturningLoginService
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof, RecoveryBundle, RecoveryCode
from uvse_api.domains.iam.onboarding.contracts import FinalConfirmationRequest
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import resolve_token
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.infrastructure.security.proofs import ProofProtector


def test_inspection_revalidates_proof_without_rotating_or_consuming(
    pg_engine: Engine, protector: ProofProtector
) -> None:
    with Session(pg_engine) as session, session.begin():
        user, challenge, issued = issue_proof(session, protector)
        service = LoginChallengeService(session, protector)
        proof = service.inspect(token=issued.token.get_secret_value(), audience=Audience.CLIENT)
        assert proof.user_id == user and proof.expires_at == challenge.expires_at
        row = session.scalars(select(LoginChallenge)).one()
        assert row.status == "proved" and row.consumed_at is None
        assert row.verified_at == proof.verified_at
        with pytest.raises(PermissionError):
            service.inspect(token=issued.token.get_secret_value(), audience=Audience.ADMIN)
        assert (
            service.inspect(token=issued.token.get_secret_value(), audience=Audience.CLIENT)
            == proof
        )
        service.consume(
            token=issued.token.get_secret_value(),
            audience=Audience.CLIENT,
            request_id=uuid4(),
            consumer=lambda evidence: evidence,
        )
        with pytest.raises(PermissionError):
            service.inspect(token=issued.token.get_secret_value(), audience=Audience.CLIENT)


@dataclass(frozen=True)
class ReturningCase:
    user_id: UUID
    token: str
    audience: Audience
    context: ContextReference
    crypto: ProofProtector
    invitation_id: UUID


def returning_service(session: Session, case: ReturningCase) -> ReturningLoginService:
    return ReturningLoginService(session, case.crypto, SqlEmailQueue(session, case.crypto))


def returning_case(
    session: Session, administrator: AuthenticatedActor, ids: tuple[UUID, ...], role: str = "member"
) -> ReturningCase:
    actor, crypto, invitation, placement = ready_subject(session, administrator, ids, role)
    service = activation_service(session, crypto)
    summary = service.summary(actor)
    service.confirm(
        actor,
        confirmation=FinalConfirmationRequest(state_version=summary.state_version, confirmed=True),
        idempotency_key="returning-fixture-confirmation-0001",
        request_id=uuid4(),
    )
    identity = session.get(Identity, actor.user_id)
    factor = session.scalars(select(MfaFactor).where(MfaFactor.user_id == actor.user_id)).one()
    assert identity is not None
    secret = crypto.open(factor.sealed_secret or "", f"mfa-seed:{factor.id}")
    challenges = LoginChallengeService(session, crypto)
    started = challenges.begin(
        email=identity.email,
        password="activation test password 123",
        audience=actor.audience,
        request_id=uuid4(),
    )
    assert started is not None
    proof = challenges.prove(
        token=started.token.get_secret_value(),
        audience=actor.audience,
        code=pyotp.TOTP(secret).now(),
        request_id=uuid4(),
    )
    assert proof is not None
    return ReturningCase(
        actor.user_id,
        proof.token.get_secret_value(),
        actor.audience,
        ContextReference("membership" if role == "member" else "admin_assignment", placement.id),
        crypto,
        invitation.id,
    )


@pytest.mark.parametrize("role", ["member", "cbo_admin"])
def test_returning_issuer_uses_real_proof_timestamp_and_exact_digest_only_session(
    pg_engine: Engine, invitation_setup, role: str
) -> None:
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
    from uvse_api.domains.notifications.delivery.models import EmailDelivery
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids, role)
        service = returning_service(session, case)
        proof = service.challenges.inspect(token=case.token, audience=case.audience)
        receipt = session.scalars(
            select(OnboardingCompletion).where(OnboardingCompletion.user_id == case.user_id)
        ).one()
        identity = session.get(Identity, case.user_id)
        assert identity is not None
        assert proof.security_version == receipt.security_version
        issued = service.complete(
            token=case.token, audience=case.audience, context=case.context, request_id=uuid4()
        )
        actual = session.get(IdentitySession, issued.session_id)
        mfa = session.get(MfaSessionProof, issued.session_id)
        assert actual is not None and mfa is not None
        assert actual.expires_at - actual.created_at == timedelta(seconds=900)
        assert mfa.verified_at == proof.verified_at and mfa.factor_revision == proof.factor_revision
        assert mfa.security_version == proof.security_version and mfa.method == "totp"
        assert (
            actual.membership_id if role == "member" else actual.assignment_id
        ) == case.context.id
        assert actual.token_digest != issued.token.get_secret_value()
        assert (
            resolve_token(session, issued.token.get_secret_value(), expected_audience=case.audience)
            is not None
        )
        retained = repr(
            [
                row.__dict__
                for model in (AuditRecord, OutboxEvent, LoginChallenge, EmailDelivery)
                for row in session.scalars(select(model))
            ]
        )
        assert case.token not in retained and issued.token.get_secret_value() not in retained
        with pytest.raises(PermissionError):
            service.complete(
                token=case.token, audience=case.audience, context=case.context, request_id=uuid4()
            )


@pytest.mark.parametrize(
    "gate", ["verified_email", "profile", "recovery_acknowledged", "wallet_pin"]
)
def test_missing_current_mandatory_gate_prevents_session_without_consuming_proof(
    pg_engine: Engine, invitation_setup, gate: str
) -> None:
    from uvse_api.domains.iam.profiles.models import Profile
    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
        if gate == "verified_email":
            identity = session.get(Identity, case.user_id)
            assert identity is not None
            identity.email_verified_at = None
        elif gate == "profile":
            row = session.get(Profile, case.user_id)
            assert row is not None
            session.delete(row)
        elif gate == "wallet_pin":
            row = session.get(WalletPin, case.user_id)
            assert row is not None
            session.delete(row)
        else:
            bundle = session.scalars(
                select(RecoveryBundle).where(RecoveryBundle.user_id == case.user_id)
            ).one()
            bundle.acknowledged_at = None
        session.flush()
        service = returning_service(session, case)
        preview = service.preview(token=case.token, audience=case.audience)
        assert gate in preview.missing_gates and "complete_login" not in preview.allowed_actions
        with pytest.raises(PermissionError):
            service.complete(
                token=case.token, audience=case.audience, context=case.context, request_id=uuid4()
            )
        assert service.challenges.inspect(token=case.token, audience=case.audience)
        assert not list(
            session.scalars(
                select(IdentitySession).where(
                    IdentitySession.user_id == case.user_id, IdentitySession.purpose == "business"
                )
            )
        )


@pytest.mark.parametrize("state", ["skipped", "pending_verification", "rejected"])
def test_kyc_pin_lockout_and_exhausted_recovery_codes_do_not_gate_returning_login(
    pg_engine: Engine, invitation_setup, state: str
) -> None:
    from uvse_api.domains.compliance.kyc.models import KycCase
    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
        kyc = session.get(KycCase, case.user_id)
        if kyc is None:
            session.add(
                KycCase(user_id=case.user_id, organization_id=ids[3], state=state, revision=1)
            )
        else:
            kyc.state = state
        pin = session.get(WalletPin, case.user_id)
        assert pin is not None
        pin.failed_attempts = 5
        pin.locked_until = datetime.now(UTC) + timedelta(minutes=5)
        for code in session.scalars(
            select(RecoveryCode).join(RecoveryBundle).where(RecoveryBundle.user_id == case.user_id)
        ):
            code.consumed_at = datetime.now(UTC)
        session.flush()
        service = returning_service(session, case)
        assert service.preview(token=case.token, audience=case.audience).missing_gates == ()
        assert service.complete(
            token=case.token, audience=case.audience, context=case.context, request_id=uuid4()
        )


@pytest.mark.parametrize(
    "mutation", ["other_user", "wrong_kind", "revoked", "expired", "ancestor_inactive"]
)
def test_exact_selection_rejects_unowned_mistyped_or_no_longer_current_context(
    pg_engine: Engine, invitation_setup, mutation: str
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
        membership = session.get(Membership, case.context.id)
        assert membership is not None
        selected = case.context
        if mutation == "other_user":
            other = Membership(
                user_id=administrator.user_id,
                cbo_id=membership.cbo_id,
                group_id=membership.group_id,
                group_parent_id=membership.group_parent_id,
                state="active",
                starts_at=membership.starts_at,
            )
            session.add(other)
            session.flush()
            selected = ContextReference("membership", other.id)
        elif mutation == "wrong_kind":
            selected = ContextReference("admin_assignment", membership.id)
        elif mutation == "revoked":
            membership.state = "revoked"
            membership.revoked_at = datetime.now(UTC)
        elif mutation == "expired":
            membership.starts_at = datetime.now(UTC) - timedelta(hours=2)
            membership.expires_at = datetime.now(UTC) - timedelta(hours=1)
        else:
            ancestor = session.get(Organization, ids[0])
            assert ancestor is not None
            ancestor.state = "inactive"
        session.flush()
        service = returning_service(session, case)
        with pytest.raises(PermissionError):
            service.complete(
                token=case.token, audience=case.audience, context=selected, request_id=uuid4()
            )
        assert service.challenges.inspect(token=case.token, audience=case.audience)


@pytest.mark.parametrize("effect", ["audit", "outbox", "notice"])
def test_mandatory_signin_effect_failure_rolls_back_consumption_and_bearer_even_if_caught(
    pg_engine: Engine, invitation_setup, effect: str
) -> None:
    from sqlalchemy import func, text
    from sqlalchemy.exc import DBAPIError

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.notifications.delivery.models import EmailDelivery
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
        counts = [
            session.scalar(select(func.count()).select_from(model))
            for model in (IdentitySession, MfaSessionProof, AuditRecord, OutboxEvent, EmailDelivery)
        ]
        table, field, value = {
            "audit": ("uvse_audit_record", "action", "sessions.signed_in"),
            "outbox": ("uvse_outbox", "event_type", "sessions.signed_in"),
            "notice": ("uvse_email_delivery", "template", "security_notice"),
        }[effect]
        session.execute(
            text(
                "CREATE FUNCTION reject_returning_effect() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'sign in effect failed'; END $$"
            )
        )
        session.execute(
            text(
                f"CREATE TRIGGER reject_returning_effect BEFORE INSERT ON {table} FOR EACH ROW WHEN (NEW.{field} = '{value}') EXECUTE FUNCTION reject_returning_effect()"
            )
        )
    with Session(pg_engine) as session, session.begin():
        with pytest.raises(DBAPIError, match="sign in effect failed"):
            returning_service(session, case).complete(
                token=case.token, audience=case.audience, context=case.context, request_id=uuid4()
            )
    with Session(pg_engine) as session, session.begin():
        assert [
            session.scalar(select(func.count()).select_from(model))
            for model in (IdentitySession, MfaSessionProof, AuditRecord, OutboxEvent, EmailDelivery)
        ] == counts
        assert returning_service(session, case).challenges.inspect(
            token=case.token, audience=case.audience
        )


def test_concurrent_complete_returns_exactly_one_business_bearer(
    pg_engine: Engine, invitation_setup
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
    barrier = Barrier(2)

    def finish() -> str:
        with Session(pg_engine) as session, session.begin():
            barrier.wait(timeout=10)
            try:
                return (
                    returning_service(session, case)
                    .complete(
                        token=case.token,
                        audience=case.audience,
                        context=case.context,
                        request_id=uuid4(),
                    )
                    .token.get_secret_value()
                )
            except PermissionError:
                return "denied"

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(finish)
        second = executor.submit(finish)
        results = [first.result(timeout=20), second.result(timeout=20)]
    assert results.count("denied") == 1
    with Session(pg_engine) as session:
        assert (
            len(
                list(
                    session.scalars(
                        select(IdentitySession).where(
                            IdentitySession.user_id == case.user_id,
                            IdentitySession.purpose == "business",
                        )
                    )
                )
            )
            == 1
        )


def test_fresh_security_version_and_independent_current_assignment_ignore_original_inviter_receipt_authority(
    pg_engine: Engine, invitation_setup
) -> None:
    from uvse_api.domains.iam.grants.models import PlatformGrant
    from uvse_api.domains.organizations.models import AdminAssignment

    administrator, ids, inviter_grant = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids, "cbo_admin")
        identity = session.get(Identity, case.user_id)
        original = session.get(AdminAssignment, case.context.id)
        inviter = session.get(PlatformGrant, inviter_grant)
        assert identity is not None and original is not None and inviter is not None
        identity.security_version += 1
        original.state = "revoked"
        original.revoked_at = datetime.now(UTC)
        inviter.status = "revoked"
        inviter.revoked_at = datetime.now(UTC)
        session.flush()
        replacement = AdminAssignment(
            user_id=case.user_id,
            organization_id=ids[2],
            scope_kind="cbo",
            role="cbo_admin",
            state="active",
            starts_at=datetime.now(UTC),
        )
        session.add(replacement)
        session.flush()
        factor = session.scalars(select(MfaFactor).where(MfaFactor.user_id == case.user_id)).one()
        secret = case.crypto.open(factor.sealed_secret or "", f"mfa-seed:{factor.id}")
        service = returning_service(session, case)
        challenge = service.challenges.begin(
            email=identity.email,
            password="activation test password 123",
            audience=case.audience,
            request_id=uuid4(),
        )
        assert challenge is not None
        proof = service.challenges.prove(
            token=challenge.token.get_secret_value(),
            audience=case.audience,
            code=pyotp.TOTP(secret).at((factor.last_counter + 1) * 30),
            request_id=uuid4(),
        )
        assert proof is not None
        issued = service.complete(
            token=proof.token.get_secret_value(),
            audience=case.audience,
            context=ContextReference("admin_assignment", replacement.id),
            request_id=uuid4(),
        )
        assert resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )


def test_legal_published_between_preview_and_complete_requires_exact_current_acceptances(
    pg_engine: Engine, invitation_setup
) -> None:
    from uvse_api.domains.compliance.contracts import (
        AcceptedLegalReference,
        LegalDocumentType,
        get_legal_policy,
    )
    from uvse_api.domains.compliance.service import publish_document

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
        assert (
            returning_service(session, case)
            .preview(token=case.token, audience=case.audience)
            .missing_gates
            == ()
        )
        old = get_legal_policy(session).current_documents()
    with Session(pg_engine) as session, session.begin():
        publish_document(
            session,
            document_type=LegalDocumentType.TERMS_OF_SERVICE,
            version="returning-renewed-2",
            title="Updated test terms",
            content="Updated test legal content",
            operator_id=uuid4(),
            reason_code="test_fixture",
            request_id=uuid4(),
        )
    with Session(pg_engine) as session, session.begin():
        service = returning_service(session, case)
        preview = service.preview(token=case.token, audience=case.audience)
        assert preview.missing_gates == ("current_legal",) and len(preview.legal_documents) == 2
        with pytest.raises(PermissionError):
            service.complete(
                token=case.token, audience=case.audience, context=case.context, request_id=uuid4()
            )
        with pytest.raises(ValueError, match="legal_outdated"):
            service.complete(
                token=case.token,
                audience=case.audience,
                context=case.context,
                acceptances=tuple(
                    AcceptedLegalReference(
                        doc.id, doc.document_type, doc.version, doc.content_hash, True
                    )
                    for doc in old
                ),
                request_id=uuid4(),
            )
        issued = service.complete(
            token=case.token,
            audience=case.audience,
            context=case.context,
            acceptances=tuple(
                AcceptedLegalReference(
                    doc.id, doc.document_type, doc.version, doc.content_hash, True
                )
                for doc in preview.legal_documents
            ),
            request_id=uuid4(),
        )
        assert issued


@pytest.mark.parametrize("lock_target", ["placement", "factor", "legal"])
def test_real_lock_wait_crossing_proof_deadline_denies_and_outer_commit_retains_no_partial_session(
    pg_engine: Engine, invitation_setup, lock_target: str
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from queue import Queue
    from time import monotonic, sleep

    from sqlalchemy import func, text

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
        challenge = session.scalars(
            select(LoginChallenge).where(LoginChallenge.user_id == case.user_id)
        ).one()
        now = datetime.now(UTC)
        challenge.created_at = now - timedelta(seconds=299)
        challenge.expires_at = now + timedelta(seconds=1)
        challenge.verified_at = now - timedelta(milliseconds=50)
    pids: Queue[int] = Queue()

    def finish() -> None:
        with Session(pg_engine) as session, session.begin():
            pids.put(session.execute(select(func.pg_backend_pid())).scalar_one())
            with pytest.raises(PermissionError):
                returning_service(session, case).complete(
                    token=case.token,
                    audience=case.audience,
                    context=case.context,
                    request_id=uuid4(),
                )

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as locker, locker.begin():
            if lock_target == "placement":
                locker.execute(
                    select(Membership).where(Membership.id == case.context.id).with_for_update()
                )
            elif lock_target == "factor":
                locker.execute(
                    select(MfaFactor).where(MfaFactor.user_id == case.user_id).with_for_update()
                )
            else:
                locker.execute(
                    text("SELECT pg_advisory_xact_lock(hashtextextended('uvse.legal.current', 0))")
                )
            future = executor.submit(finish)
            pid = pids.get(timeout=10)
            deadline = monotonic() + 5
            with pg_engine.connect() as monitor:
                while (
                    monitor.scalar(
                        text("SELECT wait_event_type FROM pg_stat_activity WHERE pid=:pid"),
                        {"pid": pid},
                    )
                    != "Lock"
                ):
                    assert monotonic() < deadline
                    sleep(0.01)
            locker.execute(select(func.pg_sleep(1.1)))
        future.result(timeout=10)
    with Session(pg_engine) as session:
        assert not list(
            session.scalars(
                select(IdentitySession).where(
                    IdentitySession.user_id == case.user_id, IdentitySession.purpose == "business"
                )
            )
        )
        challenge = session.scalars(
            select(LoginChallenge).where(LoginChallenge.user_id == case.user_id)
        ).one()
        assert challenge.status == "proved" and challenge.consumed_at is None


@pytest.mark.parametrize("deadline", ["proof", "session"])
def test_notice_wait_crossing_actual_deadline_rolls_back_signin_effects(
    pg_engine: Engine, invitation_setup, monkeypatch: pytest.MonkeyPatch, deadline: str
) -> None:
    from sqlalchemy import func, text

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.notifications.delivery.models import EmailDelivery
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
        if deadline == "proof":
            challenge = session.scalars(
                select(LoginChallenge).where(LoginChallenge.user_id == case.user_id)
            ).one()
            now = datetime.now(UTC)
            challenge.created_at = now - timedelta(seconds=299)
            challenge.expires_at = now + timedelta(seconds=1)
            challenge.verified_at = now - timedelta(milliseconds=50)
        counts = [
            session.scalar(select(func.count()).select_from(model))
            for model in (IdentitySession, MfaSessionProof, AuditRecord, OutboxEvent, EmailDelivery)
        ]
    original = SqlEmailQueue.enqueue_notice

    def slow(
        self: SqlEmailQueue,
        *,
        recipient: str,
        notice_kind: str,
        resource_type: str,
        resource_id: UUID,
        audience: Audience,
        request_id: UUID,
    ) -> UUID:
        # Keep the real encrypted-recipient queue and actual audit/outbox writes.
        result = original(
            self,
            recipient=recipient,
            notice_kind=notice_kind,
            resource_type=resource_type,
            resource_id=resource_id,
            audience=audience,
            request_id=request_id,
        )
        if deadline == "session":
            self.session.execute(
                text(
                    "UPDATE uvse_session SET created_at=clock_timestamp()-interval '899.5 seconds', expires_at=clock_timestamp()+interval '0.5 seconds' WHERE user_id=:id AND purpose='business'"
                ),
                {"id": case.user_id},
            )
        self.session.execute(select(func.pg_sleep(1.1)))
        return result

    monkeypatch.setattr(SqlEmailQueue, "enqueue_notice", slow)
    with Session(pg_engine) as session, session.begin():
        with pytest.raises(PermissionError):
            returning_service(session, case).complete(
                token=case.token, audience=case.audience, context=case.context, request_id=uuid4()
            )
    with Session(pg_engine) as session:
        assert [
            session.scalar(select(func.count()).select_from(model))
            for model in (IdentitySession, MfaSessionProof, AuditRecord, OutboxEvent, EmailDelivery)
        ] == counts
        assert (
            session.scalars(select(LoginChallenge).where(LoginChallenge.user_id == case.user_id))
            .one()
            .status
            == "proved"
        )


def test_preview_drops_context_that_expires_during_later_profile_lock_wait(
    pg_engine: Engine, invitation_setup
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from queue import Queue
    from time import monotonic, sleep

    from sqlalchemy import func, text

    from uvse_api.domains.iam.profiles.models import Profile

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
        placement = session.get(Membership, case.context.id)
        assert placement is not None
        placement.starts_at = datetime.now(UTC) - timedelta(hours=1)
        placement.expires_at = datetime.now(UTC) + timedelta(seconds=1)
    pids: Queue[int] = Queue()

    def preview() -> tuple[object, ...]:
        with Session(pg_engine) as session, session.begin():
            pids.put(session.execute(select(func.pg_backend_pid())).scalar_one())
            return (
                returning_service(session, case)
                .preview(token=case.token, audience=case.audience)
                .contexts
            )

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as locker, locker.begin():
            locker.execute(select(Profile).where(Profile.user_id == case.user_id).with_for_update())
            future = executor.submit(preview)
            pid = pids.get(timeout=10)
            deadline = monotonic() + 5
            with pg_engine.connect() as monitor:
                while (
                    monitor.scalar(
                        text("SELECT wait_event_type FROM pg_stat_activity WHERE pid=:pid"),
                        {"pid": pid},
                    )
                    != "Lock"
                ):
                    assert monotonic() < deadline
                    sleep(0.01)
            locker.execute(select(func.pg_sleep(1.1)))
        assert future.result(timeout=10) == ()


@pytest.mark.parametrize(
    "mutation", ["current", "revoked", "expired", "other_user", "client_audience"]
)
def test_platform_grant_is_a_separate_exact_current_admin_selection(
    pg_engine: Engine, invitation_setup, mutation: str
) -> None:
    from uvse_api.domains.iam.grants.models import PlatformGrant

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(
            session, administrator, ids, "member" if mutation == "client_audience" else "cbo_admin"
        )
        clock = datetime.now(UTC)
        if mutation == "other_user":
            grant = session.scalars(
                select(PlatformGrant).where(PlatformGrant.user_id == administrator.user_id)
            ).one()
        else:
            grant = PlatformGrant(
                user_id=case.user_id,
                status="revoked" if mutation == "revoked" else "active",
                starts_at=clock - timedelta(hours=2),
                expires_at=clock - timedelta(hours=1) if mutation == "expired" else None,
                revoked_at=clock if mutation == "revoked" else None,
            )
            session.add(grant)
            session.flush()
        service = returning_service(session, case)
        reference = ContextReference("platform_grant", grant.id)
        if mutation == "current":
            preview = service.preview(token=case.token, audience=case.audience)
            assert len(preview.contexts) == 2 and preview.selected_context is None
            issued = service.complete(
                token=case.token, audience=case.audience, context=reference, request_id=uuid4()
            )
            record = session.get(IdentitySession, issued.session_id)
            assert (
                record is not None
                and record.platform_grant_id == grant.id
                and record.assignment_id is None
            )
        else:
            with pytest.raises(PermissionError):
                service.complete(
                    token=case.token, audience=case.audience, context=reference, request_id=uuid4()
                )


def test_multiple_contexts_require_selection_and_only_current_actual_history_is_preferred(
    pg_engine: Engine, invitation_setup
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
        other = Membership(
            user_id=case.user_id,
            cbo_id=ids[2],
            group_id=None,
            state="active",
            starts_at=datetime.now(UTC),
        )
        session.add(other)
        session.flush()
        service = returning_service(session, case)
        preview = service.preview(token=case.token, audience=case.audience, limit=1)
        assert preview.next_cursor is not None and preview.selected_context is None
        page2 = service.preview(
            token=case.token, audience=case.audience, cursor=preview.next_cursor, limit=1
        )
        assert (
            len(page2.contexts) == 1
            and page2.next_cursor is None
            and page2.selected_context is None
        )
        assert preview.contexts[0].reference != page2.contexts[0].reference
        selected = ContextReference("membership", other.id)
        service.complete(
            token=case.token, audience=case.audience, context=selected, request_id=uuid4()
        )
        identity = session.get(Identity, case.user_id)
        assert identity is not None
        factor = session.scalars(select(MfaFactor).where(MfaFactor.user_id == case.user_id)).one()
        seed = case.crypto.open(factor.sealed_secret or "", f"mfa-seed:{factor.id}")
        challenge = service.challenges.begin(
            email=identity.email,
            password="activation test password 123",
            audience=case.audience,
            request_id=uuid4(),
        )
        assert challenge is not None
        proof = service.challenges.prove(
            token=challenge.token.get_secret_value(),
            audience=case.audience,
            code=pyotp.TOTP(seed).at((factor.last_counter + 1) * 30),
            request_id=uuid4(),
        )
        assert proof is not None
        preview = service.preview(token=proof.token.get_secret_value(), audience=case.audience)
        assert preview.preferred_context == preview.selected_context == selected
        other.state = "revoked"
        other.revoked_at = datetime.now(UTC)
        session.flush()
        preview = service.preview(token=proof.token.get_secret_value(), audience=case.audience)
        assert preview.preferred_context is None and preview.selected_context == case.context
        assert [item.reference for item in preview.contexts] == [case.context]


@pytest.mark.parametrize("mutation", ["other_user", "revoked", "expired"])
def test_admin_selection_revalidates_exact_assignment_ownership_and_lifecycle(
    pg_engine: Engine, invitation_setup, mutation: str
) -> None:
    from uvse_api.domains.organizations.models import AdminAssignment

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids, "cbo_admin")
        assignment = session.get(AdminAssignment, case.context.id)
        assert assignment is not None
        selected = case.context
        if mutation == "other_user":
            # Historical bindings correctly forbid changing an assignment's
            # owner. Select a real foreign assignment instead of corrupting it.
            foreign = AdminAssignment(
                user_id=administrator.user_id,
                organization_id=assignment.organization_id,
                scope_kind=assignment.scope_kind,
                role=assignment.role,
                state="active",
            )
            session.add(foreign)
            session.flush()
            selected = ContextReference("admin_assignment", foreign.id)
        elif mutation == "revoked":
            assignment.state = "revoked"
            assignment.revoked_at = datetime.now(UTC)
        else:
            assignment.starts_at = datetime.now(UTC) - timedelta(hours=2)
            assignment.expires_at = datetime.now(UTC) - timedelta(hours=1)
        session.flush()
        service = returning_service(session, case)
        choices = service.preview(token=case.token, audience=case.audience).contexts
        if mutation == "other_user":
            assert [choice.reference for choice in choices] == [case.context]
            assert selected not in [choice.reference for choice in choices]
        else:
            assert choices == ()
        with pytest.raises(PermissionError):
            service.complete(
                token=case.token, audience=case.audience, context=selected, request_id=uuid4()
            )
        assert service.challenges.inspect(token=case.token, audience=case.audience)


def test_later_admin_authority_does_not_require_original_completion_audience(
    pg_engine: Engine, invitation_setup
) -> None:
    from uvse_api.domains.iam.grants.models import PlatformGrant

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids, "member")
        identity = session.get(Identity, case.user_id)
        factor = session.scalars(select(MfaFactor).where(MfaFactor.user_id == case.user_id)).one()
        assert identity is not None
        grant = PlatformGrant(user_id=case.user_id, status="active", starts_at=datetime.now(UTC))
        session.add(grant)
        session.flush()
        service = returning_service(session, case)
        started = service.challenges.begin(
            email=identity.email,
            password="activation test password 123",
            audience=Audience.ADMIN,
            request_id=uuid4(),
        )
        assert started is not None
        seed = case.crypto.open(factor.sealed_secret or "", f"mfa-seed:{factor.id}")
        proof = service.challenges.prove(
            token=started.token.get_secret_value(),
            audience=Audience.ADMIN,
            code=pyotp.TOTP(seed).at((factor.last_counter + 1) * 30),
            request_id=uuid4(),
        )
        assert proof is not None
        preview = service.preview(token=proof.token.get_secret_value(), audience=Audience.ADMIN)
        reference = ContextReference("platform_grant", grant.id)
        assert preview.missing_gates == ()
        assert [choice.reference for choice in preview.contexts] == [reference]
        assert preview.selected_context == reference
        issued = service.complete(
            token=proof.token.get_secret_value(),
            audience=Audience.ADMIN,
            context=reference,
            request_id=uuid4(),
        )
        assert resolve_token(
            session, issued.token.get_secret_value(), expected_audience=Audience.ADMIN
        )
        assert (
            resolve_token(
                session, issued.token.get_secret_value(), expected_audience=Audience.CLIENT
            )
            is None
        )


@pytest.mark.parametrize("grant_first", [True, False])
def test_admin_context_paging_merges_platform_and_assignment_without_hiding_either(
    pg_engine: Engine, invitation_setup, grant_first: bool
) -> None:
    from uvse_api.domains.iam.grants.models import PlatformGrant

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids, "cbo_admin")
        grant = PlatformGrant(
            id=UUID(int=1 if grant_first else (1 << 128) - 1),
            user_id=case.user_id,
            status="active",
            starts_at=datetime.now(UTC),
        )
        session.add(grant)
        session.flush()
        service = returning_service(session, case)
        first = service.preview(token=case.token, audience=case.audience, limit=1)
        assert len(first.contexts) == 1 and first.next_cursor is not None
        assert first.selected_context is None
        second = service.preview(
            token=case.token, audience=case.audience, cursor=first.next_cursor, limit=1
        )
        assert len(second.contexts) == 1 and second.next_cursor is None
        assert second.selected_context is None
        expected = {case.context, ContextReference("platform_grant", grant.id)}
        assert {first.contexts[0].reference, second.contexts[0].reference} == expected
        assert (first.contexts[0].reference.kind == "platform_grant") == grant_first


def test_context_expiry_during_final_consumption_audit_rolls_back_all_issuance(
    pg_engine: Engine, invitation_setup
) -> None:
    from sqlalchemy import func, text

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.notifications.delivery.models import EmailDelivery
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
        placement = session.get(Membership, case.context.id)
        assert placement is not None
        placement.starts_at = datetime.now(UTC) - timedelta(hours=1)
        placement.expires_at = datetime.now(UTC) + timedelta(seconds=1)
        session.flush()
        counts = [
            session.scalar(select(func.count()).select_from(model))
            for model in (IdentitySession, MfaSessionProof, AuditRecord, OutboxEvent, EmailDelivery)
        ]
        session.execute(
            text(
                "CREATE FUNCTION delay_consumption_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(1.1); RETURN NEW; END $$"
            )
        )
        session.execute(
            text(
                "CREATE TRIGGER delay_consumption_audit BEFORE INSERT ON uvse_audit_record FOR EACH ROW WHEN (NEW.action = 'login.consumed') EXECUTE FUNCTION delay_consumption_audit()"
            )
        )
    with Session(pg_engine) as session, session.begin():
        with pytest.raises(PermissionError):
            returning_service(session, case).complete(
                token=case.token, audience=case.audience, context=case.context, request_id=uuid4()
            )
    with Session(pg_engine) as session, session.begin():
        assert [
            session.scalar(select(func.count()).select_from(model))
            for model in (IdentitySession, MfaSessionProof, AuditRecord, OutboxEvent, EmailDelivery)
        ] == counts
        assert returning_service(session, case).challenges.inspect(
            token=case.token, audience=case.audience
        )
