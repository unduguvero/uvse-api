"""Atomic final confirmation from exact current evidence, with no KYC gate."""

import base64
import os
from datetime import UTC, datetime, timedelta
from unittest.mock import patch
from uuid import UUID, uuid4

import pyotp
import pytest
from pydantic import SecretStr
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session
from test_invitations import invitation_setup as invitation_setup
from test_invitations import service as invitation_service
from test_onboarding_binding import Allows, registered

from uvse_api.domains.iam.contracts import AuthenticatedActor
from uvse_api.domains.iam.credentials.service import provision_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.service import MfaService
from uvse_api.domains.iam.onboarding.binding import bind_registration
from uvse_api.domains.iam.onboarding.contracts import FinalConfirmationRequest
from uvse_api.domains.iam.profiles.service import save_profile
from uvse_api.domains.iam.sessions.service import issue_onboarding_session, resolve_token
from uvse_api.domains.iam.wallet_pin.service import PinService
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.organizations.contracts import (
    PlacementActivationAuthority,
    get_organization_activation,
)
from uvse_api.infrastructure.security.proofs import ProofProtector


def ready_subject(
    session: Session,
    administrator: AuthenticatedActor,
    ids: tuple[UUID, ...],
    role: str = "member",
):
    actor, invitation, placement, _ = registered(
        session, administrator, ids[3] if role == "member" else ids[2], role
    )
    bind_registration(
        session,
        user_id=actor.user_id,
        invitation_id=invitation.id,
        audience=actor.audience,
        placement=placement,
    )
    provision_password(
        session,
        identity_id=actor.user_id,
        password="activation test password 123",
        request_id=uuid4(),
    )
    issued = issue_onboarding_session(
        session, user_id=actor.user_id, audience=actor.audience, request_id=uuid4()
    )
    actor = resolve_token(
        session, issued.token.get_secret_value(), expected_audience=actor.audience
    )
    assert actor is not None
    save_profile(
        session,
        actor=actor,
        first_name="Amina",
        middle_name="Wanjiku",
        last_name="Member",
        phone="+254712345678",
        expected_revision=0,
        request_id=uuid4(),
    )
    protector = ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "m" * 64)
    mfa = MfaService(session, protector)
    enrollment = mfa.start(actor, request_id=uuid4())
    setup_clock = session.execute(select(func.clock_timestamp())).scalar_one()
    # Reserve a different authenticator counter for later behavior tests without
    # making fixture setup depend on crossing a real 30-second clock boundary.
    with patch("uvse_api.domains.iam.mfa.service._clock", return_value=setup_clock):
        bundle = mfa.confirm(
            actor,
            enrollment_id=enrollment.id,
            code=pyotp.TOTP(enrollment.secret.get_secret_value()).at(
                setup_clock - timedelta(seconds=30)
            ),
            request_id=uuid4(),
        )
    assert bundle is not None
    mfa.acknowledge_recovery(actor, bundle_id=bundle.id, request_id=uuid4())
    PinService(
        session, mfa, peppers={"v1": SecretStr("p" * 64)}, active_pepper_version="v1"
    ).create(actor, pin="102938", confirmation="102938", request_id=uuid4())
    return actor, protector, invitation, placement


def activation_service(
    session: Session,
    protector: ProofProtector,
    *,
    authority: PlacementActivationAuthority | None = None,
):
    from uvse_api.domains.iam.onboarding.activation import OnboardingActivation
    from uvse_api.domains.iam.onboarding.authority import ActiveCompletionAuthority

    return OnboardingActivation(
        session,
        mfa=MfaService(session, protector),
        notices=SqlEmailQueue(session, protector),
        organizations=get_organization_activation(session),
        authority=authority or Allows(),
        protector=protector,
        completion_authority=ActiveCompletionAuthority(session, invitation_service(session)[0]),
    )


@pytest.mark.parametrize("role", ["member", "cbo_admin"])
def test_exact_summary_confirmation_atomically_activates_original_account(
    pg_engine: Engine, invitation_setup, role: str
) -> None:
    from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
    from uvse_api.domains.iam.sessions.models import IdentitySession
    from uvse_api.domains.organizations.models import AdminAssignment, Membership

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, protector, invitation, placement = ready_subject(session, administrator, ids, role)
        service = activation_service(session, protector)
        summary = service.summary(actor)
        assert summary.status.ready_for_confirmation
        assert summary.personal.full_name == "Amina Wanjiku Member"
        assert summary.account.invitation_id == invitation.id
        assert summary.account.membership_id == (placement.id if role == "member" else None)
        assert summary.account.assignment_id == (placement.id if role != "member" else None)
        assert not any(
            word in summary.model_dump_json() for word in ("102938", "$argon2id$", "otpauth")
        )
        result = service.confirm(
            actor,
            confirmation=FinalConfirmationRequest(
                state_version=summary.state_version, confirmed=True
            ),
            idempotency_key="confirm-test-key-0001",
            request_id=uuid4(),
        )
        assert result.source.placement_id == placement.id
        identity = session.get(Identity, actor.user_id)
        assert (
            identity is not None
            and identity.status == "active"
            and identity.activated_at is not None
        )
        model = Membership if role == "member" else AdminAssignment
        actual = session.get(model, placement.id)
        assert actual is not None and actual.state == "active" and actual.version == 2
        receipt = session.get(OnboardingCompletion, result.receipt_id)
        assert receipt is not None and receipt.confirmed_state_version == summary.state_version
        assert receipt.confirmation_session_id == actor.session_id
        assert not hasattr(receipt, "token") and not hasattr(result, "token")
        assert all(
            row.revoked_at is not None
            for row in session.scalars(
                select(IdentitySession).where(IdentitySession.user_id == actor.user_id)
            )
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(OnboardingCompletion)
                .where(OnboardingCompletion.user_id == actor.user_id)
            )
            == 1
        )


@pytest.mark.parametrize(
    "change",
    [
        "profile",
        "legal",
        "source",
        "source_window",
        "organization_name",
        "kyc",
        "issuer",
        "confirmation",
    ],
)
def test_confirmation_rejects_changed_evidence_or_missing_confirmation_without_activation(
    pg_engine: Engine, invitation_setup, change: str
) -> None:
    from uvse_api.domains.compliance.contracts import LegalDocumentType
    from uvse_api.domains.compliance.service import publish_document
    from uvse_api.domains.iam.onboarding.contracts import ConfirmationRejected
    from uvse_api.domains.organizations.models import Membership

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, protector, _, placement = ready_subject(session, administrator, ids)
        authority = Allows()
        service = activation_service(session, protector, authority=authority)
        summary = service.summary(actor)
        row = session.get(Membership, placement.id)
        assert row is not None
        if change == "profile":
            save_profile(
                session,
                actor=actor,
                first_name="Corrected",
                middle_name=None,
                last_name="Member",
                phone="+254712345678",
                expected_revision=1,
                request_id=uuid4(),
            )
        elif change == "legal":
            publish_document(
                session,
                document_type=LegalDocumentType.PRIVACY_POLICY,
                version="activation-new",
                title="New privacy",
                content="New effective privacy fixture",
                operator_id=uuid4(),
                reason_code="test_fixture",
                request_id=uuid4(),
            )
        elif change == "source":
            row.version += 1
        elif change == "source_window":
            row.expires_at = datetime.now(UTC) + timedelta(hours=1)
        elif change == "organization_name":
            from uvse_api.domains.organizations.models import Organization

            organization = session.get(Organization, ids[3])
            assert organization is not None
            organization.name = "Corrected Group Name"
        elif change == "kyc":
            from uvse_api.domains.compliance.kyc.models import KycCase

            session.add(
                KycCase(user_id=actor.user_id, organization_id=ids[3], state="skipped", revision=1)
            )
        elif change == "issuer":
            authority.allowed = False
        session.flush()
        with pytest.raises((ConfirmationRejected, PermissionError)):
            service.confirm(
                actor,
                confirmation=FinalConfirmationRequest(
                    state_version=summary.state_version, confirmed=change != "confirmation"
                ),
                idempotency_key="confirm-test-key-0001",
                request_id=uuid4(),
            )
        identity = session.get(Identity, actor.user_id)
        assert identity is not None and identity.status == "pending"
        assert row.state == "pending"


@pytest.mark.parametrize(
    "gate", ["email", "privacy", "terms", "profile", "totp", "recovery", "pin"]
)
def test_every_required_gate_is_rechecked_from_owned_evidence(
    pg_engine: Engine, invitation_setup, gate: str
) -> None:
    from uvse_api.domains.compliance.contracts import LegalDocumentType
    from uvse_api.domains.compliance.service import publish_document
    from uvse_api.domains.iam.mfa.models import MfaFactor, RecoveryBundle
    from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
    from uvse_api.domains.iam.onboarding.contracts import ConfirmationRejected
    from uvse_api.domains.iam.profiles.models import Profile
    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, protector, _, _ = ready_subject(session, administrator, ids)
        service = activation_service(session, protector)
        summary = service.summary(actor)
        if gate == "email":
            identity = session.get(Identity, actor.user_id)
            assert identity is not None
            identity.email_verified_at = None
        elif gate in {"privacy", "terms"}:
            publish_document(
                session,
                document_type=LegalDocumentType.PRIVACY_POLICY
                if gate == "privacy"
                else LegalDocumentType.TERMS_OF_SERVICE,
                version="new-gate-version",
                title="New legal document",
                content="Updated legal evidence fixture",
                operator_id=uuid4(),
                reason_code="test_fixture",
                request_id=uuid4(),
            )
        elif gate in {"profile", "pin"}:
            model = Profile if gate == "profile" else WalletPin
            row = session.get(model, actor.user_id)
            assert row is not None
            session.delete(row)
        elif gate == "totp":
            factor = session.scalar(select(MfaFactor).where(MfaFactor.user_id == actor.user_id))
            assert factor is not None
            factor.state, factor.sealed_secret, factor.verified_at, factor.last_counter = (
                "cancelled",
                None,
                None,
                -1,
            )
            factor.revision += 1
        else:
            bundle = session.scalar(
                select(RecoveryBundle).where(RecoveryBundle.user_id == actor.user_id)
            )
            assert bundle is not None
            bundle.acknowledged_at = None
        session.flush()
        with pytest.raises((ConfirmationRejected, PermissionError)):
            service.confirm(
                actor,
                confirmation=FinalConfirmationRequest(
                    state_version=summary.state_version, confirmed=True
                ),
                idempotency_key="confirm-test-key-0001",
                request_id=uuid4(),
            )
        identity = session.get(Identity, actor.user_id)
        assert identity is not None and identity.status == "pending"
        assert session.scalar(select(func.count()).select_from(OnboardingCompletion)) == 0


def test_expired_same_session_totp_cannot_be_replaced_with_global_configured_flag(
    pg_engine: Engine, invitation_setup
) -> None:
    from uvse_api.domains.iam.mfa.models import MfaSessionProof

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, protector, _, _ = ready_subject(session, administrator, ids)
        service = activation_service(session, protector)
        summary = service.summary(actor)
        assert summary.security.totp_verified
        proof = session.get(MfaSessionProof, actor.session_id)
        assert proof is not None
        proof.verified_at -= timedelta(seconds=301)
        session.flush()
        with pytest.raises(PermissionError, match="activation_recent_totp_required"):
            service.confirm(
                actor,
                confirmation=FinalConfirmationRequest(
                    state_version=summary.state_version, confirmed=True
                ),
                idempotency_key="confirm-test-key-0001",
                request_id=uuid4(),
            )


@pytest.mark.parametrize(
    "status",
    [
        "not_submitted",
        "skipped",
        "submitted",
        "pending_verification",
        "verified",
        "needs_changes",
        "rejected",
    ],
)
def test_kyc_is_informational_for_all_supported_states(
    pg_engine: Engine, invitation_setup, status: str
) -> None:
    from uvse_api.domains.compliance.kyc.models import KycCase

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, protector, _, _ = ready_subject(session, administrator, ids)
        if status != "not_submitted":
            session.add(
                KycCase(user_id=actor.user_id, organization_id=ids[3], state=status, revision=1)
            )
            session.flush()
        service = activation_service(session, protector)
        summary = service.summary(actor)
        assert summary.kyc_status.value == status
        assert summary.status.ready_for_confirmation
        service.confirm(
            actor,
            confirmation=FinalConfirmationRequest(
                state_version=summary.state_version, confirmed=True
            ),
            idempotency_key="confirm-test-key-0001",
            request_id=uuid4(),
        )
        identity = session.get(Identity, actor.user_id)
        assert identity is not None and identity.status == "active"


@pytest.mark.parametrize("failure", ["mail", "proof_expired"])
def test_late_completion_failure_rolls_back_identity_placement_receipt_sessions_and_effects(
    pg_engine: Engine, invitation_setup, failure: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy import text

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.mfa.models import MfaSessionProof
    from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
    from uvse_api.domains.iam.sessions.models import IdentitySession
    from uvse_api.domains.organizations.models import Membership
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("test_completion_notice_failure")

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, protector, _, placement = ready_subject(session, administrator, ids)
        service = activation_service(session, protector)
        summary = service.summary(actor)
        identity = session.get(Identity, actor.user_id)
        assert identity is not None
        old_version = identity.security_version
        before_audits = session.scalar(select(func.count()).select_from(AuditRecord))
        before_events = session.scalar(select(func.count()).select_from(OutboxEvent))
        if failure == "proof_expired":
            proof = session.get(MfaSessionProof, actor.session_id)
            assert proof is not None
            proof.verified_at = datetime.now(UTC) - timedelta(seconds=299)
            session.execute(
                text(
                    "CREATE FUNCTION uvse_test_delay_completion_mail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.template='security_notice' THEN PERFORM pg_sleep(2); END IF; RETURN NEW; END $$"
                )
            )
            session.execute(
                text(
                    "CREATE TRIGGER uvse_test_delay_mail BEFORE INSERT ON uvse_email_delivery FOR EACH ROW EXECUTE FUNCTION uvse_test_delay_completion_mail()"
                )
            )
        with monkeypatch.context() as patch:
            if failure == "mail":
                patch.setattr(SqlEmailQueue, "enqueue_notice", fail)
            with pytest.raises(RuntimeError if failure == "mail" else PermissionError):
                service.confirm(
                    actor,
                    confirmation=FinalConfirmationRequest(
                        state_version=summary.state_version, confirmed=True
                    ),
                    idempotency_key="confirm-test-key-0001",
                    request_id=uuid4(),
                )
        assert identity.status == "pending" and identity.security_version == old_version
        row = session.get(Membership, placement.id)
        assert row is not None and row.state == "pending" and row.version == 1
        record = session.get(IdentitySession, actor.session_id)
        assert record is not None and record.revoked_at is None
        assert session.scalar(select(func.count()).select_from(OnboardingCompletion)) == 0
        assert session.scalar(select(func.count()).select_from(AuditRecord)) == before_audits
        assert session.scalar(select(func.count()).select_from(OutboxEvent)) == before_events


def test_bootstrap_summary_has_truthful_null_invitation_scope_and_activates_reserved_grant(
    pg_engine: Engine,
) -> None:
    from test_wallet_pin import setup_subject

    from uvse_api.domains.audit.contracts import append_audit
    from uvse_api.domains.iam.contracts import Audience
    from uvse_api.domains.iam.grants.models import BootstrapReservation, PlatformGrant
    from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion

    with Session(pg_engine) as session, session.begin():
        pending, protector, secret = setup_subject(session)
        issued = issue_onboarding_session(
            session, user_id=pending.user_id, audience=Audience.ADMIN, request_id=uuid4()
        )
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=Audience.ADMIN
        )
        assert actor is not None
        mfa = MfaService(session, protector)
        assert mfa.prove(actor, code=pyotp.TOTP(secret).now(), request_id=uuid4())
        PinService(
            session, mfa, peppers={"v1": SecretStr("p" * 64)}, active_pepper_version="v1"
        ).create(actor, pin="102938", confirmation="102938", request_id=uuid4())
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
        service = activation_service(session, protector)
        summary = service.summary(actor)
        assert summary.account.source_type == "bootstrap"
        assert summary.account.platform_grant_id == grant.id
        assert summary.account.invitation_id is None and summary.account.scope_id is None
        assert summary.account.organization_name is None and summary.account.assignment_id is None
        result = service.confirm(
            actor,
            confirmation=FinalConfirmationRequest(
                state_version=summary.state_version, confirmed=True
            ),
            idempotency_key="bootstrap-confirm-0001",
            request_id=uuid4(),
        )
        assert grant.status == "active" and result.source.placement_id == grant.id
        receipt = session.get(OnboardingCompletion, result.receipt_id)
        assert receipt is not None and receipt.platform_grant_id == grant.id
        assert (
            receipt.invitation_id is None
            and receipt.organization_id is None
            and receipt.binding_id is None
        )


@pytest.mark.parametrize("same_key", [True, False])
def test_parallel_confirmation_activates_once_without_replaying_bearer(
    pg_engine: Engine, invitation_setup, same_key: bool
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
    from uvse_api.domains.organizations.models import Membership

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, protector, _, placement = ready_subject(session, administrator, ids)
        version = activation_service(session, protector).summary(actor).state_version
    barrier = Barrier(2)

    def confirm(index: int) -> bool:
        with Session(pg_engine) as session, session.begin():
            barrier.wait(timeout=8)
            try:
                activation_service(session, protector).confirm(
                    actor,
                    confirmation=FinalConfirmationRequest(state_version=version, confirmed=True),
                    idempotency_key=f"parallel-confirm-{0 if same_key else index}",
                    request_id=uuid4(),
                )
            except PermissionError:
                return False
            return True

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(confirm, index) for index in range(2)]
        assert sorted(future.result(timeout=15) for future in futures) == [False, True]
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(OnboardingCompletion)) == 1
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.action == "onboarding.completed")
            )
            == 1
        )
        row = session.get(Membership, placement.id)
        assert row is not None and row.state == "active" and row.version == 2


@pytest.mark.parametrize("operation", ["update", "delete", "truncate"])
def test_completion_evidence_is_immutable_in_postgresql(
    pg_engine: Engine, invitation_setup, operation: str
) -> None:
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, protector, _, _ = ready_subject(session, administrator, ids)
        service = activation_service(session, protector)
        version = service.summary(actor).state_version
        result = service.confirm(
            actor,
            confirmation=FinalConfirmationRequest(state_version=version, confirmed=True),
            idempotency_key="immutable-confirm-0001",
            request_id=uuid4(),
        )
        with pytest.raises(DBAPIError), session.begin_nested():
            session.execute(
                text(
                    "UPDATE uvse_onboarding_completion SET confirmed_state_version=confirmed_state_version+1 WHERE id=:id"
                    if operation == "update"
                    else "DELETE FROM uvse_onboarding_completion WHERE id=:id"
                    if operation == "delete"
                    else "TRUNCATE uvse_onboarding_completion CASCADE"
                ),
                {"id": result.receipt_id},
            )
        receipt = session.get(OnboardingCompletion, result.receipt_id, populate_existing=True)
        assert receipt is not None and receipt.confirmed_state_version == version


def test_confirmation_fails_closed_without_final_active_authority_validator(
    pg_engine: Engine, invitation_setup
) -> None:
    from uvse_api.domains.iam.onboarding.activation import OnboardingActivation

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, protector, _, _ = ready_subject(session, administrator, ids)
        service = OnboardingActivation(
            session,
            mfa=MfaService(session, protector),
            notices=SqlEmailQueue(session, protector),
            organizations=get_organization_activation(session),
            authority=Allows(),
            protector=protector,
        )
        version = service.summary(actor).state_version
        with pytest.raises(PermissionError, match="activation_final_authority_required"):
            service.confirm(
                actor,
                confirmation=FinalConfirmationRequest(state_version=version, confirmed=True),
                idempotency_key="no-final-authority-key-0001",
                request_id=uuid4(),
            )
        identity = session.get(Identity, actor.user_id)
        assert identity is not None and identity.status == "pending"


@pytest.mark.parametrize("expiry", ["invitation", "issuer_grant"])
def test_final_authority_expiry_during_notice_rolls_back_all_activation_effects(
    pg_engine: Engine, invitation_setup, expiry: str
) -> None:
    from sqlalchemy import text

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.grants.models import PlatformGrant
    from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
    from uvse_api.domains.iam.sessions.models import IdentitySession
    from uvse_api.domains.notifications.delivery.models import EmailDelivery
    from uvse_api.domains.organizations.models import Membership
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    administrator, ids, grant_id = invitation_setup
    with Session(pg_engine) as session, session.begin():
        actor, protector, invitation, placement = ready_subject(session, administrator, ids)
        service = activation_service(session, protector)
        clock = session.scalar(select(func.clock_timestamp()))
        assert clock is not None
        if expiry == "invitation":
            invitation.expires_at = clock + timedelta(seconds=1)
        else:
            grant = session.get(PlatformGrant, grant_id)
            assert grant is not None
            grant.expires_at = clock + timedelta(seconds=1)
        session.flush()
        summary = service.summary(actor)
        session.execute(
            text(
                "CREATE FUNCTION uvse_test_delay_final_authority() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.template='security_notice' THEN PERFORM pg_sleep(1.4); END IF; RETURN NEW; END $$"
            )
        )
        session.execute(
            text(
                "CREATE TRIGGER uvse_test_final_authority_notice BEFORE INSERT ON uvse_email_delivery FOR EACH ROW EXECUTE FUNCTION uvse_test_delay_final_authority()"
            )
        )
        before_audits = session.scalar(select(func.count()).select_from(AuditRecord))
        before_events = session.scalar(select(func.count()).select_from(OutboxEvent))
        before_mail = session.scalar(select(func.count()).select_from(EmailDelivery))
        identity = session.get(Identity, actor.user_id)
        assert identity is not None
        before_security_version = identity.security_version
        with pytest.raises(PermissionError, match="activation_final_authority_required"):
            service.confirm(
                actor,
                confirmation=FinalConfirmationRequest(
                    state_version=summary.state_version, confirmed=True
                ),
                idempotency_key="late-final-authority-0001",
                request_id=uuid4(),
            )
        assert identity.status == "pending" and identity.security_version == before_security_version
        actual = session.get(Membership, placement.id)
        assert actual is not None and actual.state == "pending" and actual.version == 1
        assert session.scalar(select(func.count()).select_from(OnboardingCompletion)) == 0
        assert session.scalar(select(func.count()).select_from(AuditRecord)) == before_audits
        assert session.scalar(select(func.count()).select_from(OutboxEvent)) == before_events
        assert session.scalar(select(func.count()).select_from(EmailDelivery)) == before_mail
        setup_session = session.get(IdentitySession, actor.session_id)
        assert setup_session is not None and setup_session.revoked_at is None
