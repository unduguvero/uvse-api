"""Real returning-session evidence drives owned refresh rotation and replay denial."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_invitations import invitation_setup as invitation_setup
from test_returning_login import ReturningCase, returning_case, returning_service

from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh import RefreshService
from uvse_api.domains.iam.sessions.refresh_contracts import RefreshDenied, RotatedCredentials
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily, RefreshToken
from uvse_api.domains.iam.sessions.service import matches_actor, resolve_token
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue


def engine_service(session: Session, case: ReturningCase) -> RefreshService:
    return RefreshService(session, SqlEmailQueue(session, case.crypto))


def attached(session: Session, administrator, ids, role="member"):
    case = returning_case(session, administrator, ids, role)
    issued = returning_service(session, case).complete(
        token=case.token, audience=case.audience, context=case.context, request_id=uuid4()
    )
    family = issued.refresh
    return case, issued, family


@pytest.mark.parametrize("role", ["member", "cbo_admin"])
def test_rotation_preserves_session_scope_and_real_mfa_timestamp_without_retained_secrets(
    pg_engine: Engine, invitation_setup, role: str
) -> None:
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.notifications.delivery.models import EmailDelivery
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, family = attached(session, administrator, ids, role)
        original = session.get(MfaSessionProof, issued.session_id)
        assert original is not None
        verified_at = original.verified_at
        old_actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )
        assert old_actor is not None
        result = engine_service(session, case).rotate(
            token=family.refresh_token.get_secret_value(),
            audience=case.audience,
            request_id=uuid4(),
        )
        assert isinstance(result, RotatedCredentials)
        record = session.get(IdentitySession, issued.session_id)
        assert record is not None and result.session_id == issued.session_id
        assert record.credential_generation == 2 and not matches_actor(record, old_actor)
        assert record.membership_id == (case.context.id if role == "member" else None)
        assert record.assignment_id == (case.context.id if role != "member" else None)
        assert (
            resolve_token(session, issued.token.get_secret_value(), expected_audience=case.audience)
            is None
        )
        assert resolve_token(
            session, result.access_token.get_secret_value(), expected_audience=case.audience
        )
        actual_proof = session.get(MfaSessionProof, issued.session_id, populate_existing=True)
        assert actual_proof is not None and actual_proof.verified_at == verified_at
        rows = list(session.scalars(select(RefreshToken).order_by(RefreshToken.generation)))
        assert [row.generation for row in rows] == [1, 2]
        assert rows[0].consumed_at is not None and rows[1].parent_id == rows[0].id
        assert rows[1].consumed_at is None
        assert result.refresh_absolute_expires_at == family.refresh_absolute_expires_at
        retained = repr(
            [
                row.__dict__
                for model in (
                    RefreshToken,
                    RefreshFamily,
                    IdentitySession,
                    AuditRecord,
                    OutboxEvent,
                    EmailDelivery,
                )
                for row in session.scalars(select(model))
            ]
        )
        for secret in (
            issued.token,
            family.refresh_token,
            result.access_token,
            result.refresh_token,
        ):
            assert secret.get_secret_value() not in retained
            assert secret.get_secret_value() not in repr(result)


def test_replay_returns_committed_denial_revokes_only_family_and_retained_orm_access(
    pg_engine: Engine, invitation_setup
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, family = attached(session, administrator, ids)
        service = engine_service(session, case)
        result = service.rotate(
            token=family.refresh_token.get_secret_value(),
            audience=case.audience,
            request_id=uuid4(),
        )
        assert isinstance(result, RotatedCredentials)
        denied = service.rotate(
            token=family.refresh_token.get_secret_value(),
            audience=case.audience,
            request_id=uuid4(),
        )
        assert isinstance(denied, RefreshDenied) and denied.replay_detected
        actual_family = session.get(RefreshFamily, family.family_id)
        assert actual_family is not None and actual_family.revoked_at is not None
        assert (
            resolve_token(
                session, result.access_token.get_secret_value(), expected_audience=case.audience
            )
            is None
        )
        user_id, session_id = case.user_id, issued.session_id
    with Session(pg_engine) as session:
        row = session.get(IdentitySession, session_id)
        assert row is not None and row.user_id == user_id and row.revoked_at is not None


def test_wrong_audience_and_malformed_tokens_do_not_mutate_family(
    pg_engine: Engine, invitation_setup
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, family = attached(session, administrator, ids)
        service = engine_service(session, case)
        for token, audience in (
            (family.refresh_token.get_secret_value(), Audience.ADMIN),
            ("invalid", Audience.CLIENT),
            ("uvr1_" + "x" * 43, Audience.CLIENT),
        ):
            assert isinstance(
                service.rotate(token=token, audience=audience, request_id=uuid4()), RefreshDenied
            )
        actual = session.get(RefreshFamily, family.family_id)
        assert actual is not None and actual.revoked_at is None and actual.version == 1
        assert resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )


def test_same_expiry_still_fences_stale_actor_by_credential_generation(
    pg_engine: Engine, invitation_setup, monkeypatch: pytest.MonkeyPatch
) -> None:
    import uvse_api.domains.iam.sessions.refresh as module
    from uvse_api.domains.iam.sessions.lifetimes import SessionLifetime

    monkeypatch.setattr(
        module,
        "session_lifetime",
        lambda audience: SessionLifetime(timedelta(seconds=240), timedelta(seconds=240)),
    )
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, family = attached(session, administrator, ids)
        deadline = family.refresh_absolute_expires_at
        record = session.get(IdentitySession, issued.session_id)
        actual = session.get(RefreshFamily, family.family_id)
        assert record is not None and actual is not None
        record.expires_at = deadline
        session.flush()
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )
        assert actor is not None
        result = engine_service(session, case).rotate(
            token=family.refresh_token.get_secret_value(),
            audience=case.audience,
            request_id=uuid4(),
        )
        assert isinstance(result, RotatedCredentials) and result.expires_at == actor.expires_at
        assert not matches_actor(record, actor)


@pytest.mark.parametrize("effect", ["append_audit", "enqueue"])
def test_rotation_effect_failure_rolls_back_even_if_outer_caller_commits(
    pg_engine: Engine, invitation_setup, monkeypatch: pytest.MonkeyPatch, effect: str
) -> None:
    import uvse_api.domains.iam.sessions.refresh as module

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, family = attached(session, administrator, ids)
        record = session.get(IdentitySession, issued.session_id)
        assert record is not None
        digest, expiry = record.token_digest, record.expires_at

        def fail(*args, **kwargs):
            raise RuntimeError("mandatory effect unavailable")

        monkeypatch.setattr(module, effect, fail)
        with pytest.raises(RuntimeError, match="mandatory effect"):
            engine_service(session, case).rotate(
                token=family.refresh_token.get_secret_value(),
                audience=case.audience,
                request_id=uuid4(),
            )
        session.flush()
        assert (
            record.token_digest == digest
            and record.expires_at == expiry
            and record.credential_generation == 1
        )
        assert session.scalars(select(RefreshToken)).one().consumed_at is None


def test_access_lookup_hint_cannot_upgrade_an_old_bearer_after_rotation(
    pg_engine: Engine, invitation_setup, monkeypatch: pytest.MonkeyPatch
) -> None:
    import uvse_api.domains.iam.sessions.service as module

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, family = attached(session, administrator, ids)
        real_live = module.live_session
        rotated = False

        def rotate_between_hint_and_authoritative_read(current, session_id, *, now=None):
            nonlocal rotated
            if not rotated:
                rotated = True
                result = engine_service(session, case).rotate(
                    token=family.refresh_token.get_secret_value(),
                    audience=case.audience,
                    request_id=uuid4(),
                )
                assert isinstance(result, RotatedCredentials)
            return real_live(current, session_id, now=now)

        monkeypatch.setattr(module, "live_session", rotate_between_hint_and_authoritative_read)
        assert (
            module.resolve_token(
                session, issued.token.get_secret_value(), expected_audience=case.audience
            )
            is None
        )


@pytest.mark.parametrize(
    "mutation", ["identity_version", "profile", "pin", "bundle", "factor", "membership", "legal"]
)
def test_current_security_scope_and_legal_changes_block_rotation_without_consuming(
    pg_engine: Engine, invitation_setup, mutation: str
) -> None:
    from uvse_api.domains.compliance.models import CurrentLegal
    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.domains.iam.mfa.models import MfaFactor, RecoveryBundle
    from uvse_api.domains.iam.profiles.models import Profile
    from uvse_api.domains.iam.wallet_pin.models import WalletPin
    from uvse_api.domains.organizations.models import Membership

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, family = attached(session, administrator, ids)
        if mutation == "identity_version":
            identity = session.get(Identity, case.user_id)
            assert identity is not None
            identity.security_version += 1
        elif mutation == "profile":
            profile = session.get(Profile, case.user_id)
            assert profile is not None
            session.delete(profile)
        elif mutation == "pin":
            pin = session.get(WalletPin, case.user_id)
            assert pin is not None
            session.delete(pin)
        elif mutation == "bundle":
            bundle = session.scalars(
                select(RecoveryBundle).where(RecoveryBundle.user_id == case.user_id)
            ).one()
            bundle.acknowledged_at = None
        elif mutation == "factor":
            factor = session.scalars(
                select(MfaFactor).where(MfaFactor.user_id == case.user_id)
            ).one()
            factor.revision += 1
        elif mutation == "membership":
            membership = session.get(Membership, case.context.id)
            assert membership is not None
            membership.state, membership.revoked_at = "revoked", datetime.now(UTC)
        else:
            pointer = session.scalars(select(CurrentLegal)).first()
            assert pointer is not None
            session.delete(pointer)
        session.flush()
        try:
            result = engine_service(session, case).rotate(
                token=family.refresh_token.get_secret_value(),
                audience=case.audience,
                request_id=uuid4(),
            )
            assert isinstance(result, RefreshDenied)
        except PermissionError:
            pass
        assert session.scalars(select(RefreshToken)).one().consumed_at is None
        record = session.get(IdentitySession, issued.session_id)
        assert record is not None and record.credential_generation == 1


def test_refresh_accepts_expired_access_but_never_revoked_session(
    pg_engine: Engine, invitation_setup
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, family = attached(session, administrator, ids)
        record = session.get(IdentitySession, issued.session_id)
        assert record is not None
        record.expires_at = record.created_at + timedelta(microseconds=1)
        session.flush()
        result = engine_service(session, case).rotate(
            token=family.refresh_token.get_secret_value(),
            audience=case.audience,
            request_id=uuid4(),
        )
        assert isinstance(result, RotatedCredentials)
        record.revoked_at = datetime.now(UTC)
        session.flush()
        denied = engine_service(session, case).rotate(
            token=result.refresh_token.get_secret_value(),
            audience=case.audience,
            request_id=uuid4(),
        )
        assert isinstance(denied, RefreshDenied)


def test_post_effect_security_change_caught_and_outer_commit_retains_no_rotation(
    pg_engine: Engine, invitation_setup, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy import text

    import uvse_api.domains.iam.sessions.refresh as module

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, family = attached(session, administrator, ids)
        real_enqueue = module.enqueue

        def change_after_effect(current, **kwargs):
            result = real_enqueue(current, **kwargs)
            current.execute(
                text("UPDATE uvse_identity SET security_version=security_version+1 WHERE id=:id"),
                {"id": case.user_id},
            )
            return result

        monkeypatch.setattr(module, "enqueue", change_after_effect)
        with pytest.raises(PermissionError):
            engine_service(session, case).rotate(
                token=family.refresh_token.get_secret_value(),
                audience=case.audience,
                request_id=uuid4(),
            )
        assert session.scalars(select(RefreshToken)).one().consumed_at is None
        record = session.get(IdentitySession, issued.session_id)
        assert record is not None and record.credential_generation == 1


def test_family_authentication_binding_and_absolute_deadline_are_immutable(
    pg_engine: Engine, invitation_setup
) -> None:
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        _, _, family = attached(session, administrator, ids)
        for statement in (
            "UPDATE uvse_refresh_family SET absolute_expires_at=absolute_expires_at+interval '1 day' WHERE id=:id",
            "UPDATE uvse_refresh_family SET authenticated_at=authenticated_at-interval '1 second' WHERE id=:id",
        ):
            with pytest.raises(DBAPIError, match="immutable"):
                with session.begin_nested():
                    session.execute(text(statement), {"id": family.family_id})


def test_lineage_requires_actual_parent_generation(pg_engine: Engine, invitation_setup) -> None:
    from sqlalchemy.exc import IntegrityError

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        _, _, family = attached(session, administrator, ids)
        parent = session.scalars(select(RefreshToken)).one()
        parent.consumed_at = datetime.now(UTC)
        session.flush()
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.add(
                    RefreshToken(
                        family_id=family.family_id,
                        generation=2,
                        token_digest="f" * 64,
                        parent_id=parent.id,
                        parent_generation=None,
                        created_at=datetime.now(UTC),
                        expires_at=parent.expires_at,
                    )
                )
                session.flush()


@pytest.mark.parametrize(
    "mutation", ["missing", "recovery", "owner", "audience", "version", "future", "revision"]
)
def test_attachment_requires_actual_current_same_session_totp_evidence(
    pg_engine: Engine, invitation_setup, mutation: str
) -> None:
    from uvse_api.domains.iam.mfa.models import RecoveryBundle

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
        issued = returning_service(session, case).complete(
            token=case.token, audience=case.audience, context=case.context, request_id=uuid4()
        )
        remove_refresh_fixture(session, issued)
        proof = session.get(MfaSessionProof, issued.session_id)
        assert proof is not None
        if mutation == "missing":
            session.delete(proof)
        elif mutation == "recovery":
            bundle_id = session.scalars(
                select(RecoveryBundle.id).where(RecoveryBundle.user_id == case.user_id)
            ).one()
            proof.method = "recovery"
            proof.recovery_bundle_id = bundle_id
        elif mutation == "owner":
            proof.user_id = administrator.user_id
        elif mutation == "audience":
            proof.audience = "admin"
        elif mutation == "version":
            proof.security_version += 1
        elif mutation == "future":
            proof.verified_at = datetime.now(UTC) + timedelta(seconds=20)
        else:
            proof.factor_revision += 1
        session.flush()
        with pytest.raises(PermissionError):
            engine_service(session, case).attach(
                session_id=issued.session_id, audience=case.audience, request_id=uuid4()
            )
        assert list(session.scalars(select(RefreshFamily))) == []
        assert list(session.scalars(select(RefreshToken))) == []


def test_replay_notice_failure_rolls_back_revocation_and_keeps_current_pair_valid(
    pg_engine: Engine, invitation_setup
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, _, family = attached(session, administrator, ids)
        service = engine_service(session, case)
        rotated = service.rotate(
            token=family.refresh_token.get_secret_value(),
            audience=case.audience,
            request_id=uuid4(),
        )
        assert isinstance(rotated, RotatedCredentials)

        class UnavailableNotice:
            def enqueue_notice(self, **kwargs):
                raise RuntimeError("notice unavailable")

        service.notices = UnavailableNotice()
        with pytest.raises(RuntimeError, match="notice unavailable"):
            service.rotate(
                token=family.refresh_token.get_secret_value(),
                audience=case.audience,
                request_id=uuid4(),
            )
        actual = session.get(RefreshFamily, family.family_id)
        assert actual is not None and actual.revoked_at is None
        assert resolve_token(
            session, rotated.access_token.get_secret_value(), expected_audience=case.audience
        )


def test_replay_revokes_one_actual_device_family_without_global_version_change(
    pg_engine: Engine, invitation_setup
) -> None:
    import pyotp

    from uvse_api.domains.iam.authentication.service import LoginChallengeService
    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.domains.iam.mfa.models import MfaFactor

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, _, family = attached(session, administrator, ids)
        identity = session.get(Identity, case.user_id)
        factor = session.scalars(select(MfaFactor).where(MfaFactor.user_id == case.user_id)).one()
        assert identity is not None
        security_version = identity.security_version
        challenges = LoginChallengeService(session, case.crypto)
        challenge = challenges.begin(
            email=identity.email,
            password="activation test password 123",
            audience=case.audience,
            request_id=uuid4(),
        )
        assert challenge is not None
        seed = case.crypto.open(factor.sealed_secret or "", f"mfa-seed:{factor.id}")
        proved = challenges.prove(
            token=challenge.token.get_secret_value(),
            audience=case.audience,
            code=pyotp.TOTP(seed).at((factor.last_counter + 1) * 30),
            request_id=uuid4(),
        )
        assert proved is not None
        second = returning_service(session, case).complete(
            token=proved.token.get_secret_value(),
            audience=case.audience,
            context=case.context,
            request_id=uuid4(),
        )
        service = engine_service(session, case)
        second_family = second.refresh
        counter = factor.last_counter
        assert isinstance(
            service.rotate(
                token=family.refresh_token.get_secret_value(),
                audience=case.audience,
                request_id=uuid4(),
            ),
            RotatedCredentials,
        )
        assert isinstance(
            service.rotate(
                token=family.refresh_token.get_secret_value(),
                audience=case.audience,
                request_id=uuid4(),
            ),
            RefreshDenied,
        )
        assert resolve_token(
            session, second.token.get_secret_value(), expected_audience=case.audience
        )
        other = session.get(RefreshFamily, second_family.family_id)
        assert other is not None and other.revoked_at is None
        session.refresh(identity)
        session.refresh(factor)
        assert identity.security_version == security_version and factor.last_counter == counter


def test_attachment_post_effect_digest_change_denies_and_rolls_back_new_family(
    pg_engine: Engine, invitation_setup, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy import text

    import uvse_api.domains.iam.sessions.refresh as module

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case = returning_case(session, administrator, ids)
        issued = returning_service(session, case).complete(
            token=case.token, audience=case.audience, context=case.context, request_id=uuid4()
        )
        remove_refresh_fixture(session, issued)
        original = module.enqueue

        def change_digest(current, **kwargs):
            result = original(current, **kwargs)
            current.execute(
                text("UPDATE uvse_session SET token_digest=:digest WHERE id=:id"),
                {"digest": "d" * 64, "id": issued.session_id},
            )
            return result

        monkeypatch.setattr(module, "enqueue", change_digest)
        with pytest.raises(PermissionError):
            engine_service(session, case).attach(
                session_id=issued.session_id, audience=case.audience, request_id=uuid4()
            )
        assert list(session.scalars(select(RefreshFamily))) == []
        assert list(session.scalars(select(RefreshToken))) == []
        assert resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )


def another_proved_session(session: Session, case: ReturningCase):
    """A second actual password/new-TOTP login for the same owner and context."""
    import pyotp

    from uvse_api.domains.iam.authentication.service import LoginChallengeService
    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.domains.iam.mfa.models import MfaFactor

    identity = session.get(Identity, case.user_id)
    factor = session.scalars(select(MfaFactor).where(MfaFactor.user_id == case.user_id)).one()
    assert identity is not None
    challenges = LoginChallengeService(session, case.crypto)
    challenge = challenges.begin(
        email=identity.email,
        password="activation test password 123",
        audience=case.audience,
        request_id=uuid4(),
    )
    assert challenge is not None
    seed = case.crypto.open(factor.sealed_secret or "", f"mfa-seed:{factor.id}")
    proved = challenges.prove(
        token=challenge.token.get_secret_value(),
        audience=case.audience,
        code=pyotp.TOTP(seed).at((factor.last_counter + 1) * 30),
        request_id=uuid4(),
    )
    assert proved is not None
    return returning_service(session, case).complete(
        token=proved.token.get_secret_value(),
        audience=case.audience,
        context=case.context,
        request_id=uuid4(),
    )


def remove_refresh_fixture(session: Session, issued) -> None:
    """Provision an access-only row for trusted attachment tests, never a public exchange."""
    from sqlalchemy import delete

    session.execute(delete(RefreshToken).where(RefreshToken.family_id == issued.refresh.family_id))
    session.execute(delete(RefreshFamily).where(RefreshFamily.id == issued.refresh.family_id))
    session.flush()
