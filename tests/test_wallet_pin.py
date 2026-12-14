"""Standalone PIN policy, session proof and low-entropy guessing controls."""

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
from test_profiles import subject

from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.credentials.service import provision_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.service import MfaService
from uvse_api.domains.iam.profiles.service import save_profile
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import issue_onboarding_session, resolve_token
from uvse_api.infrastructure.security.proofs import ProofProtector

PASSWORD = "private test password only 123"


def setup_subject(session: Session, *, acknowledge: bool = True):
    actor = subject(session)
    provision_password(session, identity_id=actor.user_id, password=PASSWORD, request_id=uuid4())
    issued = issue_onboarding_session(
        session, user_id=actor.user_id, audience=Audience.CLIENT, request_id=uuid4()
    )
    actor = resolve_token(
        session, issued.token.get_secret_value(), expected_audience=Audience.CLIENT
    )
    assert actor is not None
    save_profile(
        session,
        actor=actor,
        first_name="Amina",
        middle_name=None,
        last_name="Member",
        phone="+254712345678",
        expected_revision=0,
        request_id=uuid4(),
    )
    protector = ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "m" * 64)
    mfa = MfaService(session, protector)
    enrollment = mfa.start(actor, request_id=uuid4())
    secret = enrollment.secret.get_secret_value()
    # Fixture enrollment needs the prior counter so later actions can prove a
    # different counter. Pin this setup-only verifier clock to avoid crossing a
    # wall-clock boundary between code calculation and a busy PostgreSQL call.
    # The actual behavior/expiry/concurrency commands below use the real clock.
    setup_clock = session.execute(select(func.clock_timestamp())).scalar_one()
    previous_code = pyotp.TOTP(secret).at(setup_clock - timedelta(seconds=30))
    with patch("uvse_api.domains.iam.mfa.service._clock", return_value=setup_clock):
        bundle = mfa.confirm(
            actor, enrollment_id=enrollment.id, code=previous_code, request_id=uuid4()
        )
    assert bundle is not None
    if acknowledge:
        mfa.acknowledge_recovery(actor, bundle_id=bundle.id, request_id=uuid4())
    return actor, protector, secret


def test_pin_policy_is_ascii_exact_six_and_confirmed() -> None:
    from uvse_api.domains.iam.wallet_pin.service import validate_pin

    validate_pin("102938", "102938")
    for pin, confirmation in (
        ("12345", "12345"),
        ("1234567", "1234567"),
        ("１２３４５６", "１２３４５６"),
        ("123456", "654321"),
        ("12 345", "12 345"),
    ):
        with pytest.raises(ValueError, match="wallet_pin_invalid"):
            validate_pin(pin, confirmation)


def test_pin_create_requires_fresh_totp_and_acknowledged_recovery(pg_engine: Engine) -> None:
    from uvse_api.domains.iam.wallet_pin.service import PinService

    with Session(pg_engine) as session, session.begin():
        actor, protector, _ = setup_subject(session, acknowledge=False)
        pins = PinService(
            session,
            MfaService(session, protector),
            peppers={"v1": SecretStr("p" * 64)},
            active_pepper_version="v1",
        )
        with pytest.raises(PermissionError, match="wallet_pin_security_required"):
            pins.create(actor, pin="102938", confirmation="102938", request_id=uuid4())
        assert not pins.snapshot(actor.user_id).configured


def test_pin_create_retry_and_digest_never_expose_plaintext(pg_engine: Engine) -> None:
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.wallet_pin.models import WalletPin
    from uvse_api.domains.iam.wallet_pin.service import PinService

    with Session(pg_engine) as session, session.begin():
        actor, protector, _ = setup_subject(session)
        pins = PinService(
            session,
            MfaService(session, protector),
            peppers={"v1": SecretStr("p" * 64)},
            active_pepper_version="v1",
        )
        created = pins.create(actor, pin="102938", confirmation="102938", request_id=uuid4())
        again = pins.create(actor, pin="102938", confirmation="102938", request_id=uuid4())
        assert created is not None and again == created
        assert pins.verify(actor, pin="102938", request_id=uuid4())
        row = session.get(WalletPin, actor.user_id)
        assert row is not None and row.password_hash.startswith("$argon2id$")
        assert "102938" not in row.password_hash and "102938" not in repr(created)
        assert (
            session.execute(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.action == "wallet_pin.created")
            ).scalar_one()
            == 1
        )
        assert "102938" not in repr(session.scalars(select(AuditRecord)).all())


def pins_for(session: Session, protector: ProofProtector):
    from uvse_api.domains.iam.wallet_pin.service import PinService

    return PinService(
        session,
        MfaService(session, protector),
        peppers={"v1": SecretStr("p" * 64)},
        active_pepper_version="v1",
    )


def business_subject(session: Session, actor: AuthenticatedActor):
    """Trusted active fixture, not a public activation or business-login bypass."""
    import hashlib
    from secrets import token_urlsafe

    from uvse_api.domains.iam.contracts import SessionPurpose
    from uvse_api.domains.iam.grants.models import PlatformGrant

    identity = session.get(Identity, actor.user_id)
    assert identity is not None
    identity.status = "active"
    identity.activated_at = datetime.now(UTC) - timedelta(seconds=1)
    grant = PlatformGrant(user_id=actor.user_id, status="active")
    session.add(grant)
    session.flush()
    token = token_urlsafe(32)
    record = IdentitySession(
        user_id=actor.user_id,
        token_digest=hashlib.sha256(token.encode()).hexdigest(),
        audience=Audience.ADMIN.value,
        purpose=SessionPurpose.BUSINESS.value,
        security_version=identity.security_version,
        platform_grant_id=grant.id,
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    session.add(record)
    session.flush()
    business = resolve_token(session, token, expected_audience=Audience.ADMIN)
    assert business is not None
    return business, token


def test_pin_create_preserves_security_version_and_cannot_replace_existing_pin(
    pg_engine: Engine,
) -> None:
    with Session(pg_engine) as session, session.begin():
        actor, protector, _ = setup_subject(session)
        identity = session.get(Identity, actor.user_id)
        assert identity is not None
        before = identity.security_version
        service = pins_for(session, protector)
        assert service.create(actor, pin="102938", confirmation="102938", request_id=uuid4())
        assert identity.security_version == before
        assert (
            service.create(actor, pin="908172", confirmation="908172", request_id=uuid4()) is None
        )
        assert service.snapshot(actor.user_id).revision == 1
        assert service.snapshot(actor.user_id).attempts_remaining == 4
        assert service.verify(actor, pin="102938", request_id=uuid4())
        assert not service.verify(actor, pin="908172", request_id=uuid4())


def test_five_failures_persist_lockout_and_expired_lock_reopens_with_fresh_clock(
    pg_engine: Engine,
) -> None:
    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    with Session(pg_engine) as session, session.begin():
        actor, protector, _ = setup_subject(session)
        service = pins_for(session, protector)
        service.create(actor, pin="102938", confirmation="102938", request_id=uuid4())
    with Session(pg_engine) as session, session.begin():
        service = pins_for(session, protector)
        for guess in ("000000", "invalid", "１２３４５６", "12345", "999999"):
            assert not service.verify(actor, pin=guess, request_id=uuid4())
        status = service.snapshot(actor.user_id)
        assert status.attempts_remaining == 0 and 890 <= status.retry_after_seconds <= 900
    with Session(pg_engine) as session, session.begin():
        service = pins_for(session, protector)
        assert not service.verify(actor, pin="102938", request_id=uuid4())
        row = session.get(WalletPin, actor.user_id)
        assert row is not None and row.failed_attempts == 5
        row.locked_until = datetime.now(UTC) - timedelta(seconds=1)
        session.flush()
        assert service.snapshot(actor.user_id).attempts_remaining == 5
        assert service.verify(actor, pin="102938", request_id=uuid4())
        assert row.failed_attempts == 0 and row.locked_until is None


@pytest.mark.parametrize(
    "mode", ["other_session", "recovery", "expired", "factor_revision", "unverified"]
)
def test_pin_setup_requires_actual_current_session_totp_and_account_evidence(
    pg_engine: Engine, mode: str
) -> None:
    from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof, RecoveryCode

    with Session(pg_engine) as session, session.begin():
        actor, protector, _ = setup_subject(session)
        mfa = MfaService(session, protector)
        if mode == "other_session":
            issued = issue_onboarding_session(
                session, user_id=actor.user_id, audience=actor.audience, request_id=uuid4()
            )
            other = resolve_token(
                session, issued.token.get_secret_value(), expected_audience=actor.audience
            )
            assert other is not None
            actor = other
        elif mode == "expired":
            proof = session.get(MfaSessionProof, actor.session_id)
            assert proof is not None
            proof.verified_at -= timedelta(seconds=301)
        elif mode == "factor_revision":
            factor = session.scalars(select(MfaFactor)).one()
            factor.revision += 1
        elif mode == "unverified":
            identity = session.get(Identity, actor.user_id)
            assert identity is not None
            identity.email_verified_at = None
        else:
            # A real accepted recovery proof replaces TOTP and cannot authorize PIN setup.
            recovery = mfa.regenerate_recovery(actor, request_id=uuid4())
            mfa.acknowledge_recovery(actor, bundle_id=recovery.id, request_id=uuid4())
            assert mfa.consume_recovery(
                actor, code=recovery.codes[0].get_secret_value(), request_id=uuid4()
            )
            assert (
                session.scalars(
                    select(RecoveryCode).where(RecoveryCode.consumed_at.is_not(None))
                ).first()
                is not None
            )
        session.flush()
        service = pins_for(session, protector)
        with pytest.raises(PermissionError):
            service.create(actor, pin="102938", confirmation="102938", request_id=uuid4())
        assert not service.snapshot(actor.user_id).configured


@pytest.mark.parametrize("operation", ["change", "reset"])
def test_pin_replacement_needs_real_totp_invalidates_other_sessions_and_proofs(
    pg_engine: Engine, operation: str
) -> None:
    from uvse_api.domains.iam.wallet_pin.models import WalletPin
    from uvse_api.domains.iam.wallet_pin.service import PinService

    with Session(pg_engine) as session, session.begin():
        pending, protector, secret = setup_subject(session)
        service = pins_for(session, protector)
        service.create(pending, pin="102938", confirmation="102938", request_id=uuid4())
        actor, token = business_subject(session, pending)
        other_issued = issue_onboarding_session(
            session, user_id=actor.user_id, audience=Audience.CLIENT, request_id=uuid4()
        )
        mfa = MfaService(session, protector)
        # Proof from the pending bearer is not transferable to the business bearer.
        with pytest.raises(PermissionError, match="wallet_pin_security_required"):
            service.change(
                actor, old_pin="102938", new_pin="908172", confirmation="908172", request_id=uuid4()
            )
        assert mfa.prove(actor, code=pyotp.TOTP(secret).now(), request_id=uuid4())
        identity = session.get(Identity, actor.user_id)
        assert identity is not None
        before = identity.security_version
        rotated = PinService(
            session,
            mfa,
            peppers={"v1": SecretStr("p" * 64), "v2": SecretStr("q" * 64)},
            active_pepper_version="v2",
        )
        assert rotated.verify(actor, pin="102938", request_id=uuid4())
        if operation == "change":
            assert not rotated.change(
                actor, old_pin="000000", new_pin="908172", confirmation="908172", request_id=uuid4()
            )
            assert rotated.change(
                actor, old_pin="102938", new_pin="908172", confirmation="908172", request_id=uuid4()
            )
        else:
            assert not rotated.reset(
                actor,
                password="wrong password",
                new_pin="908172",
                confirmation="908172",
                request_id=uuid4(),
            )
            assert rotated.reset(
                actor,
                password=PASSWORD,
                new_pin="908172",
                confirmation="908172",
                request_id=uuid4(),
            )
        assert identity.security_version == before + 1
        row = session.get(WalletPin, actor.user_id)
        assert row is not None and row.revision == 2 and row.pepper_version == "v2"
        assert resolve_token(session, token, expected_audience=Audience.ADMIN) == actor
        assert (
            resolve_token(
                session, other_issued.token.get_secret_value(), expected_audience=Audience.CLIENT
            )
            is None
        )
        assert not mfa.require_recent(actor)
        assert rotated.verify(actor, pin="908172", request_id=uuid4())
        assert not rotated.verify(actor, pin="102938", request_id=uuid4())
        with pytest.raises(PermissionError, match="wallet_pin_security_required"):
            rotated.reset(
                actor,
                password=PASSWORD,
                new_pin="112233",
                confirmation="112233",
                request_id=uuid4(),
            )


def test_pepper_config_and_user_binding_are_explicit_without_exposing_secret_material() -> None:
    from uvse_api.domains.iam.wallet_pin.service import PinService

    protector = ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "m" * 64)
    with Session() as session:
        mfa = MfaService(session, protector)
        for peppers, active in (
            ({}, "v1"),
            ({"v1": SecretStr("short")}, "v1"),
            ({"bad version": SecretStr("p" * 64)}, "bad version"),
        ):
            with pytest.raises(ValueError, match="wallet_pin_configuration_required"):
                PinService(session, mfa, peppers=peppers, active_pepper_version=active)
        service = pins_for(session, protector)
        first, second = uuid4(), uuid4()
        assert service._digest(first, "102938", "v1") != service._digest(second, "102938", "v1")
        with pytest.raises(ValueError, match="wallet_pin_key_unavailable"):
            service._digest(first, "102938", "missing")


def test_pin_write_and_failed_attempt_rollback_if_mandatory_effect_fails(
    pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    from uvse_api.domains.iam.wallet_pin import service as module
    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("test_late_effect_failure")

    with Session(pg_engine) as session, session.begin():
        actor, protector, _ = setup_subject(session)
        service = pins_for(session, protector)
        with monkeypatch.context() as patch:
            patch.setattr(module, "enqueue", fail)
            with pytest.raises(RuntimeError, match="test_late_effect_failure"):
                service.create(actor, pin="102938", confirmation="102938", request_id=uuid4())
        assert not service.snapshot(actor.user_id).configured
        service.create(actor, pin="102938", confirmation="102938", request_id=uuid4())
        with monkeypatch.context() as patch:
            patch.setattr(module, "enqueue", fail)
            with pytest.raises(RuntimeError, match="test_late_effect_failure"):
                service.verify(actor, pin="000000", request_id=uuid4())
        row = session.get(WalletPin, actor.user_id)
        assert row is not None and row.failed_attempts == 0 and row.revision == 1


@pytest.mark.parametrize("operation", ["create", "verify"])
def test_pin_rechecks_session_expiry_after_blocking_pin_row_wait(
    pg_engine: Engine, operation: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import monotonic, sleep

    from sqlalchemy import text

    from uvse_api.domains.iam.wallet_pin import service as wallet_pin_service
    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    with Session(pg_engine) as session, session.begin():
        actor, protector, _ = setup_subject(session)
        service = pins_for(session, protector)
        service.create(actor, pin="102938", confirmation="102938", request_id=uuid4())
    entered = Event()
    session_expired = Event()
    pids: list[int] = []
    actual_onboarding_subject = wallet_pin_service.lock_onboarding_subject

    def expire_after_pin_wait(
        session: Session, actor: AuthenticatedActor, *, require_verified: bool = False
    ) -> Identity:
        if session_expired.is_set():
            raise PermissionError("onboarding_subject_denied")
        return actual_onboarding_subject(session, actor, require_verified=require_verified)

    # The real resolver validates the request before the lock wait; once the
    # worker is observed waiting on the PIN row, simulate that the session expired.
    # This keeps the regression deterministic under xdist without a wall-clock race.
    monkeypatch.setattr(wallet_pin_service, "lock_onboarding_subject", expire_after_pin_wait)

    def command() -> bool:
        with Session(pg_engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '35s'"))
            pids.append(session.execute(select(func.pg_backend_pid())).scalar_one())
            entered.set()
            service = pins_for(session, protector)
            try:
                if operation == "create":
                    service.create(actor, pin="000000", confirmation="000000", request_id=uuid4())
                else:
                    service.verify(actor, pin="000000", request_id=uuid4())
            except PermissionError:
                return False
            return True

    with ThreadPoolExecutor(max_workers=1) as pool:
        with pg_engine.begin() as blocker:
            blocker.execute(
                select(WalletPin).where(WalletPin.user_id == actor.user_id).with_for_update()
            )
            future = pool.submit(command)
            assert entered.wait(timeout=5)
            deadline = monotonic() + 30
            with pg_engine.connect() as monitor:
                while True:
                    waiting = monitor.execute(
                        text("SELECT wait_event_type,query FROM pg_stat_activity WHERE pid=:pid"),
                        {"pid": pids[0]},
                    ).one()
                    if waiting[0] == "Lock" and "uvse_wallet_pin" in waiting[1]:
                        break
                    assert monotonic() < deadline
                    monitor.rollback()
                    sleep(0.01)
                session_expired.set()
        assert future.result(timeout=40) is False
    with Session(pg_engine) as session:
        row = session.get(WalletPin, actor.user_id)
        assert row is not None and row.revision == 1 and row.failed_attempts == 0


@pytest.mark.parametrize("same_pin", [True, False])
def test_parallel_pin_creates_never_overwrite_first_credential(
    pg_engine: Engine, same_pin: bool
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    with Session(pg_engine) as session, session.begin():
        actor, protector, _ = setup_subject(session)
    barrier = Barrier(2)

    def command(index: int) -> bool:
        with Session(pg_engine) as session, session.begin():
            barrier.wait(timeout=8)
            pin = "102938" if same_pin or index == 0 else "908172"
            return (
                pins_for(session, protector).create(
                    actor, pin=pin, confirmation=pin, request_id=uuid4()
                )
                is not None
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(command, index) for index in range(2)]
        results = sorted(future.result(timeout=15) for future in futures)
    assert results == ([True, True] if same_pin else [False, True])
    with Session(pg_engine) as session:
        row = session.get(WalletPin, actor.user_id)
        assert row is not None and row.revision == 1
        assert (
            session.execute(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.action == "wallet_pin.created")
            ).scalar_one()
            == 1
        )


@pytest.mark.parametrize("operation", ["create", "change", "reset"])
def test_pin_rechecks_totp_freshness_after_blocking_pin_row_wait(
    pg_engine: Engine, operation: str
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import monotonic, sleep

    from sqlalchemy import text

    from uvse_api.domains.iam.mfa.models import MfaSessionProof
    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    with Session(pg_engine) as session, session.begin():
        actor, protector, secret = setup_subject(session)
        service = pins_for(session, protector)
        service.create(actor, pin="102938", confirmation="102938", request_id=uuid4())
        if operation != "create":
            actor, _ = business_subject(session, actor)
            assert MfaService(session, protector).prove(
                actor, code=pyotp.TOTP(secret).now(), request_id=uuid4()
            )
        proof = session.get(MfaSessionProof, actor.session_id)
        assert proof is not None
        proof.verified_at = session.execute(select(func.clock_timestamp())).scalar_one()
        identity = session.get(Identity, actor.user_id)
        assert identity is not None
        security_version = identity.security_version
    entered = Event()
    pids: list[int] = []

    def command() -> bool:
        with Session(pg_engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '20s'"))
            pids.append(session.execute(select(func.pg_backend_pid())).scalar_one())
            entered.set()
            service = pins_for(session, protector)
            try:
                if operation == "create":
                    service.create(actor, pin="908172", confirmation="908172", request_id=uuid4())
                elif operation == "change":
                    service.change(
                        actor,
                        old_pin="102938",
                        new_pin="908172",
                        confirmation="908172",
                        request_id=uuid4(),
                    )
                else:
                    service.reset(
                        actor,
                        password=PASSWORD,
                        new_pin="908172",
                        confirmation="908172",
                        request_id=uuid4(),
                    )
            except PermissionError:
                return False
            return True

    with ThreadPoolExecutor(max_workers=1) as pool:
        with pg_engine.begin() as blocker:
            blocker.execute(
                select(WalletPin).where(WalletPin.user_id == actor.user_id).with_for_update()
            )
            future = pool.submit(command)
            assert entered.wait(timeout=5)
            deadline = monotonic() + 16
            with pg_engine.connect() as monitor:
                while True:
                    waiting = monitor.execute(
                        text("SELECT wait_event_type,query FROM pg_stat_activity WHERE pid=:pid"),
                        {"pid": pids[0]},
                    ).one()
                    if waiting[0] == "Lock" and "uvse_wallet_pin" in waiting[1]:
                        break
                    assert monotonic() < deadline
                    monitor.rollback()
                    sleep(0.01)
                updated = monitor.execute(
                    text(
                        "UPDATE uvse_mfa_session_proof "
                        "SET verified_at = clock_timestamp() - INTERVAL '301 seconds' "
                        "WHERE session_id = :session_id"
                    ),
                    {"session_id": actor.session_id},
                )
                assert updated.rowcount == 1
                monitor.commit()
        assert future.result(timeout=22) is False
    with Session(pg_engine) as session:
        row = session.get(WalletPin, actor.user_id)
        identity = session.get(Identity, actor.user_id)
        assert row is not None and row.revision == 1 and row.failed_attempts == 0
        assert identity is not None and identity.security_version == security_version


@pytest.mark.parametrize("prerequisite", ["profile", "legal", "revoked", "suspended", "user"])
def test_pin_create_fails_closed_when_real_subject_prerequisites_are_missing(
    pg_engine: Engine, prerequisite: str
) -> None:
    from dataclasses import replace

    from uvse_api.domains.compliance.contracts import LegalDocumentType
    from uvse_api.domains.compliance.service import publish_document
    from uvse_api.domains.iam.profiles.models import Profile

    with Session(pg_engine) as session, session.begin():
        actor, protector, _ = setup_subject(session)
        actual_user_id = actor.user_id
        if prerequisite == "profile":
            profile = session.get(Profile, actor.user_id)
            assert profile is not None
            session.delete(profile)
        elif prerequisite == "legal":
            publish_document(
                session,
                document_type=LegalDocumentType.PRIVACY_POLICY,
                version="test-2",
                title="Updated privacy",
                content="Updated privacy fixture content",
                operator_id=uuid4(),
                reason_code="test_fixture",
                request_id=uuid4(),
            )
        elif prerequisite == "revoked":
            record = session.get(IdentitySession, actor.session_id)
            assert record is not None
            record.revoked_at = datetime.now(UTC)
        elif prerequisite == "suspended":
            identity = session.get(Identity, actor.user_id)
            assert identity is not None
            identity.status = "suspended"
        else:
            actor = replace(actor, user_id=uuid4())
        session.flush()
        service = pins_for(session, protector)
        with pytest.raises((PermissionError, ValueError)):
            service.create(actor, pin="102938", confirmation="102938", request_id=uuid4())
        assert not service.snapshot(actual_user_id).configured


def test_concurrent_wrong_pin_guesses_share_one_persistent_attempt_budget(
    pg_engine: Engine,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    with Session(pg_engine) as session, session.begin():
        actor, protector, _ = setup_subject(session)
        pins_for(session, protector).create(
            actor, pin="102938", confirmation="102938", request_id=uuid4()
        )
    barrier = Barrier(6)

    def command() -> bool:
        with Session(pg_engine) as session, session.begin():
            barrier.wait(timeout=8)
            return pins_for(session, protector).verify(actor, pin="000000", request_id=uuid4())

    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = [pool.submit(command) for _ in range(6)]
        assert [future.result(timeout=15) for future in futures] == [False] * 6
    with Session(pg_engine) as session:
        row = session.get(WalletPin, actor.user_id)
        assert row is not None and row.failed_attempts == 5 and row.locked_until is not None
        assert (
            session.execute(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.action == "wallet_pin.verification_failed")
            ).scalar_one()
            == 4
        )
        assert (
            session.execute(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.action == "wallet_pin.locked")
            ).scalar_one()
            == 1
        )


@pytest.mark.parametrize("operation", ["change", "reset"])
def test_pin_replacement_rolls_back_hash_revision_and_security_version_on_effect_failure(
    pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.wallet_pin import service as module
    from uvse_api.domains.iam.wallet_pin.models import WalletPin
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    original_enqueue = module.enqueue

    def fail_replacement(
        session: Session,
        *,
        audit: AuditRecord,
        event_type: str,
        resource_type: str,
        resource_id: UUID,
        available_at: datetime | None = None,
    ) -> OutboxEvent:
        if event_type in {"wallet_pin.changed", "wallet_pin.reset"}:
            raise RuntimeError("test_late_replacement_failure")
        return original_enqueue(
            session,
            audit=audit,
            event_type=event_type,
            resource_type=resource_type,
            resource_id=resource_id,
            available_at=available_at,
        )

    with Session(pg_engine) as session, session.begin():
        pending, protector, secret = setup_subject(session)
        service = pins_for(session, protector)
        service.create(pending, pin="102938", confirmation="102938", request_id=uuid4())
        actor, _ = business_subject(session, pending)
        mfa = MfaService(session, protector)
        assert mfa.prove(actor, code=pyotp.TOTP(secret).now(), request_id=uuid4())
        identity = session.get(Identity, actor.user_id)
        row = session.get(WalletPin, actor.user_id)
        assert identity is not None and row is not None
        old_version, old_hash = identity.security_version, row.password_hash
        with monkeypatch.context() as patch:
            patch.setattr(module, "enqueue", fail_replacement)
            with pytest.raises(RuntimeError, match="test_late_replacement_failure"):
                if operation == "change":
                    service.change(
                        actor,
                        old_pin="102938",
                        new_pin="908172",
                        confirmation="908172",
                        request_id=uuid4(),
                    )
                else:
                    service.reset(
                        actor,
                        password=PASSWORD,
                        new_pin="908172",
                        confirmation="908172",
                        request_id=uuid4(),
                    )
        assert row.password_hash == old_hash and row.revision == 1
        assert identity.security_version == old_version
        record = session.get(IdentitySession, actor.session_id, populate_existing=True)
        assert record is not None and record.security_version == old_version
        assert mfa.require_recent(actor)
        assert service.verify(actor, pin="102938", request_id=uuid4())


@pytest.mark.parametrize(
    "invalid", ["revision", "attempts", "missing_lock", "extra_lock", "version"]
)
def test_pin_database_constraints_reject_inconsistent_security_state(
    pg_engine: Engine, invalid: str
) -> None:
    from sqlalchemy.exc import IntegrityError

    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    with Session(pg_engine) as session, session.begin():
        actor = subject(session)
        with pytest.raises(IntegrityError), session.begin_nested():
            session.add(
                WalletPin(
                    user_id=actor.user_id,
                    password_hash="test_invalid_row_never_committed",
                    pepper_version="bad version" if invalid == "version" else "v1",
                    revision=0 if invalid == "revision" else 1,
                    failed_attempts=(
                        6 if invalid == "attempts" else 5 if invalid == "missing_lock" else 0
                    ),
                    locked_until=datetime.now(UTC) if invalid == "extra_lock" else None,
                )
            )
            session.flush()
        assert session.get(WalletPin, actor.user_id) is None


@pytest.mark.parametrize("operation", ["change", "reset"])
def test_pin_replacement_proof_expiry_during_effects_rolls_back(
    pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, operation: str
) -> None:
    from uvse_api.domains.iam.mfa.models import MfaSessionProof
    from uvse_api.domains.iam.wallet_pin import service as module
    from uvse_api.domains.iam.wallet_pin.models import WalletPin

    original_enqueue = module.enqueue
    original_clock = module._clock
    effects_written = False
    replacement_event = "wallet_pin.changed" if operation == "change" else "wallet_pin.reset"

    def enqueue(session, **kwargs):
        nonlocal effects_written
        result = original_enqueue(session, **kwargs)
        if kwargs["event_type"] == replacement_event:
            effects_written = True
        return result

    def clock(session):
        current = original_clock(session)
        return max(current, expires_at) if effects_written else current

    with Session(pg_engine) as session, session.begin():
        pending, protector, secret = setup_subject(session)
        service = pins_for(session, protector)
        service.create(pending, pin="102938", confirmation="102938", request_id=uuid4())
        actor, _ = business_subject(session, pending)
        mfa = MfaService(session, protector)
        assert mfa.prove(actor, code=pyotp.TOTP(secret).now(), request_id=uuid4())
        proof = session.get(MfaSessionProof, actor.session_id)
        assert proof
        expires_at = proof.verified_at + timedelta(seconds=300)
        row = session.get(WalletPin, actor.user_id)
        identity = session.get(Identity, actor.user_id)
        assert row and identity
        old_hash, old_sv = row.password_hash, identity.security_version
        with monkeypatch.context() as patch:
            patch.setattr(module, "enqueue", enqueue)
            patch.setattr(module, "_clock", clock)
            with pytest.raises(PermissionError, match="wallet_pin_security_required"):
                if operation == "change":
                    service.change(
                        actor,
                        old_pin="102938",
                        new_pin="908172",
                        confirmation="908172",
                        request_id=uuid4(),
                    )
                else:
                    service.reset(
                        actor,
                        password=PASSWORD,
                        new_pin="908172",
                        confirmation="908172",
                        request_id=uuid4(),
                    )
        assert effects_written
        assert (
            row.password_hash == old_hash
            and row.revision == 1
            and identity.security_version == old_sv
        )
