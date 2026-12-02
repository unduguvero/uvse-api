"""Real authenticator vectors and PostgreSQL proof/recovery lifecycle boundaries."""

import base64
import json
import os
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, unquote, urlsplit
from uuid import uuid4

import pyotp
import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_profiles import subject

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof, RecoveryBundle, RecoveryCode
from uvse_api.domains.iam.mfa.service import (
    MfaService,
    new_totp_provisioning_uri,
    read_mfa_snapshot,
    totp_counter,
)
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import issue_onboarding_session, resolve_token
from uvse_api.infrastructure.security.proofs import ProofProtector


def test_new_totp_issuer_preserves_existing_secret_verification() -> None:
    secret = "JBSWY3DPEHPK3PXP"
    account_name = "member+test@example.test"
    uri = new_totp_provisioning_uri(secret, account_name)
    parsed_uri = urlsplit(uri.get_secret_value())

    assert parsed_uri.scheme == "otpauth"
    assert unquote(parsed_uri.path.removeprefix("/")) == f"UVSE:{account_name}"
    assert parse_qs(parsed_uri.query)["issuer"] == ["UVSE"]
    assert "otpauth" not in repr(uri)

    legacy_uri = pyotp.TOTP(secret).provisioning_uri(name=account_name, issuer_name="Undugu Vero")
    assert parse_qs(urlsplit(legacy_uri).query)["issuer"] == ["Undugu Vero"]
    code = pyotp.TOTP(secret).at(30)
    assert totp_counter(secret, code, 30) == 1


def test_rfc6238_sha1_vector_uses_supported_totp_library() -> None:
    # RFC 6238 Appendix B SHA-1 seed, 8-digit vectors; app configuration uses six.
    assert totp_counter("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "94287082", 59, digits=8) == 1
    assert (
        totp_counter("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "07081804", 1111111109, digits=8)
        == 37037036
    )
    assert totp_counter("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "12345678", 59, digits=8) is None


@pytest.fixture
def crypto() -> ProofProtector:
    return ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "m" * 64)


def enroll(session: Session, crypto: ProofProtector):
    actor = subject(session)
    service = MfaService(session, crypto)
    issued = service.start(actor, request_id=uuid4())
    secret = issued.secret.get_secret_value()
    code = pyotp.TOTP(secret).now()
    recovery = service.confirm(actor, enrollment_id=issued.id, code=code, request_id=uuid4())
    assert recovery is not None
    return actor, issued, recovery, code


def another_session(session: Session, actor: AuthenticatedActor) -> AuthenticatedActor:
    issued = issue_onboarding_session(
        session, user_id=actor.user_id, audience=actor.audience, request_id=uuid4()
    )
    other = resolve_token(
        session, issued.token.get_secret_value(), expected_audience=actor.audience
    )
    assert other is not None
    return other


def test_real_enrollment_single_use_current_session_and_safe_evidence(
    pg_engine: Engine, crypto: ProofProtector
) -> None:
    with Session(pg_engine) as session, session.begin():
        actor, issued, recovery, code = enroll(session, crypto)
        service = MfaService(session, crypto)
        assert len(recovery.codes) == 10
        assert len({value.get_secret_value() for value in recovery.codes}) == 10
        assert service.require_recent(actor)
        snapshot = read_mfa_snapshot(session, actor.user_id)
        assert snapshot == service.snapshot(actor.user_id)
        assert snapshot.totp_verified and not snapshot.recovery_codes_acknowledged
        assert snapshot.recovery_remaining == 10 and snapshot.revision == 2
        with pytest.raises(ValueError, match="mfa_already_configured"):
            service.start(actor, request_id=uuid4())
        assert (
            service.confirm(actor, enrollment_id=issued.id, code=code, request_id=uuid4()) is None
        )
        assert not service.prove(actor, code=code, request_id=uuid4())
        second = another_session(session, actor)
        assert not service.require_recent(second)
        with pytest.raises(PermissionError, match="mfa_recent_proof_required"):
            service.acknowledge_recovery(second, bundle_id=recovery.id, request_id=uuid4())
        assert service.acknowledge_recovery(actor, bundle_id=recovery.id, request_id=uuid4())
        assert not service.acknowledge_recovery(actor, bundle_id=recovery.id, request_id=uuid4())
        assert service.snapshot(actor.user_id).recovery_codes_acknowledged
        factor = session.scalars(select(MfaFactor)).one()
        assert factor.sealed_secret and issued.secret.get_secret_value() not in factor.sealed_secret
        assert "secret" not in repr(snapshot) and "otpauth" not in repr(snapshot)
        records = session.scalars(select(AuditRecord)).all()
        evidence = json.dumps([record.details for record in records])
        for value in (
            issued.secret.get_secret_value(),
            code,
            *[value.get_secret_value() for value in recovery.codes],
        ):
            assert value not in evidence
        assert all(
            row.digest not in {value.get_secret_value() for value in recovery.codes}
            for row in session.scalars(select(RecoveryCode))
        )
        identity = session.get(Identity, actor.user_id)
        assert identity is not None and identity.status == "pending"


def test_recovery_is_acknowledged_single_use_and_not_a_fresh_totp_proof(
    pg_engine: Engine, crypto: ProofProtector
) -> None:
    with Session(pg_engine) as session, session.begin():
        actor, _, recovery, _ = enroll(session, crypto)
        service = MfaService(session, crypto)
        value = recovery.codes[0].get_secret_value()
        assert not service.consume_recovery(actor, code=value, request_id=uuid4())
        service.acknowledge_recovery(actor, bundle_id=recovery.id, request_id=uuid4())
    with Session(pg_engine) as session, session.begin():
        service = MfaService(session, crypto)
        assert service.consume_recovery(actor, code=value, request_id=uuid4())
        assert not service.require_recent(actor)
        assert service.require_recent(actor, allow_recovery=True)
        with pytest.raises(PermissionError, match="mfa_recent_proof_required"):
            service.regenerate_recovery(actor, request_id=uuid4())
        assert not service.consume_recovery(actor, code=value, request_id=uuid4())
        assert service.snapshot(actor.user_id).recovery_remaining == 9


def test_bundle_replacement_requires_totp_and_invalidates_old_acknowledgement(
    pg_engine: Engine, crypto: ProofProtector
) -> None:
    with Session(pg_engine) as session, session.begin():
        actor, _, recovery, _ = enroll(session, crypto)
        service = MfaService(session, crypto)
        service.acknowledge_recovery(actor, bundle_id=recovery.id, request_id=uuid4())
        replacement = service.regenerate_recovery(actor, request_id=uuid4())
        assert replacement.id != recovery.id
        assert not service.snapshot(actor.user_id).recovery_codes_acknowledged
        assert not service.consume_recovery(
            actor, code=recovery.codes[0].get_secret_value(), request_id=uuid4()
        )
        service.acknowledge_recovery(actor, bundle_id=replacement.id, request_id=uuid4())
        assert not service.consume_recovery(
            actor, code=recovery.codes[0].get_secret_value(), request_id=uuid4()
        )
        assert service.consume_recovery(
            actor, code=replacement.codes[0].get_secret_value(), request_id=uuid4()
        )
        old = session.get(RecoveryBundle, recovery.id)
        assert old is not None and old.invalidated_at is not None


@pytest.mark.parametrize("mode", ["expiry", "cancel", "guesses"])
def test_pending_enrollment_expiry_cancel_and_guess_limits_persist(
    pg_engine: Engine, crypto: ProofProtector, mode: str
) -> None:
    with Session(pg_engine) as session, session.begin():
        actor = subject(session)
        service = MfaService(session, crypto)
        issued = service.start(actor, request_id=uuid4())
        secret = issued.secret.get_secret_value()
        row = session.scalars(select(MfaFactor)).one()
        if mode == "expiry":
            row.created_at -= timedelta(minutes=11)
            row.expires_at -= timedelta(minutes=11)
            session.flush()
        elif mode == "cancel":
            assert service.cancel(actor, enrollment_id=issued.id, request_id=uuid4())
        else:
            correct = pyotp.TOTP(secret).now()
            wrong = "000000" if correct != "000000" else "999999"
            for _ in range(5):
                assert (
                    service.confirm(actor, enrollment_id=issued.id, code=wrong, request_id=uuid4())
                    is None
                )
    with Session(pg_engine) as session, session.begin():
        service = MfaService(session, crypto)
        assert (
            service.confirm(
                actor, enrollment_id=issued.id, code=pyotp.TOTP(secret).now(), request_id=uuid4()
            )
            is None
        )
        row = session.scalars(select(MfaFactor)).one()
        assert row.state == "cancelled" and row.sealed_secret is None
        assert not service.snapshot(actor.user_id).totp_verified


def test_restart_rotates_enrollment_id_and_never_accepts_old_enrollment_request(
    pg_engine: Engine, crypto: ProofProtector
) -> None:
    with Session(pg_engine) as session, session.begin():
        actor = subject(session)
        service = MfaService(session, crypto)
        issued = service.start(actor, request_id=uuid4())
        with pytest.raises(ValueError, match="mfa_cooldown"):
            service.start(actor, request_id=uuid4())
        row = session.scalars(select(MfaFactor)).one()
        row.created_at -= timedelta(seconds=61)
        replacement = service.start(actor, request_id=uuid4())
        assert issued.id != replacement.id
        assert issued.secret.get_secret_value() != replacement.secret.get_secret_value()
        assert (
            service.confirm(
                actor,
                enrollment_id=issued.id,
                code=pyotp.TOTP(replacement.secret.get_secret_value()).now(),
                request_id=uuid4(),
            )
            is None
        )
        with pytest.raises(PermissionError):
            service.cancel(actor, enrollment_id=issued.id, request_id=uuid4())
        second = another_session(session, actor)
        assert (
            service.confirm(
                second,
                enrollment_id=replacement.id,
                code=pyotp.TOTP(replacement.secret.get_secret_value()).now(),
                request_id=uuid4(),
            )
            is None
        )


@pytest.mark.parametrize(
    "change", ["audience", "subject", "session", "version", "revoked", "suspended"]
)
def test_forged_or_changed_actor_cannot_enroll_or_reuse_fresh_proof(
    pg_engine: Engine, crypto: ProofProtector, change: str
) -> None:
    with Session(pg_engine) as session, session.begin():
        actor, _, _, _ = enroll(session, crypto)
        service = MfaService(session, crypto)
        if change == "audience":
            actor = replace(actor, audience=Audience.ADMIN)
        elif change == "subject":
            actor = replace(actor, user_id=uuid4())
        elif change == "session":
            actor = replace(actor, session_id=uuid4())
        elif change == "version":
            identity = session.get(Identity, actor.user_id)
            assert identity is not None
            identity.security_version += 1
        elif change == "revoked":
            record = session.get(IdentitySession, actor.session_id)
            assert record is not None
            record.revoked_at = datetime.now(UTC)
        else:
            identity = session.get(Identity, actor.user_id)
            assert identity is not None
            identity.status = "suspended"
        session.flush()
        with pytest.raises(PermissionError):
            service.require_recent(actor)


def test_recent_proof_expires_and_factor_revision_change_invalidates_it(
    pg_engine: Engine, crypto: ProofProtector
) -> None:
    with Session(pg_engine) as session, session.begin():
        actor, _, _, _ = enroll(session, crypto)
        service = MfaService(session, crypto)
        proof = session.get(MfaSessionProof, actor.session_id)
        assert proof is not None
        assert service.require_recent(actor)
        proof.verified_at -= timedelta(seconds=301)
        session.flush()
        assert not service.require_recent(actor)
        proof.verified_at = datetime.now(UTC)
        factor = session.scalars(select(MfaFactor)).one()
        factor.revision += 1
        session.flush()
        assert not service.require_recent(actor)


def test_verified_factor_guess_lockout_survives_session_restart(
    pg_engine: Engine, crypto: ProofProtector
) -> None:
    with Session(pg_engine) as session, session.begin():
        actor, issued, _, _ = enroll(session, crypto)
        secret = issued.secret.get_secret_value()
        service = MfaService(session, crypto)
        wrong = "000000" if pyotp.TOTP(secret).now() != "000000" else "999999"
        for _ in range(5):
            assert not service.prove(actor, code=wrong, request_id=uuid4())
    with Session(pg_engine) as session, session.begin():
        factor = session.scalars(select(MfaFactor)).one()
        assert factor.attempts == 5 and factor.locked_until is not None
        assert not MfaService(session, crypto).prove(
            actor, code=pyotp.TOTP(secret).at((factor.last_counter + 1) * 30), request_id=uuid4()
        )
        factor.locked_until = datetime.now(UTC) - timedelta(seconds=1)
        session.flush()
        assert MfaService(session, crypto).prove(
            actor, code=pyotp.TOTP(secret).at((factor.last_counter + 1) * 30), request_id=uuid4()
        )


def test_concurrent_same_counter_is_consumed_once(
    pg_engine: Engine, crypto: ProofProtector
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    with Session(pg_engine) as session, session.begin():
        actor, issued, _, _ = enroll(session, crypto)
        factor = session.scalars(select(MfaFactor)).one()
        code = pyotp.TOTP(issued.secret.get_secret_value()).at((factor.last_counter + 1) * 30)
    barrier = Barrier(2)

    def prove() -> bool:
        with Session(pg_engine) as session, session.begin():
            barrier.wait(timeout=10)
            return MfaService(session, crypto).prove(actor, code=code, request_id=uuid4())

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(prove) for _ in range(2)]
        assert sorted(future.result(timeout=20) for future in futures) == [False, True]


@pytest.mark.parametrize("operation", ["start", "cancel", "confirm", "prove", "recent", "recovery"])
def test_mfa_rechecks_session_expiry_after_factor_wait_before_denial_or_proof(
    pg_engine: Engine, crypto: ProofProtector, operation: str
) -> None:
    from sqlalchemy import text

    class SlowFactor(MfaService):
        def _factor(self, user_id, *, lock=True):
            row = super()._factor(user_id, lock=lock)
            self.session.execute(text("SELECT pg_sleep(0.6)"))
            return row

    with Session(pg_engine) as session, session.begin():
        actor = subject(session)
        service = MfaService(session, crypto)
        issued = service.start(actor, request_id=uuid4())
        if operation == "cancel":
            service.cancel(actor, enrollment_id=issued.id, request_id=uuid4())
        elif operation in {"prove", "recent", "recovery"}:
            recovery = service.confirm(
                actor,
                enrollment_id=issued.id,
                code=pyotp.TOTP(issued.secret.get_secret_value()).now(),
                request_id=uuid4(),
            )
            assert recovery is not None
            if operation == "recovery":
                service.acknowledge_recovery(actor, bundle_id=recovery.id, request_id=uuid4())
        record = session.get(IdentitySession, actor.session_id)
        assert record is not None
        record.expires_at = datetime.now(UTC) + timedelta(seconds=0.4)
        actor = replace(actor, expires_at=record.expires_at)
        session.flush()
        delayed = SlowFactor(session, crypto)
        with pytest.raises(PermissionError):
            if operation == "start":
                delayed.start(actor, request_id=uuid4())
            elif operation == "cancel":
                delayed.cancel(actor, enrollment_id=issued.id, request_id=uuid4())
            elif operation == "confirm":
                delayed.confirm(actor, enrollment_id=issued.id, code="invalid", request_id=uuid4())
            elif operation == "prove":
                delayed.prove(actor, code="invalid", request_id=uuid4())
            elif operation == "recent":
                delayed.require_recent(actor)
            else:
                delayed.consume_recovery(actor, code="invalid", request_id=uuid4())
        factor = session.scalars(select(MfaFactor)).one()
        assert factor.attempts == 0


def test_late_notification_failure_rolls_back_enrollment_proof_and_recovery(
    pg_engine: Engine, crypto: ProofProtector, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy import func

    from uvse_api.domains.iam.mfa import service as module

    with Session(pg_engine) as session, session.begin():
        actor = subject(session)
        service = MfaService(session, crypto)
        issued = service.start(actor, request_id=uuid4())
        code = pyotp.TOTP(issued.secret.get_secret_value()).now()
        before = session.execute(select(func.count()).select_from(AuditRecord)).scalar_one()

        def fail(*args: object, **kwargs: object) -> None:
            raise RuntimeError("test_notify_failed")

        with monkeypatch.context() as patch:
            patch.setattr(module, "enqueue", fail)
            with pytest.raises(RuntimeError, match="test_notify_failed"):
                service.confirm(actor, enrollment_id=issued.id, code=code, request_id=uuid4())
        factor = session.scalars(select(MfaFactor)).one()
        assert factor.state == "pending" and factor.last_counter == -1
        assert session.get(MfaSessionProof, actor.session_id) is None
        assert session.execute(select(func.count()).select_from(RecoveryBundle)).scalar_one() == 0
        assert session.execute(select(func.count()).select_from(RecoveryCode)).scalar_one() == 0
        assert session.execute(select(func.count()).select_from(AuditRecord)).scalar_one() == before
        assert service.confirm(actor, enrollment_id=issued.id, code=code, request_id=uuid4())


def test_concurrent_recovery_code_is_consumed_once(
    pg_engine: Engine, crypto: ProofProtector
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    with Session(pg_engine) as session, session.begin():
        actor, _, recovery, _ = enroll(session, crypto)
        MfaService(session, crypto).acknowledge_recovery(
            actor, bundle_id=recovery.id, request_id=uuid4()
        )
        code = recovery.codes[0].get_secret_value()
    barrier = Barrier(2)

    def consume() -> bool:
        with Session(pg_engine) as session, session.begin():
            barrier.wait(timeout=10)
            return MfaService(session, crypto).consume_recovery(
                actor, code=code, request_id=uuid4()
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(consume) for _ in range(2)]
        assert sorted(future.result(timeout=20) for future in futures) == [False, True]


def test_expiry_during_failed_attempt_effects_rolls_back_attempt_and_denied_audit(
    pg_engine: Engine, crypto: ProofProtector
) -> None:
    from sqlalchemy import func, text

    class SlowDenial(MfaService):
        def _effects(self, *args, **kwargs):
            super()._effects(*args, **kwargs)
            self.session.execute(text("SELECT pg_sleep(0.6)"))

    with Session(pg_engine) as session, session.begin():
        actor, _, _, _ = enroll(session, crypto)
        record = session.get(IdentitySession, actor.session_id)
        assert record is not None
        record.expires_at = datetime.now(UTC) + timedelta(seconds=0.4)
        actor = replace(actor, expires_at=record.expires_at)
        session.flush()
        before = session.execute(select(func.count()).select_from(AuditRecord)).scalar_one()
        with pytest.raises(PermissionError):
            SlowDenial(session, crypto).prove(actor, code="invalid", request_id=uuid4())
        factor = session.scalars(select(MfaFactor)).one()
        assert factor.attempts == 0
        assert session.execute(select(func.count()).select_from(AuditRecord)).scalar_one() == before


def test_recent_proof_rechecks_expiry_after_real_blocking_factor_lock(
    pg_engine: Engine, crypto: ProofProtector
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import monotonic, sleep

    from sqlalchemy import func, text

    with Session(pg_engine) as session, session.begin():
        actor, _, _, _ = enroll(session, crypto)
        record = session.get(IdentitySession, actor.session_id)
        assert record is not None
        record.expires_at = datetime.now(UTC) + timedelta(seconds=2)
        actor = replace(actor, expires_at=record.expires_at)
    entered = Event()
    pids: list[int] = []

    def read() -> bool:
        with Session(pg_engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '8s'"))
            pids.append(session.execute(select(func.pg_backend_pid())).scalar_one())
            entered.set()
            try:
                return MfaService(session, crypto).require_recent(actor)
            except PermissionError:
                return False

    with ThreadPoolExecutor(max_workers=1) as pool:
        with pg_engine.begin() as blocker:
            blocker.execute(
                select(MfaFactor).where(MfaFactor.user_id == actor.user_id).with_for_update()
            )
            future = pool.submit(read)
            assert entered.wait(timeout=5)
            deadline = monotonic() + 6
            with pg_engine.connect() as monitor:
                while True:
                    waiting = monitor.execute(
                        text("SELECT wait_event_type,query FROM pg_stat_activity WHERE pid=:pid"),
                        {"pid": pids[0]},
                    ).one()
                    if waiting[0] == "Lock" and "uvse_mfa_factor" in waiting[1]:
                        break
                    assert monotonic() < deadline
                    monitor.rollback()
                    sleep(0.01)
                while (
                    monitor.execute(select(func.clock_timestamp())).scalar_one() <= actor.expires_at
                ):
                    assert monotonic() < deadline
                    monitor.rollback()
                    sleep(0.01)
        assert future.result(timeout=8) is False


@pytest.mark.parametrize("operation", ["acknowledge", "regenerate"])
def test_recovery_changes_recheck_totp_freshness_after_late_effects(
    pg_engine: Engine, crypto: ProofProtector, operation: str
) -> None:
    from sqlalchemy import func, text

    class SlowEffects(MfaService):
        def _effects(self, *args, **kwargs):
            super()._effects(*args, **kwargs)
            self.session.execute(text("SELECT pg_sleep(0.7)"))

    with Session(pg_engine) as session, session.begin():
        actor, _, recovery, _ = enroll(session, crypto)
        service = MfaService(session, crypto)
        proof = session.get(MfaSessionProof, actor.session_id)
        assert proof is not None
        proof.verified_at = session.execute(
            select(func.clock_timestamp())
        ).scalar_one() - timedelta(seconds=299.6)
        session.flush()
        assert service.require_recent(actor)
        before = service.snapshot(actor.user_id)
        audit_count = session.execute(select(func.count()).select_from(AuditRecord)).scalar_one()
        with pytest.raises(PermissionError, match="mfa_recent_proof_required"):
            delayed = SlowEffects(session, crypto)
            if operation == "acknowledge":
                delayed.acknowledge_recovery(actor, bundle_id=recovery.id, request_id=uuid4())
            else:
                delayed.regenerate_recovery(actor, request_id=uuid4())
        assert service.snapshot(actor.user_id) == before
        assert session.execute(select(func.count()).select_from(RecoveryBundle)).scalar_one() == 1
        assert session.execute(select(func.count()).select_from(RecoveryCode)).scalar_one() == 10
        assert (
            session.execute(select(func.count()).select_from(AuditRecord)).scalar_one()
            == audit_count
        )


@pytest.mark.parametrize("operation", ["acknowledge", "regenerate"])
def test_recovery_changes_recheck_freshness_after_real_bundle_lock(
    pg_engine: Engine, crypto: ProofProtector, operation: str
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import monotonic, sleep

    from sqlalchemy import func, text

    with Session(pg_engine) as session, session.begin():
        actor, _, recovery, _ = enroll(session, crypto)
        proof = session.get(MfaSessionProof, actor.session_id)
        assert proof is not None
        proof.verified_at = session.execute(
            select(func.clock_timestamp())
        ).scalar_one() - timedelta(seconds=298)
        stale_at = proof.verified_at + timedelta(seconds=300)
        before = MfaService(session, crypto).snapshot(actor.user_id)
    entered = Event()
    pids: list[int] = []

    def change() -> bool:
        with Session(pg_engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '8s'"))
            pids.append(session.execute(select(func.pg_backend_pid())).scalar_one())
            entered.set()
            try:
                service = MfaService(session, crypto)
                if operation == "acknowledge":
                    service.acknowledge_recovery(actor, bundle_id=recovery.id, request_id=uuid4())
                else:
                    service.regenerate_recovery(actor, request_id=uuid4())
            except PermissionError as error:
                assert str(error) == "mfa_recent_proof_required"
                return False
            return True

    with ThreadPoolExecutor(max_workers=1) as pool:
        with pg_engine.begin() as blocker:
            blocker.execute(
                select(RecoveryBundle).where(RecoveryBundle.id == recovery.id).with_for_update()
            )
            future = pool.submit(change)
            assert entered.wait(timeout=5)
            deadline = monotonic() + 6
            with pg_engine.connect() as monitor:
                while True:
                    waiting = monitor.execute(
                        text("SELECT wait_event_type,query FROM pg_stat_activity WHERE pid=:pid"),
                        {"pid": pids[0]},
                    ).one()
                    if waiting[0] == "Lock" and "uvse_mfa_recovery_bundle" in waiting[1]:
                        break
                    assert monotonic() < deadline
                    monitor.rollback()
                    sleep(0.01)
                while monitor.execute(select(func.clock_timestamp())).scalar_one() <= stale_at:
                    assert monotonic() < deadline
                    monitor.rollback()
                    sleep(0.01)
        assert future.result(timeout=8) is False
    with Session(pg_engine) as session:
        assert MfaService(session, crypto).snapshot(actor.user_id) == before
        assert session.execute(select(func.count()).select_from(RecoveryBundle)).scalar_one() == 1
        assert session.execute(select(func.count()).select_from(RecoveryCode)).scalar_one() == 10
