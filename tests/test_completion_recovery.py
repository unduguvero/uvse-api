"""Lost activation responses require old proof, password and genuinely new TOTP."""

import hashlib
from dataclasses import replace
from datetime import timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pyotp
import pytest
from pydantic import SecretStr
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_mfa import crypto as crypto
from test_mfa import enroll

from uvse_api.domains.iam.contracts import Audience, SessionPurpose
from uvse_api.domains.iam.credentials.service import provision_password
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor
from uvse_api.domains.iam.mfa.service import MfaService
from uvse_api.domains.iam.onboarding.activation import confirmation_key_digest
from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
from uvse_api.domains.iam.onboarding.completion_recovery import CompletionRecoveryService
from uvse_api.domains.iam.onboarding.completion_recovery_models import (
    CompletionRecoveryChallenge,
    CompletionSessionIssuance,
)
from uvse_api.domains.iam.profiles.service import save_profile
from uvse_api.domains.iam.sessions.initial import InitialSessionIssuer
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import _clock, issue_onboarding_session, resolve_token
from uvse_api.domains.iam.wallet_pin.service import PinService
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.infrastructure.security.proofs import ProofProtector

PASSWORD = "Correct test-only password! 49382"
KEY = "activation-test-key-12345678"


def completed(session: Session, protector: ProofProtector, *, age_seconds: float = 0):
    from uvse_api.domains.audit.contracts import append_audit

    actor, issued_factor, bundle, _ = enroll(session, protector)
    mfa = MfaService(session, protector)
    mfa.acknowledge_recovery(actor, bundle_id=bundle.id, request_id=uuid4())
    save_profile(
        session,
        actor=actor,
        first_name="Amina",
        middle_name=None,
        last_name="Test",
        phone="+254712345678",
        expected_revision=0,
        request_id=uuid4(),
    )
    PinService(
        session, mfa, peppers={"v1": SecretStr("p" * 64)}, active_pepper_version="v1"
    ).create(actor, pin="102938", confirmation="102938", request_id=uuid4())
    provision_password(session, identity_id=actor.user_id, password=PASSWORD, request_id=uuid4())
    original = issue_onboarding_session(
        session, user_id=actor.user_id, audience=Audience.ADMIN, request_id=uuid4()
    )
    identity = session.get(Identity, actor.user_id)
    assert identity is not None
    clock = _clock(session)
    grant = PlatformGrant(user_id=actor.user_id, status="active")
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
    original_record = session.get(IdentitySession, original.session_id)
    assert original_record is not None
    original_record.created_at = clock - timedelta(seconds=age_seconds + 1)
    identity.status = "active"
    identity.activated_at = clock - timedelta(seconds=age_seconds)
    identity.security_version += 1
    for record in session.scalars(
        select(IdentitySession).where(IdentitySession.user_id == identity.id)
    ):
        record.revoked_at = clock
    receipt = OnboardingCompletion(
        user_id=identity.id,
        audience="admin",
        source_type="bootstrap",
        platform_grant_id=grant.id,
        bootstrap_audit_id=audit.id,
        target_role="platform_admin",
        confirmed_state_version=1,
        confirmed_evidence_digest="a" * 64,
        security_version=identity.security_version,
        confirmation_session_id=original.session_id,
        key_digest=confirmation_key_digest(
            protector, user_id=identity.id, audience=Audience.ADMIN, idempotency_key=KEY
        ),
        request_fingerprint="b" * 64,
        completed_at=clock - timedelta(seconds=age_seconds),
    )
    session.add(receipt)
    session.flush()
    business = IdentitySession(
        user_id=identity.id,
        token_digest=hashlib.sha256(token_urlsafe(32).encode()).hexdigest(),
        audience="admin",
        purpose="business",
        security_version=identity.security_version,
        created_at=clock,
        expires_at=clock + timedelta(hours=1),
        platform_grant_id=grant.id,
    )
    session.add(business)
    session.flush()
    session.add(
        CompletionSessionIssuance(
            completion_id=receipt.id, user_id=identity.id, session_id=business.id
        )
    )
    session.flush()
    return (
        receipt,
        original.token.get_secret_value(),
        issued_factor.secret.get_secret_value(),
        business.id,
    )


class Authority:
    def __init__(self, session: Session):
        self.session = session

    def __call__(self, receipt: OnboardingCompletion) -> bool:
        grant = self.session.scalar(
            select(PlatformGrant)
            .where(
                PlatformGrant.id == receipt.platform_grant_id,
                PlatformGrant.user_id == receipt.user_id,
            )
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        clock = _clock(self.session)
        return bool(
            grant
            and grant.status == "active"
            and grant.revoked_at is None
            and grant.starts_at <= clock
            and (grant.expires_at is None or clock < grant.expires_at)
        )


def recovery(session: Session, protector: ProofProtector):
    authority = Authority(session)
    mfa = MfaService(session, protector, recovery_authority=authority)
    return CompletionRecoveryService(session, protector, authority=authority, mfa=mfa), mfa


def begin(session: Session, protector: ProofProtector, original_token: str):
    service, mfa = recovery(session, protector)
    challenge = service.start(
        original_confirmation_token=original_token,
        idempotency_key=KEY,
        password=PASSWORD,
        audience=Audience.ADMIN,
        request_id=uuid4(),
    )
    assert challenge is not None
    actor = resolve_token(
        session, challenge.token.get_secret_value(), expected_audience=Audience.ADMIN
    )
    assert actor is not None and actor.purpose == SessionPurpose.ACTIVATION_RECOVERY
    return service, mfa, challenge, actor


def issuer(session: Session, actor, protector: ProofProtector):
    def issue(receipt: OnboardingCompletion, replacement_of):
        # Use the real restricted actor and persisted proof, with the full owner issuer.
        challenge = session.get(
            CompletionRecoveryChallenge,
            session.scalars(
                select(CompletionRecoveryChallenge.id).where(
                    CompletionRecoveryChallenge.session_id == actor.session_id
                )
            ).one(),
        )
        assert challenge is not None
        service, mfa = recovery(session, protector)
        return InitialSessionIssuer(
            session,
            authority=service.authority,
            mfa=mfa,
            notices=SqlEmailQueue(session, protector),
        ).issue(receipt, replacement_of=replacement_of, recovery_actor=actor, request_id=uuid4())

    return issue


def test_lost_response_requires_new_same_challenge_totp_and_replaces_once(
    pg_engine: Engine, crypto: ProofProtector
) -> None:
    with Session(pg_engine) as session, session.begin():
        receipt, original_token, secret, original_business = completed(session, crypto)
        service, mfa, challenge, actor = begin(session, crypto, original_token)
        assert not mfa.require_recent(actor)
        with pytest.raises(PermissionError, match="mfa_recent_proof_required"):
            service.finish(
                actor,
                challenge_id=challenge.challenge_id,
                issuer=issuer(session, actor, crypto),
                request_id=uuid4(),
            )
        factor = session.scalar(select(MfaFactor).where(MfaFactor.user_id == actor.user_id))
        assert factor is not None
        assert not mfa.prove(
            actor, code=pyotp.TOTP(secret).at(factor.last_counter * 30), request_id=uuid4()
        )
        assert mfa.prove(
            actor, code=pyotp.TOTP(secret).at((factor.last_counter + 1) * 30), request_id=uuid4()
        )
        token = service.finish(
            actor,
            challenge_id=challenge.challenge_id,
            issuer=issuer(session, actor, crypto),
            request_id=uuid4(),
        )
        business_actor = resolve_token(
            session, token.issued.token.get_secret_value(), expected_audience=Audience.ADMIN
        )
        assert business_actor is not None and business_actor.purpose == SessionPurpose.BUSINESS
        previous = session.get(IdentitySession, original_business)
        assert previous is not None and previous.revoked_at is not None
        row = session.get(CompletionRecoveryChallenge, challenge.challenge_id)
        assert row is not None and row.consumed_at is not None
        assert (
            resolve_token(
                session, challenge.token.get_secret_value(), expected_audience=Audience.ADMIN
            )
            is None
        )
        assert resolve_token(session, original_token, expected_audience=Audience.ADMIN) is None
        with pytest.raises(PermissionError):
            service.finish(
                actor,
                challenge_id=challenge.challenge_id,
                issuer=issuer(session, actor, crypto),
                request_id=uuid4(),
            )


@pytest.mark.parametrize(
    "failure", ["token", "key", "password", "audience", "expired", "security_version", "authority"]
)
def test_recovery_start_denials_never_create_challenges_or_new_bearers(pg_engine, crypto, failure):
    with Session(pg_engine) as session, session.begin():
        receipt, original, _, _ = completed(
            session, crypto, age_seconds=601 if failure == "expired" else 0
        )
        service, _ = recovery(session, crypto)
        token = token_urlsafe(32) if failure == "token" else original
        key = "different-activation-key" if failure == "key" else KEY
        password = "wrong password" if failure == "password" else PASSWORD
        audience = Audience.CLIENT if failure == "audience" else Audience.ADMIN
        if failure == "security_version":
            identity = session.get(Identity, receipt.user_id)
            assert identity is not None
            identity.security_version += 1
        elif failure == "authority":
            service.authority = lambda _receipt: False

        def start():
            return service.start(
                original_confirmation_token=token,
                idempotency_key=key,
                password=password,
                audience=audience,
                request_id=uuid4(),
            )

        before = set(session.scalars(select(IdentitySession.id)))
        if failure in {"security_version", "authority", "expired"}:
            with pytest.raises(PermissionError):
                start()
        else:
            assert start() is None
        assert list(session.scalars(select(CompletionRecoveryChallenge))) == []
        assert set(session.scalars(select(IdentitySession.id))) == before


def test_start_cancels_previous_restricted_challenges_and_caps_persisted_attempts(
    pg_engine, crypto
):
    with Session(pg_engine) as session, session.begin():
        receipt, original, _, _ = completed(session, crypto)
        user_id = receipt.user_id
    tokens = []
    for _ in range(5):
        with Session(pg_engine) as session, session.begin():
            service, _, challenge, _actor = begin(session, crypto, original)
            tokens.append(challenge.token.get_secret_value())
            for prior in tokens[:-1]:
                assert resolve_token(session, prior, expected_audience=Audience.ADMIN) is None
    with Session(pg_engine) as session, session.begin():
        service, _ = recovery(session, crypto)
        assert (
            service.start(
                original_confirmation_token=original,
                idempotency_key=KEY,
                password=PASSWORD,
                audience=Audience.ADMIN,
                request_id=uuid4(),
            )
            is None
        )
        challenges = list(
            session.scalars(
                select(CompletionRecoveryChallenge).where(
                    CompletionRecoveryChallenge.user_id == user_id
                )
            )
        )
        assert len(challenges) == 5
        assert sum(row.cancelled_at is None for row in challenges) == 1


def proved_recovery(session, crypto):
    receipt, original, secret, original_business = completed(session, crypto)
    service, mfa, challenge, actor = begin(session, crypto, original)
    factor = session.scalar(select(MfaFactor).where(MfaFactor.user_id == actor.user_id))
    assert mfa.prove(
        actor, code=pyotp.TOTP(secret).at((factor.last_counter + 1) * 30), request_id=uuid4()
    )
    return receipt, service, mfa, challenge, actor, original_business


@pytest.mark.parametrize("failure", ["raise", "wrong_result", "wrong_map", "late_effect"])
def test_finish_failure_rolls_back_issued_bearer_old_revocation_and_consumption(
    pg_engine, crypto, monkeypatch, failure
):
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    with Session(pg_engine) as session, session.begin():
        receipt, service, _mfa, challenge, actor, old_business = proved_recovery(session, crypto)
        before_sessions = set(session.scalars(select(IdentitySession.id)))
        before_maps = set(session.scalars(select(CompletionSessionIssuance.id)))
        before_audits = set(session.scalars(select(AuditRecord.id)))
        before_outbox = set(session.scalars(select(OutboxEvent.id)))
        good_issuer = issuer(session, actor, crypto)

        def issue(completion, replacement_of):
            if failure == "raise":
                good_issuer(completion, replacement_of)
                raise RuntimeError("late issuer failure")
            if failure == "wrong_result":
                return replace(good_issuer(completion, replacement_of), session_id=uuid4())
            return good_issuer(completion, None if failure == "wrong_map" else replacement_of)

        if failure == "late_effect":
            original_effects = service._effects

            def effects(*args):
                original_effects(*args)
                raise RuntimeError("late mandatory effect failure")

            monkeypatch.setattr(service, "_effects", effects)
        with pytest.raises((RuntimeError, PermissionError)):
            service.finish(
                actor, challenge_id=challenge.challenge_id, issuer=issue, request_id=uuid4()
            )
        assert set(session.scalars(select(IdentitySession.id))) == before_sessions
        assert set(session.scalars(select(CompletionSessionIssuance.id))) == before_maps
        assert set(session.scalars(select(AuditRecord.id))) == before_audits
        assert set(session.scalars(select(OutboxEvent.id))) == before_outbox
        old_record = session.get(IdentitySession, old_business)
        current_challenge = session.get(CompletionRecoveryChallenge, challenge.challenge_id)
        assert old_record is not None and old_record.revoked_at is None
        assert current_challenge is not None and current_challenge.consumed_at is None
        assert (
            resolve_token(
                session, challenge.token.get_secret_value(), expected_audience=Audience.ADMIN
            )
            is not None
        )


def test_unconfigured_or_forged_recovery_actor_cannot_prove_mfa(pg_engine, crypto):
    with Session(pg_engine) as session, session.begin():
        _, original, secret, _ = completed(session, crypto)
        service, mfa, challenge, actor = begin(session, crypto, original)
        factor = session.scalar(select(MfaFactor).where(MfaFactor.user_id == actor.user_id))
        assert factor is not None
        code = pyotp.TOTP(secret).at((factor.last_counter + 1) * 30)
        with pytest.raises(PermissionError):
            MfaService(session, crypto).prove(actor, code=code, request_id=uuid4())
        for forged in (
            replace(actor, user_id=uuid4()),
            replace(actor, session_id=uuid4()),
            replace(actor, audience=Audience.CLIENT),
            replace(actor, purpose=SessionPurpose.ONBOARDING),
        ):
            with pytest.raises(PermissionError):
                mfa.prove(forged, code=code, request_id=uuid4())
        assert mfa.prove(actor, code=code, request_id=uuid4())
        current_challenge = session.get(CompletionRecoveryChallenge, challenge.challenge_id)
        assert current_challenge is not None and current_challenge.consumed_at is None


def test_recovery_subject_rechecks_clock_after_final_authority_wait(pg_engine, crypto):
    from sqlalchemy import text

    from uvse_api.domains.iam.onboarding.completion_recovery import lock_recovery_subject

    with Session(pg_engine) as session, session.begin():
        _receipt, original, _secret, _business = completed(session, crypto, age_seconds=301)
        _service, _mfa, started, actor = begin(session, crypto, original)
        clock = _clock(session)
        challenge = session.get(CompletionRecoveryChallenge, started.challenge_id)
        record = session.get(IdentitySession, actor.session_id)
        assert challenge is not None and record is not None
        challenge.created_at = record.created_at = clock - timedelta(seconds=299.6)
        challenge.expires_at = record.expires_at = clock + timedelta(seconds=0.4)
        session.flush()
        actor = replace(actor, expires_at=record.expires_at)
        calls = 0
        delegate = Authority(session)

        def delayed_authority(receipt):
            nonlocal calls
            calls += 1
            # _completion_subject performs two checks; the third call is the
            # last lock_recovery_subject check after its own clock sample.
            if calls == 3:
                session.execute(text("SELECT pg_sleep(0.6)"))
            return delegate(receipt)

        with pytest.raises(PermissionError, match="completion_recovery_denied"):
            lock_recovery_subject(session, actor, authority=delayed_authority)


def test_completion_subject_rechecks_receipt_window_after_last_authority_wait(pg_engine, crypto):
    from sqlalchemy import text

    from uvse_api.domains.iam.onboarding.completion_recovery import _completion_subject

    with Session(pg_engine) as session, session.begin():
        receipt, _original, _secret, _business = completed(session, crypto, age_seconds=599.6)
        calls = 0
        delegate = Authority(session)

        def delayed_authority(value):
            nonlocal calls
            calls += 1
            if calls == 2:
                session.execute(text("SELECT pg_sleep(0.6)"))
            return delegate(value)

        with pytest.raises(PermissionError, match="completion_recovery_denied"):
            _completion_subject(session, receipt, delayed_authority)


@pytest.mark.parametrize("operation", ["acknowledge", "regenerate", "consume"])
def test_activation_recovery_purpose_cannot_manage_long_lived_recovery_codes(
    pg_engine, crypto, operation
):
    with Session(pg_engine) as session, session.begin():
        _receipt, _service, mfa, _challenge, actor, _old = proved_recovery(session, crypto)
        snapshot = mfa.snapshot(actor.user_id)
        assert snapshot.recovery_bundle_id is not None
        with pytest.raises(PermissionError, match="mfa_subject_denied"):
            if operation == "acknowledge":
                mfa.acknowledge_recovery(
                    actor, bundle_id=snapshot.recovery_bundle_id, request_id=uuid4()
                )
            elif operation == "regenerate":
                mfa.regenerate_recovery(actor, request_id=uuid4())
            else:
                mfa.consume_recovery(actor, code="A" * 24, request_id=uuid4())


def test_parallel_recovery_finishes_issue_exactly_one_replacement(pg_engine, crypto):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    with Session(pg_engine) as session, session.begin():
        receipt, _service, _mfa, challenge, actor, old_business = proved_recovery(session, crypto)
        receipt_id = receipt.id
    ready = Barrier(2)

    def finish():
        with Session(pg_engine) as session, session.begin():
            service, _mfa = recovery(session, crypto)
            ready.wait(timeout=5)
            try:
                return service.finish(
                    actor,
                    challenge_id=challenge.challenge_id,
                    issuer=issuer(session, actor, crypto),
                    request_id=uuid4(),
                )
            except PermissionError:
                return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        values = list(pool.map(lambda _: finish(), range(2)))
    assert sum(value is not None for value in values) == 1
    with Session(pg_engine) as session:
        mappings = list(
            session.scalars(
                select(CompletionSessionIssuance).where(
                    CompletionSessionIssuance.completion_id == receipt_id
                )
            )
        )
        assert len(mappings) == 2
        old = session.get(IdentitySession, old_business)
        assert old is not None and old.revoked_at is not None
        final = session.get(CompletionRecoveryChallenge, challenge.challenge_id)
        assert final is not None and final.consumed_at is not None


def test_parallel_starts_share_five_challenge_limit(pg_engine, crypto):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    with Session(pg_engine) as session, session.begin():
        receipt, original, _secret, _old = completed(session, crypto)
        receipt_id = receipt.id
    ready = Barrier(7)

    def start():
        with Session(pg_engine) as session, session.begin():
            service, _mfa = recovery(session, crypto)
            ready.wait(timeout=5)
            return service.start(
                original_confirmation_token=original,
                idempotency_key=KEY,
                password=PASSWORD,
                audience=Audience.ADMIN,
                request_id=uuid4(),
            )

    with ThreadPoolExecutor(max_workers=7) as pool:
        values = list(pool.map(lambda _: start(), range(7)))
    assert sum(value is not None for value in values) == 5
    with Session(pg_engine) as session:
        rows = list(
            session.scalars(
                select(CompletionRecoveryChallenge).where(
                    CompletionRecoveryChallenge.completion_id == receipt_id
                )
            )
        )
        assert len(rows) == 5 and sum(row.cancelled_at is None for row in rows) == 1


def test_issuer_wait_crossing_challenge_deadline_rolls_back_replacement(pg_engine, crypto):
    from sqlalchemy import text

    with Session(pg_engine) as session, session.begin():
        _receipt, service, _mfa, started, actor, old_business = proved_recovery(session, crypto)
        challenge = session.get(CompletionRecoveryChallenge, started.challenge_id)
        record = session.get(IdentitySession, actor.session_id)
        assert challenge is not None and record is not None
        challenge.expires_at = record.expires_at = _clock(session) + timedelta(seconds=0.4)
        session.flush()
        actor = replace(actor, expires_at=record.expires_at)
        before_sessions = set(session.scalars(select(IdentitySession.id)))
        before_maps = set(session.scalars(select(CompletionSessionIssuance.id)))
        create = issuer(session, actor, crypto)

        def delayed_issuer(receipt, replacement):
            value = create(receipt, replacement)
            session.execute(text("SELECT pg_sleep(0.6)"))
            return value

        with pytest.raises(PermissionError):
            service.finish(
                actor, challenge_id=started.challenge_id, issuer=delayed_issuer, request_id=uuid4()
            )
        assert set(session.scalars(select(IdentitySession.id))) == before_sessions
        assert set(session.scalars(select(CompletionSessionIssuance.id))) == before_maps
        old = session.get(IdentitySession, old_business)
        assert old is not None and old.revoked_at is None
        final_challenge = session.get(CompletionRecoveryChallenge, started.challenge_id)
        assert final_challenge is not None and final_challenge.consumed_at is None


def test_mfa_recovery_subject_expires_during_observed_challenge_row_wait(pg_engine, crypto):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import monotonic, sleep

    from sqlalchemy import func, text

    from uvse_api.domains.audit.records.models import AuditRecord

    with Session(pg_engine) as session, session.begin():
        receipt, original, secret, _business = completed(session, crypto)
        _service, _mfa, started, actor = begin(session, crypto, original)
        challenge = session.get(CompletionRecoveryChallenge, started.challenge_id)
        record = session.get(IdentitySession, actor.session_id)
        factor = session.scalar(select(MfaFactor).where(MfaFactor.user_id == actor.user_id))
        assert challenge is not None and record is not None and factor is not None
        stale_at = _clock(session) + timedelta(seconds=2)
        challenge.expires_at = record.expires_at = stale_at
        actor = replace(actor, expires_at=stale_at)
        counter = factor.last_counter
        code = pyotp.TOTP(secret).at((counter + 1) * 30)
        audit_count = session.scalar(select(func.count()).select_from(AuditRecord))
    entered = Event()
    pids = []

    def prove():
        with Session(pg_engine) as session, session.begin():
            session.execute(text("SET LOCAL statement_timeout = '8s'"))
            pids.append(session.scalar(select(func.pg_backend_pid())))
            entered.set()
            _service, mfa = recovery(session, crypto)
            with pytest.raises(PermissionError, match="completion_recovery_denied"):
                mfa.prove(actor, code=code, request_id=uuid4())

    with ThreadPoolExecutor(max_workers=1) as pool:
        with pg_engine.begin() as blocker:
            blocker.execute(
                select(CompletionRecoveryChallenge)
                .where(CompletionRecoveryChallenge.id == started.challenge_id)
                .with_for_update()
            )
            future = pool.submit(prove)
            assert entered.wait(timeout=5)
            deadline = monotonic() + 6
            with pg_engine.connect() as monitor:
                while True:
                    row = monitor.execute(
                        text("SELECT wait_event_type,query FROM pg_stat_activity WHERE pid=:pid"),
                        {"pid": pids[0]},
                    ).one()
                    if row[0] == "Lock" and "uvse_completion_recovery_challenge" in row[1]:
                        break
                    assert monotonic() < deadline
                    monitor.rollback()
                    sleep(0.01)
                while monitor.scalar(select(func.clock_timestamp())) <= stale_at:
                    assert monotonic() < deadline
                    monitor.rollback()
                    sleep(0.01)
        future.result(timeout=8)
    with Session(pg_engine) as session:
        factor = session.scalar(select(MfaFactor).where(MfaFactor.user_id == actor.user_id))
        assert factor is not None and factor.last_counter == counter
        assert session.scalar(select(func.count()).select_from(AuditRecord)) == audit_count


def test_new_recovery_challenges_do_not_reset_global_totp_guess_budget(pg_engine, crypto):
    with Session(pg_engine) as session, session.begin():
        receipt, original, secret, _business = completed(session, crypto)
        factor = session.scalar(select(MfaFactor).where(MfaFactor.user_id == receipt.user_id))
        assert factor is not None
        counter = factor.last_counter
        wrong = pyotp.TOTP(secret).at(counter * 30)
    last_actor = None
    for attempt in range(1, 6):
        with Session(pg_engine) as session, session.begin():
            _service, mfa, _started, actor = begin(session, crypto, original)
            assert not mfa.prove(actor, code=wrong, request_id=uuid4())
            factor = session.scalar(select(MfaFactor).where(MfaFactor.user_id == actor.user_id))
            assert factor is not None and factor.attempts == attempt
            last_actor = actor
    with Session(pg_engine) as session, session.begin():
        assert last_actor is not None
        _service, mfa = recovery(session, crypto)
        factor = session.scalar(select(MfaFactor).where(MfaFactor.user_id == last_actor.user_id))
        assert factor is not None and factor.locked_until is not None
        assert factor.locked_until > _clock(session)
        assert not mfa.prove(
            last_actor, code=pyotp.TOTP(secret).at((counter + 1) * 30), request_id=uuid4()
        )
        assert factor.last_counter == counter


def test_replacement_uses_exact_issuance_lineage_not_transaction_timestamp_order(pg_engine, crypto):
    with Session(pg_engine) as session, session.begin():
        receipt, original, secret, original_business = completed(session, crypto)
        first = session.scalar(
            select(CompletionSessionIssuance).where(
                CompletionSessionIssuance.completion_id == receipt.id
            )
        )
        assert first is not None
        clock = _clock(session)
        newer = IdentitySession(
            user_id=receipt.user_id,
            token_digest=hashlib.sha256(token_urlsafe(32).encode()).hexdigest(),
            audience=receipt.audience,
            purpose="business",
            security_version=receipt.security_version,
            created_at=clock,
            expires_at=clock + timedelta(hours=1),
            platform_grant_id=receipt.platform_grant_id,
        )
        session.add(newer)
        session.flush()
        # now() gives multiple writes in one caller transaction the same clock;
        # random UUID order is not issuance order. This is an exact lineage edge.
        session.add(
            CompletionSessionIssuance(
                id=UUID(int=0),
                completion_id=receipt.id,
                user_id=receipt.user_id,
                session_id=newer.id,
                replacement_of=original_business,
                created_at=first.created_at,
            )
        )
        session.flush()
        old = session.get(IdentitySession, original_business)
        assert old is not None
        old.revoked_at = _clock(session)
        service, mfa, started, actor = begin(session, crypto, original)
        factor = session.scalar(select(MfaFactor).where(MfaFactor.user_id == actor.user_id))
        assert factor is not None
        assert mfa.prove(
            actor, code=pyotp.TOTP(secret).at((factor.last_counter + 1) * 30), request_id=uuid4()
        )
        called = []
        create = issuer(session, actor, crypto)

        def issue(completion, replacement_of):
            called.append(replacement_of)
            return create(completion, replacement_of)

        service.finish(actor, challenge_id=started.challenge_id, issuer=issue, request_id=uuid4())
        assert called == [newer.id]
