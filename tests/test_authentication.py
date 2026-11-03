"""Persisted password/TOTP authority is separate from business sessions."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pyotp
import pytest
from cryptography.fernet import Fernet
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.credentials.service import provision_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.iam.mfa.models import MfaFactor
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import issue_onboarding_session
from uvse_api.infrastructure.security.proofs import ProofProtector

PASSWORD = "test password for authentication 2026"


@pytest.fixture
def protector() -> ProofProtector:
    return ProofProtector(Fernet.generate_key().decode(), "login-test-integrity" * 4)


def active_subject(session: Session, protector: ProofProtector) -> tuple[UUID, str]:
    """Owned fixture: provision pending credential, then seed completed evidence."""
    identity = create_identity(session, email="login@example.com", request_id=uuid4())
    provision_password(session, identity_id=identity.id, password=PASSWORD, request_id=uuid4())
    enrollment = issue_onboarding_session(
        session, user_id=identity.id, audience=Audience.CLIENT, request_id=uuid4()
    )
    clock = datetime.now(UTC)
    identity.status = "active"
    identity.email_verified_at = identity.activated_at = clock - timedelta(minutes=1)
    secret = pyotp.random_base32()
    factor_id = uuid4()
    session.add(
        MfaFactor(
            id=factor_id,
            user_id=identity.id,
            enrollment_session_id=enrollment.session_id,
            state="verified",
            sealed_secret=protector.seal(secret, f"mfa-seed:{factor_id}"),
            created_at=clock - timedelta(minutes=2),
            expires_at=clock + timedelta(minutes=8),
            verified_at=clock - timedelta(minutes=1),
            last_counter=int(clock.timestamp()) // 30 - 2,
            revision=2,
        )
    )
    session.flush()
    return identity.id, secret


def test_password_success_returns_only_challenge_and_no_identity_session(
    pg_engine: Engine,
    protector: ProofProtector,
) -> None:
    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.authentication.service import LoginChallengeService

    with Session(pg_engine) as session, session.begin():
        user_id, _ = active_subject(session, protector)
        service = LoginChallengeService(session, protector)
        before = session.scalar(select(func.count()).select_from(IdentitySession))
        issued = service.begin(
            email=" Login@Example.com ",
            password=PASSWORD,
            audience=Audience.CLIENT,
            request_id=uuid4(),
        )
        assert issued is not None
        assert issued.token.get_secret_value() not in repr(issued)
        assert len(issued.token.get_secret_value()) == 43
        assert session.scalar(select(func.count()).select_from(IdentitySession)) == before
        for email, password in [
            ("missing@example.com", PASSWORD),
            ("bad", PASSWORD),
            ("login@example.com", "wrong"),
        ]:
            assert (
                service.begin(
                    email=email, password=password, audience=Audience.CLIENT, request_id=uuid4()
                )
                is None
            )
        identity = session.get(Identity, user_id)
        assert identity is not None
        identity.status = "pending"
        session.flush()
        assert (
            service.begin(
                email="login@example.com",
                password=PASSWORD,
                audience=Audience.CLIENT,
                request_id=uuid4(),
            )
            is None
        )
    with Session(pg_engine) as session:
        row = session.scalars(select(LoginChallenge)).one()
        assert row.id == issued.challenge_id and row.user_id == user_id
        assert row.status == "pending" and row.attempts == 0
        assert row.token_digest != issued.token.get_secret_value()
        assert row.expires_at - row.created_at == timedelta(seconds=300)
        assert session.scalar(select(func.count()).select_from(IdentitySession)) == before


def test_real_totp_rotates_secret_and_consumes_shared_counter(
    pg_engine: Engine,
    protector: ProofProtector,
) -> None:
    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.authentication.service import LoginChallengeService
    from uvse_api.domains.iam.sessions.service import resolve_token

    with Session(pg_engine) as session, session.begin():
        _, secret = active_subject(session, protector)
        service = LoginChallengeService(session, protector)
        first = service.begin(
            email="login@example.com",
            password=PASSWORD,
            audience=Audience.CLIENT,
            request_id=uuid4(),
        )
        second = service.begin(
            email="login@example.com",
            password=PASSWORD,
            audience=Audience.CLIENT,
            request_id=uuid4(),
        )
        assert first is not None and second is not None
        code = pyotp.TOTP(secret).now()
        proof = service.prove(
            token=first.token.get_secret_value(),
            audience=Audience.CLIENT,
            code=code,
            request_id=uuid4(),
        )
        assert proof is not None and proof.challenge_id == first.challenge_id
        assert proof.expires_at == first.expires_at
        assert proof.token.get_secret_value() != first.token.get_secret_value()
        assert proof.token.get_secret_value() not in repr(proof)
        assert (
            resolve_token(
                session, proof.token.get_secret_value(), expected_audience=Audience.CLIENT
            )
            is None
        )
        assert (
            service.prove(
                token=first.token.get_secret_value(),
                audience=Audience.CLIENT,
                code=code,
                request_id=uuid4(),
            )
            is None
        )
        assert (
            service.prove(
                token=second.token.get_secret_value(),
                audience=Audience.CLIENT,
                code=code,
                request_id=uuid4(),
            )
            is None
        )
    with Session(pg_engine) as session:
        row = session.get(LoginChallenge, first.challenge_id)
        assert row is not None and row.status == "proved" and row.verified_at is not None
        factor = session.scalars(select(MfaFactor)).one()
        assert factor.last_counter >= int(datetime.now(UTC).timestamp()) // 30 - 1
        assert factor.attempts == 1


@pytest.mark.parametrize(
    "code", ["not-a-code", "１２３４５６", "12345", "recovery-token", "0000000"]
)
def test_invalid_totp_persists_challenge_and_shared_factor_failure(
    pg_engine: Engine,
    protector: ProofProtector,
    code: str,
) -> None:
    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.authentication.service import LoginChallengeService

    with Session(pg_engine) as session, session.begin():
        active_subject(session, protector)
        issued = LoginChallengeService(session, protector).begin(
            email="login@example.com",
            password=PASSWORD,
            audience=Audience.ADMIN,
            request_id=uuid4(),
        )
        assert issued is not None
    with Session(pg_engine) as session, session.begin():
        assert (
            LoginChallengeService(session, protector).prove(
                token=issued.token.get_secret_value(),
                audience=Audience.ADMIN,
                code=code,
                request_id=uuid4(),
            )
            is None
        )
    with Session(pg_engine) as session:
        row = session.get(LoginChallenge, issued.challenge_id)
        assert row is not None and row.attempts == 1 and row.status == "pending"
        assert session.scalars(select(MfaFactor)).one().attempts == 1


def test_five_guesses_exhaust_challenge_and_lock_shared_factor_for_five_minutes(
    pg_engine: Engine,
    protector: ProofProtector,
) -> None:
    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.authentication.service import LoginChallengeService

    with Session(pg_engine) as session, session.begin():
        active_subject(session, protector)
        service = LoginChallengeService(session, protector)
        issued = service.begin(
            email="login@example.com",
            password=PASSWORD,
            audience=Audience.CLIENT,
            request_id=uuid4(),
        )
        assert issued is not None
    for _ in range(6):
        with Session(pg_engine) as session, session.begin():
            assert (
                LoginChallengeService(session, protector).prove(
                    token=issued.token.get_secret_value(),
                    audience=Audience.CLIENT,
                    code="wrong",
                    request_id=uuid4(),
                )
                is None
            )
    with Session(pg_engine) as session, session.begin():
        factor = session.scalars(select(MfaFactor)).one()
        assert factor.attempts == 5 and factor.locked_until is not None
        assert (
            timedelta(seconds=290)
            < factor.locked_until - datetime.now(UTC)
            <= timedelta(seconds=300)
        )
        row = session.get(LoginChallenge, issued.challenge_id)
        assert row is not None and row.attempts == 5
        assert (
            LoginChallengeService(session, protector).begin(
                email="login@example.com",
                password=PASSWORD,
                audience=Audience.CLIENT,
                request_id=uuid4(),
            )
            is None
        )
        factor.locked_until = datetime.now(UTC) - timedelta(seconds=1)
        session.flush()
        # Expired factor lockout does not reset a challenge's guess budget.
        assert (
            LoginChallengeService(session, protector).prove(
                token=issued.token.get_secret_value(),
                audience=Audience.CLIENT,
                code="wrong",
                request_id=uuid4(),
            )
            is None
        )
        assert row.attempts == 5


@pytest.mark.parametrize(
    "change", ["expiry", "audience", "version", "revision", "factor", "inactive", "corrupt"]
)
def test_stale_or_corrupt_authority_fails_closed_without_guess_mutation(
    pg_engine: Engine,
    protector: ProofProtector,
    change: str,
) -> None:
    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.authentication.service import LoginChallengeService

    with Session(pg_engine) as session, session.begin():
        user_id, secret = active_subject(session, protector)
        service = LoginChallengeService(session, protector)
        issued = service.begin(
            email="login@example.com",
            password=PASSWORD,
            audience=Audience.CLIENT,
            request_id=uuid4(),
        )
        assert issued is not None
        row = session.get(LoginChallenge, issued.challenge_id)
        identity = session.get(Identity, user_id)
        factor = session.scalars(select(MfaFactor)).one()
        assert row is not None and identity is not None
        if change == "expiry":
            row.created_at -= timedelta(seconds=301)
            row.expires_at -= timedelta(seconds=301)
        elif change == "version":
            identity.security_version += 1
        elif change == "revision":
            factor.revision += 1
        elif change == "factor":
            # A challenge naming a factor owned by another user has no authority.
            other = create_identity(session, email="other@example.com", request_id=uuid4())
            factor.user_id = other.id
        elif change == "inactive":
            identity.status = "suspended"
        elif change == "corrupt":
            factor.sealed_secret = "corrupted ciphertext"
        session.flush()
        assert (
            service.prove(
                token=issued.token.get_secret_value(),
                audience=Audience.ADMIN if change == "audience" else Audience.CLIENT,
                code=pyotp.TOTP(secret).now(),
                request_id=uuid4(),
            )
            is None
        )
        assert row.attempts == factor.attempts == 0


def issue_proof(session: Session, protector: ProofProtector):
    from uvse_api.domains.iam.authentication.service import LoginChallengeService

    user_id, secret = active_subject(session, protector)
    service = LoginChallengeService(session, protector)
    challenge = service.begin(
        email="login@example.com", password=PASSWORD, audience=Audience.CLIENT, request_id=uuid4()
    )
    assert challenge is not None
    proof = service.prove(
        token=challenge.token.get_secret_value(),
        audience=Audience.CLIENT,
        code=pyotp.TOTP(secret).now(),
        request_id=uuid4(),
    )
    assert proof is not None
    return user_id, challenge, proof


def test_consume_is_one_use_with_immutable_evidence_and_no_default_issuer(
    pg_engine: Engine,
    protector: ProofProtector,
) -> None:
    from dataclasses import FrozenInstanceError

    from uvse_api.domains.iam.authentication.contracts import ProvedLogin
    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.authentication.service import LoginChallengeService

    with Session(pg_engine) as session, session.begin():
        user_id, challenge, proof = issue_proof(session, protector)
    with Session(pg_engine) as session, session.begin():
        service = LoginChallengeService(session, protector)
        sessions_before = session.scalar(select(func.count()).select_from(IdentitySession))

        def consume(evidence: ProvedLogin) -> UUID:
            assert evidence.user_id == user_id and evidence.challenge_id == challenge.challenge_id
            assert (
                evidence.audience == Audience.CLIENT and evidence.expires_at == challenge.expires_at
            )
            with pytest.raises(FrozenInstanceError):
                setattr(evidence, "security_version", 999)
            effect = create_identity(session, email="consumer@example.com", request_id=uuid4())
            return effect.id

        effect_id = service.consume(
            token=proof.token.get_secret_value(),
            audience=Audience.CLIENT,
            request_id=uuid4(),
            consumer=consume,
        )
        assert isinstance(effect_id, UUID)
        with pytest.raises(PermissionError, match="login_challenge_denied"):
            service.consume(
                token=proof.token.get_secret_value(),
                audience=Audience.CLIENT,
                request_id=uuid4(),
                consumer=consume,
            )
        assert session.scalar(select(func.count()).select_from(IdentitySession)) == sessions_before
    with Session(pg_engine) as session:
        row = session.get(LoginChallenge, proof.challenge_id)
        assert row is not None and row.status == "consumed" and row.consumed_at is not None
        assert session.get(Identity, effect_id) is not None


@pytest.mark.parametrize("failure", ["consumer", "audit", "outbox"])
def test_failed_consume_rolls_back_effects_and_proof_even_if_caller_catches_and_commits(
    pg_engine: Engine,
    protector: ProofProtector,
    failure: str,
) -> None:
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.authentication.contracts import ProvedLogin
    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.authentication.service import LoginChallengeService
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    with Session(pg_engine) as session, session.begin():
        _, _, proof = issue_proof(session, protector)
        before_audit = session.scalar(select(func.count()).select_from(AuditRecord))
        before_outbox = session.scalar(select(func.count()).select_from(OutboxEvent))
        if failure != "consumer":
            table = "uvse_audit_record" if failure == "audit" else "uvse_outbox"
            column = "action" if failure == "audit" else "event_type"
            session.execute(
                text(
                    "CREATE FUNCTION reject_login_effect() RETURNS trigger LANGUAGE plpgsql "
                    "AS $$ BEGIN RAISE EXCEPTION 'mandatory effect unavailable'; END $$"
                )
            )
            session.execute(
                text(
                    f"CREATE TRIGGER reject_login_effect BEFORE INSERT ON {table} "
                    f"FOR EACH ROW WHEN (NEW.{column} = 'login.consumed') "
                    "EXECUTE FUNCTION reject_login_effect()"
                )
            )
    with Session(pg_engine) as session, session.begin():

        def consumer(_: ProvedLogin) -> UUID:
            effect = create_identity(session, email="rolled-back@example.com", request_id=uuid4())
            if failure == "consumer":
                raise RuntimeError("consumer failed")
            return effect.id

        with pytest.raises(
            RuntimeError if failure == "consumer" else DBAPIError,
            match="consumer failed" if failure == "consumer" else "mandatory effect unavailable",
        ):
            LoginChallengeService(session, protector).consume(
                token=proof.token.get_secret_value(),
                audience=Audience.CLIENT,
                request_id=uuid4(),
                consumer=consumer,
            )
        # Intentionally commit this outer transaction after catching the denial.
    with Session(pg_engine) as session:
        row = session.get(LoginChallenge, proof.challenge_id)
        assert row is not None and row.status == "proved" and row.consumed_at is None
        assert (
            session.scalar(select(Identity.id).where(Identity.email == "rolled-back@example.com"))
            is None
        )
        assert session.scalar(select(func.count()).select_from(AuditRecord)) == before_audit
        assert session.scalar(select(func.count()).select_from(OutboxEvent)) == before_outbox


@pytest.mark.parametrize(
    "change", ["audience", "version", "revision", "inactive", "expiry", "pending-token"]
)
def test_consume_denies_invalid_authority_before_consumer(
    pg_engine: Engine,
    protector: ProofProtector,
    change: str,
) -> None:
    from uvse_api.domains.iam.authentication.contracts import ProvedLogin
    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.authentication.service import LoginChallengeService

    with Session(pg_engine) as session, session.begin():
        user_id, challenge, proof = issue_proof(session, protector)
        row = session.get(LoginChallenge, challenge.challenge_id)
        identity = session.get(Identity, user_id)
        assert row is not None and identity is not None
        if change == "version":
            identity.security_version += 1
        elif change == "revision":
            session.scalars(select(MfaFactor)).one().revision += 1
        elif change == "inactive":
            identity.status = "suspended"
        elif change == "expiry":
            row.created_at -= timedelta(seconds=301)
            row.expires_at -= timedelta(seconds=301)
            assert row.verified_at is not None
            row.verified_at -= timedelta(seconds=301)
        session.flush()

        def denied(_: ProvedLogin) -> None:
            pytest.fail("invalid authority reached consumer")

        with pytest.raises(PermissionError, match="login_challenge_denied"):
            LoginChallengeService(session, protector).consume(
                token=challenge.token.get_secret_value()
                if change == "pending-token"
                else proof.token.get_secret_value(),
                audience=Audience.ADMIN if change == "audience" else Audience.CLIENT,
                request_id=uuid4(),
                consumer=denied,
            )
        assert row.status == "proved" and row.consumed_at is None


@pytest.mark.parametrize("same_challenge", [True, False])
def test_concurrent_prove_serializes_challenges_and_shared_counter(
    pg_engine: Engine,
    protector: ProofProtector,
    same_challenge: bool,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.authentication.service import LoginChallengeService

    with Session(pg_engine) as session, session.begin():
        _, secret = active_subject(session, protector)
        service = LoginChallengeService(session, protector)
        first = service.begin(
            email="login@example.com",
            password=PASSWORD,
            audience=Audience.CLIENT,
            request_id=uuid4(),
        )
        second = (
            first
            if same_challenge
            else service.begin(
                email="login@example.com",
                password=PASSWORD,
                audience=Audience.CLIENT,
                request_id=uuid4(),
            )
        )
        assert first is not None and second is not None
    barrier = Barrier(2)
    code = pyotp.TOTP(secret).now()

    def prove(token: str) -> bool:
        with Session(pg_engine) as session, session.begin():
            barrier.wait(timeout=5)
            return (
                LoginChallengeService(session, protector).prove(
                    token=token, audience=Audience.CLIENT, code=code, request_id=uuid4()
                )
                is not None
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        outcomes = list(
            executor.map(prove, [first.token.get_secret_value(), second.token.get_secret_value()])
        )
    assert sorted(outcomes) == [False, True]
    with Session(pg_engine) as session:
        assert (
            session.scalar(
                select(func.count())
                .select_from(LoginChallenge)
                .where(LoginChallenge.status == "proved")
            )
            == 1
        )
        assert session.scalars(select(MfaFactor)).one().attempts == (0 if same_challenge else 1)


def test_concurrent_consume_runs_exactly_one_persisted_consumer(
    pg_engine: Engine,
    protector: ProofProtector,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from uvse_api.domains.iam.authentication.contracts import ProvedLogin
    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.authentication.service import LoginChallengeService

    with Session(pg_engine) as session, session.begin():
        _, _, proof = issue_proof(session, protector)
    barrier = Barrier(2)

    def consume(_: int) -> bool:
        with Session(pg_engine) as session, session.begin():

            def consumer(_: ProvedLogin) -> UUID:
                return create_identity(
                    session, email="concurrent@example.com", request_id=uuid4()
                ).id

            barrier.wait(timeout=5)
            try:
                LoginChallengeService(session, protector).consume(
                    token=proof.token.get_secret_value(),
                    audience=Audience.CLIENT,
                    request_id=uuid4(),
                    consumer=consumer,
                )
            except PermissionError:
                return False
            return True

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(consume, [0, 1])) == [False, True]
    with Session(pg_engine) as session:
        row = session.get(LoginChallenge, proof.challenge_id)
        assert row is not None and row.status == "consumed"
        assert (
            session.scalar(
                select(func.count())
                .select_from(Identity)
                .where(Identity.email == "concurrent@example.com")
            )
            == 1
        )


@pytest.mark.parametrize("lock", ["challenge", "factor"])
@pytest.mark.parametrize("operation", ["prove", "denial", "consume"])
def test_deadline_crossed_during_real_row_wait_denies_without_partial_effects(
    pg_engine: Engine,
    protector: ProofProtector,
    lock: str,
    operation: str,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from queue import Queue
    from time import monotonic, sleep

    from sqlalchemy import text

    from uvse_api.domains.iam.authentication.contracts import ProvedLogin
    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.authentication.service import LoginChallengeService

    with Session(pg_engine) as session, session.begin():
        _, secret = active_subject(session, protector)
        service = LoginChallengeService(session, protector)
        challenge = service.begin(
            email="login@example.com",
            password=PASSWORD,
            audience=Audience.CLIENT,
            request_id=uuid4(),
        )
        assert challenge is not None
        token = challenge.token.get_secret_value()
        if operation == "consume":
            proof = service.prove(
                token=token,
                audience=Audience.CLIENT,
                code=pyotp.TOTP(secret).now(),
                request_id=uuid4(),
            )
            assert proof is not None
            token = proof.token.get_secret_value()
        row = session.get(LoginChallenge, challenge.challenge_id)
        assert row is not None
        clock = datetime.now(UTC)
        row.created_at, row.expires_at = (
            clock - timedelta(seconds=299),
            clock + timedelta(seconds=1),
        )
        if row.verified_at is not None:
            row.verified_at = clock - timedelta(milliseconds=50)
        factor_id = row.factor_id
    queue: Queue[int] = Queue()

    def run() -> None:
        with Session(pg_engine) as session, session.begin():
            queue.put(session.execute(select(func.pg_backend_pid())).scalar_one())
            service = LoginChallengeService(session, protector)
            if operation == "consume":

                def consumer(_: ProvedLogin) -> None:
                    create_identity(session, email="wait-effect@example.com", request_id=uuid4())

                with pytest.raises(PermissionError, match="login_challenge_denied"):
                    service.consume(
                        token=token, audience=Audience.CLIENT, request_id=uuid4(), consumer=consumer
                    )
            else:
                assert (
                    service.prove(
                        token=token,
                        audience=Audience.CLIENT,
                        code="wrong" if operation == "denial" else pyotp.TOTP(secret).now(),
                        request_id=uuid4(),
                    )
                    is None
                )

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as locker, locker.begin():
            if lock == "challenge":
                locker.execute(
                    select(LoginChallenge)
                    .where(LoginChallenge.id == challenge.challenge_id)
                    .with_for_update()
                )
            else:
                locker.execute(select(MfaFactor).where(MfaFactor.id == factor_id).with_for_update())
            future = executor.submit(run)
            pid = queue.get(timeout=5)
            deadline = monotonic() + 5
            with pg_engine.connect() as monitor:
                while (
                    monitor.scalar(
                        text("SELECT wait_event_type FROM pg_stat_activity WHERE pid=:pid"),
                        {"pid": pid},
                    )
                    != "Lock"
                ):
                    assert monotonic() < deadline, "worker never waited for the held row lock"
                    sleep(0.01)
            locker.execute(select(func.pg_sleep(1.1)))
        future.result(timeout=10)
    with Session(pg_engine) as session:
        row = session.get(LoginChallenge, challenge.challenge_id)
        factor = session.get(MfaFactor, factor_id)
        assert row is not None and factor is not None
        assert row.status == ("proved" if operation == "consume" else "pending")
        assert row.consumed_at is None and row.attempts == factor.attempts == 0
        assert (
            session.scalar(select(Identity.id).where(Identity.email == "wait-effect@example.com"))
            is None
        )


@pytest.mark.parametrize("stage", ["begin", "prove", "denial", "consume"])
def test_deadline_crossed_during_mandatory_effects_rolls_back_caught_command(
    pg_engine: Engine,
    protector: ProofProtector,
    stage: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sqlalchemy import text

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.authentication import service as module
    from uvse_api.domains.iam.authentication.contracts import ProvedLogin
    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    with Session(pg_engine) as session, session.begin():
        if stage == "begin":
            active_subject(session, protector)
            challenge = proof = None
        else:
            _, challenge, proof = issue_proof(session, protector)
            row = session.get(LoginChallenge, challenge.challenge_id)
            assert row is not None
            if stage != "consume":
                # Independent pending challenge: the prior proof's counter stays consumed.
                challenge = module.LoginChallengeService(session, protector).begin(
                    email="login@example.com",
                    password=PASSWORD,
                    audience=Audience.CLIENT,
                    request_id=uuid4(),
                )
                assert challenge is not None
                row = session.get(LoginChallenge, challenge.challenge_id)
                assert row is not None
            clock = datetime.now(UTC)
            row.created_at, row.expires_at = (
                clock - timedelta(seconds=299.5),
                clock + timedelta(seconds=0.5),
            )
            if row.verified_at is not None:
                row.verified_at = clock - timedelta(milliseconds=50)
        audit_before = session.scalar(select(func.count()).select_from(AuditRecord))
        outbox_before = session.scalar(select(func.count()).select_from(OutboxEvent))
    # Real inserts, followed by a database wall-clock delay before the command's fence.
    original = module.LoginChallengeService._effects

    def slow_effects(
        self: module.LoginChallengeService,
        row: LoginChallenge,
        action: str,
        request_id: UUID,
        *,
        success: bool = True,
    ) -> None:
        original(self, row, action, request_id, success=success)
        if stage == "begin":
            # Advance only this test's clock; production has a fixed 300-second lifetime.
            self.session.execute(
                text(
                    "UPDATE uvse_login_challenge SET created_at=created_at-interval '301 seconds', expires_at=expires_at-interval '301 seconds' WHERE id=:id"
                ),
                {"id": row.id},
            )
        else:
            self.session.execute(select(func.pg_sleep(0.7)))

    monkeypatch.setattr(module.LoginChallengeService, "_effects", slow_effects)
    with Session(pg_engine) as session, session.begin():
        service = module.LoginChallengeService(session, protector)
        with pytest.raises(PermissionError, match="login_challenge_denied"):
            if stage == "begin":
                service.begin(
                    email="login@example.com",
                    password=PASSWORD,
                    audience=Audience.CLIENT,
                    request_id=uuid4(),
                )
            elif stage == "consume":
                assert proof is not None

                def consumer(_: ProvedLogin) -> UUID:
                    return create_identity(
                        session, email="late-effect@example.com", request_id=uuid4()
                    ).id

                service.consume(
                    token=proof.token.get_secret_value(),
                    audience=Audience.CLIENT,
                    request_id=uuid4(),
                    consumer=consumer,
                )
            else:
                assert challenge is not None
                factor = session.scalars(select(MfaFactor)).one()
                code = "wrong"
                if stage == "prove":
                    secret = protector.open(factor.sealed_secret or "", f"mfa-seed:{factor.id}")
                    code = pyotp.TOTP(secret).at((factor.last_counter + 1) * 30)
                service.prove(
                    token=challenge.token.get_secret_value(),
                    audience=Audience.CLIENT,
                    code=code,
                    request_id=uuid4(),
                )
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(AuditRecord)) == audit_before
        assert session.scalar(select(func.count()).select_from(OutboxEvent)) == outbox_before
        assert (
            session.scalar(select(Identity.id).where(Identity.email == "late-effect@example.com"))
            is None
        )
        assert session.scalars(select(MfaFactor)).one().attempts == 0
        if challenge is not None:
            row = session.get(LoginChallenge, challenge.challenge_id)
            assert row is not None and row.status == ("proved" if stage == "consume" else "pending")
            assert row.attempts == 0 and row.consumed_at is None
        else:
            assert session.scalar(select(func.count()).select_from(LoginChallenge)) == 0


def test_factor_lockout_is_shared_across_challenges_and_expiry_resets_failure_budget(
    pg_engine: Engine,
    protector: ProofProtector,
) -> None:
    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.authentication.service import LoginChallengeService

    with Session(pg_engine) as session, session.begin():
        _, secret = active_subject(session, protector)
        service = LoginChallengeService(session, protector)
        challenges = [
            service.begin(
                email="login@example.com",
                password=PASSWORD,
                audience=Audience.CLIENT,
                request_id=uuid4(),
            )
            for _ in range(6)
        ]
        assert all(challenges)
    for challenge in challenges[:5]:
        assert challenge is not None
        with Session(pg_engine) as session, session.begin():
            assert (
                LoginChallengeService(session, protector).prove(
                    token=challenge.token.get_secret_value(),
                    audience=Audience.CLIENT,
                    code="wrong",
                    request_id=uuid4(),
                )
                is None
            )
    last = challenges[-1]
    assert last is not None
    with Session(pg_engine) as session, session.begin():
        service = LoginChallengeService(session, protector)
        factor = session.scalars(select(MfaFactor)).one()
        assert factor.attempts == 5 and factor.locked_until is not None
        assert (
            service.prove(
                token=last.token.get_secret_value(),
                audience=Audience.CLIENT,
                code=pyotp.TOTP(secret).now(),
                request_id=uuid4(),
            )
            is None
        )
        last_challenge = session.get(LoginChallenge, last.challenge_id)
        assert last_challenge is not None and last_challenge.attempts == 0
        factor.locked_until = datetime.now(UTC) - timedelta(seconds=1)
        session.flush()
        assert (
            service.prove(
                token=last.token.get_secret_value(),
                audience=Audience.CLIENT,
                code="wrong",
                request_id=uuid4(),
            )
            is None
        )
        assert factor.attempts == 1 and factor.locked_until is None
        assert (
            service.prove(
                token=last.token.get_secret_value(),
                audience=Audience.CLIENT,
                code=pyotp.TOTP(secret).now(),
                request_id=uuid4(),
            )
            is not None
        )
        assert factor.attempts == 0


@pytest.mark.parametrize("mutation", ["security_version", "factor_revision", "challenge_version"])
def test_consumer_changes_to_current_evidence_roll_back_all_command_state(
    pg_engine: Engine,
    protector: ProofProtector,
    mutation: str,
) -> None:
    from uvse_api.domains.iam.authentication.contracts import ProvedLogin
    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.authentication.service import LoginChallengeService

    with Session(pg_engine) as session, session.begin():
        user_id, _, proof = issue_proof(session, protector)
        identity = session.get(Identity, user_id)
        assert identity is not None
        version = identity.security_version
        revision = session.scalars(select(MfaFactor)).one().revision
    with Session(pg_engine) as session, session.begin():

        def consumer(_: ProvedLogin) -> None:
            create_identity(session, email="changed-evidence@example.com", request_id=uuid4())
            identity = session.get(Identity, user_id)
            factor = session.scalars(select(MfaFactor)).one()
            row = session.get(LoginChallenge, proof.challenge_id)
            assert identity is not None and row is not None
            if mutation == "factor_revision":
                factor.revision += 1
            else:
                identity.security_version += 1
                if mutation == "challenge_version":
                    # Even matching altered current identity + persisted proof cannot
                    # replace the immutable evidence presented to the consumer.
                    row.security_version += 1

        with pytest.raises(PermissionError, match="login_challenge_denied"):
            LoginChallengeService(session, protector).consume(
                token=proof.token.get_secret_value(),
                audience=Audience.CLIENT,
                request_id=uuid4(),
                consumer=consumer,
            )
    with Session(pg_engine) as session:
        row = session.get(LoginChallenge, proof.challenge_id)
        assert row is not None and row.status == "proved"
        identity = session.get(Identity, user_id)
        assert identity is not None and identity.security_version == version
        assert session.scalars(select(MfaFactor)).one().revision == revision
        assert (
            session.scalar(
                select(Identity.id).where(Identity.email == "changed-evidence@example.com")
            )
            is None
        )


@pytest.mark.parametrize(
    "assignment",
    [
        "audience='support'",
        "status='invented'",
        "token_digest='raw-secret'",
        "attempts=6",
        "attempts=-1",
        "security_version=0",
        "factor_revision=0",
        "expires_at=expires_at+interval '1 second'",
        "status='proved'",
        "verified_at=expires_at",
        "consumed_at=created_at",
    ],
)
def test_database_rejects_invalid_challenge_contract(
    pg_engine: Engine,
    protector: ProofProtector,
    assignment: str,
) -> None:
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError

    from uvse_api.domains.iam.authentication.service import LoginChallengeService

    with Session(pg_engine) as session, session.begin():
        active_subject(session, protector)
        issued = LoginChallengeService(session, protector).begin(
            email="login@example.com",
            password=PASSWORD,
            audience=Audience.CLIENT,
            request_id=uuid4(),
        )
        assert issued is not None
        with pytest.raises(IntegrityError), session.begin_nested():
            session.execute(
                text(f"UPDATE uvse_login_challenge SET {assignment} WHERE id=:id"),
                {"id": issued.challenge_id},
            )


@pytest.mark.parametrize("stage", ["begin", "prove", "denial"])
@pytest.mark.parametrize("failure", ["audit", "outbox"])
def test_mandatory_effect_failure_rolls_back_password_totp_and_denial_commands(
    pg_engine: Engine,
    protector: ProofProtector,
    stage: str,
    failure: str,
) -> None:
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.authentication.models import LoginChallenge
    from uvse_api.domains.iam.authentication.service import LoginChallengeService
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    with Session(pg_engine) as session, session.begin():
        _, secret = active_subject(session, protector)
        issued = (
            None
            if stage == "begin"
            else LoginChallengeService(session, protector).begin(
                email="login@example.com",
                password=PASSWORD,
                audience=Audience.CLIENT,
                request_id=uuid4(),
            )
        )
        audit_before = session.scalar(select(func.count()).select_from(AuditRecord))
        outbox_before = session.scalar(select(func.count()).select_from(OutboxEvent))
        counter_before = session.scalars(select(MfaFactor)).one().last_counter
        table = "uvse_audit_record" if failure == "audit" else "uvse_outbox"
        column = "action" if failure == "audit" else "event_type"
        action = {
            "begin": "login.challenge_started",
            "prove": "login.proved",
            "denial": "login.verification_denied",
        }[stage]
        session.execute(
            text(
                "CREATE FUNCTION reject_login_effect() RETURNS trigger LANGUAGE plpgsql "
                "AS $$ BEGIN RAISE EXCEPTION 'mandatory effect unavailable'; END $$"
            )
        )
        session.execute(
            text(
                f"CREATE TRIGGER reject_login_effect BEFORE INSERT ON {table} "
                f"FOR EACH ROW WHEN (NEW.{column} = '{action}') "
                "EXECUTE FUNCTION reject_login_effect()"
            )
        )
    with Session(pg_engine) as session, session.begin():
        service = LoginChallengeService(session, protector)
        with pytest.raises(DBAPIError, match="mandatory effect unavailable"):
            if stage == "begin":
                service.begin(
                    email="login@example.com",
                    password=PASSWORD,
                    audience=Audience.CLIENT,
                    request_id=uuid4(),
                )
            else:
                assert issued is not None
                service.prove(
                    token=issued.token.get_secret_value(),
                    audience=Audience.CLIENT,
                    code="wrong" if stage == "denial" else pyotp.TOTP(secret).now(),
                    request_id=uuid4(),
                )
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(AuditRecord)) == audit_before
        assert session.scalar(select(func.count()).select_from(OutboxEvent)) == outbox_before
        factor = session.scalars(select(MfaFactor)).one()
        assert factor.attempts == 0 and factor.last_counter == counter_before
        if issued is not None:
            row = session.get(LoginChallenge, issued.challenge_id)
            assert row is not None and row.status == "pending" and row.attempts == 0
            assert row.token_digest == protector.digest(
                issued.token.get_secret_value(), "login-token"
            )
        else:
            assert session.scalar(select(func.count()).select_from(LoginChallenge)) == 0
