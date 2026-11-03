"""PostgreSQL row/advisory waits and mandatory-effect fences for refresh."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event
from time import monotonic, sleep
from uuid import uuid4

import pytest
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session
from test_invitations import invitation_setup as invitation_setup
from test_refresh import attached, engine_service

from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_contracts import RefreshDenied, RotatedCredentials
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily, RefreshToken
from uvse_api.domains.iam.sessions.service import resolve_token
from uvse_api.domains.organizations.models import Membership


def test_concurrent_same_token_has_one_rotation_then_committed_family_replay_revocation(
    pg_engine: Engine, invitation_setup
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, family = attached(session, administrator, ids)

    def rotate():
        with Session(pg_engine) as session, session.begin():
            return engine_service(session, case).rotate(
                token=family.refresh_token.get_secret_value(),
                audience=case.audience,
                request_id=uuid4(),
            )

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(rotate) for _ in range(2)]
        outcomes = [future.result(timeout=20) for future in futures]
    successes = [result for result in outcomes if isinstance(result, RotatedCredentials)]
    denials = [result for result in outcomes if isinstance(result, RefreshDenied)]
    assert len(successes) == len(denials) == 1 and denials[0].replay_detected
    with Session(pg_engine) as session:
        assert len(list(session.scalars(select(RefreshToken)))) == 2
        actual = session.get(RefreshFamily, family.family_id)
        assert actual is not None and actual.revoked_at is not None
        assert (
            resolve_token(
                session,
                successes[0].access_token.get_secret_value(),
                expected_audience=case.audience,
            )
            is None
        )
        record = session.get(IdentitySession, issued.session_id)
        assert record is not None and record.revoked_at is not None


@pytest.mark.parametrize(
    "wait_on",
    ["identity", "session", "family", "token", "factor", "profile", "membership", "publication"],
)
def test_real_wait_crosses_original_idle_deadline_without_consuming_or_extending(
    pg_engine: Engine, invitation_setup, wait_on: str
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, family = attached(session, administrator, ids)
        actual = session.get(RefreshFamily, family.family_id)
        credential = session.scalars(select(RefreshToken)).one()
        assert actual is not None
        deadline = datetime.now(UTC) + timedelta(seconds=3)
        actual.idle_expires_at = credential.expires_at = deadline
        session.flush()
        token_id = credential.id
        factor_id = actual.factor_id
    pid_ready = Event()
    worker_pid: list[int] = []

    def attempt():
        with Session(pg_engine) as session, session.begin():
            worker_pid.append(session.execute(text("SELECT pg_backend_pid()")).scalar_one())
            pid_ready.set()
            try:
                result = engine_service(session, case).rotate(
                    token=family.refresh_token.get_secret_value(),
                    audience=case.audience,
                    request_id=uuid4(),
                )
                assert isinstance(result, RefreshDenied)
            except PermissionError:
                pass  # Deliberately commit outer transaction after caught denial.

    with Session(pg_engine) as blocker, blocker.begin():
        if wait_on == "publication":
            blocker.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended('uvse.legal.current',0))")
            )
        else:
            model, row_id = {
                "identity": (Identity, case.user_id),
                "session": (IdentitySession, issued.session_id),
                "family": (RefreshFamily, family.family_id),
                "token": (RefreshToken, token_id),
                "factor": (MfaFactor, factor_id),
                "profile": (Profile, case.user_id),
                "membership": (Membership, case.context.id),
            }[wait_on]
            key = model.user_id if model is Profile else model.id
            blocker.execute(select(model).where(key == row_id).with_for_update()).scalar_one()
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(attempt)
            assert pid_ready.wait(timeout=5)
            limit = monotonic() + 5
            observed_lock = False
            while monotonic() < limit:
                blocker.execute(text("SELECT pg_stat_clear_snapshot()"))
                state = blocker.scalar(
                    text("SELECT wait_event_type FROM pg_stat_activity WHERE pid=:pid"),
                    {"pid": worker_pid[0]},
                )
                if state == "Lock":
                    observed_lock = True
                    break
                sleep(0.02)
            if not observed_lock:
                blocker.rollback()  # Never leave a worker blocked during executor cleanup.
            assert observed_lock, "Expected a real PostgreSQL lock wait"
            remaining = max(0, (deadline - datetime.now(UTC)).total_seconds()) + 0.15
            blocker.execute(text("SELECT pg_sleep(:seconds)"), {"seconds": remaining})
            blocker.commit()
            future.result(timeout=15)
    with Session(pg_engine) as session:
        record = session.get(IdentitySession, issued.session_id)
        actual = session.get(RefreshFamily, family.family_id)
        credential = session.get(RefreshToken, token_id)
        assert record is not None and record.credential_generation == 1
        assert actual is not None and actual.idle_expires_at == deadline and actual.version == 1
        assert credential is not None and credential.consumed_at is None
        assert len(list(session.scalars(select(RefreshToken)))) == 1


def test_mandatory_outbox_delay_crossing_selected_membership_expiry_rolls_back_all_rotation(
    pg_engine: Engine, invitation_setup
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, family = attached(session, administrator, ids)
        membership = session.get(Membership, case.context.id)
        assert membership is not None
        membership.expires_at = datetime.now(UTC) + timedelta(seconds=1)
        session.flush()
        session.execute(
            text(
                """CREATE FUNCTION delay_refresh_effect() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='sessions.refreshed' THEN PERFORM pg_sleep(1.2); END IF; RETURN NEW; END; $$"""
            )
        )
        session.execute(
            text(
                "CREATE TRIGGER delay_refresh_effect BEFORE INSERT ON uvse_outbox FOR EACH ROW EXECUTE FUNCTION delay_refresh_effect()"
            )
        )
        with pytest.raises(PermissionError):
            engine_service(session, case).rotate(
                token=family.refresh_token.get_secret_value(),
                audience=case.audience,
                request_id=uuid4(),
            )
        session.flush()
        credential = session.scalars(select(RefreshToken)).one()
        assert credential.consumed_at is None
        record = session.get(IdentitySession, issued.session_id)
        assert record is not None and record.credential_generation == 1
