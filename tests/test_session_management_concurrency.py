"""Real PostgreSQL effect deadlines and refresh/self-security serialization."""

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
from test_session_management import management, own_row

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.iam.contracts import AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_contracts import RefreshDenied, RotatedCredentials
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily
from uvse_api.domains.iam.sessions.service import resolve_token


@pytest.mark.parametrize("deadline_kind", ["access", "idle", "absolute"])
def test_real_logout_all_effect_crosses_original_deadline_and_caught_denial_leaves_no_partial_writes(
    pg_engine: Engine, invitation_setup, deadline_kind, monkeypatch: pytest.MonkeyPatch
):
    if deadline_kind == "absolute":
        import uvse_api.domains.iam.sessions.refresh as module
        from uvse_api.domains.iam.sessions.lifetimes import SessionLifetime

        monkeypatch.setattr(
            module,
            "session_lifetime",
            lambda audience: SessionLifetime(timedelta(seconds=3), timedelta(seconds=3)),
        )
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, refresh = attached(session, administrator, ids)
        record = session.get(IdentitySession, issued.session_id)
        family = session.get(RefreshFamily, refresh.family_id)
        identity = session.get(Identity, case.user_id)
        assert record is not None and family is not None and identity is not None
        deadline = datetime.now(UTC) + timedelta(seconds=1)
        if deadline_kind == "access":
            record.expires_at = deadline
        elif deadline_kind == "idle":
            family.idle_expires_at = deadline
        session.flush()
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )
        assert actor is not None
        version = identity.security_version
        delay = 3.2 if deadline_kind == "absolute" else 1.2
        session.execute(
            text(
                f"""CREATE FUNCTION delay_logout_effect() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='sessions.logged_out_all' THEN PERFORM pg_sleep({delay}); END IF; RETURN NEW; END; $$"""
            )
        )
        session.execute(
            text(
                "CREATE TRIGGER delay_logout_effect BEFORE INSERT ON uvse_outbox FOR EACH ROW EXECUTE FUNCTION delay_logout_effect()"
            )
        )
        with pytest.raises(PermissionError):
            management(session, case).logout_all(actor, request_id=uuid4())
    with Session(pg_engine) as session:
        identity = session.get(Identity, case.user_id)
        record = session.get(IdentitySession, actor.session_id)
        family = session.get(RefreshFamily, refresh.family_id)
        assert identity is not None and identity.security_version == version
        assert record is not None and record.revoked_at is None
        assert family is not None and family.revoked_at is None
        assert not list(
            session.scalars(
                select(AuditRecord).where(AuditRecord.action == "sessions.logged_out_all")
            )
        )


@pytest.mark.parametrize("operation", ["revoke", "logout_all"])
@pytest.mark.parametrize("first", ["refresh", "management"])
def test_real_refresh_and_management_lock_serialization(
    pg_engine: Engine, invitation_setup, operation, first
):
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, refresh = attached(session, administrator, ids)
        actor = resolve_token(
            session, issued.token.get_secret_value(), expected_audience=case.audience
        )
        assert actor is not None
        source = session.get(IdentitySession, actor.session_id)
        assert source is not None
        if operation == "revoke":
            other = own_row(session, source)
            manager_actor = AuthenticatedActor(
                user_id=other.user_id,
                session_id=other.id,
                audience=case.audience,
                expires_at=other.expires_at,
            )
        else:
            manager_actor = actor
    first_ready, release, second_ready = Event(), Event(), Event()
    worker_pid: list[int] = []

    def perform(session, which):
        if which == "refresh":
            return engine_service(session, case).rotate(
                token=refresh.refresh_token.get_secret_value(),
                audience=case.audience,
                request_id=uuid4(),
            )
        try:
            service = management(session, case)
            if operation == "revoke":
                service.revoke_own(manager_actor, session_id=actor.session_id, request_id=uuid4())
            else:
                service.logout_all(manager_actor, request_id=uuid4())
            return "managed"
        except PermissionError:
            return "denied"

    def first_worker():
        with Session(pg_engine) as session, session.begin():
            result = perform(session, first)
            first_ready.set()
            assert release.wait(timeout=15)
            return result

    def second_worker():
        with Session(pg_engine) as session, session.begin():
            worker_pid.append(session.execute(text("SELECT pg_backend_pid()")).scalar_one())
            second_ready.set()
            return perform(session, "management" if first == "refresh" else "refresh")

    with ThreadPoolExecutor(max_workers=2) as pool:
        leading = pool.submit(first_worker)
        assert first_ready.wait(timeout=10)
        following = pool.submit(second_worker)
        try:
            assert second_ready.wait(timeout=5)
            with Session(pg_engine) as observer:
                end, observed = monotonic() + 5, False
                while monotonic() < end:
                    observer.execute(text("SELECT pg_stat_clear_snapshot()"))
                    if (
                        observer.scalar(
                            text("SELECT wait_event_type FROM pg_stat_activity WHERE pid=:pid"),
                            {"pid": worker_pid[0]},
                        )
                        == "Lock"
                    ):
                        observed = True
                        break
                    sleep(0.02)
                assert observed, "Expected actual competing PostgreSQL row lock"
        finally:
            release.set()
        leading_result, following_result = leading.result(timeout=15), following.result(timeout=15)
    if first == "management":
        assert leading_result == "managed" and isinstance(following_result, RefreshDenied)
    else:
        assert isinstance(leading_result, RotatedCredentials)
        assert following_result == ("managed" if operation == "revoke" else "denied")
    with Session(pg_engine) as session:
        record = session.get(IdentitySession, actor.session_id)
        family = session.get(RefreshFamily, refresh.family_id)
        assert record is not None and family is not None
        should_revoke = first == "management" or operation == "revoke"
        assert (record.revoked_at is not None) == (family.revoked_at is not None) == should_revoke
        assert (
            resolve_token(session, issued.token.get_secret_value(), expected_audience=case.audience)
            is None
        )
        if first == "refresh":
            assert isinstance(leading_result, RotatedCredentials)
            assert (
                resolve_token(
                    session,
                    leading_result.access_token.get_secret_value(),
                    expected_audience=case.audience,
                )
                is not None
            ) == (not should_revoke)
