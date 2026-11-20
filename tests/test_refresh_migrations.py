"""Explicit migration ownership, preserved old access and strong refresh constraints."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event
from time import monotonic, sleep
from uuid import uuid4

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from alembic.script import ScriptDirectory
from conftest import migration_config
from sqlalchemy import Connection, Engine, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_invitations import invitation_setup as invitation_setup
from test_refresh import another_proved_session, attached

from alembic import command
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily, RefreshToken


def downgrade_refresh_revision(connection: Connection) -> None:
    """Exercise revision 0013 without downgrading through irreversible 0046."""
    revision = ScriptDirectory.from_config(migration_config()).get_revision("0013_refresh_families")
    assert revision is not None
    with Operations.context(MigrationContext.configure(connection)):
        revision.module.downgrade()


def test_populated_0012_upgrade_preserves_finite_access_without_refresh_backfill(
    pg_engine: Engine,
) -> None:
    user_id, session_id = uuid4(), uuid4()
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0012_login_challenges")
        connection.execute(
            text(
                "INSERT INTO uvse_identity(id,email,status) VALUES (:id,'migration-refresh@example.com','pending')"
            ),
            {"id": user_id},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_session(id,user_id,audience,purpose,security_version,token_digest,created_at,expires_at) VALUES (:id,:user,'client','onboarding',1,:digest,clock_timestamp(),clock_timestamp()+interval '900 seconds')"
            ),
            {"id": session_id, "user": user_id, "digest": "a" * 64},
        )
        before = connection.execute(
            text("SELECT token_digest,created_at,expires_at FROM uvse_session WHERE id=:id"),
            {"id": session_id},
        ).one()
        command.upgrade(config, "head")
        command.check(config)
        after = connection.execute(
            text(
                "SELECT token_digest,created_at,expires_at,credential_generation FROM uvse_session WHERE id=:id"
            ),
            {"id": session_id},
        ).one()
        assert tuple(after[:3]) == tuple(before) and after.credential_generation == 1
        assert connection.scalar(text("SELECT count(*) FROM uvse_refresh_family")) == 0
        assert connection.scalar(text("SELECT count(*) FROM uvse_refresh_token")) == 0


def test_downgrade_refuses_to_discard_existing_replay_lineage(
    pg_engine: Engine, invitation_setup
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        _, _, family = attached(session, administrator, ids)
        session.execute(text("DELETE FROM uvse_notification_inbox"))
    with pg_engine.begin() as connection:
        with pytest.raises(RuntimeError, match="replay evidence"):
            downgrade_refresh_revision(connection)
        assert (
            connection.scalar(
                text("SELECT count(*) FROM uvse_refresh_family WHERE id=:id"),
                {"id": family.family_id},
            )
            == 1
        )
        assert (
            connection.scalar(text("SELECT version_num FROM alembic_version"))
            == ScriptDirectory.from_config(migration_config()).get_current_head()
        )


def test_downgrade_waits_for_concurrent_attachment_and_preserves_committed_lineage(
    pg_engine: Engine, invitation_setup
) -> None:
    administrator, ids, _ = invitation_setup
    connected = Event()
    backend: list[int] = []

    def downgrade() -> str:
        try:
            with pg_engine.begin() as connection:
                backend_pid = connection.scalar(text("SELECT pg_backend_pid()"))
                assert isinstance(backend_pid, int)
                backend.append(backend_pid)
                connected.set()
                downgrade_refresh_revision(connection)
        except RuntimeError as error:
            if "replay evidence" not in str(error):
                raise
            return "refused"
        return "downgraded"

    with Session(pg_engine) as writer:
        transaction = writer.begin()
        try:
            _, _, family = attached(writer, administrator, ids)
            writer.execute(text("DELETE FROM uvse_notification_inbox"))
            with ThreadPoolExecutor(max_workers=1) as executor:
                pending = executor.submit(downgrade)
                try:
                    assert connected.wait(timeout=5)
                    deadline = monotonic() + 5
                    with pg_engine.connect().execution_options(
                        isolation_level="AUTOCOMMIT"
                    ) as observer:
                        while monotonic() < deadline:
                            waiting = observer.scalar(
                                text("SELECT wait_event_type FROM pg_stat_activity WHERE pid=:pid"),
                                {"pid": backend[0]},
                            )
                            if waiting == "Lock":
                                break
                            sleep(0.02)
                        else:
                            raise AssertionError("Downgrade did not wait for the real attachment")
                finally:
                    transaction.commit()
                assert pending.result(timeout=5) == "refused"
        finally:
            if transaction.is_active:
                transaction.rollback()

    with pg_engine.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT count(*) FROM uvse_refresh_family WHERE id=:id"),
                {"id": family.family_id},
            )
            == 1
        )
        assert connection.scalar(text("SELECT count(*) FROM uvse_refresh_token")) == 1
        assert (
            connection.scalar(text("SELECT version_num FROM alembic_version"))
            == ScriptDirectory.from_config(migration_config()).get_current_head()
        )


@pytest.mark.parametrize("isolation", ["REPEATABLE READ", "SERIALIZABLE"])
def test_downgrade_refuses_snapshot_isolation_without_discarding_evidence(
    pg_engine: Engine, invitation_setup, isolation: str
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        _, _, family = attached(session, administrator, ids)
        session.execute(text("DELETE FROM uvse_notification_inbox"))
    with pg_engine.connect().execution_options(isolation_level=isolation) as connection:
        with connection.begin():
            with pytest.raises(RuntimeError, match="requires READ COMMITTED"):
                downgrade_refresh_revision(connection)
    with pg_engine.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT count(*) FROM uvse_refresh_family WHERE id=:id"),
                {"id": family.family_id},
            )
            == 1
        )
        assert connection.scalar(text("SELECT count(*) FROM uvse_refresh_token")) == 1
        assert (
            connection.scalar(text("SELECT version_num FROM alembic_version"))
            == ScriptDirectory.from_config(migration_config()).get_current_head()
        )


@pytest.mark.parametrize(
    "mutation", ["user_id", "audience", "purpose", "factor_id", "security_version"]
)
def test_family_database_ownership_cannot_bind_foreign_or_restricted_evidence(
    pg_engine: Engine, invitation_setup, mutation: str
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, issued, refresh = attached(session, administrator, ids)
        original = session.get(RefreshFamily, refresh.family_id)
        assert original is not None
        # A new row for schema-boundary testing; no MFA proof or issuer is fabricated.
        clock = datetime.now(UTC)
        bare = IdentitySession(
            user_id=case.user_id,
            audience="client",
            purpose="business",
            security_version=original.security_version,
            token_digest="c" * 64,
            created_at=clock,
            expires_at=clock + timedelta(seconds=900),
            membership_id=case.context.id,
        )
        session.add(bare)
        session.flush()
        values = {
            column.key: getattr(original, column.key) for column in RefreshFamily.__table__.columns
        }
        values.update(id=uuid4(), session_id=bare.id)
        values[mutation] = {
            "user_id": administrator.user_id,
            "audience": "admin",
            "purpose": "onboarding",
            "factor_id": uuid4(),
            "security_version": original.security_version + 1,
        }[mutation]
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.add(RefreshFamily(**values))
                session.flush()


def test_lineage_rejects_branching_cross_family_parent_and_multiple_current_tokens(
    pg_engine: Engine, invitation_setup
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        _, _, family = attached(session, administrator, ids)
        parent = session.scalars(select(RefreshToken)).one()
        clock = datetime.now(UTC)
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.add(
                    RefreshToken(
                        family_id=family.family_id,
                        generation=2,
                        token_digest="a" * 64,
                        parent_id=parent.id,
                        parent_generation=1,
                        created_at=clock,
                        expires_at=parent.expires_at,
                    )
                )
                session.flush()
        parent.consumed_at = clock
        session.flush()
        with pytest.raises(IntegrityError):
            with session.begin_nested():
                session.add(
                    RefreshToken(
                        family_id=family.family_id,
                        generation=3,
                        token_digest="b" * 64,
                        parent_id=parent.id,
                        parent_generation=2,
                        created_at=clock,
                        expires_at=parent.expires_at,
                    )
                )
                session.flush()


def test_family_foreign_key_rejects_an_actual_restricted_session(
    pg_engine: Engine, invitation_setup
) -> None:
    from uvse_api.domains.iam.sessions.service import issue_onboarding_session

    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, _, refresh = attached(session, administrator, ids)
        original = session.get(RefreshFamily, refresh.family_id)
        assert original is not None
        restricted = issue_onboarding_session(
            session, user_id=case.user_id, audience=case.audience, request_id=uuid4()
        )
        values = {
            column.key: getattr(original, column.key) for column in RefreshFamily.__table__.columns
        }
        values.update(id=uuid4(), session_id=restricted.session_id)
        with pytest.raises(IntegrityError, match="fk_refresh_family_session_owner"):
            with session.begin_nested():
                session.add(RefreshFamily(**values))
                session.flush()


def test_token_parent_cannot_reference_another_real_family(
    pg_engine: Engine, invitation_setup
) -> None:
    administrator, ids, _ = invitation_setup
    with Session(pg_engine) as session, session.begin():
        case, _, first = attached(session, administrator, ids)
        second_session = another_proved_session(session, case)
        second = second_session.refresh
        parent = session.scalars(
            select(RefreshToken).where(RefreshToken.family_id == first.family_id)
        ).one()
        foreign = session.scalars(
            select(RefreshToken).where(RefreshToken.family_id == second.family_id)
        ).one()
        parent.consumed_at = datetime.now(UTC)
        session.flush()
        with pytest.raises(IntegrityError, match="fk_refresh_token_parent_owner"):
            with session.begin_nested():
                session.add(
                    RefreshToken(
                        family_id=first.family_id,
                        generation=2,
                        token_digest="e" * 64,
                        parent_id=foreign.id,
                        parent_generation=1,
                        created_at=datetime.now(UTC),
                        expires_at=parent.expires_at,
                    )
                )
                session.flush()
