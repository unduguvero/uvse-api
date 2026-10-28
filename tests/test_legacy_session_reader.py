"""SQLAlchemy reads Django-owned tables without ORM models or migrations."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.pool import StaticPool

from uvse_api.domains.iam.authentication.legacy_policy import (
    LegacyAccessClaims,
    LegacyDjangoAuthenticator,
    LegacySessionEvidence,
)
from uvse_api.domains.iam.authentication.session_reader import (
    DjangoReadOnlySessionReader,
)
from uvse_api.domains.iam.contracts import Audience

USER_ID = UUID("00000000-0000-0000-0000-000000000001")
SESSION_ID = UUID("00000000-0000-0000-0000-000000000002")
PROFILE_ID = UUID("00000000-0000-0000-0000-000000000003")


@pytest.fixture
def legacy_engine() -> Iterator[Engine]:
    engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE users_customuser ("
                "id TEXT PRIMARY KEY, is_active BOOLEAN NOT NULL, "
                "is_mfa_setup_complete BOOLEAN NOT NULL, "
                "account_deletion_requested_at DATETIME)"
            )
        )
        connection.execute(
            text("CREATE TABLE users_profile (id TEXT PRIMARY KEY, user_id TEXT)")
        )
        connection.execute(
            text(
                "CREATE TABLE users_usersession ("
                "id TEXT PRIMARY KEY, user_id TEXT, jwt_token_id TEXT, "
                "audience TEXT, expires_at DATETIME, status TEXT, "
                "is_suspicious BOOLEAN)"
            )
        )
        connection.execute(
            text(
                "INSERT INTO users_customuser VALUES "
                "(:user_id, 1, 1, NULL)"
            ),
            {"user_id": str(USER_ID)},
        )
        connection.execute(
            text(
                "INSERT INTO users_profile VALUES (:id, :user_id)"
            ),
            {"id": str(PROFILE_ID), "user_id": str(USER_ID)},
        )
        connection.execute(
            text(
                "INSERT INTO users_usersession VALUES "
                "(:session_id, :user_id, 'exact-jti', 'web', "
                ":expires_at, 'active', 0)"
            ),
            {
                "session_id": str(SESSION_ID),
                "user_id": str(USER_ID),
                "expires_at": datetime.now(UTC) + timedelta(days=1),
            },
        )
    yield engine
    engine.dispose()


def test_lookup_exactly_bound_session(legacy_engine: Engine) -> None:
    session = DjangoReadOnlySessionReader(legacy_engine).lookup(USER_ID, "exact-jti")
    assert session is not None
    assert session.user_id == USER_ID
    assert session.session_id == SESSION_ID
    assert session.audience == "web"
    assert session.user_is_active
    assert session.profile_exists


def test_unknown_jti_denied(legacy_engine: Engine) -> None:
    assert DjangoReadOnlySessionReader(legacy_engine).lookup(USER_ID, "other") is None


def test_duplicate_jti_fails_closed(legacy_engine: Engine) -> None:
    with legacy_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO users_usersession VALUES "
                "('00000000-0000-0000-0000-000000000004', :uid,"
                " 'exact-jti', 'web', :expires, 'active', 0)"
            ),
            {
                "uid": str(USER_ID),
                "expires": datetime.now(UTC) + timedelta(days=1),
            },
        )
    assert DjangoReadOnlySessionReader(legacy_engine).lookup(USER_ID, "exact-jti") is None


def test_absent_profile_fails_evidence_flag(legacy_engine: Engine) -> None:
    with legacy_engine.begin() as conn:
        conn.execute(text("DELETE FROM users_profile"))
    evidence = DjangoReadOnlySessionReader(legacy_engine).lookup(USER_ID, "exact-jti")
    assert evidence is not None
    assert not evidence.profile_exists


def test_authentication_pipeline_accepts_django_web_session_fixture(
    legacy_engine: Engine,
) -> None:
    """Only a stub trusted verifier is used here; this does not validate JWT signatures."""

    class FixtureDecoder:
        def decode(self, raw_token: str) -> LegacyAccessClaims:
            assert raw_token == "fixture-only"
            return LegacyAccessClaims(
                user_id=USER_ID,
                jti="exact-jti",
                audience=Audience.WEB,
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )

    class FixtureEligibility:
        def eligible(self, session: LegacySessionEvidence) -> bool:
            return session.user_id == USER_ID and session.audience is Audience.WEB

    authenticator = LegacyDjangoAuthenticator(
        FixtureDecoder(),
        DjangoReadOnlySessionReader(legacy_engine),
        FixtureEligibility(),
    )
    result = authenticator.authenticate_token(
        "fixture-only", expected_audience=Audience.WEB
    )
    assert result.user_id == USER_ID
    assert result.session_id == SESSION_ID
    assert result.audience is Audience.WEB
