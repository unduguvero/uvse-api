"""Independent credentials, attributed bootstrap and lifecycle evidence."""

import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

PASSWORD = "correct horse battery staple"


def test_password_hash_is_salted_argon2id_and_verification_fails_closed() -> None:
    from uvse_api.domains.iam.credentials.passwords import hash_password, verify_password

    first = hash_password(PASSWORD)
    second = hash_password(PASSWORD)
    assert first.startswith("$argon2id$")
    assert first != second
    assert PASSWORD not in first
    assert verify_password(first, PASSWORD)
    assert not verify_password(first, "a completely wrong password")
    assert not verify_password("malformed", PASSWORD)
    assert not verify_password(first, "x" * 1000)


def test_eight_character_password_is_accepted() -> None:
    from uvse_api.domains.iam.credentials.passwords import hash_password, verify_password

    password = "Abcdef!8"
    encoded = hash_password(password)
    assert verify_password(encoded, password)


@pytest.mark.parametrize("password", ["1234567", "x" * 129])
def test_password_input_is_bounded(password: str) -> None:
    from uvse_api.domains.iam.credentials.passwords import hash_password

    with pytest.raises(ValueError, match="invalid_password"):
        hash_password(password)


@pytest.mark.postgres
def test_identity_email_is_normalized_and_duplicate_is_rejected(pg_engine: Engine) -> None:
    from uvse_api.domains.iam.identities.service import create_identity

    with Session(pg_engine) as session, session.begin():
        identity = create_identity(session, email=" User@EXAMPLE.com ", request_id=uuid4())
        assert identity.email == "user@example.com"
        assert identity.status == "pending"
        assert identity.email_verified_at is None
        assert identity.activated_at is None
    with Session(pg_engine) as session, session.begin():
        with pytest.raises(ValueError, match="identity_exists"):
            create_identity(session, email="USER@example.com", request_id=uuid4())


@pytest.mark.postgres
def test_first_admin_bootstrap_is_pending_attributed_and_permanently_reserved(
    pg_engine: Engine,
) -> None:
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.credentials.models import PasswordCredential
    from uvse_api.domains.iam.grants.bootstrap import bootstrap_first_admin
    from uvse_api.domains.iam.grants.models import BootstrapReservation, PlatformGrant
    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    operator = uuid4()
    with Session(pg_engine) as session, session.begin():
        result = bootstrap_first_admin(
            session,
            email="Admin@example.com",
            password=PASSWORD,
            operator_id=operator,
            reason_code="initial_provisioning",
            request_id=uuid4(),
        )
        identity = session.get(Identity, result.identity_id)
        grant = session.get(PlatformGrant, result.grant_id)
        assert identity is not None and grant is not None
        assert identity.status == grant.status == "pending"
        assert identity.email_verified_at is identity.activated_at is None
        credential = session.get(PasswordCredential, identity.id)
        assert credential is not None and credential.password_hash.startswith("$argon2id$")
        assert session.scalar(select(func.count()).select_from(BootstrapReservation)) == 1
        audit = session.scalar(
            select(AuditRecord).where(AuditRecord.action == "bootstrap.reserved")
        )
        assert audit is not None and audit.actor_type == "operator" and audit.actor_id == operator
        assert audit.details["reason_code"] == "initial_provisioning"
        assert session.execute(select(func.count()).select_from(OutboxEvent)).scalar_one() >= 1
        evidence = repr(list(session.scalars(select(AuditRecord.details))))
        assert PASSWORD not in evidence and credential.password_hash not in evidence
    with Session(pg_engine) as session, session.begin():
        grant = session.get(PlatformGrant, result.grant_id)
        assert grant is not None
        grant.status = "revoked"
        grant.revoked_at = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        with pytest.raises(ValueError, match="bootstrap_spent"):
            bootstrap_first_admin(
                session,
                email="another@example.com",
                password=PASSWORD,
                operator_id=operator,
                reason_code="initial_provisioning",
                request_id=uuid4(),
            )


@pytest.mark.postgres
def test_bootstrap_concurrency_and_rollback(pg_engine: Engine) -> None:
    from uvse_api.domains.iam.grants.bootstrap import bootstrap_first_admin
    from uvse_api.domains.iam.grants.models import BootstrapReservation
    from uvse_api.domains.iam.identities.models import Identity

    with pytest.raises(RuntimeError, match="abort"):
        with Session(pg_engine) as session, session.begin():
            bootstrap_first_admin(
                session,
                email="rollback@example.com",
                password=PASSWORD,
                operator_id=uuid4(),
                reason_code="initial_provisioning",
                request_id=uuid4(),
            )
            raise RuntimeError("abort")

    def attempt(index: int) -> str:
        try:
            with Session(pg_engine) as session, session.begin():
                bootstrap_first_admin(
                    session,
                    email=f"admin{index}@example.com",
                    password=PASSWORD,
                    operator_id=uuid4(),
                    reason_code="initial_provisioning",
                    request_id=uuid4(),
                )
            return "created"
        except ValueError as error:
            return str(error)

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(attempt, [1, 2])) == ["bootstrap_spent", "created"]
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(Identity)) == 1
        assert session.scalar(select(func.count()).select_from(BootstrapReservation)) == 1


@pytest.mark.postgres
def test_concurrent_email_creation_deduplicates_canonical_identifiers(pg_engine: Engine) -> None:
    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.domains.iam.identities.service import create_identity

    def attempt(email: str) -> str:
        try:
            with Session(pg_engine) as session, session.begin():
                create_identity(session, email=email, request_id=uuid4())
            return "created"
        except ValueError as error:
            return str(error)

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(attempt, ["USER@example.com", "user@EXAMPLE.com"])) == [
            "created",
            "identity_exists",
        ]
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(Identity)) == 1


@pytest.mark.postgres
def test_password_provisioning_and_operator_restriction_invalidate_security_version(
    pg_engine: Engine,
) -> None:
    from uvse_api.domains.iam.credentials.service import (
        provision_password,
        verify_identity_password,
    )
    from uvse_api.domains.iam.identities.service import (
        create_identity,
        restrict_identity_by_operator,
    )

    with Session(pg_engine) as session, session.begin():
        identity = create_identity(session, email="proof@example.com", request_id=uuid4())
        provision_password(session, identity_id=identity.id, password=PASSWORD, request_id=uuid4())
        assert identity.security_version == 2
        assert (
            verify_identity_password(session, email="PROOF@example.com", password=PASSWORD)
            == identity.id
        )
        assert (
            verify_identity_password(session, email=identity.email, password="incorrect password")
            is None
        )
        with pytest.raises(ValueError, match="credential_exists"):
            provision_password(
                session, identity_id=identity.id, password=PASSWORD, request_id=uuid4()
            )
        restrict_identity_by_operator(
            session,
            identity_id=identity.id,
            status="suspended",
            operator_id=uuid4(),
            reason_code="security_review",
            request_id=uuid4(),
        )
        assert identity.security_version == 3 and identity.status == "suspended"
        assert verify_identity_password(session, email=identity.email, password=PASSWORD) is None


@pytest.mark.postgres
@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM uvse_bootstrap_reservation",
        "UPDATE uvse_bootstrap_reservation SET id = 1",
        "TRUNCATE uvse_bootstrap_reservation CASCADE",
    ],
)
def test_bootstrap_reservation_cannot_be_reset(pg_engine: Engine, statement: str) -> None:
    from sqlalchemy.exc import DBAPIError

    from uvse_api.domains.iam.grants.bootstrap import bootstrap_first_admin

    with Session(pg_engine) as session, session.begin():
        bootstrap_first_admin(
            session,
            email="admin@example.com",
            password=PASSWORD,
            operator_id=uuid4(),
            reason_code="initial_provisioning",
            request_id=uuid4(),
        )
    with pytest.raises(DBAPIError, match="bootstrap reservation is permanent"):
        with pg_engine.begin() as connection:
            connection.exec_driver_sql(statement)


@pytest.mark.postgres
def test_bootstrap_outbox_failure_rolls_back_every_effect(
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.iam.grants import bootstrap
    from uvse_api.domains.iam.grants.models import BootstrapReservation, PlatformGrant
    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.infrastructure.outbox.models import OutboxEvent

    def unavailable(*args: object, **kwargs: object) -> None:
        raise RuntimeError("outbox_unavailable")

    monkeypatch.setattr(bootstrap, "enqueue", unavailable)
    with pytest.raises(RuntimeError, match="outbox_unavailable"):
        with Session(pg_engine) as session, session.begin():
            bootstrap.bootstrap_first_admin(
                session,
                email="admin@example.com",
                password=PASSWORD,
                operator_id=uuid4(),
                reason_code="initial_provisioning",
                request_id=uuid4(),
            )
    with Session(pg_engine) as session:
        for model in [Identity, PlatformGrant, BootstrapReservation, AuditRecord, OutboxEvent]:
            assert session.scalar(select(func.count()).select_from(model)) == 0


def test_bootstrap_cli_refuses_noninteractive_password_input() -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "uvse_api.domains.iam.grants.bootstrap",
            "--email",
            "admin@example.com",
            "--operator-id",
            str(uuid4()),
            "--reason-code",
            "initial_provisioning",
        ],
        input="",
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 2
    assert "bootstrap_requires_interactive_terminal" in result.stderr


@pytest.mark.parametrize("password", ["\ud800" * 16])
def test_invalid_unicode_password_fails_without_exposing_input(password: str) -> None:
    from uvse_api.domains.iam.credentials.passwords import hash_password, verify_password

    with pytest.raises(ValueError, match="invalid_password"):
        hash_password(password)
    assert not verify_password("malformed", password)
