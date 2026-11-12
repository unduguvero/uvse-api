"""Exercise real owned migrations, immutable audit and PostgreSQL constraints."""

from uuid import uuid4

import pytest
from conftest import checked_test_url, migrate, migration_config
from psycopg import Error
from sqlalchemy import Engine, inspect, text
from sqlalchemy.exc import DBAPIError

from alembic import command


@pytest.mark.parametrize(
    "url",
    [
        "postgresql+psycopg://u@remote/uvse_foundation_test",
        "postgresql+psycopg://u@localhost/application",
        "postgresql+psycopg://u@localhost/uvse_foundation_test?host=remote",
        "postgresql+psycopg://u@localhost/uvse_foundation_test?dbname=historical",
        "sqlite:///uvse_foundation_test",
    ],
)
def test_test_database_guard_rejects_unsafe_targets_before_connecting(url: str) -> None:
    with pytest.raises(ValueError, match="localhost/uvse_foundation_test"):
        checked_test_url(url)


@pytest.mark.parametrize("name", ["PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGSYSCONFDIR"])
def test_database_guard_refuses_environment_routing_overrides(
    monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setenv(name, "untrusted-routing-override")
    with pytest.raises(ValueError, match="environment routing"):
        checked_test_url("postgresql+psycopg://u@localhost/uvse_foundation_test")


@pytest.mark.postgres
def test_fresh_owned_migrations_match_metadata(pg_engine: Engine) -> None:
    assert set(inspect(pg_engine).get_table_names()) == {
        "alembic_version",
        "uvse_audit_record",
        "uvse_outbox",
        "uvse_idempotency_record",
        "uvse_identity",
        "uvse_password_credential",
        "uvse_platform_grant",
        "uvse_bootstrap_reservation",
        "uvse_organization",
        "uvse_admin_assignment",
        "uvse_membership",
        "uvse_executive_appointment",
        "uvse_group_placement_request",
        "uvse_session",
        "uvse_legal_document",
        "uvse_current_legal",
        "uvse_consent_evidence",
        "uvse_invitation",
        "uvse_registration_receipt",
        "uvse_email_verification_challenge",
        "uvse_email_delivery",
        "uvse_resend_webhook_event",
        "uvse_rate_limit_bucket",
        "uvse_profile",
        "uvse_onboarding_progress",
        "uvse_onboarding_binding",
        "uvse_onboarding_completion",
        "uvse_completion_recovery_challenge",
        "uvse_completion_session_issuance",
        "uvse_login_challenge",
        "uvse_refresh_family",
        "uvse_refresh_token",
        "uvse_mfa_factor",
        "uvse_mfa_recovery_bundle",
        "uvse_mfa_recovery_code",
        "uvse_mfa_session_proof",
        "uvse_wallet_pin",
        "uvse_kyc_case",
        "uvse_kyc_asset",
        "uvse_kyc_review",
        "uvse_notification_inbox",
        "uvse_finance_account",
        "uvse_finance_journal_batch",
        "uvse_finance_journal_entry",
        "uvse_finance_wallet",
        "uvse_finance_wallet_balance",
        "uvse_finance_hold",
        "uvse_finance_reconciliation_finding",
        "uvse_factor_recovery_case",
        "uvse_factor_recovery_evidence",
        "uvse_factor_recovery_review",
        "uvse_factor_recovery_enrollment",
    }
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.check(config)


@pytest.mark.postgres
def test_deliberate_migration_downgrade_and_upgrade(pg_engine: Engine) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "base")
    assert set(inspect(pg_engine).get_table_names()) == {"alembic_version"}
    migrate(pg_engine)
    assert "uvse_audit_record" in inspect(pg_engine).get_table_names()


@pytest.mark.postgres
def test_upgrade_from_foundation_preserves_existing_evidence_and_replays(pg_engine: Engine) -> None:
    audit_id, event_id, replay_id, resource_id = (uuid4() for _ in range(4))
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0001_foundation")
        connection.execute(
            text(
                "INSERT INTO uvse_audit_record "
                "(id,actor_type,action,resource_type,request_id,outcome,details) "
                "VALUES (:id,'system','foundation.seeded','identity',:request,'success','{}')"
            ),
            {"id": audit_id, "request": uuid4()},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_outbox (id,audit_record_id,event_type,resource_type,resource_id) "
                "VALUES (:id,:audit,'foundation.seeded','identity',:resource)"
            ),
            {"id": event_id, "audit": audit_id, "resource": resource_id},
        )
        connection.execute(
            text(
                "INSERT INTO uvse_idempotency_record "
                "(id,principal_id,operation,key_digest,fingerprint,status_code,response) "
                "VALUES (:id,:principal,'foundation.command',:digest,:fingerprint,200,'{\"state\":\"preserved\"}')"
            ),
            {
                "id": replay_id,
                "principal": resource_id,
                "digest": "a" * 64,
                "fingerprint": "b" * 64,
            },
        )
        command.upgrade(config, "head")
        command.check(config)
        assert (
            connection.scalar(
                text("SELECT action FROM uvse_audit_record WHERE id=:id"), {"id": audit_id}
            )
            == "foundation.seeded"
        )
        assert (
            connection.scalar(
                text("SELECT audit_record_id FROM uvse_outbox WHERE id=:id"), {"id": event_id}
            )
            == audit_id
        )
        assert connection.scalar(
            text("SELECT response FROM uvse_idempotency_record WHERE id=:id"), {"id": replay_id}
        ) == {"state": "preserved"}


@pytest.mark.postgres
def test_audit_cannot_be_updated_deleted_or_truncated(pg_engine: Engine) -> None:
    event_id = uuid4()
    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO uvse_audit_record "
                "(id,actor_type,action,resource_type,request_id,outcome,details) "
                "VALUES (:id,'system','identity.created','identity',:request,'success','{}')"
            ),
            {"id": event_id, "request": uuid4()},
        )
    for statement in [
        "UPDATE uvse_audit_record SET action='tampered'",
        "DELETE FROM uvse_audit_record",
        "TRUNCATE uvse_audit_record CASCADE",
    ]:
        with pytest.raises(DBAPIError, match="append-only"):
            with pg_engine.begin() as connection:
                connection.exec_driver_sql(statement)
    with pg_engine.connect() as connection:
        assert (
            connection.scalar(
                text("SELECT action FROM uvse_audit_record WHERE id=:id"), {"id": event_id}
            )
            == "identity.created"
        )
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid "
                    "JOIN pg_namespace n ON n.oid=p.pronamespace "
                    "WHERE t.tgrelid='uvse_audit_record'::regclass AND NOT t.tgisinternal "
                    "AND n.nspname=current_schema()"
                )
            )
            == 2
        )


@pytest.mark.postgres
def test_outbox_rejects_missing_audit_and_invalid_lifecycle(pg_engine: Engine) -> None:
    audit_id = uuid4()
    with pg_engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO uvse_audit_record "
                "(id,actor_type,action,resource_type,request_id,outcome,details) "
                "VALUES (:id,'system','identity.created','identity',:request,'success','{}')"
            ),
            {"id": audit_id, "request": uuid4()},
        )
    cases = [
        ("invented", 0, None, audit_id, "23514"),
        ("pending", -1, None, audit_id, "23514"),
        ("leased", 1, None, audit_id, "23514"),
        ("pending", 0, uuid4(), audit_id, "23514"),
        ("pending", 0, None, uuid4(), "23503"),
    ]
    for status, attempts, lease_token, reference, sqlstate in cases:
        with pytest.raises(DBAPIError) as failure:
            with pg_engine.begin() as connection:
                connection.execute(
                    text(
                        "INSERT INTO uvse_outbox "
                        "(id,audit_record_id,event_type,resource_type,resource_id,status,attempts,lease_token) "
                        "VALUES (:id,:audit,'identity.created','identity',:resource,:status,:attempts,:token)"
                    ),
                    {
                        "id": uuid4(),
                        "audit": reference,
                        "resource": uuid4(),
                        "status": status,
                        "attempts": attempts,
                        "token": lease_token,
                    },
                )
        assert isinstance(failure.value.orig, Error)
        assert failure.value.orig.sqlstate == sqlstate
