"""Durable private email payloads, fenced workers and an isolated real local sink."""

import base64
import os

import pytest


def test_proofs_are_context_bound_randomized_and_separately_keyed() -> None:
    from uvse_api.infrastructure.security.proofs import ProofProtector

    protector = ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "a" * 64)
    sealed = protector.seal("000123", "challenge:one")
    assert "000123" not in sealed
    assert protector.open(sealed, "challenge:one") == "000123"
    assert protector.seal("000123", "challenge:one") != sealed
    with pytest.raises(ValueError, match="Invalid protected proof"):
        protector.open(sealed, "challenge:two")
    assert protector.digest("000123", "challenge:one") != protector.digest(
        "000123", "challenge:two"
    )
    assert protector.digest("000123", "challenge:one") != ProofProtector(
        base64.urlsafe_b64encode(os.urandom(32)).decode(), "b" * 64
    ).digest("000123", "challenge:one")


@pytest.mark.parametrize("integrity_key", ["", "short", "x" * 31])
def test_short_integrity_keys_are_rejected(integrity_key: str) -> None:
    from uvse_api.infrastructure.security.proofs import ProofProtector

    with pytest.raises(ValueError, match="integrity key"):
        ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), integrity_key)


def test_local_sink_has_private_files_and_stable_delivery_identity(tmp_path) -> None:
    from uuid import uuid4

    from uvse_api.integrations.email.providers import LocalEmailSink, OutgoingEmail

    message = OutgoingEmail(uuid4(), "member@example.com", "Verification", "123456")
    sink = LocalEmailSink(tmp_path / "mail")
    assert sink.send(message) == sink.send(message)
    path = tmp_path / "mail" / f"{message.delivery_id}.json"
    assert path.stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "mail").stat().st_mode & 0o777 == 0o700
    assert len(list((tmp_path / "mail").iterdir())) == 1


def test_smtp_requires_tls() -> None:
    from uvse_api.integrations.email.providers import SMTPEmailProvider

    with pytest.raises(ValueError, match="secure SMTP"):
        SMTPEmailProvider("smtp.example.com", 25, "noreply@example.com", use_ssl=False)


@pytest.mark.postgres
def test_durable_delivery_is_private_and_keeps_acceptance_distinct(pg_engine, tmp_path) -> None:
    import json
    from datetime import timedelta
    from uuid import uuid4

    from pydantic import SecretStr
    from sqlalchemy import func, select
    from sqlalchemy.orm import Session

    from uvse_api.domains.iam.contracts import Audience
    from uvse_api.domains.notifications.delivery.models import EmailDelivery
    from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
    from uvse_api.domains.notifications.delivery.worker import dispatch_once
    from uvse_api.infrastructure.outbox.models import OutboxEvent
    from uvse_api.infrastructure.security.proofs import ProofProtector
    from uvse_api.integrations.email.providers import LocalEmailSink

    crypto = ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "k" * 64)
    proof = "case_Sensitive-InvitationProof0123456789"
    with Session(pg_engine) as session, session.begin():
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        delivery_id = SqlEmailQueue(session, crypto).enqueue_email(
            recipient="member@example.com",
            template="invitation",
            secret=SecretStr(proof),
            resource_type="invitation",
            resource_id=uuid4(),
            audience=Audience.CLIENT,
            request_id=uuid4(),
            valid_until=clock + timedelta(hours=1),
        )
        row = session.get(EmailDelivery, delivery_id)
        assert row is not None and row.sealed_payload is not None
        assert proof not in row.sealed_payload and "member@example.com" not in row.sealed_payload
        event = session.get(OutboxEvent, row.outbox_id)
        assert event is not None and event.resource_id == delivery_id
        assert proof not in repr(event.__dict__) and "member@example.com" not in repr(
            event.__dict__
        )
    result = dispatch_once(pg_engine, crypto, LocalEmailSink(tmp_path / "mail"))
    assert (result.claimed, result.accepted, result.failed) == (1, 1, 0)
    assert dispatch_once(pg_engine, crypto, LocalEmailSink(tmp_path / "mail")).claimed == 0
    with Session(pg_engine) as session:
        row = session.get(EmailDelivery, delivery_id)
        assert row is not None and row.state == "local_delivered" and row.sealed_payload is None
    message = json.loads((tmp_path / "mail" / f"{delivery_id}.json").read_text())
    assert f"undugu-client://invitation-code#proof={proof}" in message["text"]
    assert "undugu-admin" not in message["text"]


@pytest.mark.postgres
@pytest.mark.parametrize("reason", ["cancel", "expiry"])
def test_cancelled_and_expired_mail_is_never_sent(pg_engine, tmp_path, reason: str) -> None:
    from datetime import timedelta
    from uuid import uuid4

    from pydantic import SecretStr
    from sqlalchemy import func, select
    from sqlalchemy.orm import Session

    from uvse_api.domains.iam.contracts import Audience
    from uvse_api.domains.notifications.delivery.models import EmailDelivery
    from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
    from uvse_api.domains.notifications.delivery.worker import dispatch_once
    from uvse_api.infrastructure.security.proofs import ProofProtector
    from uvse_api.integrations.email.providers import LocalEmailSink

    crypto = ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "k" * 64)
    resource_id = uuid4()
    with Session(pg_engine) as session, session.begin():
        queue = SqlEmailQueue(session, crypto)
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        delivery_id = queue.enqueue_email(
            recipient="member@example.com",
            template="verify_email",
            secret=SecretStr("123456"),
            resource_type="verification_challenge",
            resource_id=resource_id,
            audience=Audience.ADMIN,
            request_id=uuid4(),
            valid_until=clock + timedelta(minutes=10),
        )
        if reason == "cancel":
            assert (
                queue.cancel_email(
                    resource_type="verification_challenge",
                    resource_id=resource_id,
                    request_id=uuid4(),
                )
                == 1
            )
        else:
            row = session.get(EmailDelivery, delivery_id)
            assert row is not None
            row.created_at -= timedelta(hours=1)
            row.valid_until -= timedelta(hours=1)
    result = dispatch_once(pg_engine, crypto, LocalEmailSink(tmp_path / "mail"))
    assert result.accepted == 0
    assert not (tmp_path / "mail").exists()
    with Session(pg_engine) as session:
        row = session.get(EmailDelivery, delivery_id)
        assert row is not None and row.state == "cancelled" and row.sealed_payload is None


@pytest.mark.postgres
def test_failure_retries_after_restart_then_erases_dead_letter_secret(pg_engine) -> None:
    from datetime import timedelta
    from uuid import uuid4

    from pydantic import SecretStr
    from sqlalchemy import func, select
    from sqlalchemy.orm import Session

    from uvse_api.domains.iam.contracts import Audience
    from uvse_api.domains.notifications.delivery.models import EmailDelivery
    from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
    from uvse_api.domains.notifications.delivery.worker import dispatch_once
    from uvse_api.infrastructure.outbox.models import OutboxEvent
    from uvse_api.infrastructure.security.proofs import ProofProtector
    from uvse_api.integrations.email.providers import EmailProviderError

    class Unavailable:
        def send(self, message):
            raise EmailProviderError("provider_unavailable")

    crypto = ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "k" * 64)
    with Session(pg_engine) as session, session.begin():
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        delivery_id = SqlEmailQueue(session, crypto).enqueue_email(
            recipient="member@example.com",
            template="verify_email",
            secret=SecretStr("123456"),
            resource_type="verification_challenge",
            resource_id=uuid4(),
            audience=Audience.CLIENT,
            request_id=uuid4(),
            valid_until=clock + timedelta(minutes=10),
        )
    assert dispatch_once(pg_engine, crypto, Unavailable(), max_attempts=2).failed == 1
    assert dispatch_once(pg_engine, crypto, Unavailable(), max_attempts=2).claimed == 0
    with Session(pg_engine) as session, session.begin():
        row = session.get(EmailDelivery, delivery_id)
        assert row is not None and row.state == "queued" and row.sealed_payload is not None
        event = session.get(OutboxEvent, row.outbox_id)
        assert event is not None and event.status == "pending" and event.attempts == 1
        event.available_at -= timedelta(minutes=1)
    assert dispatch_once(pg_engine, crypto, Unavailable(), max_attempts=2).failed == 1
    with Session(pg_engine) as session:
        row = session.get(EmailDelivery, delivery_id)
        assert row is not None and row.state == "dead_letter" and row.sealed_payload is None
        assert row.last_error_code == "provider_unavailable"


def test_smtp_acceptance_uses_verified_tls_and_stable_message_id(monkeypatch) -> None:
    import smtplib
    import ssl
    from uuid import uuid4

    from pydantic import SecretStr

    from uvse_api.integrations.email.providers import OutgoingEmail, SMTPEmailProvider

    calls = []

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def login(self, username, password):
            calls.append((username, password))

        def send_message(self, message):
            calls.append(message)
            return {}

    def connect(host, port, *, timeout, context):
        assert host == "smtp.example.com" and port == 465 and timeout == 10
        assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname
        return Connection()

    monkeypatch.setattr(smtplib, "SMTP_SSL", connect)
    delivery_id = uuid4()
    provider = SMTPEmailProvider(
        "smtp.example.com",
        465,
        "noreply@example.com",
        username="worker",
        password=SecretStr("private-password"),
    )
    message = OutgoingEmail(delivery_id, "member@example.com", "Verification", "012345")
    receipt = provider.send(message)
    assert receipt.state == "provider_accepted"
    assert receipt.message_id == f"<{delivery_id}@example.com>"
    assert calls[0] == ("worker", "private-password")
    assert calls[1]["Message-ID"] == receipt.message_id


@pytest.mark.postgres
def test_stale_delivery_lease_cannot_send_or_ack_new_worker_attempt(pg_engine, tmp_path) -> None:
    from datetime import timedelta
    from uuid import uuid4

    from pydantic import SecretStr
    from sqlalchemy import func, select
    from sqlalchemy.orm import Session

    from uvse_api.domains.iam.contracts import Audience
    from uvse_api.domains.notifications.delivery.models import EmailDelivery
    from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
    from uvse_api.domains.notifications.delivery.worker import _deliver
    from uvse_api.infrastructure.outbox.models import OutboxEvent
    from uvse_api.infrastructure.outbox.service import claim_events
    from uvse_api.infrastructure.security.proofs import ProofProtector
    from uvse_api.integrations.email.providers import LocalEmailSink

    crypto = ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "k" * 64)
    with Session(pg_engine) as session, session.begin():
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        delivery_id = SqlEmailQueue(session, crypto).enqueue_email(
            recipient="member@example.com",
            template="verify_email",
            secret=SecretStr("123456"),
            resource_type="verification_challenge",
            resource_id=uuid4(),
            audience=Audience.CLIENT,
            request_id=uuid4(),
            valid_until=clock + timedelta(minutes=10),
        )
    with Session(pg_engine) as session, session.begin():
        stale = claim_events(session, event_type="email.deliver")[0]
        event = session.get(OutboxEvent, stale.event_id)
        assert event is not None
        event.leased_until = clock - timedelta(seconds=1)
    with Session(pg_engine) as session, session.begin():
        current = claim_events(session, event_type="email.deliver")[0]
        assert current.lease_token != stale.lease_token
    sink = LocalEmailSink(tmp_path / "mail")
    kwargs = {
        "client_link_base": "undugu-client://invitation-code",
        "admin_link_base": "undugu-admin://invitation-code",
        "max_attempts": 5,
    }
    assert not _deliver(pg_engine, stale, crypto, sink, **kwargs)
    assert not (tmp_path / "mail").exists()
    assert _deliver(pg_engine, current, crypto, sink, **kwargs)
    with Session(pg_engine) as session:
        row = session.get(EmailDelivery, delivery_id)
        assert row is not None and row.state == "local_delivered" and row.attempts == 2


def test_worker_invalid_configuration_never_prints_smtp_secret(monkeypatch, capsys) -> None:
    import sys

    from pydantic import SecretStr

    from uvse_api.core.config import Settings
    from uvse_api.domains.notifications.delivery import dispatch

    marker = "do-not-echo-this-SMTP-password"
    settings = Settings(
        database_url="postgresql+psycopg://unused",
        proof_encryption_key=SecretStr(base64.urlsafe_b64encode(os.urandom(32)).decode()),
        proof_integrity_key=SecretStr("k" * 64),
    )
    monkeypatch.setattr(dispatch, "get_settings", lambda: settings)
    monkeypatch.setattr(sys, "argv", ["uvse-dispatch-email", "--provider", "smtp"])
    monkeypatch.setenv("UVSE_EMAIL_SMTP_PASSWORD", marker)
    monkeypatch.setenv("UVSE_EMAIL_SMTP_PORT", "invalid")
    with pytest.raises(SystemExit) as raised:
        dispatch.main()
    assert raised.value.code == 2
    output = capsys.readouterr()
    assert "invalid_email_worker_configuration" in output.err
    assert marker not in output.err + output.out
