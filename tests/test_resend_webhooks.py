"""Resend webhook signature checks use Standard Webhooks test signatures."""

import base64
import hashlib
import hmac
from datetime import UTC, datetime
from uuid import UUID

import pytest
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.notifications.delivery.models import EmailDelivery, ResendWebhookEvent
from uvse_api.domains.notifications.delivery.webhooks import (
    ResendWebhookVerificationError,
    correlate_resend_events,
    record_resend_event,
    verify_resend_signature,
)
from uvse_api.infrastructure.outbox.service import enqueue


def test_resend_webhook_verifies_exact_raw_body_and_fresh_timestamp() -> None:
    secret_bytes = b"0123456789abcdef0123456789abcdef"
    signing_secret = "whsec_" + base64.b64encode(secret_bytes).decode("ascii")
    raw_body = b'{"type":"email.delivered","data":{"email_id":"message-1"}}'
    timestamp = "1794441600"
    webhook_id = "msg_test_delivery_1"
    signed_content = b".".join((webhook_id.encode(), timestamp.encode(), raw_body))
    signature = base64.b64encode(hmac.digest(secret_bytes, signed_content, "sha256")).decode(
        "ascii"
    )

    verify_resend_signature(
        raw_body,
        webhook_id=webhook_id,
        timestamp=timestamp,
        signatures=f"v1,{signature}",
        secret=SecretStr(signing_secret),
        now=datetime(2026, 11, 12, tzinfo=UTC),
    )


def test_resend_webhook_rejects_changed_body_or_stale_signature() -> None:
    secret_bytes = b"0123456789abcdef0123456789abcdef"
    signing_secret = "whsec_" + base64.b64encode(secret_bytes).decode("ascii")
    raw_body = b'{"type":"email.delivered"}'
    timestamp = "1794441600"
    webhook_id = "msg_test_delivery_2"
    signed_content = b".".join((webhook_id.encode(), timestamp.encode(), raw_body))
    signature = base64.b64encode(hmac.digest(secret_bytes, signed_content, "sha256")).decode(
        "ascii"
    )

    with pytest.raises(ResendWebhookVerificationError):
        verify_resend_signature(
            raw_body + b" ",
            webhook_id=webhook_id,
            timestamp=timestamp,
            signatures=f"v1,{signature}",
            secret=SecretStr(signing_secret),
            now=datetime(2026, 11, 12, tzinfo=UTC),
        )
    with pytest.raises(ResendWebhookVerificationError):
        verify_resend_signature(
            raw_body,
            webhook_id=webhook_id,
            timestamp="1794430000",
            signatures=f"v1,{signature}",
            secret=SecretStr(signing_secret),
            now=datetime(2026, 11, 12, tzinfo=UTC),
        )


@pytest.mark.postgres
def test_resend_webhook_replay_is_idempotent_and_payload_is_not_retained(pg_engine) -> None:
    event_id = "msg_test_event_1"
    raw_body = b'{"type":"email.delivered","data":{"email_id":"email-provider-1"}}'
    with Session(pg_engine) as session, session.begin():
        assert record_resend_event(
            session,
            provider_event_id=event_id,
            raw_body=raw_body,
            received_at=datetime(2026, 11, 12, tzinfo=UTC),
            request_id=UUID(int=10),
        )
        assert not record_resend_event(
            session,
            provider_event_id=event_id,
            raw_body=raw_body,
            received_at=datetime(2026, 11, 12, tzinfo=UTC),
            request_id=UUID(int=11),
        )
        stored = session.scalars(select(ResendWebhookEvent)).one()
        audit = session.get(AuditRecord, stored.audit_record_id)
        assert stored.email_delivery_id is None
        assert stored.event_digest == hashlib.sha256(raw_body).hexdigest()
        assert audit is not None
        assert audit.details == {"purpose": "resend_webhook", "state": "email.delivered"}
        assert list(
            session.scalars(select(AuditRecord).where(AuditRecord.action == "email.provider_event"))
        ) == [audit]

    with Session(pg_engine) as session, session.begin():
        with pytest.raises(ValueError, match="webhook_event_conflict"):
            record_resend_event(
                session,
                provider_event_id=event_id,
                raw_body=raw_body + b" ",
                received_at=datetime(2026, 11, 12, tzinfo=UTC),
                request_id=UUID(int=12),
            )


@pytest.mark.postgres
def test_resend_events_are_correlated_when_delivery_receipt_arrives_later(pg_engine) -> None:
    now = datetime.now(UTC)
    provider_message_id = "resend-message-delayed-correlation"
    raw_body = (
        '{"type":"email.delivered","data":{"email_id":"' + provider_message_id + '"}}'
    ).encode()
    with Session(pg_engine) as session, session.begin():
        record_resend_event(
            session,
            provider_event_id="msg_delayed_correlation",
            raw_body=raw_body,
            received_at=now,
            request_id=UUID(int=20),
        )

    delivery_id = UUID(int=21)
    with Session(pg_engine) as session, session.begin():
        audit = append_audit(
            session,
            actor_type="system",
            action="email.queued",
            resource_type="email_delivery",
            resource_id=delivery_id,
            request_id=UUID(int=22),
            outcome="success",
        )
        outbox_event = enqueue(
            session,
            audit=audit,
            event_type="email.deliver",
            resource_type="email_delivery",
            resource_id=delivery_id,
        )
        delivery = EmailDelivery(
            id=delivery_id,
            outbox_id=outbox_event.id,
            resource_type="identity",
            resource_id=UUID(int=23),
            template="notification",
            audience="client",
            sealed_payload=None,
            state="provider_accepted",
            attempts=1,
            created_at=now,
            valid_until=now.replace(year=now.year + 1),
            provider_message_id=provider_message_id,
            completed_at=now,
        )
        session.add(delivery)
        session.flush()
        assert (
            correlate_resend_events(
                session,
                delivery=delivery,
                request_id=UUID(int=24),
                correlated_at=now,
            )
            == 1
        )
        stored = session.scalars(select(ResendWebhookEvent)).one()
        assert stored.email_delivery_id == delivery_id
        assert delivery.state == "delivered"
        assert (
            session.scalar(
                select(AuditRecord).where(AuditRecord.action == "email.provider_event_correlated")
            )
            is not None
        )


@pytest.mark.postgres
def test_resend_webhook_event_and_audit_roll_back_together(pg_engine) -> None:
    raw_body = b'{"type":"email.sent","data":{"email_id":"email-rollback"}}'
    with pytest.raises(RuntimeError), Session(pg_engine) as session, session.begin():
        record_resend_event(
            session,
            provider_event_id="msg_rollback_event",
            raw_body=raw_body,
            received_at=datetime.now(UTC),
            request_id=UUID(int=30),
        )
        raise RuntimeError("rollback after webhook event")
    with Session(pg_engine) as session:
        assert list(session.scalars(select(ResendWebhookEvent))) == []
        assert (
            list(
                session.scalars(
                    select(AuditRecord).where(AuditRecord.action == "email.provider_event")
                )
            )
            == []
        )
