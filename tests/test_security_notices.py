"""Security changes enqueue private durable notices without credential material."""

import base64
import json
import os
from uuid import uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.delivery.worker import dispatch_once
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.infrastructure.outbox.models import OutboxEvent
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.integrations.email.providers import LocalEmailSink


def security_identity(pg_engine, email: str):
    with Session(pg_engine) as session, session.begin():
        return create_identity(session, email=email, request_id=uuid4()).id


@pytest.mark.postgres
def test_security_notice_commits_privately_and_delivers_without_secrets(pg_engine, tmp_path):
    crypto = ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "k" * 64)
    identity = security_identity(pg_engine, "member@example.com")
    with Session(pg_engine) as session, session.begin():
        delivery_id = SqlEmailQueue(session, crypto).enqueue_notice(
            recipient="member@example.com",
            notice_kind="wallet_pin.changed",
            resource_type="identity",
            resource_id=identity,
            audience=Audience.CLIENT,
            request_id=uuid4(),
        )
        row = session.get(EmailDelivery, delivery_id)
        assert row is not None and row.template == "security_notice"
        assert row.sealed_payload and "member@example.com" not in row.sealed_payload
        payload = json.loads(crypto.open(row.sealed_payload, f"email:{row.id}"))
        assert payload == {"recipient": "member@example.com", "notice_kind": "wallet_pin.changed"}
        event = session.get(OutboxEvent, row.outbox_id)
        assert event is not None and "member@example.com" not in repr(event.__dict__)
        inbox = session.scalars(select(NotificationInboxItem)).one()
        assert inbox.recipient_id == identity
        assert inbox.audience == Audience.CLIENT.value
        assert inbox.notice_kind == "wallet_pin.changed"
        assert inbox.audit_record_id == event.audit_record_id
    result = dispatch_once(pg_engine, crypto, LocalEmailSink(tmp_path / "mail"))
    assert (result.accepted, result.failed) == (1, 0)
    message = json.loads((tmp_path / "mail" / f"{delivery_id}.json").read_text())
    assert "Wallet PIN was changed" in message["text"]
    assert "secret" not in message["text"].lower()
    with Session(pg_engine) as session:
        row = session.get(EmailDelivery, delivery_id)
        assert row and row.state == "local_delivered" and row.sealed_payload is None


@pytest.mark.postgres
def test_security_notice_rolls_back_with_command_and_rejects_arbitrary_content(pg_engine):
    crypto = ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "k" * 64)
    identity = security_identity(pg_engine, "member@example.com")
    with pytest.raises(RuntimeError), Session(pg_engine) as session, session.begin():
        SqlEmailQueue(session, crypto).enqueue_notice(
            recipient="member@example.com",
            notice_kind="mfa.verified",
            resource_type="identity",
            resource_id=identity,
            audience=Audience.ADMIN,
            request_id=uuid4(),
        )
        raise RuntimeError("late command failure")
    with Session(pg_engine) as session, session.begin():
        assert list(session.scalars(select(EmailDelivery))) == []
        assert (
            list(
                session.scalars(
                    select(OutboxEvent).where(OutboxEvent.resource_type == "email_delivery")
                )
            )
            == []
        )
        assert list(session.scalars(select(NotificationInboxItem))) == []
        with pytest.raises(ValueError, match="invalid_security_notice"):
            SqlEmailQueue(session, crypto).enqueue_notice(
                recipient="member@example.com",
                notice_kind="123456",
                resource_type="identity",
                resource_id=uuid4(),
                audience=Audience.ADMIN,
                request_id=uuid4(),
            )
