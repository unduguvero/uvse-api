"""Verify and persist provider delivery events without retaining payload PII."""

import base64
import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.notifications.delivery.models import EmailDelivery, ResendWebhookEvent

MAX_WEBHOOK_BYTES = 64 * 1024
MAX_CLOCK_SKEW_SECONDS = 300
EVENT_STATES = {
    "email.sent": "provider_accepted",
    "email.delivery_delayed": "delivery_delayed",
    "email.delivered": "delivered",
    "email.bounced": "bounced",
    "email.complained": "complained",
    "email.suppressed": "suppressed",
    "email.failed": "provider_failed",
}
FINAL_STATES = {"delivered", "bounced", "complained", "suppressed", "provider_failed"}


class ResendWebhookVerificationError(ValueError):
    """Raised when webhook signature metadata is invalid."""


def verify_resend_signature(
    raw_body: bytes,
    *,
    webhook_id: str,
    timestamp: str,
    signatures: str,
    secret: SecretStr,
    now: datetime | None = None,
) -> None:
    """Verify Standard Webhooks HMAC against the exact raw request body."""
    try:
        if len(raw_body) > MAX_WEBHOOK_BYTES or not webhook_id or len(webhook_id) > 128:
            raise ValueError
        if not timestamp.isascii() or not timestamp.isdecimal() or len(timestamp) > 12:
            raise ValueError
        event_time = int(timestamp)
        current_time = (now or datetime.now(UTC)).timestamp()
        if abs(current_time - event_time) > MAX_CLOCK_SKEW_SECONDS:
            raise ValueError
        encoded_secret = secret.get_secret_value()
        if not encoded_secret.startswith("whsec_"):
            raise ValueError
        key = base64.b64decode(encoded_secret[6:], validate=True)
        if len(key) < 32:
            raise ValueError
        signed_content = b".".join(
            (webhook_id.encode("ascii"), timestamp.encode("ascii"), raw_body)
        )
        expected = hmac.digest(key, signed_content, "sha256")
        for item in signatures.split():
            version, separator, encoded_signature = item.partition(",")
            if version != "v1" or not separator:
                continue
            try:
                supplied = base64.b64decode(encoded_signature, validate=True)
            except ValueError:
                continue
            if hmac.compare_digest(expected, supplied):
                return
    except (ValueError, UnicodeEncodeError, TypeError):
        pass
    raise ResendWebhookVerificationError("webhook_verification_failed") from None


def _string(data: dict[str, Any], key: str, limit: int) -> str | None:
    value = data.get(key)
    if not isinstance(value, str) or not value or len(value) > limit or "\x00" in value:
        return None
    return value


def record_resend_event(
    session: Session,
    *,
    provider_event_id: str,
    raw_body: bytes,
    received_at: datetime,
    request_id: UUID,
) -> bool:
    """Record an allowlisted event; return False for an identical replay."""
    if len(raw_body) > MAX_WEBHOOK_BYTES:
        raise ValueError("webhook_body_invalid")
    try:
        payload = json.loads(raw_body)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise ValueError("webhook_payload_invalid") from None
    if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
        raise ValueError("webhook_payload_invalid")
    event_type = _string(payload, "type", 48)
    if event_type not in EVENT_STATES:
        raise ValueError("webhook_event_unsupported")
    data: dict[str, Any] = payload["data"]
    provider_message_id = _string(data, "email_id", 160)
    if provider_message_id is None or len(provider_event_id) > 128:
        raise ValueError("webhook_payload_invalid")
    digest = hashlib.sha256(raw_body).hexdigest()
    existing = session.scalar(
        select(ResendWebhookEvent).where(ResendWebhookEvent.provider_event_id == provider_event_id)
    )
    if existing is not None:
        if not hmac.compare_digest(existing.event_digest, digest):
            raise ValueError("webhook_event_conflict")
        return False

    delivery = session.scalar(
        select(EmailDelivery).where(EmailDelivery.provider_message_id == provider_message_id)
    )
    audit = append_audit(
        session,
        actor_type="system",
        action="email.provider_event",
        resource_type="email_delivery",
        resource_id=delivery.id if delivery else None,
        request_id=request_id,
        outcome="success",
        details={"purpose": "resend_webhook", "state": event_type},
    )
    event = ResendWebhookEvent(
        provider_event_id=provider_event_id,
        event_digest=digest,
        event_type=event_type,
        provider_message_id=provider_message_id,
        email_delivery_id=delivery.id if delivery else None,
        audit_record_id=audit.id,
        received_at=received_at,
    )
    session.add(event)
    if delivery is not None:
        new_state = EVENT_STATES[event_type]
        current_is_final = delivery.state in FINAL_STATES
        if not current_is_final and (
            new_state != "provider_accepted" or delivery.state == "queued"
        ):
            delivery.state = new_state
            if new_state in FINAL_STATES:
                delivery.completed_at = received_at
    session.flush()
    return True


def correlate_resend_events(
    session: Session,
    *,
    delivery: EmailDelivery,
    request_id: UUID,
    correlated_at: datetime,
) -> int:
    """Attach prior unmatched provider events when a send receipt is recorded."""
    if not delivery.provider_message_id:
        return 0
    events = list(
        session.scalars(
            select(ResendWebhookEvent)
            .where(
                ResendWebhookEvent.provider_message_id == delivery.provider_message_id,
                ResendWebhookEvent.email_delivery_id.is_(None),
            )
            .order_by(ResendWebhookEvent.received_at, ResendWebhookEvent.id)
            .with_for_update()
        )
    )
    correlated = 0
    for event in events:
        event.email_delivery_id = delivery.id
        append_audit(
            session,
            actor_type="system",
            action="email.provider_event_correlated",
            resource_type="email_delivery",
            resource_id=delivery.id,
            request_id=request_id,
            outcome="success",
            details={"purpose": "resend_webhook", "state": event.event_type},
        )
        # The original event audit remains immutable evidence of receipt; this
        # second record captures the later safe linkage to the local delivery.
        new_state = EVENT_STATES[event.event_type]
        if delivery.state not in FINAL_STATES and (
            new_state != "provider_accepted" or delivery.state == "queued"
        ):
            delivery.state = new_state
            if new_state in FINAL_STATES:
                delivery.completed_at = correlated_at
        correlated += 1
    session.flush()
    return correlated
