"""Fenced at-least-once mail dispatcher. Secrets never enter event or error payloads."""

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from urllib.parse import quote, urlsplit
from uuid import uuid4

from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.notifications.contracts import NOTIFICATION_COPY, SECURITY_NOTICE_TEXT
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.notifications.delivery.webhooks import correlate_resend_events
from uvse_api.infrastructure.outbox.models import OutboxEvent
from uvse_api.infrastructure.outbox.service import (
    EventLease,
    acknowledge,
    claim_events,
    retry_event,
)
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.integrations.email.providers import EmailProvider, EmailProviderError, OutgoingEmail


@dataclass(frozen=True, slots=True)
class DispatchResult:
    claimed: int
    accepted: int
    failed: int


def _clock(session: Session) -> datetime:
    value: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return value


def _validate_link_base(value: str) -> None:
    parts = urlsplit(value)
    if (
        parts.scheme not in {"https", "undugu-client", "undugu-admin"}
        or parts.fragment
        or parts.query
        or parts.username is not None
        or parts.password is not None
        or (parts.scheme == "https" and not parts.hostname)
        or len(value) > 1024
    ):
        raise ValueError("Invalid configured invitation link")


def _message(
    row: EmailDelivery, protector: ProofProtector, client_link_base: str, admin_link_base: str
) -> OutgoingEmail:
    if row.sealed_payload is None:
        raise ValueError("Missing private delivery payload")
    payload = json.loads(protector.open(row.sealed_payload, f"email:{row.id}"))
    if row.template == "security_notice":
        if (
            not isinstance(payload, dict)
            or set(payload) != {"recipient", "notice_kind"}
            or not isinstance(payload["recipient"], str)
            or not isinstance(payload["notice_kind"], str)
            or payload["notice_kind"] not in SECURITY_NOTICE_TEXT
        ):
            raise ValueError("Invalid private notice payload")
        return OutgoingEmail(
            row.id,
            payload["recipient"],
            "Undugu account security update",
            SECURITY_NOTICE_TEXT[payload["notice_kind"]]
            + "\nIf you did not make this change, contact your administrator immediately.",
        )
    if row.template == "notification":
        if (
            not isinstance(payload, dict)
            or set(payload) != {"recipient", "notice_kind"}
            or not isinstance(payload["recipient"], str)
            or not isinstance(payload["notice_kind"], str)
            or payload["notice_kind"] not in NOTIFICATION_COPY
        ):
            raise ValueError("Invalid private notification payload")
        content = NOTIFICATION_COPY[payload["notice_kind"]]
        return OutgoingEmail(
            row.id,
            payload["recipient"],
            f"Undugu: {content.title}",
            f"{content.message}\nSign in to the matching app to review details.",
        )
    if (
        not isinstance(payload, dict)
        or set(payload) != {"recipient", "secret"}
        or not isinstance(payload["recipient"], str)
        or not isinstance(payload["secret"], str)
    ):
        raise ValueError("Invalid private delivery payload")
    if row.template == "invitation":
        base = admin_link_base if row.audience == "admin" else client_link_base
        link = f"{base}#proof={quote(payload['secret'], safe='')}"
        subject = "Your Undugu invitation"
        text = (
            "You have been invited to Undugu. Open this invitation in the matching app:\n"
            f"{link}\n\nIf needed, paste this invitation proof exactly as shown:\n"
            f"{payload['secret']}\n\nThis invitation expires. Ignore it if you did not expect it."
        )
    elif row.template == "verify_email":
        subject = "Verify your Undugu email"
        text = (
            f"Your email verification code is {payload['secret']}.\n"
            "It expires in 10 minutes and can be used once.\n"
            "This verifies your email only. Do not share this code."
        )
    elif row.template == "password_reset":
        subject = "Reset your Undugu password"
        text = (
            f"Your Undugu password reset code is {payload['secret']}.\n"
            "It expires in 10 minutes and can be used once.\n"
            "This code changes your password and signs out existing sessions. "
            "Ignore this message if you did not request a password reset."
        )
    elif row.template == "factor_recovery":
        subject = "Verify your Undugu recovery request"
        text = (
            f"Your recovery request email code is {payload['secret']}.\n"
            "It expires in 10 minutes and can be used once.\n"
            "This code does not reset your authenticator or grant account access. "
            "Ignore this message if you did not request account recovery."
        )
    elif row.template == "factor_recovery_reset":
        subject = "Continue your Undugu account recovery"
        text = (
            f"Your one-time recovery proof is {payload['secret']}.\n"
            "It expires in 15 minutes and can be used once to set up a new authenticator.\n"
            "It does not sign you in or grant access to your account. "
            "Ignore this message if you did not request account recovery."
        )
    else:
        raise ValueError("Unsupported delivery template")
    return OutgoingEmail(row.id, payload["recipient"], subject, text)


def _evidence(session: Session, row: EmailDelivery, *, action: str, outcome: str) -> None:
    # Internal values only, no arbitrary exception or provider response text.
    append_audit(
        session,
        actor_type="system",
        action=action,
        resource_type="email_delivery",
        resource_id=row.id,
        request_id=uuid4(),
        outcome="success" if outcome == "success" else "failure",
        details={"state": row.state, "count": row.attempts},
    )


def _purge_exhausted(session: Session) -> None:
    rows = session.scalars(
        select(EmailDelivery)
        .join(OutboxEvent, EmailDelivery.outbox_id == OutboxEvent.id)
        .where(EmailDelivery.state == "queued", OutboxEvent.status == "dead_letter")
        .order_by(EmailDelivery.id)
        .limit(100)
        .with_for_update(of=EmailDelivery, skip_locked=True)
        .execution_options(populate_existing=True)
    )
    for row in rows:
        row.state, row.sealed_payload = "dead_letter", None
        row.last_error_code, row.completed_at = "attempts_exhausted", _clock(session)
        _evidence(session, row, action="email.exhausted", outcome="failure")


def _deliver(
    engine: Engine,
    lease: EventLease,
    protector: ProofProtector,
    provider: EmailProvider,
    *,
    client_link_base: str,
    admin_link_base: str,
    max_attempts: int,
) -> bool:
    with Session(engine) as session, session.begin():
        # Queue cancellation takes the same delivery lock. Holding it through the
        # bounded transport linearizes cancellation and an already-started send.
        row = session.scalar(
            select(EmailDelivery)
            .where(EmailDelivery.id == lease.resource_id, EmailDelivery.outbox_id == lease.event_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        event = session.scalar(
            select(OutboxEvent)
            .where(OutboxEvent.id == lease.event_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        clock = _clock(session)
        if (
            row is None
            or event is None
            or event.status != "leased"
            or event.lease_token != lease.lease_token
            or event.leased_until is None
            or event.leased_until <= clock
        ):
            return False
        row.attempts = event.attempts
        if row.state != "queued":
            acknowledge(session, lease)
            return False
        if row.valid_until <= clock:
            row.state, row.sealed_payload = "cancelled", None
            row.last_error_code, row.completed_at = "resource_expired", clock
            acknowledge(session, lease)
            _evidence(session, row, action="email.expired", outcome="failure")
            return False
        error_code: Literal["provider_unavailable", "provider_rejected", "handler_failed"]
        try:
            message = _message(row, protector, client_link_base, admin_link_base)
            receipt = provider.send(message)
            if (
                receipt.state not in {"provider_accepted", "local_delivered"}
                or not receipt.message_id
                or len(receipt.message_id) > 160
            ):
                raise ValueError("Invalid provider receipt")
        except EmailProviderError as error:
            error_code = error.code
        except Exception:
            # No arbitrary exception messages: transports may include credentials,
            # recipient addresses, content, SMTP responses or private paths.
            error_code = "handler_failed"
        else:
            if not acknowledge(session, lease):
                # SMTP may have accepted while the lease expired. Leave it for a
                # retry with the same Message-ID; never assert exactly-once SMTP.
                return False
            row.state, row.sealed_payload = receipt.state, None
            accepted_at = _clock(session)
            row.provider_message_id, row.completed_at = receipt.message_id, accepted_at
            row.last_error_code = None
            correlate_resend_events(
                session,
                delivery=row,
                request_id=uuid4(),
                correlated_at=accepted_at,
            )
            _evidence(session, row, action="email.accepted", outcome="success")
            return True
        if retry_event(session, lease, error_code=error_code, max_attempts=max_attempts):
            row.last_error_code = error_code
            if event.status == "dead_letter":
                row.state, row.sealed_payload = "dead_letter", None
                row.completed_at = _clock(session)
            _evidence(session, row, action="email.failed", outcome="failure")
        return False


def dispatch_once(
    engine: Engine,
    protector: ProofProtector,
    provider: EmailProvider,
    *,
    client_link_base: str = "undugu-client://invitation-code",
    admin_link_base: str = "undugu-admin://invitation-code",
    limit: int = 25,
    lease_seconds: int = 60,
    max_attempts: int = 5,
) -> DispatchResult:
    """Send one bounded batch. `failed` includes expired/cancelled/stale leases.

    SMTP cannot provide exactly-once acceptance across a process crash after send.
    Retries reuse delivery UUID/Message-ID. Final mailbox delivery needs provider
    receipt integration and is deliberately not inferred here.
    """
    _validate_link_base(client_link_base)
    _validate_link_base(admin_link_base)
    with Session(engine) as session, session.begin():
        _purge_exhausted(session)
        leases = claim_events(
            session,
            event_type="email.deliver",
            limit=limit,
            lease_seconds=lease_seconds,
            max_attempts=max_attempts,
        )
    accepted = 0
    for lease in leases:
        if _deliver(
            engine,
            lease,
            protector,
            provider,
            client_link_base=client_link_base,
            admin_link_base=admin_link_base,
            max_attempts=max_attempts,
        ):
            accepted += 1
    with Session(engine) as session, session.begin():
        _purge_exhausted(session)
    return DispatchResult(len(leases), accepted, len(leases) - accepted)
