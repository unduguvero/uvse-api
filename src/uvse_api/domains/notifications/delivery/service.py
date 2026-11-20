"""Private durable email resources with reference-only outbox messages."""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from email_validator import EmailNotValidError, validate_email
from pydantic import SecretStr
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import (
    append_audit,
    audit_matches_resource,
    get_audit_reference,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.notifications.contracts import (
    NOTIFICATION_COPY,
    SECURITY_NOTICE_TEXT,
    NotificationEvent,
)
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.security.proofs import ProofProtector


@dataclass(frozen=True, slots=True)
class DeliverySnapshot:
    id: UUID
    state: str
    attempts: int
    valid_until: datetime
    completed_at: datetime | None
    last_error_code: str | None


def delivery_snapshot(row: EmailDelivery) -> DeliverySnapshot:
    return DeliverySnapshot(
        row.id, row.state, row.attempts, row.valid_until, row.completed_at, row.last_error_code
    )


class SqlEmailQueue:
    def __init__(self, session: Session, protector: ProofProtector) -> None:
        self.session = session
        self.protector = protector

    def enqueue_email(
        self,
        *,
        recipient: str,
        template: str,
        secret: SecretStr,
        resource_type: str,
        resource_id: UUID,
        audience: Audience,
        request_id: UUID,
        valid_until: datetime | None = None,
    ) -> UUID:
        require_transaction(self.session)
        if (template, resource_type) not in {
            ("invitation", "invitation"),
            ("verify_email", "verification_challenge"),
            ("password_reset", "password_reset_challenge"),
            ("factor_recovery", "factor_recovery_case"),
            ("factor_recovery_reset", "factor_recovery_case"),
        } or audience not in {Audience.CLIENT, Audience.ADMIN}:
            raise ValueError("invalid_email_resource")
        try:
            email = validate_email(
                recipient, check_deliverability=False, allow_smtputf8=False
            ).ascii_email
        except EmailNotValidError:
            raise ValueError("invalid_email_recipient") from None
        clock: datetime = self.session.execute(select(func.clock_timestamp())).scalar_one()
        if (
            email is None
            or valid_until is None
            or valid_until.tzinfo is None
            or valid_until.utcoffset() is None
            or valid_until <= clock
        ):
            raise ValueError("invalid_email_validity")
        proof = secret.get_secret_value()
        if not proof or len(proof) > 512:
            raise ValueError("invalid_email_secret")
        delivery_id = uuid4()
        sealed = self.protector.seal(
            json.dumps({"recipient": email, "secret": proof}), f"email:{delivery_id}"
        )
        audit = append_audit(
            self.session,
            actor_type="system",
            action="email.queued",
            resource_type="email_delivery",
            resource_id=delivery_id,
            request_id=request_id,
            outcome="success",
            details={"audience": audience.value},
        )
        event = enqueue(
            self.session,
            audit=audit,
            event_type="email.deliver",
            resource_type="email_delivery",
            resource_id=delivery_id,
        )
        self.session.add(
            EmailDelivery(
                id=delivery_id,
                outbox_id=event.id,
                resource_type=resource_type,
                resource_id=resource_id,
                template=template,
                audience=audience.value,
                sealed_payload=sealed,
                state="queued",
                attempts=0,
                created_at=clock,
                valid_until=valid_until,
            )
        )
        self.session.flush()
        return delivery_id

    def enqueue_event_email(
        self,
        *,
        recipient: str,
        event: NotificationEvent,
        audit_record_id: UUID,
    ) -> UUID:
        """Queue safe template copy linked to a committed-in-the-same-UOW audit event."""
        require_transaction(self.session)
        if event.notice_kind not in NOTIFICATION_COPY or event.audience not in {
            Audience.CLIENT,
            Audience.ADMIN,
        }:
            raise ValueError("invalid_notification_email")
        if not audit_matches_resource(
            self.session,
            audit_record_id=audit_record_id,
            resource_type=event.resource_type,
            resource_id=event.resource_id,
            scope_id=event.organization_id,
        ):
            raise ValueError("notification_email_audit_mismatch")
        audit = get_audit_reference(self.session, audit_record_id)
        if audit is None:
            raise ValueError("notification_email_audit_mismatch")
        try:
            email = validate_email(
                recipient, check_deliverability=False, allow_smtputf8=False
            ).ascii_email
        except EmailNotValidError:
            raise ValueError("invalid_email_recipient") from None
        if email is None:
            raise ValueError("invalid_email_recipient")
        dedupe_key = hashlib.sha256(
            b"uvse.notification-email.v1\0"
            + event.event_id.bytes
            + event.recipient_id.bytes
            + event.audience.value.encode("ascii")
            + event.notice_kind.encode("ascii")
        ).hexdigest()
        existing = self.session.scalar(
            select(EmailDelivery).where(EmailDelivery.dedupe_key == dedupe_key)
        )
        if existing is not None:
            if existing.resource_id != event.resource_id or existing.template != "notification":
                raise ValueError("notification_email_idempotency_conflict")
            return existing.id
        clock: datetime = self.session.execute(select(func.clock_timestamp())).scalar_one()
        delivery_id = uuid4()
        sealed = self.protector.seal(
            json.dumps({"recipient": email, "notice_kind": event.notice_kind}),
            f"email:{delivery_id}",
        )
        try:
            with self.session.begin_nested():
                outbox_event = enqueue(
                    self.session,
                    audit=audit,
                    event_type="email.deliver",
                    resource_type="email_delivery",
                    resource_id=delivery_id,
                )
                self.session.add(
                    EmailDelivery(
                        id=delivery_id,
                        outbox_id=outbox_event.id,
                        resource_type=event.resource_type,
                        resource_id=event.resource_id,
                        template="notification",
                        audience=event.audience.value,
                        sealed_payload=sealed,
                        state="queued",
                        attempts=0,
                        created_at=clock,
                        valid_until=clock + timedelta(days=7),
                        dedupe_key=dedupe_key,
                    )
                )
                self.session.flush()
        except IntegrityError:
            existing = self.session.scalar(
                select(EmailDelivery).where(EmailDelivery.dedupe_key == dedupe_key)
            )
            if (
                existing is None
                or existing.resource_id != event.resource_id
                or existing.template != "notification"
            ):
                raise ValueError("notification_email_idempotency_conflict") from None
            return existing.id
        return delivery_id

    def enqueue_notice(
        self,
        *,
        recipient: str,
        notice_kind: str,
        resource_type: str,
        resource_id: UUID,
        audience: Audience,
        request_id: UUID,
    ) -> UUID:
        require_transaction(self.session)
        if (
            notice_kind not in SECURITY_NOTICE_TEXT
            or resource_type != "identity"
            or audience not in {Audience.CLIENT, Audience.ADMIN}
        ):
            raise ValueError("invalid_security_notice")
        try:
            email = validate_email(
                recipient, check_deliverability=False, allow_smtputf8=False
            ).ascii_email
        except EmailNotValidError:
            raise ValueError("invalid_email_recipient") from None
        if email is None:
            raise ValueError("invalid_email_recipient")
        clock: datetime = self.session.execute(select(func.clock_timestamp())).scalar_one()
        delivery_id = uuid4()
        sealed = self.protector.seal(
            json.dumps({"recipient": email, "notice_kind": notice_kind}), f"email:{delivery_id}"
        )
        audit = append_audit(
            self.session,
            actor_type="system",
            action="email.queued",
            resource_type="email_delivery",
            resource_id=delivery_id,
            request_id=request_id,
            outcome="success",
            details={"audience": audience.value},
        )
        event = enqueue(
            self.session,
            audit=audit,
            event_type="email.deliver",
            resource_type="email_delivery",
            resource_id=delivery_id,
        )
        NotificationInboxService(self.session).enqueue(
            NotificationEvent(
                event_id=request_id,
                recipient_id=resource_id,
                audience=audience,
                notice_kind=notice_kind,
                resource_type=resource_type,
                resource_id=resource_id,
            ),
            audit_record_id=audit.id,
            require_matching_resource=False,
        )
        self.session.add(
            EmailDelivery(
                id=delivery_id,
                outbox_id=event.id,
                resource_type=resource_type,
                resource_id=resource_id,
                template="security_notice",
                audience=audience.value,
                sealed_payload=sealed,
                state="queued",
                attempts=0,
                created_at=clock,
                valid_until=clock + timedelta(hours=24),
            )
        )
        self.session.flush()
        return delivery_id

    def cancel_email(self, *, resource_type: str, resource_id: UUID, request_id: UUID) -> int:
        require_transaction(self.session)
        rows = self.session.scalars(
            select(EmailDelivery)
            .where(
                EmailDelivery.resource_type == resource_type,
                EmailDelivery.resource_id == resource_id,
                EmailDelivery.state == "queued",
            )
            .order_by(EmailDelivery.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        count = 0
        for row in rows:
            row.state, row.sealed_payload = "cancelled", None
            row.completed_at = self.session.scalar(select(func.clock_timestamp()))
            append_audit(
                self.session,
                actor_type="system",
                action="email.cancelled",
                resource_type="email_delivery",
                resource_id=row.id,
                request_id=request_id,
                outcome="success",
            )
            count += 1
        self.session.flush()
        return count

    def status(self, delivery_id: UUID) -> DeliverySnapshot | None:
        # Caller must authorize the owning resource before exposing this safe snapshot.
        row = self.session.scalar(
            select(EmailDelivery)
            .where(EmailDelivery.id == delivery_id)
            .execution_options(populate_existing=True)
        )
        return None if row is None else delivery_snapshot(row)
