"""Transactional mail queue boundary; proofs never become general event payloads."""

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol
from uuid import UUID

from pydantic import SecretStr

from uvse_api.domains.iam.contracts import Audience


class EmailQueue(Protocol):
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
    ) -> UUID: ...

    def cancel_email(self, *, resource_type: str, resource_id: UUID, request_id: UUID) -> int: ...


@dataclass(frozen=True, slots=True)
class NotificationCopy:
    category: str
    title: str
    message: str
    severity: str = "info"


@dataclass(frozen=True, slots=True)
class NotificationEvent:
    """Trusted domain event resolved to one recipient and product audience."""

    event_id: UUID
    recipient_id: UUID
    audience: Audience
    notice_kind: str
    resource_type: str
    resource_id: UUID
    organization_id: UUID | None = None


NOTIFICATION_COPY: dict[str, NotificationCopy] = {
    "sessions.refresh_reused": NotificationCopy(
        "security",
        "Account security update",
        "A reused session credential was detected. That session was signed out.",
        "security",
    ),
    "sessions.logged_out_all": NotificationCopy(
        "security",
        "Account security update",
        "Your account was signed out on all devices in Client and Admin.",
        "security",
    ),
    "sessions.signed_in": NotificationCopy(
        "security", "Account security update", "A new session signed into your account.", "security"
    ),
    "sessions.recovered": NotificationCopy(
        "security",
        "Account security update",
        "Your initial account session was replaced after completion recovery.",
        "security",
    ),
    "mfa.verified": NotificationCopy(
        "security", "Account security update", "Your authenticator was enabled."
    ),
    "mfa.recovery_generated": NotificationCopy(
        "security",
        "Account security update",
        "New recovery codes were generated. Previous codes are invalid.",
        "security",
    ),
    "mfa.recovery_consumed": NotificationCopy(
        "security",
        "Account security update",
        "A recovery code was used to verify your account.",
        "security",
    ),
    "wallet_pin.created": NotificationCopy(
        "security", "Account security update", "Your Wallet PIN was configured."
    ),
    "wallet_pin.changed": NotificationCopy(
        "security", "Account security update", "Your Wallet PIN was changed."
    ),
    "wallet_pin.reset": NotificationCopy(
        "security", "Account security update", "Your Wallet PIN was reset.", "security"
    ),
    "onboarding.completed": NotificationCopy(
        "system", "Setup complete", "Your account setup is complete."
    ),
    "finance.transfer.approval_requested": NotificationCopy(
        "finance",
        "Transfer approval needed",
        "An organization transfer request needs review in Admin.",
        "action_required",
    ),
    "finance.transfer.request_submitted": NotificationCopy(
        "finance",
        "Transfer request submitted",
        "Your request is waiting for approval. Sign in to review its status.",
    ),
    "finance.transfer.approved": NotificationCopy(
        "finance",
        "Transfer request approved",
        "Your request was approved and is being processed.",
    ),
    "finance.transfer.rejected": NotificationCopy(
        "finance",
        "Transfer request declined",
        "Your request was declined. Sign in to review the decision.",
    ),
    "finance.transfer.cancelled": NotificationCopy(
        "finance",
        "Transfer request cancelled",
        "Your transfer request was cancelled and its funds were released.",
    ),
    "finance.transfer.expired": NotificationCopy(
        "finance",
        "Transfer request expired",
        "Your transfer request expired and its funds were released.",
    ),
    "finance.transfer.posted": NotificationCopy(
        "finance",
        "Transfer completed",
        "Your transfer is complete. Sign in to review the receipt.",
    ),
    "finance.withdrawal.processing": NotificationCopy(
        "finance",
        "Withdrawal processing",
        "Your withdrawal is being processed. Sign in to check its status.",
    ),
    "finance.withdrawal.completed": NotificationCopy(
        "finance",
        "Withdrawal completed",
        "Your withdrawal is complete. Sign in to review the receipt.",
    ),
    "finance.withdrawal.failed": NotificationCopy(
        "finance",
        "Withdrawal update",
        "Your withdrawal needs attention. Sign in to review its status.",
        "action_required",
    ),
    "finance.withdrawal.reconciliation": NotificationCopy(
        "finance",
        "Withdrawal status pending",
        "We are confirming the withdrawal status. Sign in for updates.",
    ),
    "finance.policy.changed": NotificationCopy(
        "finance",
        "Finance policy updated",
        "A finance policy affecting your organization was updated.",
    ),
    "identity.link.requested": NotificationCopy(
        "security",
        "Identity link request",
        "A verified person asked to link a separate UVSE account. Review this request in Settings.",
        "action_required",
    ),
    "identity.link.accepted": NotificationCopy(
        "security",
        "Identity accounts linked",
        "A separate UVSE account was linked to your verified person record.",
    ),
    "identity.link.unlink_requested": NotificationCopy(
        "security",
        "Identity unlink request",
        "A linked UVSE account asked to unlink. Review this request in Settings.",
        "action_required",
    ),
    "identity.link.unlinked": NotificationCopy(
        "security",
        "Identity accounts unlinked",
        "A UVSE account was removed from your verified person record.",
        "security",
    ),
    "identity.link.declined": NotificationCopy(
        "security",
        "Identity request declined",
        "A request to change linked UVSE identities was declined.",
    ),
    "finance.wallet.frozen": NotificationCopy(
        "finance",
        "Wallet requires attention",
        "A wallet operation is temporarily restricted. Sign in for details.",
        "action_required",
    ),
}

SECURITY_NOTICE_TEXT = {
    kind: copy.message
    for kind, copy in NOTIFICATION_COPY.items()
    if copy.category == "security" or kind == "onboarding.completed"
}


class SecurityNoticeQueue(Protocol):
    def enqueue_notice(
        self,
        *,
        recipient: str,
        notice_kind: str,
        resource_type: str,
        resource_id: UUID,
        audience: Audience,
        request_id: UUID,
    ) -> UUID: ...


class DomainEmailQueue(Protocol):
    def enqueue_event_email(
        self,
        *,
        recipient: str,
        event: NotificationEvent,
        audit_record_id: UUID,
    ) -> UUID: ...
