"""Transactional mail queue boundary; proofs never become general event payloads."""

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


SECURITY_NOTICE_TEXT: dict[str, str] = {
    "sessions.refresh_reused": "A reused session credential was detected. That session was signed out.",
    "sessions.logged_out_all": "Your account was signed out on all devices in Client and Admin.",
    "sessions.signed_in": "Your account was signed in to.",
    "sessions.recovered": "Your initial account session was replaced after completion recovery.",
    "mfa.verified": "Your authenticator was enabled.",
    "mfa.recovery_generated": "New recovery codes were generated. Previous codes are invalid.",
    "mfa.recovery_consumed": "A recovery code was used to verify your account.",
    "wallet_pin.created": "Your Wallet PIN was configured.",
    "wallet_pin.changed": "Your Wallet PIN was changed.",
    "wallet_pin.reset": "Your Wallet PIN was reset.",
    "onboarding.completed": "Your account setup is complete.",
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
