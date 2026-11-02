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
