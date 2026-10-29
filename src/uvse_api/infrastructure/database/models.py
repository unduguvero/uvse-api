"""Explicit model registration for migrations; no connection or table creation."""

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.iam.credentials.models import PasswordCredential
from uvse_api.domains.iam.grants.models import BootstrapReservation, PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization
from uvse_api.infrastructure.idempotency.models import IdempotencyRecord
from uvse_api.infrastructure.outbox.models import OutboxEvent

__all__ = [
    "AdminAssignment",
    "AuditRecord",
    "BootstrapReservation",
    "Identity",
    "IdentitySession",
    "IdempotencyRecord",
    "Membership",
    "Organization",
    "OutboxEvent",
    "PasswordCredential",
    "PlatformGrant",
]
