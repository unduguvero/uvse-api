"""Explicit model registration for migrations; no connection or table creation."""

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.compliance.models import ConsentEvidence, CurrentLegal, LegalDocument
from uvse_api.domains.iam.credentials.models import PasswordCredential
from uvse_api.domains.iam.grants.models import BootstrapReservation, PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.invitations.models import Invitation
from uvse_api.domains.iam.onboarding.models import OnboardingProgress
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.registration.models import RegistrationReceipt
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.verification.models import EmailVerificationChallenge
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization
from uvse_api.infrastructure.idempotency.models import IdempotencyRecord
from uvse_api.infrastructure.outbox.models import OutboxEvent
from uvse_api.infrastructure.security.rate_limits import RateLimitBucket

__all__ = [
    "Profile",
    "OnboardingProgress",
    "AdminAssignment",
    "ConsentEvidence",
    "CurrentLegal",
    "LegalDocument",
    "Invitation",
    "RegistrationReceipt",
    "EmailVerificationChallenge",
    "EmailDelivery",
    "RateLimitBucket",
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
