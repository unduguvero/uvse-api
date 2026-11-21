"""Safe KYC values and the trusted application authorization boundary."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from uvse_api.domains.iam.contracts import AuthenticatedActor


class KycStatus(StrEnum):
    NOT_SUBMITTED = "not_submitted"
    SKIPPED = "skipped"
    SUBMITTED = "submitted"
    PENDING_VERIFICATION = "pending_verification"
    VERIFIED = "verified"
    NEEDS_CHANGES = "needs_changes"
    REJECTED = "rejected"


class KycDocumentType(StrEnum):
    NATIONAL_ID_FRONT = "national_id_front"
    NATIONAL_ID_BACK = "national_id_back"
    NATIONAL_ID_COMBINED = "national_id_combined"
    PASSPORT = "passport"
    KRA_PIN_CERTIFICATE = "kra_pin_certificate"


class KycDocumentSetType(StrEnum):
    NATIONAL_ID = "national_id"
    PASSPORT = "passport"


class KraPinStatus(StrEnum):
    NOT_PROVIDED = "not_provided"
    PENDING_VERIFICATION = "pending_verification"
    VERIFIED = "verified"
    NEEDS_CHANGES = "needs_changes"


@dataclass(frozen=True, slots=True)
class KycDocumentSummary:
    id: UUID
    document_type: KycDocumentType
    media_type: str
    byte_length: int
    created_at: datetime
    page_count: int | None = None


@dataclass(frozen=True, slots=True)
class KycSnapshot:
    status: KycStatus
    revision: int
    documents: tuple[KycDocumentSummary, ...] = ()
    organization_id: UUID | None = None
    document_set_type: KycDocumentSetType | None = None
    can_submit: bool = False
    combined_sides_confirmed: bool = False
    has_national_id_number: bool = False
    kra_pin_status: KraPinStatus = KraPinStatus.NOT_PROVIDED
    has_kra_pin_certificate: bool = False
    has_passport_number: bool = False


@dataclass(frozen=True, slots=True)
class KycPendingReview:
    subject_id: UUID
    organization_id: UUID
    status: KycStatus
    revision: int
    document_count: int
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class PrivateDocument:
    content: bytes = field(repr=False)
    media_type: str
    asset_id: UUID


@dataclass(frozen=True, slots=True)
class KycReviewerSensitiveDetails:
    national_id_number: str | None = field(default=None, repr=False)
    kra_pin: str | None = field(default=None, repr=False)
    passport_number: str | None = field(default=None, repr=False)


class KycAccessPolicy(Protocol):
    """Resolve current IAM/session and actual resource scope under retained locks.

    Implementations must reject unavailable subjects, expired/revoked actors,
    inappropriate session purposes/audiences, and missing or stale grants. They
    acquire legal then identity/session locks before this domain's case lock.
    Authorization is rechecked after waits and effects before returning bytes.
    A None owner scope is valid for a bootstrap identity; denial must raise.
    """

    def owner_scope(self, actor: AuthenticatedActor) -> UUID | None:
        """Return authoritative scope for an allowed owner, otherwise raise PermissionError."""
        ...

    def authorize_access(
        self,
        actor: AuthenticatedActor,
        *,
        subject_id: UUID,
        organization_id: UUID | None,
        review: bool,
    ) -> bool:
        """Authorize the actual subject/case scope; never trust a caller's scope header."""
        ...

    def authorize_review_scope(self, actor: AuthenticatedActor, *, organization_id: UUID) -> bool:
        """Authorize queue discovery for an actual organization scope."""
        ...
