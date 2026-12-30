"""Public legal snapshots and transaction-bound consent policy."""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.compliance.kyc.contracts import KycSnapshot, KycStatus


class LegalDocumentType(StrEnum):
    PRIVACY_POLICY = "privacy_policy"
    TERMS_OF_SERVICE = "terms_of_service"


@dataclass(frozen=True, slots=True)
class PublishedLegalDocument:
    id: UUID
    document_type: LegalDocumentType
    version: str
    content_hash: str
    title: str
    content: str
    effective_at: datetime
    published_at: datetime


@dataclass(frozen=True, slots=True)
class LegalSourceProvenance:
    project_id: str
    dataset: str
    document_id: str
    revision: str
    portable_text_hash: str
    reviewer_id: str
    approval_reason: str
    approved_at: datetime
    renderer_version: str


@dataclass(frozen=True, slots=True)
class AcceptedLegalReference:
    document_id: UUID
    document_type: LegalDocumentType
    version: str
    content_hash: str
    accepted: bool


@dataclass(frozen=True, slots=True)
class ConsentSnapshot:
    id: UUID
    user_id: UUID
    document_id: UUID
    document_type: LegalDocumentType
    version: str
    content_hash: str
    accepted_at: datetime


class LegalPolicy(Protocol):
    def current_documents(self) -> tuple[PublishedLegalDocument, ...]: ...

    def record_consents(
        self, user_id: UUID, acceptances: tuple[AcceptedLegalReference, ...], request_id: UUID
    ) -> tuple[ConsentSnapshot, ...]: ...

    def has_current_consent(self, user_id: UUID) -> bool: ...

    def current_consents(self, user_id: UUID) -> tuple[ConsentSnapshot, ...]: ...


def get_legal_policy(session: Session) -> LegalPolicy:
    """Bind the public provider to the caller's existing transaction/session."""
    from uvse_api.domains.compliance.service import SqlLegalPolicy

    return SqlLegalPolicy(session)


def get_kyc_snapshot(session: Session, user_id: UUID, *, lock: bool = False) -> KycSnapshot:
    """Trusted safe evidence reader; caller authenticates the subject first."""
    from uvse_api.domains.compliance.kyc.service import read_kyc_snapshot

    return read_kyc_snapshot(session, user_id, lock=lock)


def kyc_verification_applies(
    session: Session,
    snapshot: KycSnapshot,
    *,
    user_id: UUID,
    membership_id: UUID,
    organization_id: UUID,
) -> bool:
    """Reuse a current verified case in the original scope or its governed successor."""
    return snapshot.status is KycStatus.VERIFIED and (
        snapshot.organization_id == organization_id
        or session.scalar(select(func.uvse_member_portable_kyc(membership_id, user_id))) is True
    )
