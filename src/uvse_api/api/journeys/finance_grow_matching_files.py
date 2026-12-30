"""Private attachment custody shared by matching claims and their payment gates."""

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from hmac import compare_digest
from typing import Annotated, Literal, Self, cast
from uuid import UUID, uuid4

from pydantic import Field
from sqlalchemy import Select, select
from sqlalchemy.orm import Session, undefer

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract
from uvse_api.api.journeys.transport import JourneyError
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.programs.matching_models import (
    GrowMatchingClaim,
    GrowMatchingClaimFile,
    GrowMatchingVerification,
)
from uvse_api.integrations.private_storage.collective_evidence_cipher import (
    MatchingClaimEvidenceCipher,
)
from uvse_api.integrations.private_storage.images import CanonicalImage

type MatchingImageType = Literal["image/jpeg", "image/png"]
CBO_EVIDENCE_READ = "finance.grow.matching.claim_evidence_reviewed"
CLAIM_RESOURCE = "finance_grow_matching_claim"


class MatchingClaimEvidenceView(Contract):
    evidence_id: UUID
    evidence_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    media_type: MatchingImageType
    byte_size: int


@dataclass(frozen=True, slots=True)
class MatchingClaimFileScope:
    milestone_id: UUID
    program_id: UUID
    version_id: UUID
    enrollment_id: UUID
    subject_id: UUID
    membership_id: UUID
    review_cbo_id: UUID

    @classmethod
    def from_claim(cls, claim: GrowMatchingClaim) -> Self:
        return cls(
            claim.milestone_id,
            claim.program_id,
            claim.version_id,
            claim.enrollment_id,
            claim.subject_id,
            claim.membership_id,
            claim.review_cbo_id,
        )

    def select_file(self) -> Select[GrowMatchingClaimFile]:
        file = GrowMatchingClaimFile
        return select(file).where(
            file.milestone_id == self.milestone_id,
            file.program_id == self.program_id,
            file.version_id == self.version_id,
            file.enrollment_id == self.enrollment_id,
            file.subject_id == self.subject_id,
            file.membership_id == self.membership_id,
            file.review_cbo_id == self.review_cbo_id,
        )


def _cipher(workflow: CompletionWorkflow) -> MatchingClaimEvidenceCipher:
    key = workflow.settings.private_asset_encryption_key
    if key is None:
        raise JourneyError("private_storage_configuration_required", 503)
    try:
        return MatchingClaimEvidenceCipher(key.get_secret_value())
    except ValueError:
        raise JourneyError("private_storage_configuration_required", 503) from None


def _binding(row: GrowMatchingClaimFile) -> bytes:
    return "|".join(
        map(
            str,
            (
                row.id,
                row.milestone_id,
                row.program_id,
                row.version_id,
                row.enrollment_id,
                row.subject_id,
                row.membership_id,
                row.review_cbo_id,
                row.sha256,
                row.media_type,
                row.byte_size,
            ),
        )
    ).encode("ascii")


def store_claim_file(
    workflow: CompletionWorkflow,
    scope: MatchingClaimFileScope,
    image: CanonicalImage,
    now: datetime,
) -> MatchingClaimEvidenceView:
    digest = sha256(image.content).hexdigest()
    row = workflow.session.scalar(scope.select_file().where(GrowMatchingClaimFile.sha256 == digest))
    if row is None:
        evidence_id = uuid4()
        audit = append_audit(
            workflow.session,
            actor_type="user",
            actor_id=scope.subject_id,
            action="finance.grow.matching.claim_evidence_uploaded",
            resource_type="finance_grow_matching_claim_file",
            resource_id=evidence_id,
            scope_id=scope.review_cbo_id,
            request_id=workflow.request_id,
            outcome="success",
            details={"terms_sha256": f"sha256:{digest}"},
        )
        row = GrowMatchingClaimFile(
            id=evidence_id,
            milestone_id=scope.milestone_id,
            program_id=scope.program_id,
            version_id=scope.version_id,
            enrollment_id=scope.enrollment_id,
            subject_id=scope.subject_id,
            membership_id=scope.membership_id,
            review_cbo_id=scope.review_cbo_id,
            sha256=digest,
            media_type=image.media_type,
            byte_size=len(image.content),
            uploaded_at=now,
            audit_id=audit.id,
        )
        row.ciphertext = _cipher(workflow).seal(image.content, _binding(row))
        workflow.session.add(row)
        workflow.session.flush()
    return MatchingClaimEvidenceView(
        evidence_id=row.id,
        evidence_sha256=row.sha256,
        media_type=cast(MatchingImageType, row.media_type),
        byte_size=row.byte_size,
    )


def require_claim_file(
    session: Session, scope: MatchingClaimFileScope, evidence_id: UUID, digest: str
) -> None:
    row = session.scalar(scope.select_file().where(GrowMatchingClaimFile.id == evidence_id))
    if row is None or not compare_digest(row.sha256, digest):
        raise JourneyError("grow_matching_evidence_unavailable", 404)


def open_claim_file(workflow: CompletionWorkflow, claim: GrowMatchingClaim) -> tuple[bytes, str]:
    row = workflow.session.scalar(
        MatchingClaimFileScope.from_claim(claim)
        .select_file()
        .where(
            GrowMatchingClaimFile.id == claim.evidence_id,
            GrowMatchingClaimFile.sha256 == claim.evidence_sha256,
        )
        .options(undefer(GrowMatchingClaimFile.ciphertext))
    )
    if row is None:
        raise JourneyError("grow_matching_evidence_unavailable", 404)
    try:
        content = _cipher(workflow).open(row.ciphertext, _binding(row))
    except ValueError:
        raise JourneyError("grow_matching_evidence_unavailable", 503) from None
    if len(content) != row.byte_size or not compare_digest(sha256(content).hexdigest(), row.sha256):
        raise JourneyError("grow_matching_evidence_unavailable", 503)
    return content, row.media_type


def require_evidence_review(
    session: Session, claim: GrowMatchingClaim, actor_id: UUID, assignment_id: UUID
) -> UUID:
    read_audit_id = session.scalar(
        select(AuditRecord.id)
        .where(
            AuditRecord.actor_type == "user",
            AuditRecord.actor_id == actor_id,
            AuditRecord.action == CBO_EVIDENCE_READ,
            AuditRecord.resource_type == CLAIM_RESOURCE,
            AuditRecord.resource_id == claim.id,
            AuditRecord.scope_id == claim.review_cbo_id,
            AuditRecord.outcome == "success",
            AuditRecord.details["assignment_id"].astext == str(assignment_id),
            AuditRecord.details["terms_sha256"].astext == f"sha256:{claim.claim_sha256}",
        )
        .order_by(AuditRecord.occurred_at.desc(), AuditRecord.id)
        .limit(1)
    )
    if read_audit_id is None:
        raise JourneyError("grow_matching_evidence_review_required", 409)
    return read_audit_id


def require_verified_claim_file(
    session: Session, claim: GrowMatchingClaim, verification: GrowMatchingVerification
) -> None:
    if verification.evidence_read_audit_id is None:
        raise JourneyError("grow_matching_custodied_verification_required", 409)
    require_claim_file(
        session, MatchingClaimFileScope.from_claim(claim), claim.evidence_id, claim.evidence_sha256
    )
