"""Bind canonical private images to typed welfare proposal terms."""

from datetime import UTC, datetime
from hashlib import sha256
from hmac import compare_digest
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from pydantic import AwareDatetime, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import undefer

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract
from uvse_api.api.journeys.transport import JourneyError
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.welfare.proposal_evidence_models import WelfareProposalEvidence
from uvse_api.domains.iam.contracts import AuthenticatedActor
from uvse_api.domains.organizations.contracts import AssignmentSnapshot
from uvse_api.integrations.private_storage.collective_evidence_cipher import (
    WelfareProposalEvidenceCipher,
)
from uvse_api.integrations.private_storage.images import CanonicalImage

type WelfarePurpose = Literal["medical", "bereavement", "disaster", "education", "other"]
type EvidenceDigest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
type ImageMediaType = Literal["image/jpeg", "image/png"]


class WelfareProposalTerms(Contract):
    beneficiary_id: UUID
    beneficiary_membership_id: UUID
    purpose: WelfarePurpose
    target_minor: Annotated[str, Field(pattern=r"^[1-9][0-9]{0,18}$")]
    closes_at: AwareDatetime
    allow_partial_before_target: bool
    allow_residual_beneficiary_payout: bool = False

    @field_validator("target_minor")
    @classmethod
    def signed_amount(cls, value: str) -> str:
        if int(value) > MAX_MINOR_UNITS:
            raise ValueError("Unsupported welfare target")
        return value


class WelfareProposalEvidenceView(Contract):
    evidence_id: UUID
    evidence_sha256: EvidenceDigest
    media_type: ImageMediaType
    byte_size: int


def _cipher(workflow: CompletionWorkflow) -> WelfareProposalEvidenceCipher:
    key = workflow.settings.private_asset_encryption_key
    if key is None:
        raise JourneyError("private_storage_configuration_required", 503)
    try:
        return WelfareProposalEvidenceCipher(key.get_secret_value())
    except ValueError:
        raise JourneyError("private_storage_configuration_required", 503) from None


def _binding(row: WelfareProposalEvidence) -> bytes:
    return "|".join(
        map(
            str,
            (
                row.id,
                row.group_id,
                row.cbo_id,
                row.branch_id,
                row.beneficiary_id,
                row.beneficiary_membership_id,
                row.uploader_id,
                row.uploader_assignment_id,
                row.purpose,
                row.target_minor,
                row.closes_at.astimezone(UTC).isoformat(),
                row.allow_partial_before_target,
                row.allow_residual_beneficiary_payout,
                row.sha256,
                row.media_type,
                row.byte_size,
            ),
        )
    ).encode("ascii")


def save_proposal_evidence(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    leader: AssignmentSnapshot,
    terms: WelfareProposalTerms,
    image: CanonicalImage,
    now: datetime,
) -> WelfareProposalEvidenceView:
    evidence_id = uuid4()
    digest = sha256(image.content).hexdigest()
    cipher = _cipher(workflow)
    audit = append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor.user_id,
        action="finance.welfare.proposal.evidence_uploaded",
        resource_type="finance_welfare_proposal_evidence",
        resource_id=evidence_id,
        scope_id=leader.scope.organization_id,
        request_id=workflow.request_id,
        outcome="success",
        details={"assignment_id": str(leader.id), "terms_sha256": f"sha256:{digest}"},
    )
    row = WelfareProposalEvidence(
        id=evidence_id,
        group_id=leader.scope.organization_id,
        cbo_id=leader.scope.ancestry[1],
        branch_id=leader.scope.ancestry[2],
        beneficiary_id=terms.beneficiary_id,
        beneficiary_membership_id=terms.beneficiary_membership_id,
        uploader_id=actor.user_id,
        uploader_assignment_id=leader.id,
        purpose=terms.purpose,
        target_minor=int(terms.target_minor),
        closes_at=terms.closes_at.astimezone(UTC),
        allow_partial_before_target=terms.allow_partial_before_target,
        allow_residual_beneficiary_payout=terms.allow_residual_beneficiary_payout,
        sha256=digest,
        media_type=image.media_type,
        byte_size=len(image.content),
        uploaded_at=now,
        audit_id=audit.id,
    )
    row.ciphertext = cipher.seal(image.content, _binding(row))
    workflow.session.add(row)
    workflow.session.flush()
    return WelfareProposalEvidenceView(
        evidence_id=evidence_id,
        evidence_sha256=digest,
        media_type=cast(ImageMediaType, row.media_type),
        byte_size=row.byte_size,
    )


def require_proposal_evidence(
    workflow: CompletionWorkflow,
    terms: WelfareProposalTerms,
    *,
    evidence_id: UUID,
    evidence_sha256: str,
    group_id: UUID,
    cbo_id: UUID,
    branch_id: UUID,
    proposer_id: UUID,
    assignment_id: UUID,
    proposal_id: UUID | None,
) -> tuple[bytes, str]:
    staged = WelfareProposalEvidence
    statement = select(staged).where(
        staged.id == evidence_id,
        staged.group_id == group_id,
        staged.cbo_id == cbo_id,
        staged.branch_id == branch_id,
        staged.beneficiary_id == terms.beneficiary_id,
        staged.beneficiary_membership_id == terms.beneficiary_membership_id,
        staged.uploader_id == proposer_id,
        staged.uploader_assignment_id == assignment_id,
        staged.purpose == terms.purpose,
        staged.target_minor == int(terms.target_minor),
        staged.closes_at == terms.closes_at,
        staged.allow_partial_before_target == terms.allow_partial_before_target,
        staged.allow_residual_beneficiary_payout == terms.allow_residual_beneficiary_payout,
        staged.sha256 == evidence_sha256,
        staged.proposal_id == proposal_id,
    )
    if proposal_id is None:
        statement = statement.with_for_update()
    row = workflow.session.scalar(
        statement.options(undefer(staged.ciphertext)).execution_options(populate_existing=True)
    )
    if row is None:
        raise JourneyError("finance_welfare_proposal_evidence_required", 409)
    try:
        content = _cipher(workflow).open(row.ciphertext, _binding(row))
    except ValueError:
        raise JourneyError("finance_welfare_proposal_evidence_unavailable", 503) from None
    if len(content) != row.byte_size or not compare_digest(sha256(content).hexdigest(), row.sha256):
        raise JourneyError("finance_welfare_proposal_evidence_unavailable", 503)
    return content, row.media_type
