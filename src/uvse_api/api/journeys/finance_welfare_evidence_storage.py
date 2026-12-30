"""Private custody and proof of delivery for exact welfare use case evidence."""

from datetime import datetime
from hashlib import sha256
from hmac import compare_digest
from typing import Literal, cast
from uuid import UUID, uuid4

from sqlalchemy import Select, select
from sqlalchemy.orm import Session, undefer

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract
from uvse_api.api.journeys.finance_welfare_funds import EvidenceDigest
from uvse_api.api.journeys.transport import JourneyError
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.welfare.evidence_models import (
    WelfareUseEvidence,
    WelfareUseEvidenceRead,
)
from uvse_api.domains.finance.welfare.models import WelfareFundProposal
from uvse_api.domains.finance.welfare.use_models import WelfareUseCase, WelfareUseDecision
from uvse_api.domains.iam.contracts import AuthenticatedActor
from uvse_api.integrations.private_storage.collective_evidence_cipher import WelfareEvidenceCipher
from uvse_api.integrations.private_storage.images import CanonicalImage

type EvidenceMediaType = Literal["image/jpeg", "image/png"]
type ReviewSide = Literal["cbo", "branch"]


class WelfareEvidenceView(Contract):
    evidence_id: UUID
    evidence_sha256: EvidenceDigest
    media_type: EvidenceMediaType
    byte_size: int


def _cipher(workflow: CompletionWorkflow) -> WelfareEvidenceCipher:
    key = workflow.settings.private_asset_encryption_key
    if key is None:
        raise JourneyError("private_storage_configuration_required", 503)
    try:
        return WelfareEvidenceCipher(key.get_secret_value())
    except ValueError:
        raise JourneyError("private_storage_configuration_required", 503) from None


def _binding(row: WelfareUseEvidence) -> bytes:
    return "|".join(
        map(
            str,
            (
                row.id,
                row.fund_id,
                row.beneficiary_id,
                row.uploader_id,
                row.uploader_assignment_id,
                row.kind,
                row.amount_minor,
                row.sha256,
                row.media_type,
                row.byte_size,
            ),
        )
    ).encode("ascii")


def _matched(proposal: WelfareFundProposal, case: WelfareUseCase) -> Select[WelfareUseEvidence]:
    return select(WelfareUseEvidence).where(
        WelfareUseEvidence.id == case.evidence_id,
        WelfareUseEvidence.sha256 == case.evidence_sha256,
        WelfareUseEvidence.fund_id == case.fund_id,
        WelfareUseEvidence.beneficiary_id == proposal.beneficiary_id,
        WelfareUseEvidence.uploader_id == case.requester_id,
        WelfareUseEvidence.uploader_assignment_id == case.requester_assignment_id,
        WelfareUseEvidence.kind == case.kind,
        WelfareUseEvidence.amount_minor == case.amount_minor,
    )


def _unavailable() -> JourneyError:
    return JourneyError("finance_welfare_evidence_unavailable", 404)


def store_evidence(
    workflow: CompletionWorkflow,
    proposal: WelfareFundProposal,
    actor: AuthenticatedActor,
    assignment_id: UUID,
    image: CanonicalImage,
    *,
    kind: str,
    amount_minor: int,
    now: datetime,
) -> WelfareEvidenceView:
    evidence_id = uuid4()
    content_sha256 = sha256(image.content).hexdigest()
    audit = append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor.user_id,
        action="finance.welfare.use.evidence_uploaded",
        resource_type="finance_welfare_use_evidence",
        resource_id=evidence_id,
        scope_id=proposal.group_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "assignment_id": str(assignment_id),
            "terms_sha256": f"sha256:{content_sha256}",
            "amount_minor": amount_minor,
            "purpose": kind,
        },
    )
    row = WelfareUseEvidence(
        id=evidence_id,
        fund_id=proposal.id,
        beneficiary_id=proposal.beneficiary_id,
        uploader_id=actor.user_id,
        uploader_assignment_id=assignment_id,
        kind=kind,
        amount_minor=amount_minor,
        sha256=content_sha256,
        media_type=image.media_type,
        byte_size=len(image.content),
        uploaded_at=now,
        audit_id=audit.id,
    )
    row.ciphertext = _cipher(workflow).seal(image.content, _binding(row))
    workflow.session.add(row)
    workflow.session.flush()
    return WelfareEvidenceView(
        evidence_id=row.id,
        evidence_sha256=row.sha256,
        media_type=cast(EvidenceMediaType, row.media_type),
        byte_size=row.byte_size,
    )


def require_unused_evidence(
    session: Session, proposal: WelfareFundProposal, case: WelfareUseCase
) -> None:
    if (
        session.scalar(_matched(proposal, case)) is None
        or session.scalar(
            select(WelfareUseCase.id).where(WelfareUseCase.evidence_id == case.evidence_id).limit(1)
        )
        is not None
    ):
        raise _unavailable()


def read_evidence(
    workflow: CompletionWorkflow,
    proposal: WelfareFundProposal,
    case: WelfareUseCase,
) -> tuple[bytes, str]:
    row = workflow.session.scalar(
        _matched(proposal, case).options(undefer(WelfareUseEvidence.ciphertext))
    )
    if row is None:
        raise _unavailable()
    try:
        content = _cipher(workflow).open(row.ciphertext, _binding(row))
    except ValueError:
        raise JourneyError("finance_welfare_evidence_unavailable", 503) from None
    if len(content) != row.byte_size or not compare_digest(sha256(content).hexdigest(), row.sha256):
        raise JourneyError("finance_welfare_evidence_unavailable", 503)
    return content, row.media_type


def _delivery(
    session: Session,
    case: WelfareUseCase,
    actor: AuthenticatedActor,
    side: ReviewSide,
    assignment_id: UUID,
) -> WelfareUseEvidenceRead | None:
    return session.scalar(
        select(WelfareUseEvidenceRead).where(
            WelfareUseEvidenceRead.case_id == case.id,
            WelfareUseEvidenceRead.evidence_id == case.evidence_id,
            WelfareUseEvidenceRead.session_id == actor.session_id,
            WelfareUseEvidenceRead.reviewer_id == actor.user_id,
            WelfareUseEvidenceRead.assignment_id == assignment_id,
            WelfareUseEvidenceRead.side == side,
        )
    )


def record_evidence_delivery(
    workflow: CompletionWorkflow,
    proposal: WelfareFundProposal,
    case: WelfareUseCase,
    actor: AuthenticatedActor,
    authority: tuple[ReviewSide, UUID],
    now: datetime,
) -> None:
    side, assignment_id = authority
    existing_delivery = _delivery(workflow.session, case, actor, side, assignment_id)
    audit = append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor.user_id,
        action="finance.welfare.use.evidence_delivered",
        resource_type="finance_welfare_use_case",
        resource_id=case.id,
        scope_id=proposal.cbo_id if side == "cbo" else proposal.branch_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "assignment_id": str(assignment_id),
            "terms_sha256": f"sha256:{case.case_sha256}",
            "purpose": side,
        },
    )
    if existing_delivery is not None:
        return
    workflow.session.add(
        WelfareUseEvidenceRead(
            id=uuid4(),
            case_id=case.id,
            evidence_id=case.evidence_id,
            reviewer_id=actor.user_id,
            assignment_id=assignment_id,
            session_id=actor.session_id,
            side=side,
            read_at=now,
            audit_id=audit.id,
        )
    )
    workflow.session.flush()


def require_review_delivery(
    session: Session,
    case: WelfareUseCase,
    actor: AuthenticatedActor,
    side: ReviewSide,
    assignment_id: UUID,
) -> UUID:
    delivery = _delivery(session, case, actor, side, assignment_id)
    if delivery is None:
        raise JourneyError("finance_welfare_evidence_review_required", 409)
    return delivery.id


def require_posting_evidence(
    session: Session,
    proposal: WelfareFundProposal,
    case: WelfareUseCase,
    cbo: WelfareUseDecision,
    branch: WelfareUseDecision,
) -> None:
    if session.scalar(_matched(proposal, case)) is None:
        raise JourneyError("finance_welfare_evidence_review_required", 409)
    for choice in (cbo, branch):
        delivery = (
            session.get(WelfareUseEvidenceRead, choice.evidence_read_id)
            if choice.evidence_read_id is not None
            else None
        )
        if delivery is None or (
            delivery.case_id,
            delivery.evidence_id,
            delivery.reviewer_id,
            delivery.assignment_id,
            delivery.side,
        ) != (
            case.id,
            case.evidence_id,
            choice.reviewer_id,
            choice.reviewer_assignment_id,
            choice.side,
        ):
            raise JourneyError("finance_welfare_evidence_review_required", 409)
