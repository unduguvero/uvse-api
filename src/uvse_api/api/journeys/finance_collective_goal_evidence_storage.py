"""Verify immutable evidence references without reading attachment bytes during commands."""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from hmac import compare_digest
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from pydantic import StringConstraints
from sqlalchemy import Select, select
from sqlalchemy.orm import Session, undefer

from uvse_api.api.journeys.contracts import Contract
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.transport import JourneyError
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.collective_goal_evidence_models import (
    CollectiveGoalEvidence,
)
from uvse_api.domains.finance.contribution_programs.collective_goal_models import CollectiveGoalPlan
from uvse_api.domains.finance.contribution_programs.collective_installment_models import (
    CollectiveGoalInstallment,
)
from uvse_api.integrations.private_storage.collective_evidence_cipher import (
    CollectiveEvidenceCipher,
)
from uvse_api.integrations.private_storage.images import CanonicalImage

type EvidenceMediaType = Literal["image/jpeg", "image/png"]


class EvidenceReference(Contract):
    reference_id: UUID
    sha256: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]


class CollectiveGoalEvidenceView(EvidenceReference):
    media_type: EvidenceMediaType
    byte_size: int


@dataclass(frozen=True, slots=True)
class EvidenceOwner:
    user_id: UUID
    membership_id: UUID
    appointment_id: UUID


def _for_owner(
    goal_id: UUID, plan_id: UUID | None, owner: EvidenceOwner
) -> Select[CollectiveGoalEvidence]:
    evidence = CollectiveGoalEvidence
    return select(evidence).where(
        evidence.goal_id == goal_id,
        evidence.plan_id == plan_id,
        evidence.uploader_id == owner.user_id,
        evidence.membership_id == owner.membership_id,
        evidence.appointment_id == owner.appointment_id,
    )


def require_uploaded_evidence(
    session: Session,
    *,
    goal_id: UUID,
    plan_id: UUID | None,
    owner: EvidenceOwner,
    references: Sequence[EvidenceReference],
) -> None:
    expected = {item.reference_id: item.sha256 for item in references}
    if not expected or len(expected) != len(references):
        raise JourneyError("finance_collective_evidence_unavailable", 404)
    rows = session.scalars(
        _for_owner(goal_id, plan_id, owner).where(CollectiveGoalEvidence.id.in_(expected))
    ).all()
    if len(rows) != len(expected) or any(
        not compare_digest(row.sha256, expected[row.id]) for row in rows
    ):
        raise JourneyError("finance_collective_evidence_unavailable", 404)


def require_plan_evidence(session: Session, plan: CollectiveGoalPlan) -> None:
    require_uploaded_evidence(
        session,
        goal_id=plan.goal_id,
        plan_id=None,
        owner=EvidenceOwner(
            plan.proposer_id, plan.proposer_membership_id, plan.proposer_appointment_id
        ),
        references=[
            EvidenceReference.model_validate(reference) for reference in plan.evidence_refs
        ],
    )


def require_installment_evidence(session: Session, installment: CollectiveGoalInstallment) -> None:
    require_uploaded_evidence(
        session,
        goal_id=installment.goal_id,
        plan_id=installment.plan_id,
        owner=EvidenceOwner(
            installment.requester_id,
            installment.requester_membership_id,
            installment.requester_appointment_id,
        ),
        references=[
            EvidenceReference(
                reference_id=installment.evidence_reference_id, sha256=installment.evidence_sha256
            )
        ],
    )


def _cipher(workflow: RequestWorkflow) -> CollectiveEvidenceCipher:
    key = workflow.settings.private_asset_encryption_key
    if key is None:
        raise JourneyError("private_storage_configuration_required", 503)
    try:
        return CollectiveEvidenceCipher(key.get_secret_value())
    except ValueError:
        raise JourneyError("private_storage_configuration_required", 503) from None


def _binding(row: CollectiveGoalEvidence) -> bytes:
    return "|".join(
        map(
            str,
            (
                row.id,
                row.goal_id,
                row.plan_id,
                row.uploader_id,
                row.membership_id,
                row.appointment_id,
                row.sha256,
                row.media_type,
                row.byte_size,
            ),
        )
    ).encode("ascii")


def store_evidence(
    workflow: RequestWorkflow,
    *,
    goal_id: UUID,
    plan_id: UUID | None,
    scope_id: UUID,
    owner: EvidenceOwner,
    image: CanonicalImage,
    now: datetime,
) -> CollectiveGoalEvidenceView:
    session = workflow.session
    content_sha256 = sha256(image.content).hexdigest()
    row = session.scalar(
        _for_owner(goal_id, plan_id, owner).where(CollectiveGoalEvidence.sha256 == content_sha256)
    )
    if row is None:
        reference_id = uuid4()
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=owner.user_id,
            action="finance.collective_goal.evidence_uploaded",
            resource_type="collective_goal_evidence",
            resource_id=reference_id,
            scope_id=scope_id,
            request_id=workflow.request_id,
            outcome="success",
        )
        row = CollectiveGoalEvidence(
            id=reference_id,
            goal_id=goal_id,
            plan_id=plan_id,
            uploader_id=owner.user_id,
            membership_id=owner.membership_id,
            appointment_id=owner.appointment_id,
            sha256=content_sha256,
            media_type=image.media_type,
            byte_size=len(image.content),
            uploaded_at=now,
            audit_record_id=audit.id,
        )
        row.ciphertext = _cipher(workflow).seal(image.content, _binding(row))
        session.add(row)
        session.flush()
    return CollectiveGoalEvidenceView(
        reference_id=row.id,
        sha256=row.sha256,
        media_type=cast(EvidenceMediaType, row.media_type),
        byte_size=row.byte_size,
    )


def read_evidence(
    workflow: RequestWorkflow,
    *,
    goal_id: UUID,
    plan_id: UUID | None,
    owner: EvidenceOwner,
    reference: EvidenceReference,
) -> tuple[bytes, str]:
    row = workflow.session.scalar(
        _for_owner(goal_id, plan_id, owner)
        .where(
            CollectiveGoalEvidence.id == reference.reference_id,
            CollectiveGoalEvidence.sha256 == reference.sha256,
        )
        .options(undefer(CollectiveGoalEvidence.ciphertext))
    )
    if row is None:
        raise JourneyError("finance_collective_evidence_unavailable", 404)
    try:
        content = _cipher(workflow).open(row.ciphertext, _binding(row))
    except ValueError:
        raise JourneyError("finance_collective_evidence_unavailable", 503) from None
    if len(content) != row.byte_size or not compare_digest(
        sha256(content).hexdigest(), reference.sha256
    ):
        raise JourneyError("finance_collective_evidence_unavailable", 503)
    return content, row.media_type
