"""Match immutable issuer evidence and check decryption before a financial action."""

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
from hmac import compare_digest
from typing import Self
from uuid import UUID, uuid4

from sqlalchemy import Select, select
from sqlalchemy.orm import Session, undefer

from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_share_capital_issuer_terms import _now
from uvse_api.api.journeys.transport import JourneyError
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.share_capital.dividend_models import (
    FinanceShareCapitalDividendDeclaration,
)
from uvse_api.domains.finance.share_capital.evidence_models import (
    CapitalCaseEvidence,
    CapitalCaseEvidenceRead,
    CapitalEvidenceMedia,
    CapitalEvidencePurpose,
)
from uvse_api.domains.finance.share_capital.policy_models import FinanceShareCapitalIssuerTerms
from uvse_api.domains.iam.contracts import AuthenticatedActor
from uvse_api.domains.organizations.contracts import AssignmentSnapshot
from uvse_api.integrations.private_storage.collective_evidence_cipher import (
    CapitalCaseEvidenceCipher,
)

RESOURCE = "finance_capital_case_evidence"


@dataclass(frozen=True, slots=True)
class CaseEvidenceScope:
    case_id: UUID
    issuer_terms_id: UUID
    issuer_id: UUID
    branch_id: UUID
    foundation_id: UUID

    @classmethod
    def for_terms(
        cls, case_id: UUID, terms: FinanceShareCapitalIssuerTerms, foundation_id: UUID
    ) -> Self:
        return cls(case_id, terms.id, terms.issuer_id, terms.custody_branch_id, foundation_id)


@dataclass(frozen=True, slots=True)
class CaseDocumentRef:
    purpose: CapitalEvidencePurpose
    evidence_id: UUID
    sha256: str


def dividend_refs(
    accounts: tuple[UUID, str], resolution: tuple[UUID, str], withholding: tuple[UUID, str]
) -> tuple[CaseDocumentRef, ...]:
    return (
        CaseDocumentRef("dividend_accounts", *accounts),
        CaseDocumentRef("dividend_resolution", *resolution),
        CaseDocumentRef("dividend_withholding", *withholding),
    )


def stored_dividend_refs(
    row: FinanceShareCapitalDividendDeclaration,
) -> tuple[CaseDocumentRef, ...]:
    return dividend_refs(
        (row.accounts_evidence_id, row.accounts_sha256),
        (row.resolution_evidence_id, row.resolution_sha256),
        (row.withholding_evidence_id, row.withholding_sha256),
    )


def scoped_evidence(
    scope: CaseEvidenceScope, purpose: CapitalEvidencePurpose
) -> Select[CapitalCaseEvidence]:
    return select(CapitalCaseEvidence).where(
        CapitalCaseEvidence.case_id == scope.case_id,
        CapitalCaseEvidence.issuer_terms_id == scope.issuer_terms_id,
        CapitalCaseEvidence.issuer_id == scope.issuer_id,
        CapitalCaseEvidence.custody_branch_id == scope.branch_id,
        CapitalCaseEvidence.custody_foundation_id == scope.foundation_id,
        CapitalCaseEvidence.purpose == purpose,
    )


def _cipher(workflow: RequestWorkflow) -> CapitalCaseEvidenceCipher:
    secret = workflow.settings.private_asset_encryption_key
    if secret is None:
        raise JourneyError("private_storage_configuration_required", 503)
    try:
        return CapitalCaseEvidenceCipher(secret.get_secret_value())
    except ValueError:
        raise JourneyError("private_storage_configuration_required", 503) from None


def _binding(document: CapitalCaseEvidence) -> bytes:
    return "|".join(
        map(
            str,
            (
                document.id,
                document.case_id,
                document.purpose,
                document.issuer_terms_id,
                document.issuer_id,
                document.custody_branch_id,
                document.custody_foundation_id,
                document.uploader_id,
                document.assignment_id,
                document.session_id,
                document.sha256,
                document.media_type,
                document.byte_size,
                document.page_count,
            ),
        )
    ).encode("ascii")


def open_case_document(workflow: RequestWorkflow, row: CapitalCaseEvidence) -> bytes:
    try:
        content = _cipher(workflow).open(row.ciphertext, _binding(row))
    except ValueError:
        raise JourneyError("capital_case_evidence_unavailable", 409) from None
    if len(content) != row.byte_size or not compare_digest(sha256(content).hexdigest(), row.sha256):
        raise JourneyError("capital_case_evidence_unavailable", 409)
    return content


def store_case_document(
    workflow: RequestWorkflow,
    scope: CaseEvidenceScope,
    purpose: CapitalEvidencePurpose,
    actor: AuthenticatedActor,
    assignment: AssignmentSnapshot,
    content: bytes,
    media_type: CapitalEvidenceMedia,
    page_count: int | None,
) -> CapitalCaseEvidence:
    session = workflow.session
    digest = sha256(content).hexdigest()
    row = session.scalar(
        scoped_evidence(scope, purpose).where(
            CapitalCaseEvidence.uploader_id == actor.user_id,
            CapitalCaseEvidence.assignment_id == assignment.id,
            CapitalCaseEvidence.sha256 == digest,
        )
    )
    if row is not None:
        open_case_document(workflow, row)
        return row
    evidence_id = uuid4()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="finance.capital.evidence_uploaded",
        resource_type=RESOURCE,
        resource_id=evidence_id,
        scope_id=scope.branch_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "assignment_id": str(assignment.id),
            "terms_sha256": f"sha256:{digest}",
            "purpose": purpose,
        },
    )
    row = CapitalCaseEvidence(
        id=evidence_id,
        case_id=scope.case_id,
        issuer_terms_id=scope.issuer_terms_id,
        issuer_id=scope.issuer_id,
        custody_branch_id=scope.branch_id,
        custody_foundation_id=scope.foundation_id,
        purpose=purpose,
        uploader_id=actor.user_id,
        assignment_id=assignment.id,
        session_id=actor.session_id,
        sha256=digest,
        media_type=media_type,
        byte_size=len(content),
        page_count=page_count,
        uploaded_at=_now(session),
        audit_id=audit.id,
    )
    row.ciphertext = _cipher(workflow).seal(content, _binding(row))
    session.add(row)
    session.flush()
    return row


def require_bound_material(
    workflow: RequestWorkflow,
    scope: CaseEvidenceScope,
    refs: tuple[CaseDocumentRef, ...],
    maker_id: UUID,
    maker_assignment_id: UUID,
) -> None:
    for reference in refs:
        row = workflow.session.scalar(
            scoped_evidence(scope, reference.purpose)
            .where(
                CapitalCaseEvidence.id == reference.evidence_id,
                CapitalCaseEvidence.sha256 == reference.sha256,
                CapitalCaseEvidence.uploader_id == maker_id,
                CapitalCaseEvidence.assignment_id == maker_assignment_id,
            )
            .options(undefer(CapitalCaseEvidence.ciphertext))
        )
        if row is None:
            raise JourneyError("capital_case_evidence_unavailable", 409)
        open_case_document(workflow, row)


def record_delivery(
    workflow: RequestWorkflow,
    row: CapitalCaseEvidence,
    actor: AuthenticatedActor,
    assignment: AssignmentSnapshot,
    *,
    at: datetime,
) -> None:
    session = workflow.session
    existing = session.scalar(
        select(CapitalCaseEvidenceRead.id).where(
            CapitalCaseEvidenceRead.evidence_id == row.id,
            CapitalCaseEvidenceRead.session_id == actor.session_id,
        )
    )
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="finance.capital.evidence_delivered",
        resource_type=RESOURCE,
        resource_id=row.id,
        scope_id=row.custody_branch_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "assignment_id": str(assignment.id),
            "terms_sha256": f"sha256:{row.sha256}",
            "purpose": row.purpose,
        },
    )
    if existing is None:
        session.add(
            CapitalCaseEvidenceRead(
                id=uuid4(),
                evidence_id=row.id,
                reader_id=actor.user_id,
                assignment_id=assignment.id,
                session_id=actor.session_id,
                delivered_at=at,
                audit_id=audit.id,
            )
        )
        session.flush()


def require_review_delivery(
    session: Session,
    refs: tuple[CaseDocumentRef, ...],
    reviewer_id: UUID,
    assignment_id: UUID,
    session_id: UUID,
) -> None:
    ids = {ref.evidence_id for ref in refs}
    found = set(
        session.scalars(
            select(CapitalCaseEvidenceRead.evidence_id).where(
                CapitalCaseEvidenceRead.evidence_id.in_(ids),
                CapitalCaseEvidenceRead.reader_id == reviewer_id,
                CapitalCaseEvidenceRead.assignment_id == assignment_id,
                CapitalCaseEvidenceRead.session_id == session_id,
            )
        )
    )
    if ids != found:
        raise JourneyError("capital_case_evidence_review_required", 409)
