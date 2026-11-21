"""Serialized publication and immutable explicit consent in the caller's transaction.

Only trusted registration/continuation code may supply the consent subject.
This policy does not authenticate a user or activate an identity or grant.
"""

import hashlib
from datetime import datetime
from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.contracts import (
    AcceptedLegalReference,
    ConsentSnapshot,
    LegalDocumentType,
    LegalSourceProvenance,
    PublishedLegalDocument,
)
from uvse_api.domains.compliance.models import ConsentEvidence, CurrentLegal, LegalDocument
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.safe_data import identifier

_MAX_CONTENT_BYTES = 1048576


def _publication_lock(session: Session, *, shared: bool) -> None:
    statement = (
        "SELECT pg_advisory_xact_lock_shared(hashtextextended(:key, 0))"
        if shared
        else "SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"
    )
    session.execute(text(statement), {"key": "uvse.legal.current"})


def _clock(session: Session) -> datetime:
    clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return clock


def _document(row: LegalDocument) -> PublishedLegalDocument:
    return PublishedLegalDocument(
        row.id,
        LegalDocumentType(row.document_type),
        row.version,
        row.content_hash,
        row.title,
        row.content,
        row.effective_at,
        row.published_at,
    )


def _consent(row: ConsentEvidence) -> ConsentSnapshot:
    return ConsentSnapshot(
        row.id,
        row.user_id,
        row.document_id,
        LegalDocumentType(row.document_type),
        row.version,
        row.content_hash,
        row.accepted_at,
    )


def _current_rows(session: Session) -> tuple[LegalDocument, ...]:
    rows = tuple(
        session.scalars(
            select(LegalDocument)
            .join(
                CurrentLegal,
                (CurrentLegal.document_id == LegalDocument.id)
                & (CurrentLegal.document_type == LegalDocument.document_type),
            )
            .order_by(LegalDocument.document_type)
            .execution_options(populate_existing=True)
        )
    )
    if len(rows) != 2 or {row.document_type for row in rows} != set(LegalDocumentType):
        raise ValueError("legal_unavailable")
    return rows


def publish_document(
    session: Session,
    *,
    document_type: LegalDocumentType,
    version: str,
    title: str,
    content: str,
    operator_id: UUID,
    reason_code: str,
    request_id: UUID,
    effective_at: datetime | None = None,
    source: LegalSourceProvenance | None = None,
) -> PublishedLegalDocument:
    """Trusted operator publication of supplied approved text; never an HTTP user command.

    Identical current publications are safe retries. Reusing a historical version
    cannot silently move the effective pointer back after a later publication.
    """
    require_transaction(session)
    document_type = LegalDocumentType(document_type)
    if not isinstance(operator_id, UUID):
        raise ValueError("operator_required")
    identifier(reason_code, limit=64)
    version, title = version.strip(), title.strip()
    try:
        content_bytes = content.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("invalid_legal_document") from None
    if (
        not 1 <= len(version) <= 64
        or not 1 <= len(title) <= 200
        or not content.strip()
        or len(content_bytes) > _MAX_CONTENT_BYTES
    ):
        raise ValueError("invalid_legal_document")
    content_hash = hashlib.sha256(content_bytes).hexdigest()
    _publication_lock(session, shared=False)
    existing = session.scalar(
        select(LegalDocument)
        .where(LegalDocument.document_type == document_type, LegalDocument.version == version)
        .execution_options(populate_existing=True)
    )
    pointer = session.get(CurrentLegal, document_type.value, populate_existing=True)
    if existing is not None:
        if (
            existing.content_hash == content_hash
            and existing.content == content
            and existing.title == title
            and (effective_at is None or existing.effective_at == effective_at)
            and _source_matches(existing, source)
            and pointer is not None
            and pointer.document_id == existing.id
        ):
            return _document(existing)
        raise ValueError("legal_version_conflict")
    published_at = _clock(session)
    effective_at = effective_at or published_at
    if (
        effective_at.tzinfo is None
        or effective_at.utcoffset() is None
        or effective_at > published_at
    ):
        raise ValueError("legal_not_effective")
    if source is not None and (
        source.approved_at.tzinfo is None
        or source.approved_at.utcoffset() is None
        or source.approved_at > effective_at
    ):
        raise ValueError("invalid_legal_provenance")
    with session.begin_nested():
        row = LegalDocument(
            document_type=document_type.value,
            version=version,
            content_hash=content_hash,
            title=title,
            content=content,
            effective_at=effective_at,
            published_at=published_at,
            operator_id=operator_id,
            reason_code=reason_code,
            request_id=request_id,
            source_system="sanity" if source is not None else None,
            source_project_id=source.project_id if source is not None else None,
            source_dataset=source.dataset if source is not None else None,
            source_document_id=source.document_id if source is not None else None,
            source_revision=source.revision if source is not None else None,
            source_content_hash=source.portable_text_hash if source is not None else None,
            source_reviewer_id=source.reviewer_id if source is not None else None,
            source_approval_reason=source.approval_reason if source is not None else None,
            source_approved_at=source.approved_at if source is not None else None,
            source_renderer_version=source.renderer_version if source is not None else None,
        )
        session.add(row)
        session.flush()
        if pointer is None:
            session.add(CurrentLegal(document_type=document_type.value, document_id=row.id))
        else:
            pointer.document_id = row.id
        session.flush()
        audit = append_audit(
            session,
            actor_type="operator",
            actor_id=operator_id,
            action="legal.published",
            resource_type="legal_document",
            resource_id=row.id,
            request_id=request_id,
            outcome="success",
            details={
                "state": "published",
                "reason_code": reason_code,
                **(_source_audit_details(source) if source is not None else {}),
            },
        )
        enqueue(
            session,
            audit=audit,
            event_type=audit.action,
            resource_type="legal_document",
            resource_id=row.id,
        )
    return _document(row)


def _source_matches(row: LegalDocument, source: LegalSourceProvenance | None) -> bool:
    if source is None:
        return row.source_system is None
    return (
        row.source_system == "sanity"
        and row.source_project_id == source.project_id
        and row.source_dataset == source.dataset
        and row.source_document_id == source.document_id
        and row.source_revision == source.revision
        and row.source_content_hash == source.portable_text_hash
        and row.source_reviewer_id == source.reviewer_id
        and row.source_approval_reason == source.approval_reason
        and row.source_approved_at == source.approved_at
        and row.source_renderer_version == source.renderer_version
    )


def _source_audit_details(source: LegalSourceProvenance) -> dict[str, str]:
    def audit_hash(value: str) -> str:
        return f"h{hashlib.sha256(value.encode('utf-8')).hexdigest()[:63]}"

    return {
        "source_system": "sanity",
        "source_project_hash": audit_hash(source.project_id),
        "source_dataset_hash": audit_hash(source.dataset),
        "source_document_hash": audit_hash(source.document_id),
        "source_revision_hash": audit_hash(source.revision),
        "source_content_hash": f"h{source.portable_text_hash.removeprefix('sha256:')[:63]}",
        "source_reviewer_hash": audit_hash(source.reviewer_id),
        "source_approval_reason_hash": audit_hash(source.approval_reason),
        "source_renderer_version": source.renderer_version,
    }


class SqlLegalPolicy:
    def __init__(self, session: Session) -> None:
        self.session = session

    def current_documents(self) -> tuple[PublishedLegalDocument, ...]:
        _publication_lock(self.session, shared=True)
        return tuple(_document(row) for row in _current_rows(self.session))

    def current_consents(self, user_id: UUID) -> tuple[ConsentSnapshot, ...]:
        _publication_lock(self.session, shared=True)
        try:
            documents = _current_rows(self.session)
        except ValueError:
            return ()
        return tuple(
            _consent(row)
            for row in self.session.scalars(
                select(ConsentEvidence)
                .where(
                    ConsentEvidence.user_id == user_id,
                    ConsentEvidence.document_id.in_([doc.id for doc in documents]),
                )
                .order_by(ConsentEvidence.document_type)
            )
        )

    def has_current_consent(self, user_id: UUID) -> bool:
        return len(self.current_consents(user_id)) == 2

    def record_consents(
        self, user_id: UUID, acceptances: tuple[AcceptedLegalReference, ...], request_id: UUID
    ) -> tuple[ConsentSnapshot, ...]:
        """Record exact explicit current references; repeated acceptance preserves evidence.

        The calling IAM service must prove this subject and recheck any expiring
        authentication/registration authority after waits before committing its command.
        """
        session = self.session
        require_transaction(session)
        if (
            len(acceptances) != 2
            or {ref.document_type for ref in acceptances} != set(LegalDocumentType)
            or any(ref.accepted is not True for ref in acceptances)
        ):
            raise ValueError("consent_required")
        _publication_lock(session, shared=True)
        session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": f"uvse.legal.consent:{user_id}"},
        )
        documents = _current_rows(session)
        references = {ref.document_type: ref for ref in acceptances}
        for document in documents:
            reference = references[LegalDocumentType(document.document_type)]
            if (
                reference.document_id != document.id
                or reference.version != document.version
                or reference.content_hash != document.content_hash
            ):
                raise ValueError("legal_outdated")
        accepted_at = _clock(session)
        snapshots: list[ConsentSnapshot] = []
        with session.begin_nested():
            for document in documents:
                existing = session.scalar(
                    select(ConsentEvidence)
                    .where(
                        ConsentEvidence.user_id == user_id,
                        ConsentEvidence.document_id == document.id,
                    )
                    .execution_options(populate_existing=True)
                )
                if existing is not None:
                    snapshots.append(_consent(existing))
                    continue
                row = ConsentEvidence(
                    user_id=user_id,
                    document_id=document.id,
                    document_type=document.document_type,
                    version=document.version,
                    content_hash=document.content_hash,
                    accepted_at=accepted_at,
                    request_id=request_id,
                )
                session.add(row)
                session.flush()
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=user_id,
                    action="legal.consent_recorded",
                    resource_type="consent_evidence",
                    resource_id=row.id,
                    request_id=request_id,
                    outcome="success",
                    details={"state": "accepted"},
                )
                enqueue(
                    session,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="consent_evidence",
                    resource_id=row.id,
                )
                snapshots.append(_consent(row))
        return tuple(snapshots)
