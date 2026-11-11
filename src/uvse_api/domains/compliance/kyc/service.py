"""Caller-owned KYC transactions with private evidence and explicit access policy."""

import hashlib
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.kyc.contracts import (
    KycAccessPolicy,
    KycDocumentSummary,
    KycDocumentType,
    KycPendingReview,
    KycSnapshot,
    KycStatus,
    PrivateDocument,
)
from uvse_api.domains.compliance.kyc.models import KycAsset, KycCase, KycReview
from uvse_api.domains.iam.contracts import AuthenticatedActor
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.safe_data import identifier
from uvse_api.integrations.private_storage.cipher import PrivateAssetCipher
from uvse_api.integrations.private_storage.images import canonical_image

_REVIEW_STATES = {KycStatus.VERIFIED, KycStatus.NEEDS_CHANGES, KycStatus.REJECTED}
_MAX_HISTORY = 50


def read_kyc_snapshot(session: Session, user_id: UUID, *, lock: bool = False) -> KycSnapshot:
    """Internal safe reader. The caller must already authenticate the subject.

    This projection deliberately never selects document ciphertext/hash.
    Public transports must not expose it as an arbitrary-user endpoint.
    """
    if lock:
        session.scalar(
            select(KycCase)
            .where(KycCase.user_id == user_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
    case = session.execute(
        select(KycCase.state, KycCase.revision, KycCase.organization_id).where(
            KycCase.user_id == user_id
        )
    ).one_or_none()
    if case is None:
        return KycSnapshot(KycStatus.NOT_SUBMITTED, 0)
    documents = session.execute(
        select(
            KycAsset.id,
            KycAsset.document_type,
            KycAsset.media_type,
            KycAsset.byte_length,
            KycAsset.created_at,
        )
        .where(KycAsset.user_id == user_id, KycAsset.active)
        .order_by(KycAsset.document_type, KycAsset.id)
    )
    return KycSnapshot(
        KycStatus(case.state),
        case.revision,
        tuple(
            KycDocumentSummary(
                row.id,
                KycDocumentType(row.document_type),
                row.media_type,
                row.byte_length,
                row.created_at,
            )
            for row in documents
        ),
        case.organization_id,
    )


class KycService:
    def __init__(
        self, session: Session, cipher: PrivateAssetCipher | None, access: KycAccessPolicy
    ) -> None:
        self.session = session
        self.cipher = cipher
        self.access = access

    def snapshot(self, user_id: UUID) -> KycSnapshot:
        return read_kyc_snapshot(self.session, user_id)

    def pending_for_review(
        self,
        actor: AuthenticatedActor,
        *,
        organization_id: UUID,
        limit: int,
    ) -> tuple[KycPendingReview, ...]:
        require_transaction(self.session)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("kyc_queue_limit_invalid")
        if not self.access.authorize_review_scope(actor, organization_id=organization_id):
            raise PermissionError("kyc_access_denied")
        active_document_count = (
            select(func.count())
            .select_from(KycAsset)
            .where(KycAsset.user_id == KycCase.user_id, KycAsset.active)
            .scalar_subquery()
        )
        rows = self.session.execute(
            select(
                KycCase.user_id,
                KycCase.organization_id,
                KycCase.state,
                KycCase.revision,
                KycCase.updated_at,
                active_document_count.label("document_count"),
            )
            .where(
                KycCase.organization_id == organization_id,
                KycCase.state == KycStatus.PENDING_VERIFICATION.value,
                active_document_count > 0,
            )
            .order_by(KycCase.updated_at.desc(), KycCase.user_id.asc())
            .limit(limit)
        )
        return tuple(
            KycPendingReview(
                subject_id=row.user_id,
                organization_id=row.organization_id,
                status=KycStatus(row.state),
                revision=row.revision,
                document_count=row.document_count,
                updated_at=row.updated_at,
            )
            for row in rows
        )

    def _lock_case(self, user_id: UUID) -> KycCase | None:
        # Serialize even first writes when no case row exists. Domain-separated
        # advisory locks are transaction-local; no private IAM model is read.
        key = int.from_bytes(
            hashlib.blake2b(b"uvse:kyc:subject:" + user_id.bytes, digest_size=8).digest(),
            "big",
            signed=True,
        )
        self.session.execute(select(func.pg_advisory_xact_lock(key)))
        return self.session.scalar(
            select(KycCase)
            .where(KycCase.user_id == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

    def _owner_scope(self, actor: AuthenticatedActor, case: KycCase | None = None) -> UUID | None:
        scope = self.access.owner_scope(actor)
        if case is not None and case.organization_id != scope:
            raise PermissionError("kyc_access_denied")
        return scope

    def _authorize(
        self,
        actor: AuthenticatedActor,
        *,
        subject_id: UUID,
        organization_id: UUID | None,
        review: bool,
    ) -> None:
        if not self.access.authorize_access(
            actor, subject_id=subject_id, organization_id=organization_id, review=review
        ):
            raise PermissionError("kyc_access_denied")

    @staticmethod
    def _revision(case: KycCase | None, expected_revision: int) -> None:
        if (
            type(expected_revision) is not int
            or expected_revision < 0
            or expected_revision != (case.revision if case else 0)
        ):
            raise ValueError("kyc_revision_conflict")

    def _clock(self) -> datetime:
        value: datetime = self.session.execute(select(func.clock_timestamp())).scalar_one()
        return value

    def _record(
        self,
        actor: AuthenticatedActor,
        *,
        action: str,
        case: KycCase,
        request_id: UUID,
        previous_state: str | None = None,
        reason_code: str | None = None,
        asset_id: UUID | None = None,
    ) -> None:
        details: dict[str, str | int | bool | None] = {
            "state": case.state,
            "version": case.revision,
        }
        if previous_state is not None:
            details["previous_state"] = previous_state
        if reason_code is not None:
            details["reason_code"] = reason_code
        audit = append_audit(
            self.session,
            actor_type="user",
            actor_id=actor.user_id,
            action=action,
            resource_type="kyc_asset" if asset_id else "kyc_case",
            resource_id=asset_id or case.user_id,
            scope_id=case.organization_id,
            request_id=request_id,
            outcome="success",
            details=details,
        )
        enqueue(
            self.session,
            audit=audit,
            event_type=action,
            resource_type="kyc_asset" if asset_id else "kyc_case",
            resource_id=asset_id or case.user_id,
        )

    def upload(
        self,
        actor: AuthenticatedActor,
        *,
        document_type: str,
        content: bytes,
        content_type: str,
        expected_revision: int,
        request_id: UUID,
    ) -> KycSnapshot:
        require_transaction(self.session)
        try:
            kind = KycDocumentType(document_type)
        except ValueError:
            raise ValueError("kyc_document_invalid") from None
        with self.session.begin_nested():
            scope = self._owner_scope(actor)
            image = canonical_image(content, content_type=content_type)
            case = self._lock_case(actor.user_id)
            if self._owner_scope(actor, case) != scope:
                raise PermissionError("kyc_access_denied")
            self._revision(case, expected_revision)
            history = self.session.scalar(
                select(func.count()).select_from(KycAsset).where(KycAsset.user_id == actor.user_id)
            )
            if history is not None and history >= _MAX_HISTORY:
                raise ValueError("kyc_document_limit")
            previous = case.state if case else KycStatus.NOT_SUBMITTED.value
            clock = self._clock()
            if case is None:
                case = KycCase(
                    user_id=actor.user_id,
                    organization_id=scope,
                    state=KycStatus.PENDING_VERIFICATION.value,
                    revision=1,
                    updated_at=clock,
                )
                self.session.add(case)
                self.session.flush()
                self._owner_scope(actor, case)
            else:
                case.state = KycStatus.PENDING_VERIFICATION.value
                case.revision += 1
                case.updated_at = clock
            old = self.session.scalar(
                select(KycAsset)
                .where(
                    KycAsset.user_id == actor.user_id,
                    KycAsset.document_type == kind.value,
                    KycAsset.active,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            self._owner_scope(actor, case)
            asset_id = uuid4()
            if self.cipher is None:
                raise ValueError("private_storage_configuration_required")
            encrypted = self.cipher.seal(
                image.content, asset_id=asset_id, user_id=actor.user_id, document_type=kind.value
            )
            if old is not None:
                old.active = False
                old.ciphertext = None
                old.replaced_at = clock
                # Release the active-type unique slot before inserting a replacement.
                self.session.flush()
                self._owner_scope(actor, case)
            self.session.add(
                KycAsset(
                    id=asset_id,
                    user_id=actor.user_id,
                    document_type=kind.value,
                    ciphertext=encrypted,
                    byte_length=len(image.content),
                    media_type=image.media_type,
                    width=image.width,
                    height=image.height,
                    sha256=hashlib.sha256(image.content).hexdigest(),
                    active=True,
                    created_at=clock,
                )
            )
            self.session.flush()
            self._owner_scope(actor, case)
            self._record(
                actor,
                action="compliance.kyc.uploaded",
                case=case,
                request_id=request_id,
                previous_state=previous,
            )
            self._owner_scope(actor, case)
            return self.snapshot(actor.user_id)

    def skip(
        self, actor: AuthenticatedActor, *, expected_revision: int, request_id: UUID
    ) -> KycSnapshot:
        require_transaction(self.session)
        with self.session.begin_nested():
            scope = self._owner_scope(actor)
            case = self._lock_case(actor.user_id)
            if self._owner_scope(actor, case) != scope:
                raise PermissionError("kyc_access_denied")
            self._revision(case, expected_revision)
            count = self.session.scalar(
                select(func.count())
                .select_from(KycAsset)
                .where(KycAsset.user_id == actor.user_id, KycAsset.active)
            )
            if count:
                raise ValueError("kyc_documents_present")
            if case is not None and case.state == KycStatus.SKIPPED.value:
                return self.snapshot(actor.user_id)
            previous = case.state if case else KycStatus.NOT_SUBMITTED.value
            if case is None:
                case = KycCase(
                    user_id=actor.user_id,
                    organization_id=scope,
                    state=KycStatus.SKIPPED.value,
                    revision=1,
                    updated_at=self._clock(),
                )
                self.session.add(case)
            else:
                case.state = KycStatus.SKIPPED.value
                case.revision += 1
                case.updated_at = self._clock()
            self.session.flush()
            self._owner_scope(actor, case)
            self._record(
                actor,
                action="compliance.kyc.skipped",
                case=case,
                request_id=request_id,
                previous_state=previous,
            )
            self._owner_scope(actor, case)
            return self.snapshot(actor.user_id)

    def download(
        self, actor: AuthenticatedActor, *, asset_id: UUID, request_id: UUID
    ) -> PrivateDocument:
        require_transaction(self.session)
        with self.session.begin_nested():
            metadata = self.session.execute(
                select(KycAsset.user_id, KycCase.organization_id)
                .join(KycCase, KycCase.user_id == KycAsset.user_id)
                .where(KycAsset.id == asset_id, KycAsset.active)
            ).one_or_none()
            if metadata is None:
                raise PermissionError("kyc_access_denied")
            self._authorize(
                actor,
                subject_id=metadata.user_id,
                organization_id=metadata.organization_id,
                review=False,
            )
            case = self.session.scalar(
                select(KycCase)
                .where(KycCase.user_id == metadata.user_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            if case is None or case.organization_id != metadata.organization_id:
                raise PermissionError("kyc_access_denied")
            self._authorize(
                actor, subject_id=case.user_id, organization_id=case.organization_id, review=False
            )
            asset = self.session.scalar(
                select(KycAsset)
                .where(KycAsset.id == asset_id, KycAsset.user_id == case.user_id, KycAsset.active)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            self._authorize(
                actor, subject_id=case.user_id, organization_id=case.organization_id, review=False
            )
            if asset is None or asset.ciphertext is None:
                raise PermissionError("kyc_access_denied")
            if self.cipher is None:
                raise ValueError("private_storage_configuration_required")
            content = self.cipher.open(
                asset.ciphertext,
                asset_id=asset.id,
                user_id=case.user_id,
                document_type=asset.document_type,
            )
            self._record(
                actor,
                action="compliance.kyc.document_accessed",
                case=case,
                asset_id=asset.id,
                request_id=request_id,
            )
            self._authorize(
                actor, subject_id=case.user_id, organization_id=case.organization_id, review=False
            )
            return PrivateDocument(content, asset.media_type, asset.id)

    def review(
        self,
        actor: AuthenticatedActor,
        *,
        subject_id: UUID,
        decision: str,
        expected_revision: int,
        reason_code: str,
        request_id: UUID,
    ) -> KycSnapshot:
        require_transaction(self.session)
        if actor.user_id == subject_id:
            raise PermissionError("kyc_access_denied")
        if decision not in _REVIEW_STATES:
            raise ValueError("kyc_review_invalid")
        try:
            identifier(reason_code, limit=64)
        except ValueError:
            raise ValueError("kyc_review_invalid") from None
        with self.session.begin_nested():
            scope = self.session.scalar(
                select(KycCase.organization_id).where(KycCase.user_id == subject_id)
            )
            self._authorize(actor, subject_id=subject_id, organization_id=scope, review=True)
            case = self._lock_case(subject_id)
            if case is None or case.organization_id != scope:
                raise PermissionError("kyc_access_denied")
            self._authorize(
                actor, subject_id=subject_id, organization_id=case.organization_id, review=True
            )
            self._revision(case, expected_revision)
            count = self.session.scalar(
                select(func.count())
                .select_from(KycAsset)
                .where(KycAsset.user_id == subject_id, KycAsset.active)
            )
            if not count:
                raise ValueError("kyc_documents_required")
            previous = case.state
            case.state = decision
            case.revision += 1
            case.updated_at = self._clock()
            self.session.add(
                KycReview(
                    user_id=subject_id,
                    reviewer_id=actor.user_id,
                    previous_state=previous,
                    new_state=decision,
                    reason_code=reason_code,
                    revision=case.revision,
                )
            )
            self.session.flush()
            self._authorize(
                actor, subject_id=subject_id, organization_id=case.organization_id, review=True
            )
            self._record(
                actor,
                action="compliance.kyc.reviewed",
                case=case,
                request_id=request_id,
                previous_state=previous,
                reason_code=reason_code,
            )
            self._authorize(
                actor, subject_id=subject_id, organization_id=case.organization_id, review=True
            )
            return self.snapshot(subject_id)
