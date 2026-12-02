"""Caller-owned KYC transactions with private evidence and explicit access policy."""

import hashlib
import re
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.kyc.contracts import (
    KraPinStatus,
    KycAccessPolicy,
    KycDocumentSetType,
    KycDocumentSummary,
    KycDocumentType,
    KycPendingReview,
    KycReviewerSensitiveDetails,
    KycSnapshot,
    KycStatus,
    PrivateDocument,
)
from uvse_api.domains.compliance.kyc.models import KycAsset, KycCase, KycReview, KycTaxPinReview
from uvse_api.domains.iam.contracts import AuthenticatedActor
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.safe_data import identifier
from uvse_api.integrations.private_storage.cipher import MAX_DOCUMENT_BYTES, PrivateAssetCipher
from uvse_api.integrations.private_storage.images import canonical_image
from uvse_api.integrations.private_storage.pdfs import MAX_KYC_PDF_BYTES, canonical_pdf
from uvse_api.integrations.private_storage.virus_scan import VirusScanner

_ID_DOCUMENT_TYPES = {
    KycDocumentType.NATIONAL_ID_FRONT,
    KycDocumentType.NATIONAL_ID_BACK,
    KycDocumentType.NATIONAL_ID_COMBINED,
}
_ID_PDF_PAGE_COUNTS = {
    KycDocumentType.NATIONAL_ID_FRONT: (1,),
    KycDocumentType.NATIONAL_ID_BACK: (1,),
    KycDocumentType.NATIONAL_ID_COMBINED: (1, 2),
}
_KRA_PIN_DOCUMENT_TYPES = {KycDocumentType.KRA_PIN_CERTIFICATE}

_REVIEW_STATES = {KycStatus.VERIFIED, KycStatus.NEEDS_CHANGES, KycStatus.REJECTED}
_MAX_HISTORY = 50


def _allows_pdf_pages(document_type: KycDocumentType, page_count: int | None) -> bool:
    allowed = _ID_PDF_PAGE_COUNTS.get(document_type)
    return allowed is None or page_count in allowed


def _complete_set_type(
    documents: tuple[tuple[KycDocumentType, str, int | None], ...],
) -> KycDocumentSetType | None:
    if any(
        media_type == "application/pdf" and not _allows_pdf_pages(document_type, page_count)
        for document_type, media_type, page_count in documents
    ):
        return None
    types = tuple(document_type for document_type, _, _ in documents)
    media_types = tuple(media_type for _, media_type, _ in documents)
    if types == (KycDocumentType.PASSPORT,):
        return KycDocumentSetType.PASSPORT
    if types == (KycDocumentType.NATIONAL_ID_COMBINED,) and media_types == ("application/pdf",):
        return KycDocumentSetType.NATIONAL_ID
    if set(types) == {KycDocumentType.NATIONAL_ID_FRONT, KycDocumentType.NATIONAL_ID_BACK}:
        if all(media_type in {"image/jpeg", "image/png"} for media_type in media_types):
            return KycDocumentSetType.NATIONAL_ID
        if media_types == ("application/pdf", "application/pdf"):
            return KycDocumentSetType.NATIONAL_ID
    return None


def _national_id_number(value: str | None) -> str:
    normalized = value.strip() if value is not None else ""
    if not re.fullmatch(r"[0-9]{1,32}", normalized):
        raise ValueError("kyc_national_id_number_invalid")
    return normalized


def _passport_number(value: str | None) -> str:
    normalized = value.strip().upper() if value is not None else ""
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9 -]{0,31}", normalized):
        raise ValueError("kyc_passport_number_invalid")
    return normalized


def _kra_pin(value: str | None) -> str:
    normalized = value.strip().upper() if value is not None else ""
    if not re.fullmatch(r"A[0-9]{9}[A-Z]", normalized):
        raise ValueError("kyc_kra_pin_invalid")
    return normalized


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
        select(
            KycCase.state,
            KycCase.revision,
            KycCase.organization_id,
            KycCase.document_set_type,
            KycCase.combined_sides_confirmed,
            KycCase.national_id_ciphertext,
            KycCase.passport_ciphertext,
            KycCase.kra_pin_status,
        ).where(KycCase.user_id == user_id)
    ).one_or_none()
    if case is None:
        return KycSnapshot(KycStatus.NOT_SUBMITTED, 0)
    document_rows = tuple(
        session.execute(
            select(
                KycAsset.id,
                KycAsset.document_type,
                KycAsset.media_type,
                KycAsset.byte_length,
                KycAsset.created_at,
                KycAsset.page_count,
            )
            .where(KycAsset.user_id == user_id, KycAsset.active)
            .order_by(KycAsset.document_type, KycAsset.id)
        )
    )
    active_document_types = tuple(
        session.execute(
            select(KycAsset.document_type, KycAsset.media_type, KycAsset.page_count).where(
                KycAsset.user_id == user_id,
                KycAsset.active,
                KycAsset.document_type != KycDocumentType.KRA_PIN_CERTIFICATE.value,
            )
        )
    )
    has_kra_certificate = bool(
        session.scalar(
            select(func.count())
            .select_from(KycAsset)
            .where(
                KycAsset.user_id == user_id,
                KycAsset.active,
                KycAsset.document_type == KycDocumentType.KRA_PIN_CERTIFICATE.value,
            )
        )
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
                row.page_count,
            )
            for row in document_rows
        ),
        case.organization_id,
        KycDocumentSetType(case.document_set_type) if case.document_set_type else None,
        _complete_set_type(
            tuple(
                (KycDocumentType(row.document_type), row.media_type, row.page_count)
                for row in active_document_types
            )
        )
        is not None,
        case.combined_sides_confirmed,
        case.national_id_ciphertext is not None,
        KraPinStatus(case.kra_pin_status),
        has_kra_certificate,
        case.passport_ciphertext is not None,
    )


class KycService:
    def __init__(
        self,
        session: Session,
        cipher: PrivateAssetCipher | None,
        access: KycAccessPolicy,
        scanner: VirusScanner | None = None,
        *,
        allow_pdf_without_scanner: bool = False,
    ) -> None:
        self.session = session
        self.cipher = cipher
        self.access = access
        self.scanner = scanner
        self.allow_pdf_without_scanner = allow_pdf_without_scanner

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
        document_type: KycDocumentType | None = None,
    ) -> None:
        details: dict[str, str | int | bool | None] = {
            "state": case.state,
            "version": case.revision,
        }
        if previous_state is not None:
            details["previous_state"] = previous_state
        if reason_code is not None:
            details["reason_code"] = reason_code
        if document_type is not None:
            details["document_type"] = document_type.value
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
        replace_submission: bool = False,
    ) -> KycSnapshot:
        require_transaction(self.session)
        try:
            kind = KycDocumentType(document_type)
        except ValueError:
            raise ValueError("kyc_document_invalid") from None
        with self.session.begin_nested():
            scope = self._owner_scope(actor)
            manual_pdf = False
            if content_type in {"image/jpeg", "image/png"}:
                image = canonical_image(content, content_type=content_type)
                canonical_content = image.content
                media_type = image.media_type
                page_count = None
                width: int | None = image.width
                height: int | None = image.height
            elif content_type == "application/pdf":
                if self.scanner is not None:
                    self.scanner.scan(content)
                elif self.allow_pdf_without_scanner:
                    manual_pdf = True
                else:
                    raise ValueError("kyc_scanner_unavailable")
                pdf = canonical_pdf(
                    content, content_type=content_type, manual_review_only=manual_pdf
                )
                if not _allows_pdf_pages(kind, pdf.page_count):
                    raise ValueError("kyc_document_invalid")
                canonical_content = pdf.content
                media_type = pdf.media_type
                page_count = pdf.page_count
                width = None
                height = None
            else:
                raise ValueError("kyc_document_invalid")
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
                    state=KycStatus.NOT_SUBMITTED.value,
                    revision=1,
                    updated_at=clock,
                )
                self.session.add(case)
                self.session.flush()
                self._owner_scope(actor, case)
            else:
                case.state = KycStatus.NOT_SUBMITTED.value
                case.revision += 1
                case.updated_at = clock
            case.document_set_type = None
            case.combined_sides_confirmed = False
            case.national_id_ciphertext = None
            case.passport_ciphertext = None
            case.kra_pin_ciphertext = None
            case.kra_pin_status = KraPinStatus.NOT_PROVIDED.value
            active_assets = list(
                self.session.scalars(
                    select(KycAsset)
                    .where(
                        KycAsset.user_id == actor.user_id,
                        KycAsset.active,
                    )
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            )
            identity_assets = [
                asset
                for asset in active_assets
                if KycDocumentType(asset.document_type) in _ID_DOCUMENT_TYPES
                or KycDocumentType(asset.document_type) == KycDocumentType.PASSPORT
            ]
            target_is_identity = kind in _ID_DOCUMENT_TYPES or kind == KycDocumentType.PASSPORT
            existing_types = {KycDocumentType(asset.document_type) for asset in identity_assets}
            conflicts_with_set = target_is_identity and (
                (kind == KycDocumentType.PASSPORT and bool(existing_types & _ID_DOCUMENT_TYPES))
                or (kind in _ID_DOCUMENT_TYPES and KycDocumentType.PASSPORT in existing_types)
                or (
                    kind == KycDocumentType.NATIONAL_ID_COMBINED
                    and bool(
                        existing_types
                        & {KycDocumentType.NATIONAL_ID_FRONT, KycDocumentType.NATIONAL_ID_BACK}
                    )
                )
                or (
                    kind in {KycDocumentType.NATIONAL_ID_FRONT, KycDocumentType.NATIONAL_ID_BACK}
                    and KycDocumentType.NATIONAL_ID_COMBINED in existing_types
                )
            )
            if conflicts_with_set and not replace_submission:
                raise ValueError("kyc_document_set_conflict")
            replaced_assets = (
                identity_assets
                if conflicts_with_set
                else [asset for asset in active_assets if asset.document_type == kind.value]
            )
            self._owner_scope(actor, case)
            asset_id = uuid4()
            if self.cipher is None:
                raise ValueError("private_storage_configuration_required")
            encrypted = self.cipher.seal(
                canonical_content,
                asset_id=asset_id,
                user_id=actor.user_id,
                document_type=kind.value,
                max_bytes=MAX_KYC_PDF_BYTES
                if content_type == "application/pdf"
                else MAX_DOCUMENT_BYTES,
            )
            if replaced_assets:
                for old in replaced_assets:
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
                    byte_length=len(canonical_content),
                    media_type=media_type,
                    width=width,
                    height=height,
                    page_count=page_count,
                    sha256=hashlib.sha256(canonical_content).hexdigest(),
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
                reason_code="manual_pdf_structural_validation" if manual_pdf else None,
                asset_id=asset_id,
                document_type=kind,
            )
            self._owner_scope(actor, case)
            return self.snapshot(actor.user_id)

    def submit(
        self,
        actor: AuthenticatedActor,
        *,
        document_set_type: str,
        national_id_number: str | None,
        passport_number: str | None = None,
        kra_pin: str | None,
        confirm_combined_sides: bool,
        expected_revision: int,
        request_id: UUID,
    ) -> KycSnapshot:
        require_transaction(self.session)
        try:
            requested_set = KycDocumentSetType(document_set_type)
        except ValueError:
            raise ValueError("kyc_document_set_incomplete") from None
        if type(confirm_combined_sides) is not bool:
            raise ValueError("kyc_document_invalid")
        with self.session.begin_nested():
            scope = self._owner_scope(actor)
            case = self._lock_case(actor.user_id)
            if case is None or self._owner_scope(actor, case) != scope:
                raise ValueError("kyc_documents_required")
            self._revision(case, expected_revision)
            active_assets = tuple(
                self.session.scalars(
                    select(KycAsset)
                    .where(KycAsset.user_id == actor.user_id, KycAsset.active)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            )
            identity_assets = tuple(
                asset
                for asset in active_assets
                if KycDocumentType(asset.document_type) != KycDocumentType.KRA_PIN_CERTIFICATE
            )
            actual_set = _complete_set_type(
                tuple(
                    (KycDocumentType(asset.document_type), asset.media_type, asset.page_count)
                    for asset in identity_assets
                )
            )
            if actual_set is None:
                raise ValueError("kyc_document_set_incomplete")
            if actual_set != requested_set:
                raise ValueError("kyc_document_set_conflict")
            uses_combined_id_pdf = (
                requested_set == KycDocumentSetType.NATIONAL_ID
                and len(identity_assets) == 1
                and identity_assets[0].document_type == KycDocumentType.NATIONAL_ID_COMBINED.value
            )
            if uses_combined_id_pdf and not confirm_combined_sides:
                raise ValueError("kyc_combined_sides_confirmation_required")
            if confirm_combined_sides and not uses_combined_id_pdf:
                raise ValueError("kyc_document_invalid")
            if requested_set == KycDocumentSetType.NATIONAL_ID:
                national_id_value = _national_id_number(national_id_number)
                passport_value = None
                if passport_number is not None:
                    raise ValueError("kyc_passport_number_invalid")
            else:
                if passport_number is None or not passport_number.strip():
                    raise ValueError("kyc_passport_number_required")
                passport_value = _passport_number(passport_number)
                national_id_value = None
                if national_id_number is not None:
                    raise ValueError("kyc_national_id_number_invalid")
            kra_assets = tuple(
                asset
                for asset in active_assets
                if asset.document_type == KycDocumentType.KRA_PIN_CERTIFICATE.value
            )
            kra_pin_value: str | None = None
            if kra_assets and kra_pin is None:
                raise ValueError("kyc_kra_pin_required")
            if kra_pin is not None and not kra_assets:
                raise ValueError("kyc_kra_pin_certificate_required")
            if kra_pin is not None:
                kra_pin_value = _kra_pin(kra_pin)
            if self.cipher is None:
                raise ValueError("private_storage_configuration_required")
            previous = case.state
            case.document_set_type = requested_set.value
            case.combined_sides_confirmed = uses_combined_id_pdf and confirm_combined_sides
            case.national_id_ciphertext = (
                self.cipher.seal_identifier(
                    national_id_value,
                    user_id=actor.user_id,
                    field_type="national_id_number",
                )
                if national_id_value is not None
                else None
            )
            case.passport_ciphertext = (
                self.cipher.seal_identifier(
                    passport_value,
                    user_id=actor.user_id,
                    field_type="passport_number",
                )
                if passport_value is not None
                else None
            )
            case.kra_pin_ciphertext = (
                self.cipher.seal_identifier(
                    kra_pin_value, user_id=actor.user_id, field_type="kra_pin"
                )
                if kra_pin_value is not None
                else None
            )
            case.kra_pin_status = (
                KraPinStatus.PENDING_VERIFICATION.value
                if kra_pin_value is not None
                else KraPinStatus.NOT_PROVIDED.value
            )
            case.state = KycStatus.PENDING_VERIFICATION.value
            case.revision += 1
            case.updated_at = self._clock()
            self.session.flush()
            self._owner_scope(actor, case)
            self._record(
                actor,
                action="compliance.kyc.submitted",
                case=case,
                request_id=request_id,
                previous_state=previous,
            )
            self._owner_scope(actor, case)
            return self.snapshot(actor.user_id)

    def remove(
        self,
        actor: AuthenticatedActor,
        *,
        asset_id: UUID,
        expected_revision: int,
        request_id: UUID,
    ) -> KycSnapshot:
        require_transaction(self.session)
        with self.session.begin_nested():
            scope = self._owner_scope(actor)
            case = self._lock_case(actor.user_id)
            if case is None or self._owner_scope(actor, case) != scope:
                raise PermissionError("kyc_access_denied")
            self._revision(case, expected_revision)
            asset = self.session.scalar(
                select(KycAsset)
                .where(
                    KycAsset.id == asset_id,
                    KycAsset.user_id == actor.user_id,
                    KycAsset.active,
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if asset is None:
                raise PermissionError("kyc_access_denied")
            previous = case.state
            clock = self._clock()
            asset.active = False
            asset.ciphertext = None
            asset.replaced_at = clock
            case.document_set_type = None
            case.combined_sides_confirmed = False
            case.national_id_ciphertext = None
            case.passport_ciphertext = None
            case.kra_pin_ciphertext = None
            case.kra_pin_status = KraPinStatus.NOT_PROVIDED.value
            case.state = KycStatus.NOT_SUBMITTED.value
            case.revision += 1
            case.updated_at = clock
            self.session.flush()
            self._owner_scope(actor, case)
            self._record(
                actor,
                action="compliance.kyc.removed",
                case=case,
                request_id=request_id,
                previous_state=previous,
                asset_id=asset.id,
                document_type=KycDocumentType(asset.document_type),
            )
            self._owner_scope(actor, case)
            return self.snapshot(actor.user_id)

    def reviewer_sensitive_details(
        self, actor: AuthenticatedActor, *, subject_id: UUID, request_id: UUID
    ) -> KycReviewerSensitiveDetails:
        require_transaction(self.session)
        with self.session.begin_nested():
            case = self.session.scalar(
                select(KycCase)
                .where(KycCase.user_id == subject_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            if case is None:
                raise PermissionError("kyc_access_denied")
            self._authorize(
                actor,
                subject_id=subject_id,
                organization_id=case.organization_id,
                review=True,
            )
            if self.cipher is None:
                raise ValueError("private_storage_configuration_required")
            national_id = (
                self.cipher.open_identifier(
                    case.national_id_ciphertext,
                    user_id=subject_id,
                    field_type="national_id_number",
                )
                if case.national_id_ciphertext is not None
                else None
            )
            kra_pin = (
                self.cipher.open_identifier(
                    case.kra_pin_ciphertext,
                    user_id=subject_id,
                    field_type="kra_pin",
                )
                if case.kra_pin_ciphertext is not None
                else None
            )
            passport_number = (
                self.cipher.open_identifier(
                    case.passport_ciphertext,
                    user_id=subject_id,
                    field_type="passport_number",
                )
                if case.passport_ciphertext is not None
                else None
            )
            self._record(
                actor,
                action="compliance.kyc.sensitive_fields_accessed",
                case=case,
                request_id=request_id,
            )
            self._authorize(
                actor,
                subject_id=subject_id,
                organization_id=case.organization_id,
                review=True,
            )
            return KycReviewerSensitiveDetails(national_id, kra_pin, passport_number)

    def review_tax_pin(
        self,
        actor: AuthenticatedActor,
        *,
        subject_id: UUID,
        decision: str,
        expected_revision: int,
        reason_code: str,
        manual_check_completed: bool,
        request_id: UUID,
    ) -> KycSnapshot:
        require_transaction(self.session)
        if decision not in {KraPinStatus.VERIFIED.value, KraPinStatus.NEEDS_CHANGES.value}:
            raise ValueError("kyc_kra_pin_review_invalid")
        if manual_check_completed is not True:
            raise ValueError("kyc_kra_pin_manual_check_required")
        try:
            identifier(reason_code, limit=64)
        except ValueError:
            raise ValueError("kyc_kra_pin_review_invalid") from None
        with self.session.begin_nested():
            case = self._lock_case(subject_id)
            if case is None:
                raise PermissionError("kyc_access_denied")
            self._authorize(
                actor,
                subject_id=subject_id,
                organization_id=case.organization_id,
                review=True,
            )
            self._revision(case, expected_revision)
            certificate = self.session.scalar(
                select(func.count())
                .select_from(KycAsset)
                .where(
                    KycAsset.user_id == subject_id,
                    KycAsset.document_type == KycDocumentType.KRA_PIN_CERTIFICATE.value,
                    KycAsset.active,
                )
            )
            if (
                case.kra_pin_status != KraPinStatus.PENDING_VERIFICATION.value
                or case.kra_pin_ciphertext is None
                or not certificate
            ):
                raise ValueError("kyc_kra_pin_review_unavailable")
            case.kra_pin_status = decision
            if decision == KraPinStatus.NEEDS_CHANGES.value:
                case.state = KycStatus.NEEDS_CHANGES.value
            case.revision += 1
            case.updated_at = self._clock()
            self.session.add(
                KycTaxPinReview(
                    user_id=subject_id,
                    reviewer_id=actor.user_id,
                    new_state=decision,
                    reason_code=reason_code,
                    verification_source="kra_pin_checker",
                    revision=case.revision,
                )
            )
            self.session.flush()
            self._authorize(
                actor,
                subject_id=subject_id,
                organization_id=case.organization_id,
                review=True,
            )
            self._record(
                actor,
                action="compliance.kyc.kra_pin_reviewed",
                case=case,
                request_id=request_id,
                reason_code=reason_code,
            )
            self._authorize(
                actor,
                subject_id=subject_id,
                organization_id=case.organization_id,
                review=True,
            )
            return self.snapshot(subject_id)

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
                review=actor.user_id != metadata.user_id,
            )
            case = self.session.scalar(
                select(KycCase)
                .where(KycCase.user_id == metadata.user_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            if case is None or case.organization_id != metadata.organization_id:
                raise PermissionError("kyc_access_denied")
            is_reviewer = actor.user_id != case.user_id
            if is_reviewer and case.document_set_type is None:
                raise PermissionError("kyc_access_denied")
            self._authorize(
                actor,
                subject_id=case.user_id,
                organization_id=case.organization_id,
                review=is_reviewer,
            )
            asset = self.session.scalar(
                select(KycAsset)
                .where(KycAsset.id == asset_id, KycAsset.user_id == case.user_id, KycAsset.active)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            self._authorize(
                actor,
                subject_id=case.user_id,
                organization_id=case.organization_id,
                review=is_reviewer,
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
                max_bytes=MAX_KYC_PDF_BYTES,
            )
            self._record(
                actor,
                action="compliance.kyc.document_accessed",
                case=case,
                asset_id=asset.id,
                request_id=request_id,
                document_type=KycDocumentType(asset.document_type),
            )
            self._authorize(
                actor,
                subject_id=case.user_id,
                organization_id=case.organization_id,
                review=is_reviewer,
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
            if case.state != KycStatus.PENDING_VERIFICATION.value:
                raise ValueError("kyc_documents_required")
            if decision == KycStatus.VERIFIED.value and case.kra_pin_status not in {
                KraPinStatus.NOT_PROVIDED.value,
                KraPinStatus.VERIFIED.value,
            }:
                raise ValueError("kyc_kra_pin_review_required")
            active_assets = tuple(
                self.session.scalars(
                    select(KycAsset)
                    .where(KycAsset.user_id == subject_id, KycAsset.active)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            )
            identity_assets = tuple(
                asset
                for asset in active_assets
                if KycDocumentType(asset.document_type) != KycDocumentType.KRA_PIN_CERTIFICATE
            )
            actual_set = _complete_set_type(
                tuple(
                    (KycDocumentType(asset.document_type), asset.media_type, asset.page_count)
                    for asset in identity_assets
                )
            )
            has_required_identifier = (
                case.document_set_type == KycDocumentSetType.NATIONAL_ID.value
                and case.national_id_ciphertext is not None
                and case.passport_ciphertext is None
            ) or (
                case.document_set_type == KycDocumentSetType.PASSPORT.value
                and case.passport_ciphertext is not None
                and case.national_id_ciphertext is None
            )
            if (
                not identity_assets
                or case.document_set_type is None
                or actual_set is None
                or actual_set.value != case.document_set_type
            ):
                raise ValueError("kyc_document_set_incomplete")
            if not has_required_identifier:
                raise ValueError("kyc_document_set_incomplete")
            if (
                len(identity_assets) == 1
                and identity_assets[0].document_type == KycDocumentType.NATIONAL_ID_COMBINED.value
                and not case.combined_sides_confirmed
            ):
                raise ValueError("kyc_combined_sides_confirmation_required")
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
