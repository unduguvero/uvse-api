"""Optional private KYC is confidential evidence, never identity eligibility."""

import base64
import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from io import BytesIO
from uuid import UUID, uuid4

import pytest
from pydantic import SecretStr
from pypdf import PdfWriter
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.compliance.kyc.contracts import (
    KraPinStatus,
    KycDocumentSetType,
    KycSnapshot,
    KycStatus,
)
from uvse_api.domains.compliance.kyc.models import KycAsset, KycCase, KycReview, KycTaxPinReview
from uvse_api.domains.compliance.kyc.service import KycService
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, SessionPurpose
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.organizations.models import Organization
from uvse_api.infrastructure.outbox.models import OutboxEvent
from uvse_api.integrations.private_storage.cipher import PrivateAssetCipher


@dataclass
class Access:
    """Test application boundary; production IAM policy is tested by its owner."""

    owner: UUID
    reviewer: UUID
    scope: UUID | None
    allowed: bool = True
    owner_calls: int = 0
    deny_owner_after: int | None = None
    access_calls: int = 0
    deny_access_after: int | None = None

    def owner_scope(self, actor: AuthenticatedActor) -> UUID | None:
        self.owner_calls += 1
        if (
            not self.allowed
            or actor.user_id != self.owner
            or (self.deny_owner_after is not None and self.owner_calls > self.deny_owner_after)
        ):
            raise PermissionError("kyc_access_denied")
        return self.scope

    def authorize_access(
        self,
        actor: AuthenticatedActor,
        *,
        subject_id: UUID,
        organization_id: UUID | None,
        review: bool,
    ) -> bool:
        self.access_calls += 1
        return (
            self.allowed
            and subject_id == self.owner
            and organization_id == self.scope
            and actor.user_id in ({self.reviewer} if review else {self.owner, self.reviewer})
            and (self.deny_access_after is None or self.access_calls <= self.deny_access_after)
        )

    def authorize_review_scope(self, actor: AuthenticatedActor, *, organization_id: UUID) -> bool:
        return self.allowed and actor.user_id == self.reviewer and organization_id == self.scope


def actors(session: Session) -> tuple[AuthenticatedActor, AuthenticatedActor, Access]:
    owner = create_identity(session, email="kyc-owner@example.com", request_id=uuid4())
    reviewer = create_identity(session, email="kyc-reviewer@example.com", request_id=uuid4())
    organization = Organization(kind="foundation", name="KYC test foundation")
    session.add(organization)
    session.flush()
    expiry = datetime.now(UTC) + timedelta(hours=1)
    return (
        AuthenticatedActor(owner.id, uuid4(), Audience.CLIENT, expiry, SessionPurpose.ONBOARDING),
        AuthenticatedActor(reviewer.id, uuid4(), Audience.ADMIN, expiry),
        Access(owner.id, reviewer.id, organization.id),
    )


def upload(
    service: KycService, actor: AuthenticatedActor, *, revision: int = 0, kind: str = "passport"
) -> KycSnapshot:
    draft = service.upload(
        actor,
        document_type=kind,
        content=image_bytes(),
        content_type="image/png",
        expected_revision=revision,
        request_id=uuid4(),
    )
    return service.submit(
        actor,
        document_set_type="passport",
        national_id_number=None,
        passport_number="X1234567",
        kra_pin=None,
        confirm_combined_sides=False,
        expected_revision=draft.revision,
        request_id=uuid4(),
    )


def encryption_key() -> SecretStr:
    return SecretStr(base64.urlsafe_b64encode(os.urandom(32)).decode())


def image_bytes(*, image_format: str = "PNG") -> bytes:
    from PIL import Image

    output = BytesIO()
    Image.new("RGB", (16, 16), color="white").save(output, format=image_format)
    return output.getvalue()


def pdf_fixture(*, pages: int = 1) -> bytes:
    writer = PdfWriter()
    for _ in range(pages):
        writer.add_blank_page(width=220, height=140)
    output = BytesIO()
    writer.write(output)
    return output.getvalue()


class CleanScanner:
    def scan(self, content: bytes) -> None:
        if content == b"synthetic infected PDF":
            raise ValueError("kyc_document_infected")


def upload_document(
    service: KycService,
    actor: AuthenticatedActor,
    *,
    document_type: str,
    content: bytes,
    content_type: str,
    revision: int,
    replace_submission: bool = False,
) -> KycSnapshot:
    return service.upload(
        actor,
        document_type=document_type,
        content=content,
        content_type=content_type,
        expected_revision=revision,
        request_id=uuid4(),
        replace_submission=replace_submission,
    )


def test_private_cipher_authenticates_asset_subject_type_and_hides_content() -> None:
    from uvse_api.integrations.private_storage.cipher import PrivateAssetCipher

    cipher = PrivateAssetCipher(encryption_key())
    asset, user = uuid4(), uuid4()
    raw = b"private identity document"
    sealed = cipher.seal(raw, asset_id=asset, user_id=user, document_type="passport")
    assert raw not in sealed and len(sealed) == len(raw) + 28
    assert cipher.open(sealed, asset_id=asset, user_id=user, document_type="passport") == raw
    for changed in (
        {"asset_id": uuid4(), "user_id": user, "document_type": "passport"},
        {"asset_id": asset, "user_id": uuid4(), "document_type": "passport"},
        {"asset_id": asset, "user_id": user, "document_type": "national_id_front"},
    ):
        with pytest.raises(ValueError, match="private_document_unavailable"):
            cipher.open(sealed, **changed)


def test_recovery_photo_cipher_binds_ciphertext_to_asset_and_identity() -> None:
    cipher = PrivateAssetCipher(encryption_key())
    asset, user = uuid4(), uuid4()
    raw = b"recovery identity proof"
    sealed = cipher.seal_recovery(raw, asset_id=asset, user_id=user)
    assert raw not in sealed and len(sealed) == len(raw) + 28
    assert cipher.open_recovery(sealed, asset_id=asset, user_id=user) == raw
    with pytest.raises(ValueError, match="private_document_unavailable"):
        cipher.open_recovery(sealed, asset_id=asset, user_id=uuid4())


def test_canonical_images_reject_wrong_format_type_and_oversize() -> None:
    from uvse_api.integrations.private_storage.images import canonical_image

    raw = image_bytes()
    canonical = canonical_image(raw, content_type="image/png")
    assert canonical.media_type == "image/png" and (canonical.width, canonical.height) == (16, 16)
    for content, claimed in (
        (raw, "image/jpeg"),
        (b"%PDF-1.7 fake", "image/png"),
        (raw, "image/svg+xml"),
        (b"x" * (4 * 1024 * 1024 + 1), "image/png"),
    ):
        with pytest.raises(ValueError, match="kyc_document_invalid"):
            canonical_image(content, content_type=claimed)


def test_canonical_images_strip_metadata_and_reject_animation() -> None:
    from PIL import Image, PngImagePlugin

    from uvse_api.integrations.private_storage.images import canonical_image

    metadata = PngImagePlugin.PngInfo()
    metadata.add_text("private-owner", "PRIVATE-NATIONAL-ID-12345")
    output = BytesIO()
    Image.new("RGB", (10, 10)).save(output, format="PNG", pnginfo=metadata)
    canonical = canonical_image(output.getvalue(), content_type="image/png")
    assert b"PRIVATE-NATIONAL-ID-12345" not in canonical.content
    with Image.open(BytesIO(canonical.content)) as clean:
        assert clean.info == {}
    animation = BytesIO()
    Image.new("RGB", (10, 10), "white").save(
        animation,
        format="PNG",
        save_all=True,
        append_images=[Image.new("RGB", (10, 10), "black")],
    )
    with pytest.raises(ValueError, match="kyc_document_invalid"):
        canonical_image(animation.getvalue(), content_type="image/png")


@pytest.mark.parametrize("width,height", [(4001, 4000), (10000, 10000), (20000, 20000)])
def test_declared_image_pixel_bombs_are_rejected_before_decode(width: int, height: int) -> None:
    import struct
    import zlib

    from uvse_api.integrations.private_storage.images import canonical_image

    def chunk(kind: bytes, content: bytes) -> bytes:
        return (
            struct.pack("!I", len(content))
            + kind
            + content
            + struct.pack("!I", zlib.crc32(kind + content))
        )

    raw = b"\x89PNG\r\n\x1a\n" + chunk(
        b"IHDR", struct.pack("!IIBBBBB", width, height, 8, 2, 0, 0, 0)
    )
    raw += chunk(b"IDAT", zlib.compress(b"")) + chunk(b"IEND", b"")
    with pytest.raises(ValueError, match="kyc_document_invalid"):
        canonical_image(raw, content_type="image/png")


@pytest.mark.parametrize(
    "key", ["", "not-a-key", "é" * 44, base64.urlsafe_b64encode(b"x" * 31).decode()]
)
def test_private_cipher_rejects_invalid_keys(key: str) -> None:
    with pytest.raises(ValueError, match="private_storage_key_invalid"):
        PrivateAssetCipher(key)


def test_private_cipher_rejects_tampering_and_truncated_documents() -> None:
    cipher = PrivateAssetCipher(encryption_key())
    asset, user = uuid4(), uuid4()
    sealed = cipher.seal(b"private", asset_id=asset, user_id=user, document_type="passport")
    for candidate in (b"", sealed[:28], sealed[:-1], sealed[:-1] + bytes([sealed[-1] ^ 1])):
        with pytest.raises(ValueError, match="private_document_unavailable"):
            cipher.open(candidate, asset_id=asset, user_id=user, document_type="passport")


def test_optional_skip_upload_and_review_never_activate_identity(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, reviewer, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access)
        assert service.snapshot(owner.user_id) == KycSnapshot(KycStatus.NOT_SUBMITTED, 0)
        skipped = service.skip(owner, expected_revision=0, request_id=uuid4())
        assert skipped.status == KycStatus.SKIPPED and skipped.revision == 1
        assert service.skip(owner, expected_revision=1, request_id=uuid4()) == skipped
        submitted = upload(service, owner, revision=1)
        assert submitted.status == KycStatus.PENDING_VERIFICATION and submitted.revision == 3
        with pytest.raises(ValueError, match="kyc_documents_present"):
            service.skip(owner, expected_revision=3, request_id=uuid4())
        reviewed = service.review(
            reviewer,
            subject_id=owner.user_id,
            decision="verified",
            expected_revision=3,
            reason_code="document_matches",
            request_id=uuid4(),
        )
        assert reviewed.status == KycStatus.VERIFIED and reviewed.revision == 4
        identity = session.get(Identity, owner.user_id)
        assert identity is not None
        assert identity.status == "pending" and identity.activated_at is None
        assert identity.security_version == 1
        assert session.scalar(select(func.count()).select_from(KycReview)) == 1
        assert (
            session.scalar(
                select(func.count())
                .select_from(OutboxEvent)
                .where(OutboxEvent.event_type.like("compliance.kyc.%"))
            )
            == 4
        )


def test_encrypted_round_trip_audit_and_safe_snapshot(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, reviewer, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access)
        snapshot = upload(service, owner)
        asset = session.scalars(select(KycAsset)).one()
        assert asset.ciphertext is not None and image_bytes() not in asset.ciphertext
        safe = repr(snapshot)
        assert "ciphertext" not in safe and "sha256" not in safe and "http" not in safe
        document = service.download(owner, asset_id=asset.id, request_id=uuid4())
        assert document.media_type == "image/png" and document.content.startswith(b"\x89PNG")
        assert "content=" not in repr(document)
        assert (
            service.download(reviewer, asset_id=asset.id, request_id=uuid4()).content
            == document.content
        )
        evidence = json.dumps([record.details for record in session.scalars(select(AuditRecord))])
        assert "ciphertext" not in evidence and asset.sha256 not in evidence
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.action == "compliance.kyc.document_accessed")
            )
            == 2
        )


def test_replacement_erases_superseded_ciphertext_and_stale_revisions_fail(
    pg_engine: Engine,
) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, _, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access)
        first = upload(service, owner)
        original_id = first.documents[0].id
        second = upload(service, owner, revision=2)
        assert second.revision == 4 and len(second.documents) == 1
        original = session.get(KycAsset, original_id)
        assert original is not None and not original.active
        assert original.ciphertext is None and original.replaced_at is not None
        with pytest.raises(PermissionError, match="kyc_access_denied"):
            service.download(owner, asset_id=original_id, request_id=uuid4())
        with pytest.raises(ValueError, match="kyc_revision_conflict"):
            upload(service, owner, revision=1)
        assert service.snapshot(owner.user_id) == second


def test_national_id_requires_both_labeled_images_and_encrypts_number(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, reviewer, access = actors(session)
        cipher = PrivateAssetCipher(encryption_key())
        service = KycService(session, cipher, access)
        front = upload_document(
            service,
            owner,
            document_type="national_id_front",
            content=image_bytes(),
            content_type="image/png",
            revision=0,
        )
        assert front.status == KycStatus.NOT_SUBMITTED
        assert not front.can_submit
        with pytest.raises(ValueError, match="kyc_document_set_incomplete"):
            service.submit(
                owner,
                document_set_type="national_id",
                national_id_number="12345678",
                kra_pin=None,
                confirm_combined_sides=False,
                expected_revision=1,
                request_id=uuid4(),
            )
        complete = upload_document(
            service,
            owner,
            document_type="national_id_back",
            content=image_bytes(),
            content_type="image/png",
            revision=1,
        )
        assert complete.can_submit and len(complete.documents) == 2
        submitted = service.submit(
            owner,
            document_set_type="national_id",
            national_id_number="12345678",
            kra_pin=None,
            confirm_combined_sides=False,
            expected_revision=2,
            request_id=uuid4(),
        )
        case = session.get(KycCase, owner.user_id)
        assert case is not None and case.national_id_ciphertext is not None
        assert b"12345678" not in case.national_id_ciphertext
        assert submitted.status == KycStatus.PENDING_VERIFICATION
        assert submitted.document_set_type == KycDocumentSetType.NATIONAL_ID
        assert submitted.has_national_id_number
        assert submitted.revision == 3
        sensitive = service.reviewer_sensitive_details(
            reviewer, subject_id=owner.user_id, request_id=uuid4()
        )
        assert sensitive.national_id_number == "12345678"
        audit = json.dumps([record.details for record in session.scalars(select(AuditRecord))])
        assert "12345678" not in audit


@pytest.mark.parametrize("page_count", [1, 2])
@pytest.mark.parametrize("manual_review_only", [False, True])
def test_combined_id_pdf_requires_user_confirmation_and_manual_review(
    pg_engine: Engine, page_count: int, manual_review_only: bool
) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, reviewer, access = actors(session)
        service = KycService(
            session,
            PrivateAssetCipher(encryption_key()),
            access,
            None if manual_review_only else CleanScanner(),
            allow_pdf_without_scanner=manual_review_only,
        )
        draft = upload_document(
            service,
            owner,
            document_type="national_id_combined",
            content=pdf_fixture(pages=page_count),
            content_type="application/pdf",
            revision=0,
        )
        assert draft.can_submit
        assert draft.documents[0].page_count == page_count
        upload_audit = session.scalar(
            select(AuditRecord).where(AuditRecord.action == "compliance.kyc.uploaded")
        )
        assert upload_audit is not None
        assert upload_audit.details.get("reason_code") == (
            "manual_pdf_structural_validation" if manual_review_only else None
        )
        with pytest.raises(ValueError, match="kyc_combined_sides_confirmation_required"):
            service.submit(
                owner,
                document_set_type="national_id",
                national_id_number="87654321",
                kra_pin=None,
                confirm_combined_sides=False,
                expected_revision=1,
                request_id=uuid4(),
            )
        submitted = service.submit(
            owner,
            document_set_type="national_id",
            national_id_number="87654321",
            kra_pin=None,
            confirm_combined_sides=True,
            expected_revision=1,
            request_id=uuid4(),
        )
        case = session.get(KycCase, owner.user_id)
        assert case is not None and case.combined_sides_confirmed
        assert submitted.status == KycStatus.PENDING_VERIFICATION
        with pytest.raises(PermissionError, match="kyc_access_denied"):
            service.review(
                owner,
                subject_id=owner.user_id,
                decision="verified",
                expected_revision=submitted.revision,
                reason_code="both_sides_reviewed",
                request_id=uuid4(),
            )
        verified = service.review(
            reviewer,
            subject_id=owner.user_id,
            decision="verified",
            expected_revision=submitted.revision,
            reason_code="both_sides_reviewed",
            request_id=uuid4(),
        )
        assert verified.status == KycStatus.VERIFIED
        assert verified.documents[0].page_count == page_count


@pytest.mark.parametrize(
    ("document_type", "page_count"),
    [
        ("national_id_combined", 0),
        ("national_id_combined", 3),
        ("national_id_front", 2),
        ("national_id_back", 2),
    ],
)
def test_national_id_pdf_page_count_matches_labeled_sides(
    pg_engine: Engine, document_type: str, page_count: int
) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, _, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access, CleanScanner())
        with pytest.raises(ValueError, match="kyc_document_invalid"):
            upload_document(
                service,
                owner,
                document_type=document_type,
                content=pdf_fixture(pages=page_count),
                content_type="application/pdf",
                revision=0,
            )
        assert service.snapshot(owner.user_id).revision == 0


def test_saved_combined_pdf_page_count_is_checked_at_submission_and_review(
    pg_engine: Engine,
) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, reviewer, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access, CleanScanner())
        draft = upload_document(
            service,
            owner,
            document_type="national_id_combined",
            content=pdf_fixture(pages=2),
            content_type="application/pdf",
            revision=0,
        )
        asset = session.get(KycAsset, draft.documents[0].id)
        assert asset is not None
        # A historical/imported row can have valid generic PDF metadata but an
        # invalid page count for the combined National ID document type.
        asset.page_count = 3
        session.flush()
        assert not service.snapshot(owner.user_id).can_submit
        with pytest.raises(ValueError, match="kyc_document_set_incomplete"):
            service.submit(
                owner,
                document_set_type="national_id",
                national_id_number="87654321",
                kra_pin=None,
                confirm_combined_sides=True,
                expected_revision=draft.revision,
                request_id=uuid4(),
            )
        asset.page_count = 2
        session.flush()
        submitted = service.submit(
            owner,
            document_set_type="national_id",
            national_id_number="87654321",
            kra_pin=None,
            confirm_combined_sides=True,
            expected_revision=draft.revision,
            request_id=uuid4(),
        )
        asset.page_count = 3
        session.flush()
        with pytest.raises(ValueError, match="kyc_document_set_incomplete"):
            service.review(
                reviewer,
                subject_id=owner.user_id,
                decision="verified",
                expected_revision=submitted.revision,
                reason_code="both_sides_reviewed",
                request_id=uuid4(),
            )
        assert service.snapshot(owner.user_id).status == KycStatus.PENDING_VERIFICATION


def test_two_labeled_side_pdfs_form_a_valid_national_id_set(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, _, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access, CleanScanner())
        upload_document(
            service,
            owner,
            document_type="national_id_front",
            content=pdf_fixture(),
            content_type="application/pdf",
            revision=0,
        )
        draft = upload_document(
            service,
            owner,
            document_type="national_id_back",
            content=pdf_fixture(),
            content_type="application/pdf",
            revision=1,
        )
        assert draft.can_submit
        submitted = service.submit(
            owner,
            document_set_type="national_id",
            national_id_number="10293847",
            kra_pin=None,
            confirm_combined_sides=False,
            expected_revision=2,
            request_id=uuid4(),
        )
        assert submitted.document_set_type == KycDocumentSetType.NATIONAL_ID
        assert {document.media_type for document in submitted.documents} == {"application/pdf"}


def test_passport_pdf_and_optional_kra_certificate_manual_review(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, reviewer, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access, CleanScanner())
        upload_document(
            service,
            owner,
            document_type="passport",
            content=pdf_fixture(),
            content_type="application/pdf",
            revision=0,
        )
        with pytest.raises(ValueError, match="kyc_kra_pin_certificate_required"):
            service.submit(
                owner,
                document_set_type="passport",
                passport_number="X1234567",
                national_id_number=None,
                kra_pin="A123456789B",
                confirm_combined_sides=False,
                expected_revision=1,
                request_id=uuid4(),
            )
        draft = upload_document(
            service,
            owner,
            document_type="kra_pin_certificate",
            content=pdf_fixture(),
            content_type="application/pdf",
            revision=1,
        )
        assert draft.has_kra_pin_certificate
        with pytest.raises(ValueError, match="kyc_kra_pin_required"):
            service.submit(
                owner,
                document_set_type="passport",
                passport_number="X1234567",
                national_id_number=None,
                kra_pin=None,
                confirm_combined_sides=False,
                expected_revision=2,
                request_id=uuid4(),
            )
        submitted = service.submit(
            owner,
            document_set_type="passport",
            passport_number="X1234567",
            national_id_number=None,
            kra_pin="a123456789b",
            confirm_combined_sides=False,
            expected_revision=2,
            request_id=uuid4(),
        )
        assert submitted.kra_pin_status == KraPinStatus.PENDING_VERIFICATION
        details = service.reviewer_sensitive_details(
            reviewer, subject_id=owner.user_id, request_id=uuid4()
        )
        assert details.kra_pin == "A123456789B"
        with pytest.raises(ValueError, match="kyc_kra_pin_review_required"):
            service.review(
                reviewer,
                subject_id=owner.user_id,
                decision="verified",
                expected_revision=submitted.revision,
                reason_code="identity_documents_match",
                request_id=uuid4(),
            )
        with pytest.raises(ValueError, match="kyc_kra_pin_manual_check_required"):
            service.review_tax_pin(
                reviewer,
                subject_id=owner.user_id,
                decision="verified",
                expected_revision=submitted.revision,
                reason_code="kra_pin_checker_active",
                manual_check_completed=False,
                request_id=uuid4(),
            )
        reviewed = service.review_tax_pin(
            reviewer,
            subject_id=owner.user_id,
            decision="verified",
            expected_revision=submitted.revision,
            reason_code="kra_pin_checker_active",
            manual_check_completed=True,
            request_id=uuid4(),
        )
        assert reviewed.status == KycStatus.PENDING_VERIFICATION
        assert reviewed.kra_pin_status == KraPinStatus.VERIFIED
        assert session.scalar(select(func.count()).select_from(KycTaxPinReview)) == 1
        approved = service.review(
            reviewer,
            subject_id=owner.user_id,
            decision="verified",
            expected_revision=reviewed.revision,
            reason_code="identity_documents_match",
            request_id=uuid4(),
        )
        assert approved.status == KycStatus.VERIFIED


def test_tax_pin_needs_changes_reopens_kyc_submission(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, reviewer, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access, CleanScanner())
        passport = upload_document(
            service,
            owner,
            document_type="passport",
            content=pdf_fixture(),
            content_type="application/pdf",
            revision=0,
        )
        certificate = upload_document(
            service,
            owner,
            document_type="kra_pin_certificate",
            content=pdf_fixture(),
            content_type="application/pdf",
            revision=passport.revision,
        )
        submitted = service.submit(
            owner,
            document_set_type="passport",
            national_id_number=None,
            passport_number="X1234567",
            kra_pin="A123456789B",
            confirm_combined_sides=False,
            expected_revision=certificate.revision,
            request_id=uuid4(),
        )

        returned = service.review_tax_pin(
            reviewer,
            subject_id=owner.user_id,
            decision="needs_changes",
            expected_revision=submitted.revision,
            reason_code="kra_certificate_mismatch",
            manual_check_completed=True,
            request_id=uuid4(),
        )

        assert returned.status == KycStatus.NEEDS_CHANGES
        replacement = upload_document(
            service,
            owner,
            document_type="kra_pin_certificate",
            content=pdf_fixture(),
            content_type="application/pdf",
            revision=returned.revision,
        )
        assert replacement.status == KycStatus.NOT_SUBMITTED
        assert replacement.kra_pin_status == KraPinStatus.NOT_PROVIDED


def test_legacy_pending_case_cannot_be_approved_without_typed_identity_evidence(
    pg_engine: Engine,
) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, reviewer, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access)
        submitted = upload(service, owner)
        case = session.get(KycCase, owner.user_id)
        assert case is not None
        case.document_set_type = None
        case.passport_ciphertext = None
        session.flush()

        with pytest.raises(ValueError, match="kyc_document_set_incomplete"):
            service.review(
                reviewer,
                subject_id=owner.user_id,
                decision="verified",
                expected_revision=submitted.revision,
                reason_code="documents_match",
                request_id=uuid4(),
            )


def test_passport_number_is_required_encrypted_and_kra_pin_is_optional(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, reviewer, access = actors(session)
        cipher = PrivateAssetCipher(encryption_key())
        service = KycService(session, cipher, access, CleanScanner())
        upload_document(
            service,
            owner,
            document_type="passport",
            content=pdf_fixture(),
            content_type="application/pdf",
            revision=0,
        )
        with pytest.raises(ValueError, match="kyc_passport_number_required"):
            service.submit(
                owner,
                document_set_type="passport",
                passport_number=None,
                national_id_number=None,
                kra_pin=None,
                confirm_combined_sides=False,
                expected_revision=1,
                request_id=uuid4(),
            )
        submitted = service.submit(
            owner,
            document_set_type="passport",
            passport_number="  XZ123456  ",
            national_id_number=None,
            kra_pin=None,
            confirm_combined_sides=False,
            expected_revision=1,
            request_id=uuid4(),
        )
        case = session.get(KycCase, owner.user_id)
        assert case is not None and case.passport_ciphertext is not None
        assert b"XZ123456" not in case.passport_ciphertext
        assert submitted.has_passport_number
        assert submitted.kra_pin_status == KraPinStatus.NOT_PROVIDED
        details = service.reviewer_sensitive_details(
            reviewer, subject_id=owner.user_id, request_id=uuid4()
        )
        assert details.passport_number == "XZ123456"
        audit = json.dumps([record.details for record in session.scalars(select(AuditRecord))])
        assert "A123456789B" not in audit


def test_kyc_upload_rejects_unavailable_or_malicious_pdf_scanner(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, _, access = actors(session)
        unavailable = KycService(session, PrivateAssetCipher(encryption_key()), access)
        with pytest.raises(ValueError, match="kyc_scanner_unavailable"):
            upload_document(
                unavailable,
                owner,
                document_type="passport",
                content=pdf_fixture(),
                content_type="application/pdf",
                revision=0,
            )
        infected = KycService(
            session,
            PrivateAssetCipher(encryption_key()),
            access,
            CleanScanner(),
            allow_pdf_without_scanner=True,
        )
        with pytest.raises(ValueError, match="kyc_document_infected"):
            upload_document(
                infected,
                owner,
                document_type="passport",
                content=b"synthetic infected PDF",
                content_type="application/pdf",
                revision=0,
            )
        assert infected.snapshot(owner.user_id).revision == 0


def test_switching_identity_document_type_requires_explicit_replacement(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, _, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access)
        passport = upload_document(
            service,
            owner,
            document_type="passport",
            content=image_bytes(),
            content_type="image/png",
            revision=0,
        )
        passport_asset_id = passport.documents[0].id
        with pytest.raises(ValueError, match="kyc_document_set_conflict"):
            upload_document(
                service,
                owner,
                document_type="national_id_front",
                content=image_bytes(),
                content_type="image/png",
                revision=1,
            )
        draft = upload_document(
            service,
            owner,
            document_type="national_id_front",
            content=image_bytes(),
            content_type="image/png",
            revision=1,
            replace_submission=True,
        )
        assert {document.document_type.value for document in draft.documents} == {
            "national_id_front"
        }
        removed = session.get(KycAsset, passport_asset_id)
        assert removed is not None and not removed.active and removed.ciphertext is None


def test_removing_document_erases_private_bytes_and_allows_optional_skip(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, _, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access)
        draft = upload_document(
            service,
            owner,
            document_type="passport",
            content=image_bytes(),
            content_type="image/png",
            revision=0,
        )
        asset_id = draft.documents[0].id
        cleared = service.remove(
            owner,
            asset_id=asset_id,
            expected_revision=draft.revision,
            request_id=uuid4(),
        )
        asset = session.get(KycAsset, asset_id)
        assert asset is not None and not asset.active and asset.ciphertext is None
        assert cleared.status == KycStatus.NOT_SUBMITTED and not cleared.documents
        with pytest.raises(PermissionError, match="kyc_access_denied"):
            service.download(owner, asset_id=asset_id, request_id=uuid4())
        skipped = service.skip(owner, expected_revision=cleared.revision, request_id=uuid4())
        assert skipped.status == KycStatus.SKIPPED


def test_subject_scope_cannot_be_reparented_and_cross_owner_access_denied(
    pg_engine: Engine,
) -> None:
    from dataclasses import replace

    with Session(pg_engine) as session, session.begin():
        owner, reviewer, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access)
        snapshot = upload(service, owner)
        outsider = replace(reviewer, user_id=uuid4())
        with pytest.raises(PermissionError, match="kyc_access_denied"):
            service.download(outsider, asset_id=snapshot.documents[0].id, request_id=uuid4())
        with pytest.raises(PermissionError, match="kyc_access_denied"):
            upload(service, outsider)
        old_scope = access.scope
        access.scope = uuid4()
        with pytest.raises(PermissionError, match="kyc_access_denied"):
            upload(service, owner, revision=1)
        access.scope = old_scope
        assert service.snapshot(owner.user_id) == snapshot


@pytest.mark.parametrize("decision", ["needs_changes", "rejected"])
def test_review_decisions_are_informational_and_require_independent_reviewer(
    pg_engine: Engine, decision: str
) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, reviewer, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access)
        with pytest.raises(ValueError, match="kyc_documents_required"):
            service.skip(owner, expected_revision=0, request_id=uuid4())
            service.review(
                reviewer,
                subject_id=owner.user_id,
                decision=decision,
                expected_revision=1,
                reason_code="unreadable",
                request_id=uuid4(),
            )
        snapshot = upload(service, owner, revision=1)
        with pytest.raises(PermissionError, match="kyc_access_denied"):
            service.review(
                owner,
                subject_id=owner.user_id,
                decision=decision,
                expected_revision=snapshot.revision,
                reason_code="unreadable",
                request_id=uuid4(),
            )
        result = service.review(
            reviewer,
            subject_id=owner.user_id,
            decision=decision,
            expected_revision=snapshot.revision,
            reason_code="unreadable",
            request_id=uuid4(),
        )
        assert result.status.value == decision
        identity = session.get(Identity, owner.user_id)
        assert identity is not None and identity.status == "pending"


@pytest.mark.parametrize("operation", ["upload", "skip", "download", "review"])
def test_late_authorization_denial_rolls_back_all_evidence(
    pg_engine: Engine, operation: str
) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, reviewer, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access)
        snapshot = (
            upload(service, owner)
            if operation in {"download", "review"}
            else service.snapshot(owner.user_id)
        )
        audit_count = session.scalar(select(func.count()).select_from(AuditRecord))
        outbox_count = session.scalar(select(func.count()).select_from(OutboxEvent))
        access.owner_calls = access.access_calls = 0
        access.deny_owner_after = 2
        access.deny_access_after = 3
        with pytest.raises(PermissionError, match="kyc_access_denied"):
            if operation == "upload":
                upload(service, owner)
            elif operation == "skip":
                service.skip(owner, expected_revision=0, request_id=uuid4())
            elif operation == "download":
                service.download(owner, asset_id=snapshot.documents[0].id, request_id=uuid4())
            else:
                service.review(
                    reviewer,
                    subject_id=owner.user_id,
                    decision="verified",
                    expected_revision=snapshot.revision,
                    reason_code="matches",
                    request_id=uuid4(),
                )
        assert service.snapshot(owner.user_id) == snapshot
        assert session.scalar(select(func.count()).select_from(AuditRecord)) == audit_count
        assert session.scalar(select(func.count()).select_from(OutboxEvent)) == outbox_count
        assert session.scalar(select(func.count()).select_from(KycReview)) == 0


def test_bootstrap_scope_is_truthfully_null(pg_engine: Engine) -> None:
    with Session(pg_engine) as session, session.begin():
        owner, _, access = actors(session)
        access.scope = None
        service = KycService(session, PrivateAssetCipher(encryption_key()), access)
        skipped = service.skip(owner, expected_revision=0, request_id=uuid4())
        assert skipped.organization_id is None
        assert session.get(KycCase, owner.user_id) is not None


@pytest.mark.parametrize(
    "mutation",
    [
        "UPDATE uvse_kyc_review SET reason_code = 'tampered'",
        "DELETE FROM uvse_kyc_review",
        "TRUNCATE uvse_kyc_review",
    ],
)
def test_review_history_cannot_be_rewritten_or_truncated(pg_engine: Engine, mutation: str) -> None:
    from sqlalchemy import text
    from sqlalchemy.exc import DBAPIError

    with Session(pg_engine) as session, session.begin():
        owner, reviewer, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access)
        upload(service, owner)
        service.review(
            reviewer,
            subject_id=owner.user_id,
            decision="verified",
            expected_revision=2,
            reason_code="document_matches",
            request_id=uuid4(),
        )
        with pytest.raises(DBAPIError), session.begin_nested():
            session.execute(text(mutation))
        assert session.scalar(select(KycReview.reason_code)) == "document_matches"


def test_audit_or_outbox_failure_rolls_back_ciphertext_and_case(
    pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    import uvse_api.domains.compliance.kyc.service as implementation

    def fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("simulated_outbox_failure")

    with Session(pg_engine) as session, session.begin():
        owner, _, access = actors(session)
        service = KycService(session, PrivateAssetCipher(encryption_key()), access)
        audit_count = session.scalar(select(func.count()).select_from(AuditRecord))
        monkeypatch.setattr(implementation, "enqueue", fail)
        with pytest.raises(RuntimeError, match="simulated_outbox_failure"):
            upload(service, owner)
        assert service.snapshot(owner.user_id).revision == 0
        assert session.scalar(select(func.count()).select_from(KycAsset)) == 0
        assert session.scalar(select(func.count()).select_from(AuditRecord)) == audit_count


def test_concurrent_uploads_serialize_and_only_one_revision_wins(pg_engine: Engine) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    with Session(pg_engine) as session, session.begin():
        owner, _, access = actors(session)
    key = encryption_key()
    barrier = Barrier(2)

    def attempt() -> str:
        with Session(pg_engine) as session, session.begin():
            service = KycService(session, PrivateAssetCipher(key), access)
            barrier.wait(timeout=10)
            try:
                upload(service, owner)
            except ValueError as error:
                return str(error)
            return "uploaded"

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(attempt) for _ in range(2)]
        assert sorted(future.result(timeout=20) for future in futures) == [
            "kyc_revision_conflict",
            "uploaded",
        ]
    with Session(pg_engine) as session, session.begin():
        assert session.scalar(select(func.count()).select_from(KycAsset)) == 1
        assert session.scalar(select(KycCase.revision)) == 2


def test_access_revocation_during_real_case_lock_wait_is_rechecked(pg_engine: Engine) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from time import monotonic, sleep

    from sqlalchemy import text

    with Session(pg_engine) as session, session.begin():
        owner, _, access = actors(session)
        key = encryption_key()
        service = KycService(session, PrivateAssetCipher(key), access)
        initial = upload(service, owner)
    started = Event()

    class WaitingAccess(Access):
        def owner_scope(self, actor: AuthenticatedActor) -> UUID | None:
            scope = super().owner_scope(actor)
            started.set()
            return scope

    waiting = WaitingAccess(access.owner, access.reviewer, access.scope)
    backend_pid: list[int] = []

    def attempt() -> str:
        with Session(pg_engine) as session, session.begin():
            backend_pid.append(session.execute(select(func.pg_backend_pid())).scalar_one())
            try:
                upload(KycService(session, PrivateAssetCipher(key), waiting), owner, revision=1)
            except PermissionError as error:
                return str(error)
            return "unexpected_upload"

    with Session(pg_engine) as locked, locked.begin():
        locked.scalar(select(KycCase).where(KycCase.user_id == owner.user_id).with_for_update())
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(attempt)
            try:
                assert started.wait(timeout=10)
                deadline = monotonic() + 10
                while not locked.execute(
                    text("SELECT wait_event_type = 'Lock' FROM pg_stat_activity WHERE pid = :pid"),
                    {"pid": backend_pid[0]},
                ).scalar_one():
                    assert monotonic() < deadline, "KYC writer never reached the held case lock"
                    sleep(0.01)
                # The actor was allowed before the locked case read; current
                # policy rejects it when the wait ends, without a cached decision.
                waiting.allowed = False
            finally:
                # Release before joining the worker even if synchronization fails.
                locked.rollback()
            assert future.result(timeout=20) == "kyc_access_denied"
    with Session(pg_engine) as session, session.begin():
        service = KycService(session, PrivateAssetCipher(key), access)
        assert service.snapshot(owner.user_id) == initial
