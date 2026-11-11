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
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.compliance.kyc.contracts import KycSnapshot, KycStatus
from uvse_api.domains.compliance.kyc.models import KycAsset, KycCase, KycReview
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
    return service.upload(
        actor,
        document_type=kind,
        content=image_bytes(),
        content_type="image/png",
        expected_revision=revision,
        request_id=uuid4(),
    )


def encryption_key() -> SecretStr:
    return SecretStr(base64.urlsafe_b64encode(os.urandom(32)).decode())


def image_bytes(*, image_format: str = "PNG") -> bytes:
    from PIL import Image

    output = BytesIO()
    Image.new("RGB", (16, 16), color="white").save(output, format=image_format)
    return output.getvalue()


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
        assert submitted.status == KycStatus.PENDING_VERIFICATION and submitted.revision == 2
        with pytest.raises(ValueError, match="kyc_documents_present"):
            service.skip(owner, expected_revision=2, request_id=uuid4())
        reviewed = service.review(
            reviewer,
            subject_id=owner.user_id,
            decision="verified",
            expected_revision=2,
            reason_code="document_matches",
            request_id=uuid4(),
        )
        assert reviewed.status == KycStatus.VERIFIED and reviewed.revision == 3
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
            == 3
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
        second = upload(service, owner, revision=1)
        assert second.revision == 2 and len(second.documents) == 1
        original = session.get(KycAsset, original_id)
        assert original is not None and not original.active
        assert original.ciphertext is None and original.replaced_at is not None
        with pytest.raises(PermissionError, match="kyc_access_denied"):
            service.download(owner, asset_id=original_id, request_id=uuid4())
        with pytest.raises(ValueError, match="kyc_revision_conflict"):
            upload(service, owner, revision=1)
        assert service.snapshot(owner.user_id) == second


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
                    expected_revision=1,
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
            expected_revision=1,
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
        assert session.scalar(select(KycCase.revision)) == 1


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
