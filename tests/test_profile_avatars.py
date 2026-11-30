"""Private profile avatars are owner-scoped and separate from KYC evidence."""

import base64
import os
from dataclasses import replace
from datetime import UTC, datetime
from io import BytesIO
from uuid import uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from uvse_api.domains.compliance.contracts import (
    AcceptedLegalReference,
    LegalDocumentType,
    get_legal_policy,
)
from uvse_api.domains.compliance.service import publish_document
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.iam.profiles.models import ProfileAvatar
from uvse_api.domains.iam.profiles.service import save_profile
from uvse_api.domains.iam.sessions.service import issue_onboarding_session, resolve_token
from uvse_api.integrations.private_storage.cipher import PrivateAssetCipher
from uvse_api.integrations.private_storage.images import canonical_image
from uvse_api.integrations.private_storage.profile_avatar_cipher import ProfileAvatarCipher


def _image() -> bytes:
    from PIL import Image

    output = BytesIO()
    Image.new("RGB", (24, 16), color="green").save(output, format="PNG")
    return output.getvalue()


def _cipher() -> ProfileAvatarCipher:
    return ProfileAvatarCipher(SecretStr(base64.urlsafe_b64encode(os.urandom(32)).decode()))


def _actor(session: Session):
    identity = create_identity(session, email=f"avatar-{uuid4()}@example.com", request_id=uuid4())
    identity.email_verified_at = datetime.now(UTC)
    for document_type in LegalDocumentType:
        publish_document(
            session,
            document_type=document_type,
            version="test-avatar-1",
            title=f"TEST {document_type}",
            content=f"TEST ONLY {document_type}",
            operator_id=uuid4(),
            reason_code="test_fixture",
            request_id=uuid4(),
        )
    policy = get_legal_policy(session)
    policy.record_consents(
        identity.id,
        tuple(
            AcceptedLegalReference(doc.id, doc.document_type, doc.version, doc.content_hash, True)
            for doc in policy.current_documents()
        ),
        uuid4(),
    )
    issued = issue_onboarding_session(
        session, user_id=identity.id, audience=Audience.CLIENT, request_id=uuid4()
    )
    actor = resolve_token(
        session, issued.token.get_secret_value(), expected_audience=Audience.CLIENT
    )
    assert actor is not None
    save_profile(
        session,
        actor=actor,
        first_name="Amina",
        middle_name=None,
        last_name="Member",
        phone="+254712345678",
        expected_revision=0,
        request_id=uuid4(),
    )
    return actor


def test_profile_avatar_is_private_encrypted_and_owner_only(pg_engine: Engine) -> None:
    from uvse_api.domains.iam.profiles.avatar_service import (
        read_profile_avatar,
        read_profile_avatar_source,
        save_profile_avatar,
    )

    with Session(pg_engine) as session, session.begin():
        actor = _actor(session)
        cipher = _cipher()
        raw = _image()
        saved = save_profile_avatar(
            session,
            actor=actor,
            content=raw,
            content_type="image/png",
            expected_revision=0,
            request_id=uuid4(),
            cipher=cipher,
        )
        row = session.scalar(select(ProfileAvatar).where(ProfileAvatar.user_id == actor.user_id))
        assert row is not None and row.ciphertext is not None and raw not in row.ciphertext
        assert saved.version == 1 and saved.media_type == "image/png"
        assert (saved.width, saved.height) == (24, 16)
        thumbnail = read_profile_avatar(session, actor=actor, avatar_id=saved.id, cipher=cipher)
        source = read_profile_avatar_source(session, actor=actor, avatar_id=saved.id, cipher=cipher)
        from PIL import Image

        with Image.open(BytesIO(thumbnail.content)) as image:
            assert image.size == (16, 16)
        assert source.content == canonical_image(raw, content_type="image/png").content

        forged_owner = replace(actor, user_id=uuid4())
        with pytest.raises(PermissionError, match="profile_avatar_access_denied"):
            read_profile_avatar(session, actor=forged_owner, avatar_id=saved.id, cipher=cipher)


def test_profile_avatar_replace_and_delete_advance_revision_and_revoke_old_id(
    pg_engine: Engine,
) -> None:
    from uvse_api.domains.iam.profiles.avatar_service import (
        delete_profile_avatar,
        profile_avatar_descriptor,
        read_profile_avatar,
        read_profile_avatar_revision,
        save_profile_avatar,
    )

    with Session(pg_engine) as session, session.begin():
        actor = _actor(session)
        cipher = _cipher()
        assert read_profile_avatar_revision(session, actor=actor) == 0
        first = save_profile_avatar(
            session,
            actor=actor,
            content=_image(),
            content_type="image/png",
            expected_revision=0,
            request_id=uuid4(),
            cipher=cipher,
        )
        second = save_profile_avatar(
            session,
            actor=actor,
            content=_image(),
            content_type="image/png",
            expected_revision=1,
            request_id=uuid4(),
            cipher=cipher,
        )
        assert second.version == 2 and second.id != first.id
        assert read_profile_avatar_revision(session, actor=actor) == 2
        with pytest.raises(ValueError, match="profile_avatar_unavailable"):
            read_profile_avatar(session, actor=actor, avatar_id=first.id, cipher=cipher)

        assert (
            delete_profile_avatar(
                session,
                actor=actor,
                expected_revision=2,
                request_id=uuid4(),
            )
            == 3
        )
        revision = read_profile_avatar_revision(session, actor=actor)
        assert profile_avatar_descriptor(session, user_id=actor.user_id) is None
        assert revision == 3
        row = session.scalar(select(ProfileAvatar).where(ProfileAvatar.user_id == actor.user_id))
        assert row is not None and row.deleted_at is not None and row.ciphertext is None
        with pytest.raises(ValueError, match="profile_avatar_unavailable"):
            read_profile_avatar(session, actor=actor, avatar_id=second.id, cipher=cipher)
        assert (
            delete_profile_avatar(
                session,
                actor=actor,
                expected_revision=2,
                request_id=uuid4(),
            )
            == 3
        )
        restored = save_profile_avatar(
            session,
            actor=actor,
            content=_image(),
            content_type="image/png",
            expected_revision=revision,
            request_id=uuid4(),
            cipher=cipher,
        )
        assert restored.version == 4


def test_profile_avatar_cipher_cannot_open_kyc_ciphertext() -> None:
    key = SecretStr(base64.urlsafe_b64encode(os.urandom(32)).decode())
    profile = ProfileAvatarCipher(key)
    kyc = PrivateAssetCipher(key)
    avatar_id, user_id = uuid4(), uuid4()
    sealed = profile.seal(b"private avatar", avatar_id=avatar_id, user_id=user_id)
    assert profile.open(sealed, avatar_id=avatar_id, user_id=user_id) == b"private avatar"
    with pytest.raises(ValueError, match="private_document_unavailable"):
        kyc.open(sealed, asset_id=avatar_id, user_id=user_id, document_type="passport")
