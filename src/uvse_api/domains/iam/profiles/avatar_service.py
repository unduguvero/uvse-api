"""Owner-only private profile avatar storage and revisioned lifecycle."""

import hashlib
from dataclasses import dataclass, field
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.contracts import get_legal_policy
from uvse_api.domains.iam.contracts import AuthenticatedActor, SessionPurpose
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.onboarding.subject import lock_onboarding_subject
from uvse_api.domains.iam.profiles.contracts import ProfileAvatarDescriptor
from uvse_api.domains.iam.profiles.models import Profile, ProfileAvatar
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import _clock
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.integrations.private_storage.profile_avatar_cipher import ProfileAvatarCipher
from uvse_api.integrations.private_storage.profile_avatar_images import canonical_avatar


@dataclass(frozen=True, slots=True)
class ProfileAvatarContent:
    content: bytes = field(repr=False)
    media_type: str


def _authorize_owner(session: Session, actor: AuthenticatedActor) -> None:
    if actor.audience.value not in {"client", "admin"}:
        raise PermissionError("profile_avatar_access_denied")
    policy = get_legal_policy(session)
    try:
        policy.current_documents()
    except ValueError:
        raise ValueError("legal_unavailable") from None

    if actor.purpose == SessionPurpose.ONBOARDING:
        try:
            lock_onboarding_subject(session, actor, require_verified=True)
        except PermissionError:
            raise PermissionError("profile_avatar_access_denied") from None
    elif actor.purpose == SessionPurpose.BUSINESS:
        identity = session.scalar(
            select(Identity)
            .where(Identity.id == actor.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        record = session.scalar(
            select(IdentitySession)
            .where(
                IdentitySession.id == actor.session_id,
                IdentitySession.user_id == actor.user_id,
                IdentitySession.audience == actor.audience.value,
                IdentitySession.purpose == SessionPurpose.BUSINESS.value,
                IdentitySession.security_version == (identity.security_version if identity else -1),
                IdentitySession.revoked_at.is_(None),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        now = _clock(session)
        if (
            identity is None
            or identity.status != "active"
            or identity.email_verified_at is None
            or identity.email_verified_at > now
            or record is None
            or record.expires_at <= now
            or actor.expires_at <= now
        ):
            raise PermissionError("profile_avatar_access_denied")
    else:
        raise PermissionError("profile_avatar_access_denied")

    if not policy.has_current_consent(actor.user_id):
        raise PermissionError("legal_acceptance_required")
    if session.get(Profile, actor.user_id, populate_existing=True) is None:
        raise ValueError("profile_required")


def profile_avatar_descriptor(session: Session, *, user_id: UUID) -> ProfileAvatarDescriptor | None:
    row = session.scalar(
        select(ProfileAvatar)
        .where(ProfileAvatar.user_id == user_id)
        .execution_options(populate_existing=True)
    )
    if (
        row is None
        or row.deleted_at is not None
        or row.asset_id is None
        or row.media_type is None
        or row.byte_length is None
        or row.width is None
        or row.height is None
    ):
        return None
    return ProfileAvatarDescriptor(
        row.asset_id,
        row.version,
        row.media_type,
        row.byte_length,
        row.width,
        row.height,
        row.updated_at,
    )


def _avatar_row_for_update(session: Session, *, user_id: UUID) -> ProfileAvatar | None:
    return session.scalar(
        select(ProfileAvatar)
        .where(ProfileAvatar.user_id == user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def save_profile_avatar(
    session: Session,
    *,
    actor: AuthenticatedActor,
    content: bytes,
    content_type: str,
    expected_revision: int,
    request_id: UUID,
    cipher: ProfileAvatarCipher,
) -> ProfileAvatarDescriptor:
    require_transaction(session)
    _authorize_owner(session, actor)
    if type(expected_revision) is not int or expected_revision < 0:
        raise ValueError("profile_avatar_revision_conflict")
    try:
        canonical = canonical_avatar(content, content_type=content_type)
    except ValueError:
        raise ValueError("profile_avatar_invalid") from None

    digest = hashlib.sha256(canonical.source.content).hexdigest()
    now = _clock(session)
    row = _avatar_row_for_update(session, user_id=actor.user_id)
    current = row.version if row is not None else 0
    active = row is not None and row.deleted_at is None
    if expected_revision != current:
        if active and expected_revision == current - 1 and row is not None and row.sha256 == digest:
            descriptor = profile_avatar_descriptor(session, user_id=actor.user_id)
            if descriptor is not None:
                return descriptor
        raise ValueError("profile_avatar_revision_conflict")

    asset_id = uuid4()
    with session.begin_nested():
        if row is None:
            row = ProfileAvatar(
                asset_id=asset_id,
                user_id=actor.user_id,
                version=1,
                ciphertext=cipher.seal(
                    canonical.source.content,
                    avatar_id=asset_id,
                    user_id=actor.user_id,
                    variant="source",
                ),
                thumbnail_ciphertext=cipher.seal(
                    canonical.thumbnail.content,
                    avatar_id=asset_id,
                    user_id=actor.user_id,
                    variant="thumbnail",
                ),
                byte_length=len(canonical.source.content),
                thumbnail_byte_length=len(canonical.thumbnail.content),
                media_type=canonical.source.media_type,
                width=canonical.source.width,
                height=canonical.source.height,
                sha256=digest,
                created_at=now,
                updated_at=now,
            )
            session.add(row)
        else:
            row.asset_id = asset_id
            row.version += 1
            row.ciphertext = cipher.seal(
                canonical.source.content,
                avatar_id=asset_id,
                user_id=actor.user_id,
                variant="source",
            )
            row.thumbnail_ciphertext = cipher.seal(
                canonical.thumbnail.content,
                avatar_id=asset_id,
                user_id=actor.user_id,
                variant="thumbnail",
            )
            row.byte_length = len(canonical.source.content)
            row.thumbnail_byte_length = len(canonical.thumbnail.content)
            row.media_type = canonical.source.media_type
            row.width = canonical.source.width
            row.height = canonical.source.height
            row.sha256 = digest
            row.updated_at = now
            row.deleted_at = None
        session.flush()
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=actor.user_id,
            action="profile.avatar_saved",
            resource_type="profile_avatar",
            resource_id=asset_id,
            request_id=request_id,
            outcome="success",
            details={"version": row.version},
        )
        enqueue(
            session,
            audit=audit,
            event_type=audit.action,
            resource_type="profile_avatar",
            resource_id=asset_id,
        )
    return ProfileAvatarDescriptor(
        asset_id,
        row.version,
        canonical.source.media_type,
        len(canonical.source.content),
        canonical.source.width,
        canonical.source.height,
        now,
    )


def _read_profile_avatar(
    session: Session,
    *,
    actor: AuthenticatedActor,
    avatar_id: UUID,
    cipher: ProfileAvatarCipher,
    variant: str,
) -> ProfileAvatarContent:
    require_transaction(session)
    _authorize_owner(session, actor)
    row = session.scalar(
        select(ProfileAvatar)
        .where(
            ProfileAvatar.user_id == actor.user_id,
            ProfileAvatar.asset_id == avatar_id,
            ProfileAvatar.deleted_at.is_(None),
        )
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    if (
        row is None
        or row.ciphertext is None
        or row.thumbnail_ciphertext is None
        or row.media_type is None
    ):
        raise ValueError("profile_avatar_unavailable")
    encrypted = row.ciphertext if variant == "source" else row.thumbnail_ciphertext
    content = cipher.open(
        encrypted,
        avatar_id=avatar_id,
        user_id=actor.user_id,
        variant="source" if variant == "source" else "thumbnail",
    )
    return ProfileAvatarContent(content=content, media_type=row.media_type)


def read_profile_avatar(
    session: Session,
    *,
    actor: AuthenticatedActor,
    avatar_id: UUID,
    cipher: ProfileAvatarCipher,
) -> ProfileAvatarContent:
    return _read_profile_avatar(
        session,
        actor=actor,
        avatar_id=avatar_id,
        cipher=cipher,
        variant="thumbnail",
    )


def read_profile_avatar_source(
    session: Session,
    *,
    actor: AuthenticatedActor,
    avatar_id: UUID,
    cipher: ProfileAvatarCipher,
) -> ProfileAvatarContent:
    return _read_profile_avatar(
        session,
        actor=actor,
        avatar_id=avatar_id,
        cipher=cipher,
        variant="source",
    )


def delete_profile_avatar(
    session: Session,
    *,
    actor: AuthenticatedActor,
    expected_revision: int,
    request_id: UUID,
) -> int:
    require_transaction(session)
    _authorize_owner(session, actor)
    if type(expected_revision) is not int or expected_revision < 1:
        raise ValueError("profile_avatar_revision_conflict")
    row = _avatar_row_for_update(session, user_id=actor.user_id)
    if row is None:
        raise ValueError("profile_avatar_unavailable")
    if row.deleted_at is not None and expected_revision == row.version - 1:
        return row.version
    if row.deleted_at is not None or expected_revision != row.version:
        raise ValueError("profile_avatar_revision_conflict")

    now = _clock(session)
    resource_id = row.asset_id
    if resource_id is None:
        raise ValueError("profile_avatar_unavailable")
    with session.begin_nested():
        row.version += 1
        row.asset_id = None
        row.ciphertext = None
        row.thumbnail_ciphertext = None
        row.byte_length = None
        row.thumbnail_byte_length = None
        row.media_type = None
        row.width = None
        row.height = None
        row.sha256 = None
        row.updated_at = now
        row.deleted_at = now
        session.flush()
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=actor.user_id,
            action="profile.avatar_deleted",
            resource_type="profile_avatar",
            resource_id=resource_id,
            request_id=request_id,
            outcome="success",
            details={"version": row.version},
        )
        enqueue(
            session,
            audit=audit,
            event_type=audit.action,
            resource_type="profile_avatar",
            resource_id=resource_id,
        )
    return row.version


def read_profile_avatar_revision(session: Session, *, actor: AuthenticatedActor) -> int:
    require_transaction(session)
    _authorize_owner(session, actor)
    revision = session.scalar(
        select(ProfileAvatar.version).where(ProfileAvatar.user_id == actor.user_id)
    )
    return revision if revision is not None else 0
