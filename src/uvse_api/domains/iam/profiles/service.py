"""Save own pending profile with optimistic revision and caller-owned effects."""

from uuid import UUID

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.contracts import get_legal_policy
from uvse_api.domains.iam.contracts import AuthenticatedActor, SessionPurpose
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.identities.username import username_candidates
from uvse_api.domains.iam.onboarding.subject import lock_onboarding_subject
from uvse_api.domains.iam.profiles.contracts import ProfileSnapshot, ProfileValues
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import _clock
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue


def _ensure_username(
    session: Session, *, identity: Identity, first_name: str, last_name: str
) -> None:
    if identity.username is not None:
        return
    for candidate in username_candidates(first_name, last_name):
        try:
            with session.begin_nested():
                identity.username = candidate
                session.flush()
            return
        except IntegrityError as error:
            constraint_name = getattr(getattr(error.orig, "diag", None), "constraint_name", None)
            if constraint_name != "uq_uvse_identity_username":
                raise
            refreshed_identity = session.scalar(
                select(Identity)
                .where(Identity.id == identity.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if refreshed_identity is None:
                raise ValueError("profile_identity_unavailable") from None
            identity = refreshed_identity
            if identity.username is not None:
                return
    raise ValueError("profile_username_unavailable")


def _snapshot(row: Profile) -> ProfileSnapshot:
    return ProfileSnapshot(
        row.user_id, row.first_name, row.middle_name, row.last_name, row.phone, row.revision
    )


def read_profile(session: Session, *, user_id: UUID) -> ProfileSnapshot | None:
    """Internal reader; the API must derive the UUID exclusively from a proved actor."""
    row = session.get(Profile, user_id, populate_existing=True)
    return _snapshot(row) if row is not None else None


def save_profile(
    session: Session,
    *,
    actor: AuthenticatedActor,
    first_name: str,
    middle_name: str | None,
    last_name: str,
    phone: str,
    expected_revision: int,
    request_id: UUID,
) -> ProfileSnapshot:
    require_transaction(session)
    try:
        values = ProfileValues(
            first_name=first_name, middle_name=middle_name, last_name=last_name, phone=phone
        )
    except ValidationError:
        raise ValueError("profile_invalid") from None
    if type(expected_revision) is not int or expected_revision < 0:
        raise ValueError("profile_revision_conflict")
    policy = get_legal_policy(session)
    policy.current_documents()  # Acquire publication lock before the identity lock.
    lock_onboarding_subject(session, actor, require_verified=True)
    if not policy.has_current_consent(actor.user_id):
        raise ValueError("legal_outdated")
    row = session.scalar(
        select(Profile)
        .where(Profile.user_id == actor.user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    lock_onboarding_subject(session, actor, require_verified=True)
    old_values = (
        ProfileValues(
            first_name=row.first_name,
            middle_name=row.middle_name,
            last_name=row.last_name,
            phone=row.phone,
        )
        if row
        else None
    )
    current = row.revision if row else 0
    if expected_revision != current:
        # Exact repeated PUT of the immediately preceding successful write is safe.
        if row is not None and values == old_values and expected_revision == current - 1:
            return _snapshot(row)
        raise ValueError("profile_revision_conflict")
    identity = session.scalar(
        select(Identity)
        .where(Identity.id == actor.user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if identity is None:
        raise ValueError("profile_identity_unavailable")
    _ensure_username(
        session,
        identity=identity,
        first_name=values.first_name,
        last_name=values.last_name,
    )
    if row is not None and values == old_values:
        return _snapshot(row)
    with session.begin_nested():
        if row is None:
            row = Profile(
                user_id=actor.user_id,
                first_name=values.first_name,
                middle_name=values.middle_name,
                last_name=values.last_name,
                phone=values.phone,
                revision=1,
                updated_at=_clock(session),
            )
            session.add(row)
        else:
            row.first_name = values.first_name
            row.middle_name = values.middle_name
            row.last_name = values.last_name
            row.phone = values.phone
            row.revision += 1
            row.updated_at = _clock(session)
        session.flush()
        lock_onboarding_subject(session, actor, require_verified=True)
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=actor.user_id,
            action="profile.saved",
            resource_type="profile",
            resource_id=actor.user_id,
            request_id=request_id,
            outcome="success",
            details={"version": row.revision},
        )
        enqueue(
            session,
            audit=audit,
            event_type=audit.action,
            resource_type="profile",
            resource_id=actor.user_id,
        )
        lock_onboarding_subject(session, actor, require_verified=True)
    return _snapshot(row)


def save_business_profile(
    session: Session,
    *,
    actor: AuthenticatedActor,
    first_name: str,
    middle_name: str | None,
    last_name: str,
    phone: str,
    expected_revision: int,
    request_id: UUID,
) -> ProfileSnapshot:
    """Update the authenticated user's own profile from an active business session."""
    require_transaction(session)
    if actor.purpose != SessionPurpose.BUSINESS:
        raise PermissionError("business_profile_session_required")
    try:
        values = ProfileValues(
            first_name=first_name, middle_name=middle_name, last_name=last_name, phone=phone
        )
    except ValidationError:
        raise ValueError("profile_invalid") from None
    if type(expected_revision) is not int or expected_revision < 1:
        raise ValueError("profile_revision_conflict")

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
    clock = _clock(session)
    if (
        identity is None
        or identity.status != "active"
        or identity.email_verified_at is None
        or identity.email_verified_at > clock
        or record is None
        or record.expires_at <= clock
        or actor.expires_at <= clock
    ):
        raise PermissionError("business_profile_session_required")

    row = session.scalar(
        select(Profile)
        .where(Profile.user_id == actor.user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if row is None:
        raise ValueError("profile_revision_conflict")
    old_values = ProfileValues(
        first_name=row.first_name,
        middle_name=row.middle_name,
        last_name=row.last_name,
        phone=row.phone,
    )
    if expected_revision != row.revision:
        if values == old_values and expected_revision == row.revision - 1:
            return _snapshot(row)
        raise ValueError("profile_revision_conflict")
    if identity.username is None:
        _ensure_username(
            session,
            identity=identity,
            first_name=values.first_name,
            last_name=values.last_name,
        )
    if values == old_values:
        return _snapshot(row)

    row.first_name = values.first_name
    row.middle_name = values.middle_name
    row.last_name = values.last_name
    row.phone = values.phone
    row.revision += 1
    row.updated_at = clock
    session.flush()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="profile.saved",
        resource_type="profile",
        resource_id=actor.user_id,
        request_id=request_id,
        outcome="success",
        details={"version": row.revision},
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="profile",
        resource_id=actor.user_id,
    )
    return _snapshot(row)
