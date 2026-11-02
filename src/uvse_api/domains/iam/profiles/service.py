"""Save own pending profile with optimistic revision and caller-owned effects."""

from uuid import UUID

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.contracts import get_legal_policy
from uvse_api.domains.iam.contracts import AuthenticatedActor
from uvse_api.domains.iam.onboarding.subject import lock_onboarding_subject
from uvse_api.domains.iam.profiles.contracts import ProfileSnapshot, ProfileValues
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.sessions.service import _clock
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue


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
