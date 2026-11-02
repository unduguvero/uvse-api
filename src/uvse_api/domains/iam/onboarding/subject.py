"""Lock order: legal publication evidence, identity, session, then owner records."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.iam.contracts import AuthenticatedActor, SessionPurpose
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import _clock, live_session, matches_actor
from uvse_api.infrastructure.database.transactions import require_transaction


def lock_onboarding_subject(
    session: Session, actor: AuthenticatedActor, *, require_verified: bool = False
) -> Identity:
    require_transaction(session)
    if actor.purpose != SessionPurpose.ONBOARDING:
        raise PermissionError("onboarding_subject_denied")
    identity = session.scalar(
        select(Identity)
        .where(Identity.id == actor.user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    record = session.scalar(
        select(IdentitySession)
        .where(IdentitySession.id == actor.session_id, IdentitySession.user_id == actor.user_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    clock = _clock(session)
    pair = (
        live_session(session, actor.session_id, now=clock)
        if identity is not None and record is not None
        else None
    )
    if (
        pair is None
        or identity is None
        or record is None
        or identity.status != "pending"
        or not matches_actor(record, actor)
        or record.purpose != SessionPurpose.ONBOARDING
        or (
            require_verified
            and (identity.email_verified_at is None or identity.email_verified_at > clock)
        )
    ):
        raise PermissionError("onboarding_subject_denied")
    return identity
