"""Restricted continuation sessions and authoritative revocation primitives.

Business issuance stays in explicit proof-consuming issuers. This module resolves
current credentials and restricted continuation sessions. Bearer secrets are returned once and
must never enter generic idempotency, audit, notification or logging payloads.
"""

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, SessionPurpose
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily
from uvse_api.domains.iam.sessions.revocation import revoke_locked_sessions
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue

_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")


@dataclass(frozen=True, slots=True)
class IssuedSession:
    session_id: UUID
    expires_at: datetime
    token: SecretStr = field(repr=False)


def _clock(session: Session, now: datetime | None = None) -> datetime:
    if now is not None:
        if now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("A timezone-aware clock is required")
        return now
    result: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return result


def _is_live(record: IdentitySession, identity: Identity, now: datetime) -> bool:
    return (
        record.user_id == identity.id
        and record.revoked_at is None
        and record.created_at <= now < record.expires_at
        and record.security_version == identity.security_version
        and record.purpose != SessionPurpose.FORMER_MEMBER
        and identity.status in {"pending", "active"}
        and (record.purpose == SessionPurpose.ONBOARDING or identity.status == "active")
    )


def matches_actor(record: IdentitySession, actor: AuthenticatedActor) -> bool:
    """Actor values must come from this exact persisted session, never headers."""
    return (
        record.id == actor.session_id
        and record.user_id == actor.user_id
        and record.audience == actor.audience
        and record.purpose == actor.purpose
        and record.expires_at == actor.expires_at
        and record.credential_generation == actor.credential_generation
    )


def live_session(
    session: Session, session_id: UUID, *, now: datetime | None = None
) -> tuple[IdentitySession, Identity] | None:
    """Always refresh authoritative state, including in a retained ORM session."""
    pair = session.execute(
        select(IdentitySession, Identity)
        .join(Identity, Identity.id == IdentitySession.user_id)
        .where(IdentitySession.id == session_id)
        .execution_options(populate_existing=True)
    ).one_or_none()
    if pair is None:
        return None
    record, identity = pair
    if (
        not _is_live(record, identity, _clock(session, now))
        or not _family_live(session, record, now=now)
        or not _is_live(record, identity, _clock(session, now))
    ):
        return None
    return record, identity


def _family_live(session: Session, record: IdentitySession, *, now: datetime | None = None) -> bool:
    family = session.scalar(
        select(RefreshFamily)
        .where(RefreshFamily.session_id == record.id)
        .execution_options(populate_existing=True)
    )
    clock = _clock(session, now)
    return family is None or (
        record.purpose == SessionPurpose.BUSINESS
        and family.user_id == record.user_id
        and family.audience == record.audience
        and family.purpose == record.purpose
        and family.security_version == record.security_version
        and family.version == record.credential_generation
        and family.revoked_at is None
        and family.created_at <= clock < min(family.idle_expires_at, family.absolute_expires_at)
    )


def issue_onboarding_session(
    session: Session,
    *,
    user_id: UUID,
    audience: Audience,
    request_id: UUID,
    ttl_seconds: int = 900,
    now: datetime | None = None,
) -> IssuedSession:
    """Trusted registration/resume primitive; grants no business permissions."""
    require_transaction(session)
    audience = Audience(audience)
    if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 3600:
        raise ValueError("Invalid continuation lifetime")
    identity = session.scalar(
        select(Identity)
        .where(Identity.id == user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    clock = _clock(session, now)  # Sample after any wait on the identity lock.
    if identity is None or identity.status not in {"pending", "active"}:
        raise PermissionError("Identity cannot continue onboarding")
    secret = token_urlsafe(32)
    record = IdentitySession(
        user_id=user_id,
        token_digest=hashlib.sha256(secret.encode("ascii")).hexdigest(),
        audience=audience.value,
        purpose=SessionPurpose.ONBOARDING.value,
        security_version=identity.security_version,
        created_at=clock,
        expires_at=clock + timedelta(seconds=ttl_seconds),
    )
    session.add(record)
    session.flush()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=user_id,
        action="sessions.created",
        resource_type="session",
        resource_id=record.id,
        request_id=request_id,
        outcome="success",
        details={"audience": audience.value, "purpose": SessionPurpose.ONBOARDING.value},
    )
    enqueue(
        session,
        audit=audit,
        event_type="sessions.created",
        resource_type="session",
        resource_id=record.id,
    )
    return IssuedSession(record.id, record.expires_at, SecretStr(secret))


def resolve_token(
    session: Session,
    token: str,
    *,
    expected_audience: Audience,
    now: datetime | None = None,
) -> AuthenticatedActor | None:
    if not _TOKEN.fullmatch(token):
        return None
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    session_id = session.scalar(
        select(IdentitySession.id).where(IdentitySession.token_digest == digest)
    )
    if session_id is None:
        return None
    pair = live_session(session, session_id, now=now)
    if pair is None:
        return None
    record, _identity = pair
    # The digest lookup above is only a hint. A refresh may rotate that same
    # logical session before the authoritative read; never upgrade an old bearer.
    if record.audience != expected_audience or record.token_digest != digest:
        return None
    return AuthenticatedActor(
        user_id=record.user_id,
        session_id=record.id,
        audience=Audience(record.audience),
        purpose=SessionPurpose(record.purpose),
        expires_at=record.expires_at,
        credential_generation=record.credential_generation,
    )


def revoke_own_session(
    session: Session,
    actor: AuthenticatedActor,
    *,
    session_id: UUID,
    request_id: UUID,
    now: datetime | None = None,
) -> bool:
    """Self-logout is restricted-safe; other devices require same-audience business authority."""
    require_transaction(session)
    # Serialize identity/security changes first, then lock this user's sessions
    # in UUID order. Concurrent device revocations cannot invert the lock order.
    identity = session.scalar(
        select(Identity)
        .where(Identity.id == actor.user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    records = {
        record.id: record
        for record in session.scalars(
            select(IdentitySession)
            .where(
                IdentitySession.user_id == actor.user_id,
                IdentitySession.id.in_({actor.session_id, session_id}),
            )
            .order_by(IdentitySession.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    }
    clock = _clock(session, now)
    source = records.get(actor.session_id)
    target = records.get(session_id)
    if (
        identity is None
        or source is None
        or target is None
        or not _is_live(source, identity, clock)
        or not matches_actor(source, actor)
        or not _family_live(session, source, now=now)
        or (
            target.id != source.id
            and (source.purpose != SessionPurpose.BUSINESS or target.audience != source.audience)
        )
    ):
        raise PermissionError("Session revocation denied")
    source_version = source.security_version
    source_digest = source.token_digest
    source_family = session.scalar(
        select(RefreshFamily)
        .where(RefreshFamily.session_id == source.id)
        .execution_options(populate_existing=True)
    )
    family_snapshot = (
        (
            source_family.id,
            source_family.user_id,
            source_family.audience,
            source_family.security_version,
            source_family.version,
            source_family.created_at,
            source_family.idle_expires_at,
            source_family.absolute_expires_at,
        )
        if source_family is not None
        else None
    )
    with session.begin_nested():
        changed = revoke_locked_sessions(session, [target], clock=clock, reason="user_revoked")
        if not changed:
            return False
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=actor.user_id,
            action="sessions.revoked",
            resource_type="session",
            resource_id=target.id,
            request_id=request_id,
            outcome="success",
            details={"reason_code": "user_revoked"},
        )
        enqueue(
            session,
            audit=audit,
            event_type="sessions.revoked",
            resource_type="session",
            resource_id=target.id,
        )
        session.flush()
        session.refresh(identity)
        session.refresh(source)
        session.refresh(target)
        final_clock = _clock(session, now)
        if (
            not matches_actor(source, actor)
            or source.token_digest != source_digest
            or identity.security_version != source_version
            or identity.status not in {"pending", "active"}
            or source.security_version != source_version
            or not source.created_at <= final_clock < source.expires_at
            or target.revoked_at is None
            or (
                source.id != target.id
                and (
                    not _is_live(source, identity, final_clock)
                    or not _family_live(session, source, now=now)
                )
            )
        ):
            raise PermissionError("Session revocation denied")
        if source_family is not None:
            session.refresh(source_family)
            if (
                source_family.id,
                source_family.user_id,
                source_family.audience,
                source_family.security_version,
                source_family.version,
                source_family.created_at,
                source_family.idle_expires_at,
                source_family.absolute_expires_at,
            ) != family_snapshot or _clock(session, now) >= min(
                source_family.idle_expires_at, source_family.absolute_expires_at
            ):
                raise PermissionError("Session revocation denied")
        family = session.scalar(
            select(RefreshFamily)
            .where(RefreshFamily.session_id == target.id)
            .execution_options(populate_existing=True)
        )
        if family is not None and (
            family.revoked_at is None or family.version != target.credential_generation
        ):
            raise PermissionError("Session revocation denied")
    return True
