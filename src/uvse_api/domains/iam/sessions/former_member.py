"""Access-only credentials for a verified former member."""

import hashlib
from datetime import timedelta
from secrets import token_urlsafe
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.iam.authentication.contracts import ProvedLogin
from uvse_api.domains.iam.contracts import Audience, SessionPurpose
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.revocation import revoke_locked_sessions
from uvse_api.domains.iam.sessions.service import _TOKEN, IssuedSession, _clock
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue


def issue_former_member_session(
    session: Session, *, proof: ProvedLogin, request_id: UUID
) -> IssuedSession:
    """Consume verified Client proof under the caller's identity and factor locks."""
    require_transaction(session)
    identity = session.scalar(
        select(Identity)
        .where(Identity.id == proof.user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    clock = _clock(session)
    if (
        proof.purpose != SessionPurpose.FORMER_MEMBER
        or proof.audience != Audience.CLIENT
        or identity is None
        or identity.status != "closed"
        or identity.security_version != proof.security_version
        or not proof.verified_at <= clock < proof.expires_at
    ):
        raise PermissionError("former_member_session_denied")
    secret = token_urlsafe(32)
    record = IdentitySession(
        user_id=identity.id,
        audience=Audience.CLIENT.value,
        purpose=SessionPurpose.FORMER_MEMBER.value,
        security_version=identity.security_version,
        token_digest=hashlib.sha256(secret.encode("ascii")).hexdigest(),
        created_at=clock,
        expires_at=clock + timedelta(minutes=10),
    )
    session.add(record)
    session.flush()
    session.add(
        MfaSessionProof(
            session_id=record.id,
            user_id=identity.id,
            audience=record.audience,
            security_version=record.security_version,
            factor_id=proof.factor_id,
            factor_revision=proof.factor_revision,
            method="totp",
            verified_at=proof.verified_at,
        )
    )
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=record.user_id,
        action="sessions.created",
        resource_type="session",
        resource_id=record.id,
        request_id=request_id,
        outcome="success",
        details={"audience": record.audience, "purpose": record.purpose},
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="session",
        resource_id=record.id,
    )
    return IssuedSession(record.id, record.expires_at, SecretStr(secret))


def resolve_former_member_session(
    session: Session, token: str, *, for_revocation: bool = False, lock_identity: bool = False
) -> IdentitySession | None:
    """Resolve only this restricted purpose, keeping the normal token resolver closed."""
    require_transaction(session)
    if not _TOKEN.fullmatch(token):
        return None
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    hint = session.execute(
        select(IdentitySession.id, IdentitySession.user_id).where(
            IdentitySession.token_digest == digest,
            IdentitySession.audience == Audience.CLIENT,
            IdentitySession.purpose == SessionPurpose.FORMER_MEMBER,
        )
    ).one_or_none()
    if hint is None:
        return None
    identity = session.scalar(
        select(Identity)
        .where(Identity.id == hint.user_id)
        .with_for_update(read=not lock_identity)
        .execution_options(populate_existing=True)
    )
    if identity is None or identity.status != "closed":
        return None
    record = session.scalar(
        select(IdentitySession)
        .where(IdentitySession.id == hint.id)
        .with_for_update(read=not for_revocation)
        .execution_options(populate_existing=True)
    )
    clock = _clock(session)
    if (
        record is None
        or record.user_id != identity.id
        or record.token_digest != digest
        or record.audience != Audience.CLIENT
        or record.purpose != SessionPurpose.FORMER_MEMBER
        or record.revoked_at is not None
        or record.security_version != identity.security_version
        or not record.created_at <= clock < record.expires_at
    ):
        return None
    return record


def require_recent_former_member_totp(session: Session, *, session_id: UUID, user_id: UUID) -> None:
    """Fence case-specific money approval under the caller's exclusive identity lock."""
    require_transaction(session)
    proof = session.execute(
        select(IdentitySession, Identity, MfaSessionProof, MfaFactor)
        .join(Identity, Identity.id == IdentitySession.user_id)
        .join(MfaSessionProof, MfaSessionProof.session_id == IdentitySession.id)
        .join(MfaFactor, MfaFactor.id == MfaSessionProof.factor_id)
        .where(IdentitySession.id == session_id, IdentitySession.user_id == user_id)
        .with_for_update(read=True, of=(IdentitySession, MfaSessionProof, MfaFactor))
        .execution_options(populate_existing=True)
    ).one_or_none()
    if proof is None:
        raise PermissionError("former_member_mfa_recent_proof_required")
    record, identity, mfa, factor = proof
    clock = _clock(session)
    if (
        identity.status != "closed"
        or record.purpose != SessionPurpose.FORMER_MEMBER
        or record.audience != Audience.CLIENT
        or record.revoked_at is not None
        or not record.created_at <= clock < record.expires_at
        or mfa.method != "totp"
        or mfa.audience != Audience.CLIENT
        or mfa.user_id != user_id
        or record.security_version != identity.security_version
        or mfa.security_version != identity.security_version
        or factor.user_id != user_id
        or factor.state != "verified"
        or factor.revision != mfa.factor_revision
        or not mfa.verified_at <= clock < mfa.verified_at + timedelta(seconds=300)
    ):
        raise PermissionError("former_member_mfa_recent_proof_required")


def revoke_former_member_session(
    session: Session, record: IdentitySession, request_id: UUID
) -> None:
    """Revoke a session already resolved under the same transaction's locks."""
    if record.purpose != SessionPurpose.FORMER_MEMBER or not revoke_locked_sessions(
        session, [record], clock=_clock(session), reason="user_revoked"
    ):
        raise PermissionError("former_member_session_denied")
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=record.user_id,
        action="sessions.revoked",
        resource_type="session",
        resource_id=record.id,
        request_id=request_id,
        outcome="success",
        details={"reason_code": "user_revoked"},
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="session",
        resource_id=record.id,
    )
