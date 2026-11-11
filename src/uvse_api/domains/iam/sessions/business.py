"""Read-only final fences for actual issued credentials inside caller transactions."""

import hashlib
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.sessions.business_contracts import IssuedBusinessSession
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily, RefreshToken
from uvse_api.domains.iam.sessions.refresh_policy import CurrentRefreshEvidence, current_evidence
from uvse_api.domains.iam.sessions.service import _clock


@dataclass(frozen=True, slots=True)
class BusinessEvidence:
    user_id: UUID
    audience: str
    security_version: int
    generation: int
    created_at: datetime
    family_created_at: datetime
    last_refreshed_at: datetime
    authentication: CurrentRefreshEvidence


def fence_business_pair(
    session: Session,
    issued: IssuedBusinessSession,
    *,
    expected: BusinessEvidence | None = None,
    deadline: datetime | None = None,
) -> BusinessEvidence:
    """No new authority or effects: reread retained rows and compare exact secrets/deadlines."""
    record = session.get(IdentitySession, issued.session_id, populate_existing=True)
    family = session.get(RefreshFamily, issued.refresh.family_id, populate_existing=True)
    if record is None or family is None:
        raise PermissionError("business_session_denied")
    identity = session.get(Identity, record.user_id, populate_existing=True)
    token = session.scalar(
        select(RefreshToken)
        .where(
            RefreshToken.family_id == family.id,
            RefreshToken.token_digest
            == hashlib.sha256(
                issued.refresh.refresh_token.get_secret_value().encode("ascii")
            ).hexdigest(),
        )
        .execution_options(populate_existing=True)
    )
    if identity is None or token is None:
        raise PermissionError("business_session_denied")
    authentication = current_evidence(session, record, identity, family)
    if record.credential_generation == 1:
        proof = session.get(MfaSessionProof, record.id, populate_existing=True)
        if (
            proof is None
            or proof.user_id != record.user_id
            or proof.audience != record.audience
            or proof.security_version != record.security_version
            or proof.method != "totp"
            or proof.factor_id != authentication.factor_id
            or proof.factor_revision != authentication.factor_revision
            or proof.verified_at != authentication.authenticated_at
        ):
            raise PermissionError("business_session_denied")
    evidence = BusinessEvidence(
        record.user_id,
        record.audience,
        record.security_version,
        record.credential_generation,
        record.created_at,
        family.created_at,
        family.last_refreshed_at,
        authentication,
    )
    clock = _clock(session)
    if (
        (expected is not None and evidence != expected)
        or family.session_id != record.id
        or issued.refresh.session_id != record.id
        or family.user_id != record.user_id
        or family.audience != record.audience
        or family.purpose != record.purpose
        or family.security_version != record.security_version
        or family.version != record.credential_generation
        or family.revoked_at is not None
        or record.token_digest
        != hashlib.sha256(issued.token.get_secret_value().encode("ascii")).hexdigest()
        or record.expires_at != issued.expires_at
        or family.idle_expires_at != issued.refresh.refresh_expires_at
        or family.absolute_expires_at != issued.refresh.refresh_absolute_expires_at
        or token.generation != family.version
        or token.expires_at != family.idle_expires_at
        or token.consumed_at is not None
        or token.created_at > clock
        or family.created_at > clock
        or family.last_refreshed_at > clock
        or clock >= min(record.expires_at, token.expires_at, family.absolute_expires_at)
        or clock >= issued.authorization_expires_at
        or (deadline is not None and clock >= deadline)
    ):
        raise PermissionError("business_session_denied")
    return evidence
