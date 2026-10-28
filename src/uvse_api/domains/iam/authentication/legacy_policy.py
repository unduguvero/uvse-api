"""Pure Django session binding rules for the staged IAM migration.

No service is activated by importing this module.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor


class LegacyAccessDenied(Exception):
    """Denied authentication; never expose detailed reason to callers."""


@dataclass(frozen=True, slots=True)
class LegacyAccessClaims:
    user_id: UUID
    jti: str
    audience: Audience
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class LegacySessionEvidence:
    session_id: UUID
    user_id: UUID
    jti: str
    audience: Audience
    expires_at: datetime
    status: str
    is_suspicious: bool
    user_is_active: bool
    profile_exists: bool
    mfa_setup_complete: bool
    account_deletion_requested: bool


class SessionReader(Protocol):
    def lookup(self, user_id: UUID, jti: str) -> LegacySessionEvidence | None: ...


class EligibilityVerifier(Protocol):
    def eligible(self, session: LegacySessionEvidence) -> bool: ...


class AccessTokenDecoder(Protocol):
    def decode(self, raw_token: str) -> LegacyAccessClaims: ...


class DenyAllEligibility:
    def eligible(self, session: LegacySessionEvidence) -> bool:
        del session
        return False


def _aware_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise LegacyAccessDenied("Naive timestamp")
    return value.astimezone(UTC)


def verify_legacy_access(
    claims: LegacyAccessClaims,
    session: LegacySessionEvidence | None,
    *,
    expected_audience: Audience,
    eligible: bool,
    now: datetime | None = None,
    deletion_exception: bool = False,
    require_mfa: bool = True,
) -> AuthenticatedActor:
    """Enforce token/session/audience/MFA rules from Django (read-only)."""
    timestamp = _aware_utc(now if now is not None else datetime.now(UTC))
    if session is None:
        raise LegacyAccessDenied("Unbound access token")
    if not claims.jti.strip() or not session.jti.strip():
        raise LegacyAccessDenied("Missing JTI")
    if claims.user_id != session.user_id or claims.jti != session.jti:
        raise LegacyAccessDenied("Token and session disagree")
    if claims.audience != expected_audience or session.audience != expected_audience:
        raise LegacyAccessDenied("Audience mismatch")
    if _aware_utc(claims.expires_at) <= timestamp:
        raise LegacyAccessDenied("Token expired")
    if _aware_utc(session.expires_at) <= timestamp:
        raise LegacyAccessDenied("Session expired")
    if session.status != "active" or session.is_suspicious or not session.user_is_active:
        raise LegacyAccessDenied("Session unavailable")
    if not session.profile_exists:
        raise LegacyAccessDenied("Profile absent")
    if session.account_deletion_requested and not deletion_exception:
        raise LegacyAccessDenied("Account deletion requested")
    if not (deletion_exception and session.account_deletion_requested) and not eligible:
        raise LegacyAccessDenied("Eligibility denied")
    if (
        require_mfa
        and expected_audience in {Audience.CLIENT, Audience.ADMIN}
        and not session.mfa_setup_complete
    ):
        raise LegacyAccessDenied("MFA incomplete")

    return AuthenticatedActor(
        user_id=claims.user_id,
        session_id=session.session_id,
        audience=expected_audience,
        expires_at=min(_aware_utc(claims.expires_at), _aware_utc(session.expires_at)),
    )


class LegacyDjangoAuthenticator:
    """Not installed into uvse_api.main; eligibility fails closed by default."""

    def __init__(
        self,
        decoder: AccessTokenDecoder,
        sessions: SessionReader,
        eligibility: EligibilityVerifier | None = None,
    ) -> None:
        self._decoder = decoder
        self._sessions = sessions
        self._eligibility = eligibility if eligibility is not None else DenyAllEligibility()

    def decode_access(self, raw_token: str) -> LegacyAccessClaims:
        """Decode only through the injected cryptographically verified adapter."""
        return self._decoder.decode(raw_token)

    def authenticate_token(
        self,
        raw_token: str,
        *,
        expected_audience: Audience,
        deletion_exception: bool = False,
        require_mfa: bool = True,
    ) -> AuthenticatedActor:
        claims = self._decoder.decode(raw_token)
        if claims.audience != expected_audience:
            raise LegacyAccessDenied("Wrong audience")
        session = self._sessions.lookup(claims.user_id, claims.jti)
        eligible = session is not None and self._eligibility.eligible(session)
        return verify_legacy_access(
            claims,
            session,
            expected_audience=expected_audience,
            eligible=eligible,
            deletion_exception=deletion_exception,
            require_mfa=require_mfa,
        )
