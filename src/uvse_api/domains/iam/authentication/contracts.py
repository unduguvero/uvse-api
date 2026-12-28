"""Login proof values carry no actor, workspace grant, or business authority."""

from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from pydantic import SecretStr

from uvse_api.domains.iam.contracts import Audience, SessionPurpose


@dataclass(frozen=True, slots=True)
class LoginChallengeIssued:
    challenge_id: UUID
    expires_at: datetime
    token: SecretStr = field(repr=False)


@dataclass(frozen=True, slots=True)
class LoginProofIssued:
    challenge_id: UUID
    expires_at: datetime
    token: SecretStr = field(repr=False)


@dataclass(frozen=True, slots=True)
class ProvedLogin:
    challenge_id: UUID
    user_id: UUID
    audience: Audience
    security_version: int
    factor_id: UUID
    factor_revision: int
    verified_at: datetime
    expires_at: datetime
    purpose: SessionPurpose = SessionPurpose.BUSINESS
