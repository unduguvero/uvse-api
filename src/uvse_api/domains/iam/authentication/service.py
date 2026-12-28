"""Internal two-stage login proof. Every command belongs to its caller's transaction."""

import re
from collections.abc import Callable
from datetime import datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.iam.authentication.contracts import (
    LoginChallengeIssued,
    LoginProofIssued,
    ProvedLogin,
)
from uvse_api.domains.iam.authentication.models import LoginChallenge
from uvse_api.domains.iam.contracts import Audience, SessionPurpose
from uvse_api.domains.iam.credentials.service import verify_identity_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.identities.service import normalize_email
from uvse_api.domains.iam.mfa.models import MfaFactor
from uvse_api.domains.iam.mfa.service import totp_counter
from uvse_api.domains.iam.sessions.service import _clock
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.security.proofs import ProofProtector


class LoginChallengeService:
    def __init__(
        self,
        session: Session,
        protector: ProofProtector,
        *,
        former_member_allowed: Callable[[UUID], bool] | None = None,
    ) -> None:
        self.session, self.protector = session, protector
        self.former_member_allowed = former_member_allowed
        self.purpose = (
            SessionPurpose.FORMER_MEMBER
            if former_member_allowed is not None
            else SessionPurpose.BUSINESS
        )

    def _identity(self, user_id: UUID) -> Identity | None:
        return self.session.scalar(
            select(Identity)
            .where(Identity.id == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

    def _factor(self, user_id: UUID) -> MfaFactor | None:
        return self.session.scalar(
            select(MfaFactor)
            .where(MfaFactor.user_id == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )

    def _eligible(self, identity: Identity | None, clock: datetime, audience: Audience) -> bool:
        if identity is None or identity.activated_at is None or identity.activated_at > clock:
            return False
        if self.former_member_allowed is not None:
            return (
                audience == Audience.CLIENT
                and identity.status == "closed"
                and self.former_member_allowed(identity.id)
            )
        return identity.status == "active"

    def _effects(
        self, row: LoginChallenge, action: str, request_id: UUID, *, success: bool = True
    ) -> None:
        audit = append_audit(
            self.session,
            actor_type="user",
            actor_id=row.user_id,
            action=action,
            resource_type="login_challenge",
            resource_id=row.id,
            request_id=request_id,
            outcome="success" if success else "denied",
            details={"purpose": self.purpose.value}
            if self.purpose == SessionPurpose.FORMER_MEMBER
            else None,
        )
        enqueue(
            self.session,
            audit=audit,
            event_type=action,
            resource_type="login_challenge",
            resource_id=row.id,
        )

    def begin(
        self, *, email: str, password: str, audience: Audience, request_id: UUID
    ) -> LoginChallengeIssued | None:
        require_transaction(self.session)
        audience = Audience(audience)
        try:
            canonical = normalize_email(email)
        except ValueError:
            verify_identity_password(self.session, email=email, password=password)
            return None
        identity = self.session.scalar(
            select(Identity)
            .where(Identity.email == canonical)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        verified_id = verify_identity_password(
            self.session,
            email=email,
            password=password,
            closed_identity=self.purpose == SessionPurpose.FORMER_MEMBER,
        )
        if identity is None or verified_id != identity.id:
            return None
        version = identity.security_version
        factor = self._factor(identity.id)
        clock = _clock(self.session)
        if (
            not self._eligible(identity, clock, audience)
            or factor is None
            or factor.state != "verified"
            or factor.verified_at is None
            or factor.verified_at > clock
            or (factor.locked_until is not None and factor.locked_until > clock)
        ):
            return None
        secret = token_urlsafe(32)
        with self.session.begin_nested():
            row = LoginChallenge(
                user_id=identity.id,
                factor_id=factor.id,
                factor_revision=factor.revision,
                security_version=version,
                audience=audience.value,
                purpose=self.purpose.value,
                status="pending",
                attempts=0,
                token_digest=self.protector.digest(secret, "login-token"),
                created_at=clock,
                expires_at=clock + timedelta(seconds=300),
            )
            self.session.add(row)
            self.session.flush()
            binding, digest, challenge_id = self._binding(row), row.token_digest, row.id
            self._effects(row, "login.challenge_started", request_id)
            self._fence(challenge_id, binding, digest=digest, status="pending", verified_at=None)
        return LoginChallengeIssued(row.id, row.expires_at, SecretStr(secret))

    def _locked_id(
        self, challenge_id: UUID, user_id: UUID
    ) -> tuple[Identity | None, LoginChallenge | None, MfaFactor | None]:
        # Untrusted lookup only chooses which identity to lock; every field is
        # refreshed after locking in identity → challenge → factor order.
        identity = self._identity(user_id)
        row = self.session.scalar(
            select(LoginChallenge)
            .where(LoginChallenge.id == challenge_id, LoginChallenge.user_id == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        factor = self._factor(user_id)
        return identity, row, factor

    def _valid(
        self,
        identity: Identity | None,
        row: LoginChallenge | None,
        factor: MfaFactor | None,
        clock: datetime,
        *,
        digest: str,
        audience: Audience,
        status: str,
        after_write: bool = False,
    ) -> bool:
        return (
            identity is not None
            and row is not None
            and factor is not None
            and row.purpose == self.purpose
            and self._eligible(identity, clock, audience)
            and row.user_id == identity.id == factor.user_id
            and row.token_digest == digest
            and row.audience == audience.value
            and row.status == status
            and row.security_version == identity.security_version
            and row.factor_id == factor.id
            and row.factor_revision == factor.revision
            and row.created_at <= clock < row.expires_at
            and factor.state == "verified"
            and factor.verified_at is not None
            and factor.verified_at <= clock
            and (row.verified_at is None or row.verified_at <= clock)
            and (after_write or (factor.locked_until is None or factor.locked_until <= clock))
            and (after_write or status != "pending" or row.attempts < 5)
        )

    def _lookup(
        self, token: str, audience: Audience, status: str
    ) -> tuple[Identity, LoginChallenge, MfaFactor] | None:
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            return None
        digest = self.protector.digest(token, "login-token")
        reference = self.session.execute(
            select(LoginChallenge.id, LoginChallenge.user_id).where(
                LoginChallenge.token_digest == digest
            )
        ).one_or_none()
        if reference is None:
            return None
        identity, row, factor = self._locked_id(reference.id, reference.user_id)
        clock = _clock(self.session)  # Wall clock after ALL lock waits, never now().
        if (
            not self._valid(
                identity, row, factor, clock, digest=digest, audience=audience, status=status
            )
            or identity is None
            or row is None
            or factor is None
        ):
            return None
        return identity, row, factor

    @staticmethod
    def _binding(row: LoginChallenge) -> tuple[UUID, UUID, int, int, str, datetime, datetime, str]:
        return (
            row.user_id,
            row.factor_id,
            row.factor_revision,
            row.security_version,
            row.audience,
            row.created_at,
            row.expires_at,
            row.purpose,
        )

    def _fence(
        self,
        challenge_id: UUID,
        binding: tuple[UUID, UUID, int, int, str, datetime, datetime, str],
        *,
        digest: str,
        status: str,
        verified_at: datetime | None,
        after_write: bool = False,
    ) -> None:
        self.session.flush()
        identity, row, factor = self._locked_id(challenge_id, binding[0])
        clock = _clock(self.session)
        if (
            not self._valid(
                identity,
                row,
                factor,
                clock,
                digest=digest,
                audience=Audience(binding[4]),
                status=status,
                after_write=after_write,
            )
            or row is None
            or self._binding(row) != binding
            or row.verified_at != verified_at
        ):
            raise PermissionError("login_challenge_denied")

    def prove(
        self, *, token: str, audience: Audience, code: str, request_id: UUID
    ) -> LoginProofIssued | None:
        require_transaction(self.session)
        audience = Audience(audience)
        authority = self._lookup(token, audience, "pending")
        if authority is None:
            return None
        _, row, factor = authority
        binding = self._binding(row)
        challenge_id = row.id
        clock = _clock(self.session)
        try:
            secret = self.protector.open(factor.sealed_secret or "", f"mfa-seed:{factor.id}")
            counter = totp_counter(secret, code, clock.timestamp())
        except ValueError:
            # Broken ciphertext or invalid seed is unavailable evidence, not a guess.
            return None
        if counter is None or counter <= factor.last_counter:
            with self.session.begin_nested():
                if factor.locked_until is not None and factor.locked_until <= clock:
                    factor.attempts = 0
                    factor.locked_until = None
                row.attempts += 1
                factor.attempts = min(5, factor.attempts + 1)
                if factor.attempts >= 5:
                    factor.locked_until = clock + timedelta(minutes=5)
                self.session.flush()
                self._effects(row, "login.verification_denied", request_id, success=False)
                self._fence(
                    challenge_id,
                    binding,
                    digest=self.protector.digest(token, "login-token"),
                    status="pending",
                    verified_at=None,
                    after_write=True,
                )
            return None  # Caller commits denial counts; no exception through its savepoint.
        proof_secret = token_urlsafe(32)
        digest = self.protector.digest(proof_secret, "login-token")
        with self.session.begin_nested():
            row.status = "proved"
            row.verified_at = clock
            row.token_digest = digest
            factor.last_counter = counter
            factor.attempts = 0
            factor.locked_until = None
            self.session.flush()
            self._effects(row, "login.proved", request_id)
            self._fence(challenge_id, binding, digest=digest, status="proved", verified_at=clock)
        return LoginProofIssued(challenge_id, binding[6], SecretStr(proof_secret))

    def inspect(self, *, token: str, audience: Audience) -> ProvedLogin:
        """Read current proved evidence under its existing locks and deadline."""
        require_transaction(self.session)
        audience = Audience(audience)
        authority = self._lookup(token, audience, "proved")
        if authority is None:
            raise PermissionError("login_challenge_denied")
        _, row, _ = authority
        if row.verified_at is None:
            raise PermissionError("login_challenge_denied")
        return ProvedLogin(
            row.id,
            row.user_id,
            audience,
            row.security_version,
            row.factor_id,
            row.factor_revision,
            row.verified_at,
            row.expires_at,
            self.purpose,
        )

    def consume[T](
        self,
        *,
        token: str,
        audience: Audience,
        request_id: UUID,
        consumer: Callable[[ProvedLogin], T],
    ) -> T:
        """Consume once through a trusted command; never choose an issuer implicitly.

        The consumer must use this session/transaction and avoid external effects.
        Outer composition must acquire earlier owner locks (e.g. current legal
        publication) before calling consume, preserving publication → identity
        ordering. This service deliberately performs no legal/grant selection.
        Locks survive nested-command rollback; callers may safely catch a denial
        and commit their outer transaction without leaking partial command state.
        """
        require_transaction(self.session)
        audience = Audience(audience)
        authority = self._lookup(token, audience, "proved")
        if authority is None:
            raise PermissionError("login_challenge_denied")
        _, row, _ = authority
        if row.verified_at is None:
            raise PermissionError("login_challenge_denied")
        binding, verified_at, digest = self._binding(row), row.verified_at, row.token_digest
        challenge_id = row.id
        evidence = ProvedLogin(
            challenge_id,
            row.user_id,
            audience,
            row.security_version,
            row.factor_id,
            row.factor_revision,
            verified_at,
            row.expires_at,
            self.purpose,
        )
        with self.session.begin_nested():
            self._fence(
                challenge_id, binding, digest=digest, status="proved", verified_at=verified_at
            )
            consumed_at = _clock(self.session)
            row.status = "consumed"  # Prevent recursive consumption by the trusted consumer.
            row.consumed_at = consumed_at
            self.session.flush()
            self._fence(
                challenge_id, binding, digest=digest, status="consumed", verified_at=verified_at
            )
            result = consumer(evidence)
            self.session.flush()
            self._effects(row, "login.consumed", request_id)
            self._fence(
                challenge_id, binding, digest=digest, status="consumed", verified_at=verified_at
            )
        return result
