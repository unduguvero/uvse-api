"""Verified authenticator evidence is bound to the actual live subject and session.

All writes, including failed guesses, belong to the caller's transaction. Wrong
codes return a denial result; transport must commit it rather than raise through
its command savepoint. This service never issues business sessions.
"""

import hmac
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from secrets import token_urlsafe
from typing import TYPE_CHECKING
from uuid import UUID, uuid4

import pyotp
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.contracts import get_legal_policy
from uvse_api.domains.iam.contracts import AuthenticatedActor, SessionPurpose
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import (
    MfaFactor,
    MfaSessionProof,
    RecoveryBundle,
    RecoveryCode,
)
from uvse_api.domains.iam.onboarding.subject import lock_onboarding_subject
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import _clock, live_session, matches_actor
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.security.proofs import ProofProtector

if TYPE_CHECKING:
    from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion

TOTP_ISSUER = "UVSE"


@dataclass(frozen=True, slots=True)
class EnrollmentIssued:
    id: UUID
    expires_at: datetime
    secret: SecretStr = field(repr=False)
    otpauth_uri: SecretStr = field(repr=False)


@dataclass(frozen=True, slots=True)
class RecoveryIssued:
    id: UUID
    codes: tuple[SecretStr, ...] = field(repr=False)


@dataclass(frozen=True, slots=True)
class MfaSnapshot:
    totp_verified: bool
    recovery_codes_acknowledged: bool
    revision: int
    factor_id: UUID | None
    recovery_bundle_id: UUID | None
    recovery_remaining: int


def new_totp_provisioning_uri(secret: str, account_name: str) -> SecretStr:
    uri = pyotp.TOTP(secret).provisioning_uri(name=account_name, issuer_name=TOTP_ISSUER)
    return SecretStr(uri)


def totp_counter(secret: str, code: str, timestamp: float, *, digits: int = 6) -> int | None:
    """Find the accepted RFC 6238 counter using PyOTP, never just a boolean proof.

    The database stores the consumed counter so a code cannot be accepted twice.
    The greatest matching counter wins in the rare adjacent-value collision case.
    """
    if digits not in {6, 8} or not re.fullmatch(rf"[0-9]{{{digits}}}", code):
        return None
    counter = int(timestamp) // 30
    otp = pyotp.TOTP(secret, digits=digits, interval=30)
    for candidate in (counter + 1, counter, counter - 1):
        if candidate >= 0 and hmac.compare_digest(otp.at(candidate * 30), code):
            return candidate
    return None


def _read_bundle(session: Session, factor: MfaFactor) -> RecoveryBundle | None:
    return session.scalar(
        select(RecoveryBundle)
        .where(
            RecoveryBundle.user_id == factor.user_id,
            RecoveryBundle.factor_id == factor.id,
            RecoveryBundle.factor_revision == factor.revision,
            RecoveryBundle.invalidated_at.is_(None),
        )
        .order_by(RecoveryBundle.created_at.desc(), RecoveryBundle.id)
        .limit(1)
        .execution_options(populate_existing=True)
    )


class MfaService:
    def __init__(
        self,
        session: Session,
        protector: ProofProtector,
        *,
        recovery_authority: Callable[["OnboardingCompletion"], bool] | None = None,
    ) -> None:
        self.session, self.protector = session, protector
        self.recovery_authority = recovery_authority

    def _subject(self, actor: AuthenticatedActor, *, onboarding: bool = False) -> Identity:
        require_transaction(self.session)
        if actor.purpose == SessionPurpose.ACTIVATION_RECOVERY and not onboarding:
            from uvse_api.domains.iam.onboarding.completion_recovery import lock_recovery_subject

            return lock_recovery_subject(self.session, actor, authority=self.recovery_authority)
        policy = get_legal_policy(self.session)
        try:
            policy.current_documents()  # Lock ordering: publication → identity → session → factor.
        except ValueError as error:
            if str(error) != "legal_unavailable" or actor.purpose == SessionPurpose.ONBOARDING:
                raise
        if onboarding or actor.purpose == SessionPurpose.ONBOARDING:
            pending_identity = lock_onboarding_subject(self.session, actor, require_verified=True)
            if not policy.has_current_consent(actor.user_id):
                raise ValueError("legal_outdated")
            return pending_identity
        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == actor.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        record = self.session.scalar(
            select(IdentitySession)
            .where(IdentitySession.id == actor.session_id, IdentitySession.user_id == actor.user_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        clock = _clock(self.session)
        pair = live_session(self.session, actor.session_id, now=clock)
        if (
            identity is None
            or record is None
            or pair is None
            or not matches_actor(record, actor)
            or record.purpose != SessionPurpose.BUSINESS
            or identity.status != "active"
            or identity.activated_at is None
            or identity.activated_at > clock
        ):
            raise PermissionError("mfa_subject_denied")
        return identity

    def _factor(self, user_id: UUID, *, lock: bool = True) -> MfaFactor | None:
        query = select(MfaFactor).where(MfaFactor.user_id == user_id)
        if lock:
            query = query.with_for_update()
        return self.session.scalar(query.execution_options(populate_existing=True))

    def _actor_factor(
        self, actor: AuthenticatedActor, *, onboarding: bool = False
    ) -> tuple[Identity, MfaFactor | None]:
        self._subject(actor, onboarding=onboarding)
        factor = self._factor(actor.user_id)
        # The factor lock may have waited beyond the session lifetime. Recheck
        # before both successful commands and denial branches that persist guesses.
        identity = self._subject(actor, onboarding=onboarding)
        return identity, factor

    def _bundle(self, factor: MfaFactor) -> RecoveryBundle | None:
        return _read_bundle(self.session, factor)

    def _effects(
        self,
        actor: AuthenticatedActor,
        action: str,
        resource_id: UUID,
        request_id: UUID,
        *,
        success: bool = True,
    ) -> None:
        audit = append_audit(
            self.session,
            actor_type="user",
            actor_id=actor.user_id,
            action=action,
            resource_type="mfa_factor",
            resource_id=resource_id,
            request_id=request_id,
            outcome="success" if success else "denied",
        )
        enqueue(
            self.session,
            audit=audit,
            event_type=action,
            resource_type="mfa_factor",
            resource_id=resource_id,
        )

    def _proof(
        self,
        actor: AuthenticatedActor,
        identity: Identity,
        factor: MfaFactor,
        clock: datetime,
        *,
        recovery_bundle_id: UUID | None = None,
    ) -> None:
        row = self.session.get(MfaSessionProof, actor.session_id, populate_existing=True)
        if row is None:
            row = MfaSessionProof(session_id=actor.session_id)
            self.session.add(row)
        row.user_id = actor.user_id
        row.factor_id = factor.id
        row.factor_revision = factor.revision
        row.security_version = identity.security_version
        row.audience = actor.audience.value
        row.method = "recovery" if recovery_bundle_id is not None else "totp"
        row.recovery_bundle_id = recovery_bundle_id
        row.verified_at = clock
        self.session.flush()

    def _recovery(
        self, actor: AuthenticatedActor, factor: MfaFactor, request_id: UUID
    ) -> RecoveryIssued:
        clock = _clock(self.session)
        for old in self.session.scalars(
            select(RecoveryBundle)
            .where(RecoveryBundle.user_id == actor.user_id, RecoveryBundle.invalidated_at.is_(None))
            .with_for_update()
            .execution_options(populate_existing=True)
        ):
            old.invalidated_at = clock
        bundle = RecoveryBundle(
            id=uuid4(),
            user_id=actor.user_id,
            factor_id=factor.id,
            factor_revision=factor.revision,
            created_at=clock,
        )
        self.session.add(bundle)
        self.session.flush()
        codes = tuple(token_urlsafe(18) for _ in range(10))
        for value in codes:
            self.session.add(
                RecoveryCode(
                    bundle_id=bundle.id,
                    digest=self.protector.digest(value, f"mfa-recovery:{bundle.id}"),
                )
            )
        self._effects(actor, "mfa.recovery_generated", factor.id, request_id)
        self.session.flush()
        return RecoveryIssued(bundle.id, tuple(SecretStr(value) for value in codes))

    def start(self, actor: AuthenticatedActor, *, request_id: UUID) -> EnrollmentIssued:
        identity, factor = self._actor_factor(actor, onboarding=True)
        clock = _clock(self.session)
        if factor is not None:
            if factor.state == "verified":
                raise ValueError("mfa_already_configured")
            if factor.created_at + timedelta(seconds=60) > clock:
                raise ValueError("mfa_cooldown")
        secret = pyotp.random_base32()
        with self.session.begin_nested():
            if factor is None:
                factor = MfaFactor(
                    id=uuid4(),
                    user_id=actor.user_id,
                    enrollment_session_id=actor.session_id,
                    revision=1,
                )
                self.session.add(factor)
            else:
                factor.revision += 1
            factor.enrollment_id = uuid4()
            factor.enrollment_session_id = actor.session_id
            factor.state = "pending"
            factor.created_at = clock
            factor.expires_at = clock + timedelta(minutes=10)
            factor.verified_at = None
            factor.last_counter = -1
            factor.attempts = 0
            factor.locked_until = None
            factor.sealed_secret = self.protector.seal(secret, f"mfa-seed:{factor.id}")
            self.session.flush()
            self._effects(actor, "mfa.enrollment_started", factor.id, request_id)
            self._subject(actor, onboarding=True)
        return EnrollmentIssued(
            factor.enrollment_id,
            factor.expires_at,
            SecretStr(secret),
            new_totp_provisioning_uri(secret, identity.email),
        )

    def cancel(self, actor: AuthenticatedActor, *, enrollment_id: UUID, request_id: UUID) -> bool:
        _, factor = self._actor_factor(actor, onboarding=True)
        if (
            factor is None
            or factor.enrollment_id != enrollment_id
            or factor.enrollment_session_id != actor.session_id
        ):
            raise PermissionError("mfa_enrollment_denied")
        if factor.state == "cancelled":
            return False
        if factor.state != "pending":
            raise ValueError("mfa_already_configured")
        with self.session.begin_nested():
            factor.state = "cancelled"
            factor.sealed_secret = None
            factor.revision += 1
            self.session.flush()
            self._effects(actor, "mfa.enrollment_cancelled", factor.id, request_id)
            self._subject(actor, onboarding=True)
        return True

    def _failure(
        self,
        actor: AuthenticatedActor,
        factor: MfaFactor,
        request_id: UUID,
        *,
        enrollment: bool = False,
    ) -> None:
        with self.session.begin_nested():
            clock = _clock(self.session)
            if not enrollment and factor.locked_until is not None and factor.locked_until <= clock:
                factor.attempts = 0
                factor.locked_until = None
            factor.attempts = min(5, factor.attempts + 1)
            if factor.attempts >= 5:
                if enrollment:
                    factor.state = "cancelled"
                    factor.sealed_secret = None
                    factor.revision += 1
                else:
                    factor.locked_until = clock + timedelta(minutes=5)
            self.session.flush()
            self._effects(actor, "mfa.verification_denied", factor.id, request_id, success=False)
            self._subject(actor, onboarding=enrollment)

    def confirm(
        self, actor: AuthenticatedActor, *, enrollment_id: UUID, code: str, request_id: UUID
    ) -> RecoveryIssued | None:
        identity, factor = self._actor_factor(actor, onboarding=True)
        clock = _clock(self.session)
        if (
            factor is None
            or factor.enrollment_id != enrollment_id
            or factor.state != "pending"
            or factor.enrollment_session_id != actor.session_id
        ):
            return None
        if factor.expires_at <= clock:
            with self.session.begin_nested():
                factor.state = "cancelled"
                factor.sealed_secret = None
                factor.revision += 1
                self.session.flush()
                self._effects(actor, "mfa.enrollment_expired", factor.id, request_id)
                self._subject(actor, onboarding=True)
            return None
        secret = self.protector.open(factor.sealed_secret or "", f"mfa-seed:{factor.id}")
        counter = totp_counter(secret, code, clock.timestamp())
        if counter is None or counter <= factor.last_counter:
            self._failure(actor, factor, request_id, enrollment=True)
            return None
        with self.session.begin_nested():
            factor.state = "verified"
            factor.verified_at = clock
            factor.last_counter = counter
            factor.attempts = 0
            factor.revision += 1
            self.session.flush()
            self._proof(actor, identity, factor, clock)
            result = self._recovery(actor, factor, request_id)
            self._effects(actor, "mfa.enrollment_verified", factor.id, request_id)
            self._subject(actor, onboarding=True)
        return result

    def prove(self, actor: AuthenticatedActor, *, code: str, request_id: UUID) -> bool:
        identity, factor = self._actor_factor(actor)
        clock = _clock(self.session)
        if factor is None or factor.state != "verified":
            return False
        if factor.locked_until is not None and factor.locked_until > clock:
            return False
        secret = self.protector.open(factor.sealed_secret or "", f"mfa-seed:{factor.id}")
        counter = totp_counter(secret, code, clock.timestamp())
        if counter is None or counter <= factor.last_counter:
            self._failure(actor, factor, request_id)
            return False
        with self.session.begin_nested():
            factor.last_counter = counter
            factor.attempts = 0
            factor.locked_until = None
            self.session.flush()
            self._proof(actor, identity, factor, clock)
            self._effects(actor, "mfa.proved", factor.id, request_id)
            self._subject(actor)
        return True

    def require_recent(
        self, actor: AuthenticatedActor, *, max_age_seconds: int = 300, allow_recovery: bool = False
    ) -> bool:
        if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 300:
            raise ValueError("mfa_freshness_invalid")
        identity, factor = self._actor_factor(actor)
        proof = self.session.get(MfaSessionProof, actor.session_id, populate_existing=True)
        clock = _clock(self.session)
        if (
            factor is None
            or factor.state != "verified"
            or proof is None
            or proof.user_id != actor.user_id
            or proof.audience != actor.audience
            or proof.security_version != identity.security_version
            or proof.factor_id != factor.id
            or proof.factor_revision != factor.revision
            or not proof.verified_at
            <= clock
            < proof.verified_at + timedelta(seconds=max_age_seconds)
        ):
            return False
        if proof.method == "totp":
            return True
        bundle = self._bundle(factor)
        return bool(
            allow_recovery
            and proof.method == "recovery"
            and bundle is not None
            and bundle.id == proof.recovery_bundle_id
            and bundle.acknowledged_at is not None
        )

    def acknowledge_recovery(
        self, actor: AuthenticatedActor, *, bundle_id: UUID, request_id: UUID
    ) -> bool:
        if actor.purpose == SessionPurpose.ACTIVATION_RECOVERY:
            raise PermissionError("mfa_subject_denied")
        self._subject(actor)
        if not self.require_recent(actor):
            raise PermissionError("mfa_recent_proof_required")
        factor = self._factor(actor.user_id)
        bundle = self._bundle(factor) if factor is not None else None
        if factor is None or bundle is None or bundle.id != bundle_id:
            raise ValueError("mfa_recovery_bundle_unavailable")
        if bundle.acknowledged_at is not None:
            return False
        with self.session.begin_nested():
            bundle.acknowledged_at = _clock(self.session)
            self.session.flush()
            self._effects(actor, "mfa.recovery_acknowledged", factor.id, request_id)
            if not self.require_recent(actor):
                raise PermissionError("mfa_recent_proof_required")
        return True

    def regenerate_recovery(self, actor: AuthenticatedActor, *, request_id: UUID) -> RecoveryIssued:
        if actor.purpose == SessionPurpose.ACTIVATION_RECOVERY:
            raise PermissionError("mfa_subject_denied")
        self._subject(actor)
        if not self.require_recent(actor):
            raise PermissionError("mfa_recent_proof_required")
        factor = self._factor(actor.user_id)
        if factor is None or factor.state != "verified":
            raise ValueError("mfa_unavailable")
        with self.session.begin_nested():
            result = self._recovery(actor, factor, request_id)
            if not self.require_recent(actor):
                raise PermissionError("mfa_recent_proof_required")
        return result

    def consume_recovery(self, actor: AuthenticatedActor, *, code: str, request_id: UUID) -> bool:
        if actor.purpose == SessionPurpose.ACTIVATION_RECOVERY:
            raise PermissionError("mfa_subject_denied")
        identity, factor = self._actor_factor(actor)
        clock = _clock(self.session)
        if factor is None or factor.state != "verified":
            return False
        if factor.locked_until is not None and factor.locked_until > clock:
            return False
        bundle = self._bundle(factor)
        if bundle is None or bundle.acknowledged_at is None:
            return False
        row = None
        if re.fullmatch(r"[A-Za-z0-9_-]{24}", code):
            digest = self.protector.digest(code, f"mfa-recovery:{bundle.id}")
            row = self.session.scalar(
                select(RecoveryCode)
                .where(
                    RecoveryCode.bundle_id == bundle.id,
                    RecoveryCode.digest == digest,
                    RecoveryCode.consumed_at.is_(None),
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        # The single-use recovery row may itself wait; no denial or proof may
        # outlive the live session that authorized reading the recovery bundle.
        self._subject(actor)
        if row is None:
            self._failure(actor, factor, request_id)
            return False
        with self.session.begin_nested():
            consumed_at = _clock(self.session)
            row.consumed_at = consumed_at
            factor.attempts = 0
            factor.locked_until = None
            self.session.flush()
            self._proof(actor, identity, factor, consumed_at, recovery_bundle_id=bundle.id)
            self._effects(actor, "mfa.recovery_consumed", factor.id, request_id)
            self._subject(actor)
        return True

    def snapshot(self, user_id: UUID) -> MfaSnapshot:
        return read_mfa_snapshot(self.session, user_id)


def read_mfa_snapshot(session: Session, user_id: UUID) -> MfaSnapshot:
    """Internal safe evidence reader; transport must prove the requested subject."""
    factor = session.scalar(
        select(MfaFactor)
        .where(MfaFactor.user_id == user_id)
        .execution_options(populate_existing=True)
    )
    if factor is None:
        return MfaSnapshot(False, False, 0, None, None, 0)
    bundle = _read_bundle(session, factor) if factor.state == "verified" else None
    remaining = (
        len(
            list(
                session.scalars(
                    select(RecoveryCode.id).where(
                        RecoveryCode.bundle_id == bundle.id, RecoveryCode.consumed_at.is_(None)
                    )
                )
            )
        )
        if bundle
        else 0
    )
    return MfaSnapshot(
        factor.state == "verified",
        bundle is not None and bundle.acknowledged_at is not None,
        factor.revision,
        factor.id,
        bundle.id if bundle else None,
        remaining,
    )
