"""Versioned pepper + Argon2id credentials under real session/TOTP evidence.

Failed guesses return denial results and belong to the caller's transaction.
Transport must commit these results before returning a denial response. This
module does not issue sessions, consume MFA recovery codes or authorize money.
"""

import hashlib
import hmac
import math
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.contracts import get_legal_policy
from uvse_api.domains.iam.contracts import AuthenticatedActor, SessionPurpose
from uvse_api.domains.iam.credentials.passwords import hash_password, verify_password
from uvse_api.domains.iam.credentials.service import verify_identity_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof, RecoveryBundle
from uvse_api.domains.iam.mfa.service import MfaService
from uvse_api.domains.iam.onboarding.subject import lock_onboarding_subject
from uvse_api.domains.iam.profiles.service import read_profile
from uvse_api.domains.iam.sessions.former_member import require_recent_former_member_totp
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import _clock, live_session, matches_actor
from uvse_api.domains.iam.wallet_pin.contracts import PinSnapshot
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue


def validate_pin(pin: str, confirmation: str) -> None:
    if (
        not re.fullmatch(r"[0-9]{6}", pin)
        or not re.fullmatch(r"[0-9]{6}", confirmation)
        or not hmac.compare_digest(pin, confirmation)
    ):
        raise ValueError("wallet_pin_invalid")


@dataclass(frozen=True, slots=True)
class PinReplacementProof:
    factor_id: UUID
    factor_revision: int
    counter: int
    verified_at: datetime
    security_version: int
    bundle_id: UUID


class PinService:
    def __init__(
        self,
        session: Session,
        mfa: MfaService,
        *,
        peppers: dict[str, SecretStr],
        active_pepper_version: str,
    ) -> None:
        if active_pepper_version not in peppers or any(
            not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", version)
            or len(key.get_secret_value().encode()) < 32
            for version, key in peppers.items()
        ):
            raise ValueError("wallet_pin_configuration_required")
        self.session, self.mfa = session, mfa
        self._peppers = dict(peppers)
        self._active_pepper_version = active_pepper_version

    def _digest(self, user_id: UUID, pin: str, version: str) -> str:
        key = self._peppers.get(version)
        if key is None:
            raise ValueError("wallet_pin_key_unavailable")
        # Domain separation and a fixed-width UUID bind an extracted hash to its subject.
        return hmac.new(
            key.get_secret_value().encode(),
            b"uvse.wallet-pin.v1\0" + user_id.bytes + b"\0" + pin.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()

    def _subject(self, actor: AuthenticatedActor, *, onboarding: bool = False) -> Identity:
        require_transaction(self.session)
        policy = get_legal_policy(self.session)
        try:
            policy.current_documents()  # Lock order: legal → identity → session → factor → PIN.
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
        if (
            identity is None
            or record is None
            or live_session(self.session, actor.session_id, now=clock) is None
            or not matches_actor(record, actor)
            or record.purpose != SessionPurpose.BUSINESS
            or identity.status != "active"
            or identity.activated_at is None
            or identity.activated_at > clock
        ):
            raise PermissionError("wallet_pin_subject_denied")
        return identity

    def _security(self, actor: AuthenticatedActor) -> None:
        if not self.mfa.require_recent(actor):
            raise PermissionError("wallet_pin_security_required")
        status = self.mfa.snapshot(actor.user_id)
        if not status.totp_verified or not status.recovery_codes_acknowledged:
            raise PermissionError("wallet_pin_security_required")

    def _row(self, user_id: UUID, *, lock: bool = True) -> WalletPin | None:
        query = select(WalletPin).where(WalletPin.user_id == user_id)
        if lock:
            query = query.with_for_update()
        return self.session.scalar(query.execution_options(populate_existing=True))

    def _effects(
        self,
        user_id: UUID,
        action: str,
        request_id: UUID,
        *,
        success: bool = True,
    ) -> None:
        audit = append_audit(
            self.session,
            actor_type="user",
            actor_id=user_id,
            action=action,
            resource_type="wallet_pin",
            resource_id=user_id,
            request_id=request_id,
            outcome="success" if success else "denied",
        )
        enqueue(
            self.session,
            audit=audit,
            event_type=action,
            resource_type="wallet_pin",
            resource_id=user_id,
        )

    def snapshot(self, user_id: UUID) -> PinSnapshot:
        """Internal safe reader; transport must derive UUID from the proved subject."""
        row = self._row(user_id, lock=False)
        if row is None:
            return PinSnapshot(False, 0, 5, 0)
        clock = _clock(self.session)
        retry = (
            max(0, math.ceil((row.locked_until - clock).total_seconds()))
            if row.locked_until is not None
            else 0
        )
        remaining = 5 if row.locked_until is not None and retry == 0 else 5 - row.failed_attempts
        return PinSnapshot(True, row.revision, remaining, retry)

    def _attempt(
        self,
        actor: AuthenticatedActor,
        row: WalletPin,
        pin: str,
        request_id: UUID,
        *,
        security: bool = False,
    ) -> bool:
        def recheck() -> None:
            self._subject(actor)
            if security:
                self._security(actor)

        return self._attempt_proved(actor.user_id, row, pin, request_id, recheck=recheck)

    def _attempt_proved(
        self,
        user_id: UUID,
        row: WalletPin,
        pin: str,
        request_id: UUID,
        *,
        recheck: Callable[[], None],
    ) -> bool:
        clock = _clock(self.session)  # Always sample after the row lock.
        if row.locked_until is not None and row.locked_until > clock:
            return False
        # Malformed guesses still use bounded hash work and count against the same limit.
        candidate = pin if re.fullmatch(r"[0-9]{6}", pin) else "invalid"
        correct = verify_password(
            row.password_hash, self._digest(user_id, candidate, row.pepper_version)
        )
        recheck()
        clock = _clock(self.session)
        with self.session.begin_nested():
            if row.locked_until is not None:
                row.failed_attempts = 0
                row.locked_until = None
            row.updated_at = clock
            if correct:
                row.failed_attempts = 0
                action = "wallet_pin.verified"
            else:
                row.failed_attempts += 1
                if row.failed_attempts == 5:
                    row.locked_until = clock + timedelta(minutes=15)
                action = (
                    "wallet_pin.locked" if row.locked_until else "wallet_pin.verification_failed"
                )
            self.session.flush()
            self._effects(user_id, action, request_id, success=correct)
            recheck()
        return correct

    def create(
        self, actor: AuthenticatedActor, *, pin: str, confirmation: str, request_id: UUID
    ) -> PinSnapshot | None:
        validate_pin(pin, confirmation)
        self._subject(actor, onboarding=True)
        if read_profile(self.session, user_id=actor.user_id) is None:
            raise ValueError("wallet_pin_profile_required")
        self._security(actor)  # Acquire factor before PIN; only actual same-session TOTP works.
        row = self._row(actor.user_id)
        self._security(actor)  # A lock wait may outlive the proof.
        if row is not None:
            return (
                self.snapshot(actor.user_id)
                if self._attempt(actor, row, pin, request_id, security=True)
                else None
            )
        encoded = hash_password(self._digest(actor.user_id, pin, self._active_pepper_version))
        self._security(actor)
        clock = _clock(self.session)
        with self.session.begin_nested():
            self.session.add(
                WalletPin(
                    user_id=actor.user_id,
                    password_hash=encoded,
                    pepper_version=self._active_pepper_version,
                    revision=1,
                    failed_attempts=0,
                    created_at=clock,
                    updated_at=clock,
                )
            )
            self.session.flush()
            self._effects(actor.user_id, "wallet_pin.created", request_id)
            self._security(actor)
        return self.snapshot(actor.user_id)

    def verify(self, actor: AuthenticatedActor, *, pin: str, request_id: UUID) -> bool:
        self._subject(actor)
        row = self._row(actor.user_id)
        self._subject(actor)
        return self._attempt(actor, row, pin, request_id) if row is not None else False

    def verify_former_member_late_payout(
        self, record: IdentitySession, *, pin: str, request_id: UUID
    ) -> bool:
        """Use the same secret and lockout only in the restricted late-credit request."""

        def recheck() -> None:
            require_recent_former_member_totp(
                self.session, session_id=record.id, user_id=record.user_id
            )

        recheck()
        row = self._row(record.user_id)
        return (
            self._attempt_proved(record.user_id, row, pin, request_id, recheck=recheck)
            if row is not None
            else False
        )

    def _business(self, actor: AuthenticatedActor) -> Identity:
        if actor.purpose != SessionPurpose.BUSINESS:
            raise PermissionError("wallet_pin_subject_denied")
        identity = self._subject(actor)
        self._security(actor)
        return identity

    def capture_replacement_proof(self, actor: AuthenticatedActor) -> PinReplacementProof:
        """Retain proved evidence across the intentional security-version change."""
        self._business(actor)
        proof = self.session.get(MfaSessionProof, actor.session_id, populate_existing=True)
        factor = self.session.scalar(
            select(MfaFactor)
            .where(MfaFactor.user_id == actor.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        status = self.mfa.snapshot(actor.user_id)
        if proof is None or factor is None or status.recovery_bundle_id is None:
            raise PermissionError("wallet_pin_security_required")
        return PinReplacementProof(
            factor.id,
            factor.revision,
            factor.last_counter,
            proof.verified_at,
            proof.security_version,
            status.recovery_bundle_id,
        )

    def validate_replacement_proof(
        self, actor: AuthenticatedActor, fence: PinReplacementProof
    ) -> None:
        identity = self._subject(actor)
        proof = self.session.get(MfaSessionProof, actor.session_id, populate_existing=True)
        factor = self.session.get(MfaFactor, fence.factor_id, populate_existing=True)
        bundle = self.session.get(RecoveryBundle, fence.bundle_id, populate_existing=True)
        clock = _clock(self.session)
        if (
            identity.security_version != fence.security_version + 1
            or proof is None
            or proof.user_id != actor.user_id
            or proof.audience != actor.audience
            or proof.method != "totp"
            or proof.security_version != fence.security_version
            or proof.factor_id != fence.factor_id
            or proof.factor_revision != fence.factor_revision
            or proof.verified_at != fence.verified_at
            or not fence.verified_at <= clock < fence.verified_at + timedelta(seconds=300)
            or factor is None
            or factor.user_id != actor.user_id
            or factor.state != "verified"
            or factor.revision != fence.factor_revision
            or factor.last_counter != fence.counter
            or bundle is None
            or bundle.user_id != actor.user_id
            or bundle.factor_id != fence.factor_id
            or bundle.factor_revision != fence.factor_revision
            or bundle.acknowledged_at is None
            or bundle.invalidated_at is not None
        ):
            raise PermissionError("wallet_pin_security_required")

    def _replace(
        self,
        actor: AuthenticatedActor,
        identity: Identity,
        row: WalletPin,
        pin: str,
        action: str,
        request_id: UUID,
    ) -> None:
        encoded = hash_password(self._digest(actor.user_id, pin, self._active_pepper_version))
        fence = self.capture_replacement_proof(actor)
        clock = _clock(self.session)
        record = self.session.get(IdentitySession, actor.session_id, populate_existing=True)
        if record is None:
            raise PermissionError("wallet_pin_subject_denied")
        row.password_hash = encoded
        row.pepper_version = self._active_pepper_version
        row.failed_attempts = 0
        row.locked_until = None
        row.revision += 1
        row.updated_at = clock
        identity.security_version += 1
        record.security_version = identity.security_version
        self.session.flush()
        self._effects(actor.user_id, action, request_id)
        # The acting bearer survives; prior proofs and other bearers are stale.
        self.validate_replacement_proof(actor, fence)

    def change(
        self,
        actor: AuthenticatedActor,
        *,
        old_pin: str,
        new_pin: str,
        confirmation: str,
        request_id: UUID,
    ) -> bool:
        validate_pin(new_pin, confirmation)
        identity = self._business(actor)
        row = self._row(actor.user_id)
        self._security(actor)
        if row is None:
            raise ValueError("wallet_pin_unavailable")
        with self.session.begin_nested():
            if not self._attempt(actor, row, old_pin, request_id, security=True):
                return False
            self._replace(actor, identity, row, new_pin, "wallet_pin.changed", request_id)
        return True

    def reset(
        self,
        actor: AuthenticatedActor,
        *,
        password: str,
        new_pin: str,
        confirmation: str,
        request_id: UUID,
    ) -> bool:
        validate_pin(new_pin, confirmation)
        identity = self._business(actor)
        row = self._row(actor.user_id)
        self._security(actor)
        if row is None:
            raise ValueError("wallet_pin_unavailable")
        if (
            verify_identity_password(self.session, email=identity.email, password=password)
            != identity.id
        ):
            self._security(actor)
            with self.session.begin_nested():
                self._effects(actor.user_id, "wallet_pin.reset_denied", request_id, success=False)
                self._security(actor)
            return False
        with self.session.begin_nested():
            self._replace(actor, identity, row, new_pin, "wallet_pin.reset", request_id)
        return True
