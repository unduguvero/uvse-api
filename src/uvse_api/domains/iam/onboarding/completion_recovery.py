"""Short recovery of a lost activation response, never a returning-user login.

Start requires the exact original revoked confirmation bearer, its scoped
confirmation key and the owner's password. A newly issued restricted session
must consume a new authenticator counter before any replacement business bearer
is issued. Only issuance IDs are retained; no bearer can be replayed from storage.
"""

import hashlib
import hmac
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.contracts import get_legal_policy
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, SessionPurpose
from uvse_api.domains.iam.credentials.service import verify_identity_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.mfa.service import MfaService
from uvse_api.domains.iam.onboarding.activation import confirmation_key_digest
from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
from uvse_api.domains.iam.onboarding.completion_recovery_models import (
    CompletionRecoveryChallenge,
    CompletionSessionIssuance,
)
from uvse_api.domains.iam.sessions.business import fence_business_pair
from uvse_api.domains.iam.sessions.business_contracts import IssuedBusinessSession
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.revocation import revoke_locked_sessions
from uvse_api.domains.iam.sessions.service import _clock, live_session, matches_actor
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.security.proofs import ProofProtector

type CompletionAuthority = Callable[[OnboardingCompletion], bool]


@dataclass(frozen=True, slots=True)
class RecoveryStarted:
    challenge_id: UUID
    session_id: UUID
    expires_at: datetime
    token: SecretStr = field(repr=False)


@dataclass(frozen=True, slots=True)
class CompletionRecovered:
    receipt_id: UUID
    issued: IssuedBusinessSession


def _publication(session: Session) -> None:
    try:
        get_legal_policy(session).current_documents()
    except ValueError as error:
        # Existing active users can secure their account during legal downtime.
        if str(error) != "legal_unavailable":
            raise


def _completion_subject(
    session: Session, receipt: OnboardingCompletion, authority: CompletionAuthority
) -> Identity:
    """The delegate acquires sorted issuer/subject locks before our subject lock."""
    require_transaction(session)
    _publication(session)
    if not authority(receipt):
        raise PermissionError("completion_recovery_denied")
    identity = session.scalar(
        select(Identity)
        .where(Identity.id == receipt.user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    original = session.scalar(
        select(IdentitySession)
        .where(IdentitySession.id == receipt.confirmation_session_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    clock = _clock(session)
    if (
        identity is None
        or identity.status != "active"
        or identity.activated_at is None
        or identity.activated_at > clock
        or identity.security_version != receipt.security_version
        or not receipt.completed_at <= clock < receipt.completed_at + timedelta(minutes=10)
        or original is None
        or original.user_id != receipt.user_id
        or original.audience != receipt.audience
        or original.purpose != SessionPurpose.ONBOARDING
        or original.revoked_at is None
        or original.security_version + 1 != receipt.security_version
        or original.created_at > receipt.completed_at
    ):
        raise PermissionError("completion_recovery_denied")
    if not authority(receipt):
        raise PermissionError("completion_recovery_denied")
    # The final authority check can itself wait on a retained grant or scope.
    # Sample its expiry fence after that wait, rather than reuse the earlier clock.
    if not receipt.completed_at <= _clock(session) < receipt.completed_at + timedelta(minutes=10):
        raise PermissionError("completion_recovery_denied")
    return identity


def lock_recovery_subject(
    session: Session,
    actor: AuthenticatedActor,
    *,
    authority: CompletionAuthority | None,
) -> Identity:
    """MFA-only capability for an actual live challenge, denied if unconfigured."""
    require_transaction(session)
    if authority is None or actor.purpose != SessionPurpose.ACTIVATION_RECOVERY:
        raise PermissionError("completion_recovery_denied")
    candidate = session.scalar(
        select(CompletionRecoveryChallenge).where(
            CompletionRecoveryChallenge.session_id == actor.session_id,
            CompletionRecoveryChallenge.user_id == actor.user_id,
        )
    )
    receipt = (
        session.get(OnboardingCompletion, candidate.completion_id, populate_existing=True)
        if candidate is not None
        else None
    )
    if receipt is None or candidate is None:
        raise PermissionError("completion_recovery_denied")
    identity = _completion_subject(session, receipt, authority)
    record = session.scalar(
        select(IdentitySession)
        .where(IdentitySession.id == actor.session_id, IdentitySession.user_id == actor.user_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    challenge = session.scalar(
        select(CompletionRecoveryChallenge)
        .where(CompletionRecoveryChallenge.id == candidate.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    clock = _clock(session)
    pair = live_session(session, actor.session_id, now=clock)
    if (
        record is None
        or challenge is None
        or pair is None
        or not matches_actor(record, actor)
        or record.purpose != SessionPurpose.ACTIVATION_RECOVERY
        or record.assignment_id is not None
        or record.membership_id is not None
        or record.platform_grant_id is not None
        or challenge.user_id != receipt.user_id
        or challenge.user_id != actor.user_id
        or challenge.audience != actor.audience
        or receipt.audience != actor.audience
        or challenge.security_version != receipt.security_version
        or challenge.created_at != record.created_at
        or challenge.expires_at != record.expires_at
        or not challenge.created_at <= clock < challenge.expires_at
        or clock >= receipt.completed_at + timedelta(minutes=10)
        or challenge.consumed_at is not None
        or challenge.cancelled_at is not None
    ):
        raise PermissionError("completion_recovery_denied")
    if not authority(receipt):
        raise PermissionError("completion_recovery_denied")
    clock = _clock(session)
    if clock >= challenge.expires_at or clock >= receipt.completed_at + timedelta(minutes=10):
        raise PermissionError("completion_recovery_denied")
    return identity


class CompletionRecoveryService:
    def __init__(
        self,
        session: Session,
        protector: ProofProtector,
        *,
        authority: CompletionAuthority,
        mfa: MfaService,
    ) -> None:
        self.session, self.protector, self.authority, self.mfa = session, protector, authority, mfa

    def _effects(self, user_id: UUID, action: str, resource_id: UUID, request_id: UUID) -> None:
        audit = append_audit(
            self.session,
            actor_type="user",
            actor_id=user_id,
            action=action,
            resource_type="completion_recovery",
            resource_id=resource_id,
            request_id=request_id,
            outcome="success",
        )
        enqueue(
            self.session,
            audit=audit,
            event_type=action,
            resource_type="completion_recovery",
            resource_id=resource_id,
        )

    def start(
        self,
        *,
        original_confirmation_token: str,
        idempotency_key: str,
        password: str,
        audience: Audience,
        request_id: UUID,
    ) -> RecoveryStarted | None:
        """Transport must rate-limit before this password check, including denials."""
        require_transaction(self.session)
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", original_confirmation_token):
            return None
        original = self.session.scalar(
            select(IdentitySession).where(
                IdentitySession.token_digest
                == hashlib.sha256(original_confirmation_token.encode("ascii")).hexdigest(),
                IdentitySession.purpose == SessionPurpose.ONBOARDING,
                IdentitySession.audience == audience,
            )
        )
        receipt = (
            self.session.scalar(
                select(OnboardingCompletion).where(
                    OnboardingCompletion.confirmation_session_id == original.id,
                    OnboardingCompletion.user_id == original.user_id,
                    OnboardingCompletion.audience == audience,
                )
            )
            if original is not None
            else None
        )
        if receipt is None:
            return None
        try:
            key_digest = confirmation_key_digest(
                self.protector,
                user_id=receipt.user_id,
                audience=audience,
                idempotency_key=idempotency_key,
            )
        except ValueError:
            return None
        if not hmac.compare_digest(receipt.key_digest, key_digest):
            return None
        identity = _completion_subject(self.session, receipt, self.authority)
        if (
            verify_identity_password(self.session, email=identity.email, password=password)
            != identity.id
        ):
            return None
        count = self.session.execute(
            select(func.count())
            .select_from(CompletionRecoveryChallenge)
            .where(CompletionRecoveryChallenge.completion_id == receipt.id)
        ).scalar_one()
        if count >= 5:
            return None
        if (
            self.session.scalar(
                select(CompletionSessionIssuance.id)
                .where(
                    CompletionSessionIssuance.completion_id == receipt.id,
                    CompletionSessionIssuance.user_id == identity.id,
                )
                .limit(1)
            )
            is None
        ):
            raise PermissionError("completion_issuance_unavailable")
        with self.session.begin_nested():
            old = list(
                self.session.scalars(
                    select(CompletionRecoveryChallenge)
                    .where(
                        CompletionRecoveryChallenge.completion_id == receipt.id,
                        CompletionRecoveryChallenge.consumed_at.is_(None),
                        CompletionRecoveryChallenge.cancelled_at.is_(None),
                    )
                    .order_by(CompletionRecoveryChallenge.id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            )
            sessions = list(
                self.session.scalars(
                    select(IdentitySession)
                    .where(
                        IdentitySession.id.in_([row.session_id for row in old]),
                        IdentitySession.user_id == identity.id,
                    )
                    .order_by(IdentitySession.id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
            )
            clock = _clock(self.session)
            for row in old:
                row.cancelled_at = clock
            for record in sessions:
                if record.revoked_at is None:
                    record.revoked_at = clock
            expires_at = min(
                clock + timedelta(minutes=5), receipt.completed_at + timedelta(minutes=10)
            )
            if expires_at <= clock:
                raise PermissionError("completion_recovery_denied")
            secret = token_urlsafe(32)
            record = IdentitySession(
                user_id=identity.id,
                token_digest=hashlib.sha256(secret.encode("ascii")).hexdigest(),
                audience=audience.value,
                purpose=SessionPurpose.ACTIVATION_RECOVERY.value,
                security_version=identity.security_version,
                created_at=clock,
                expires_at=expires_at,
            )
            self.session.add(record)
            self.session.flush()
            challenge = CompletionRecoveryChallenge(
                completion_id=receipt.id,
                user_id=identity.id,
                session_id=record.id,
                audience=audience.value,
                security_version=identity.security_version,
                created_at=clock,
                expires_at=expires_at,
            )
            self.session.add(challenge)
            self.session.flush()
            self._effects(identity.id, "onboarding.recovery_started", challenge.id, request_id)
            _completion_subject(self.session, receipt, self.authority)
            if _clock(self.session) >= expires_at:
                raise PermissionError("completion_recovery_denied")
        return RecoveryStarted(challenge.id, record.id, expires_at, SecretStr(secret))

    def _proof(
        self, actor: AuthenticatedActor, challenge: CompletionRecoveryChallenge
    ) -> MfaSessionProof:
        if not self.mfa.require_recent(actor):
            raise PermissionError("mfa_recent_proof_required")
        proof = self.session.get(MfaSessionProof, actor.session_id, populate_existing=True)
        if proof is None or proof.method != "totp" or proof.verified_at < challenge.created_at:
            raise PermissionError("mfa_recent_proof_required")
        return proof

    def finish(
        self,
        actor: AuthenticatedActor,
        *,
        challenge_id: UUID,
        issuer: Callable[[OnboardingCompletion, UUID | None], IssuedBusinessSession],
        request_id: UUID,
    ) -> CompletionRecovered:
        lock_recovery_subject(self.session, actor, authority=self.authority)
        challenge = self.session.get(
            CompletionRecoveryChallenge, challenge_id, populate_existing=True
        )
        if (
            challenge is None
            or challenge.session_id != actor.session_id
            or challenge.user_id != actor.user_id
        ):
            raise PermissionError("completion_recovery_denied")
        receipt = self.session.get(
            OnboardingCompletion, challenge.completion_id, populate_existing=True
        )
        if receipt is None:
            raise PermissionError("completion_recovery_denied")
        original_proof = self._proof(actor, challenge)
        original_snapshot = (
            original_proof.factor_id,
            original_proof.factor_revision,
            original_proof.security_version,
            original_proof.verified_at,
        )
        proof_deadline = original_proof.verified_at + timedelta(minutes=5)
        challenge_deadline = challenge.expires_at
        mappings = list(
            self.session.scalars(
                select(CompletionSessionIssuance)
                .where(CompletionSessionIssuance.completion_id == receipt.id)
                .order_by(CompletionSessionIssuance.created_at, CompletionSessionIssuance.id)
            )
        )
        records = list(
            self.session.scalars(
                select(IdentitySession)
                .where(IdentitySession.id.in_([row.session_id for row in mappings]))
                .order_by(IdentitySession.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        if not mappings or len(records) != len(mappings):
            raise PermissionError("completion_issuance_unavailable")
        for record in records:
            self._validate_issuance(record, receipt)
        prior_ids = {row.id for row in mappings}
        previous = self._latest_issuance(mappings)
        with self.session.begin_nested():
            clock = _clock(self.session)
            revoke_locked_sessions(self.session, records, clock=clock, reason="security_changed")
            result = issuer(receipt, previous)
            evidence = fence_business_pair(self.session, result)
            self.session.flush()
            after = list(
                self.session.scalars(
                    select(CompletionSessionIssuance).where(
                        CompletionSessionIssuance.completion_id == receipt.id,
                        CompletionSessionIssuance.id.not_in(prior_ids),
                    )
                )
            )
            if len(after) != 1 or after[0].replacement_of != previous:
                raise PermissionError("completion_issuance_unavailable")
            issued = self.session.get(IdentitySession, after[0].session_id, populate_existing=True)
            if (
                issued is None
                or issued.id != result.session_id
                or issued.revoked_at is not None
                or issued.expires_at <= _clock(self.session)
            ):
                raise PermissionError("completion_issuance_unavailable")
            self._validate_issuance(issued, receipt)
            self._effects(actor.user_id, "onboarding.recovery_completed", challenge.id, request_id)
            proof = self._proof(actor, challenge)
            lock_recovery_subject(self.session, actor, authority=self.authority)
            clock = _clock(self.session)
            challenge.consumed_at = clock
            restricted = self.session.get(IdentitySession, actor.session_id, populate_existing=True)
            if restricted is None:
                raise PermissionError("completion_recovery_denied")
            restricted.revoked_at = clock
            self.session.flush()
            _completion_subject(self.session, receipt, self.authority)
            clock = _clock(self.session)
            if (
                clock >= challenge_deadline
                or clock >= proof_deadline
                or challenge.expires_at != challenge_deadline
                or (
                    proof.factor_id,
                    proof.factor_revision,
                    proof.security_version,
                    proof.verified_at,
                )
                != original_snapshot
            ):
                raise PermissionError("completion_recovery_denied")
            fence_business_pair(
                self.session,
                result,
                expected=evidence,
                deadline=min(challenge_deadline, proof_deadline),
            )
        return CompletionRecovered(receipt.id, result)

    @staticmethod
    def _latest_issuance(mappings: list[CompletionSessionIssuance]) -> UUID:
        """Follow immutable replacement edges; transaction timestamps can tie."""
        by_session = {row.session_id: row for row in mappings}
        roots = [row.session_id for row in mappings if row.replacement_of is None]
        if len(roots) != 1 or len(by_session) != len(mappings):
            raise PermissionError("completion_issuance_unavailable")
        successors: dict[UUID, UUID] = {}
        for row in mappings:
            if row.replacement_of is not None:
                if row.replacement_of not in by_session or row.replacement_of in successors:
                    raise PermissionError("completion_issuance_unavailable")
                successors[row.replacement_of] = row.session_id
        current = roots[0]
        seen: set[UUID] = set()
        while current not in seen:
            seen.add(current)
            following = successors.get(current)
            if following is None:
                if len(seen) != len(mappings):
                    raise PermissionError("completion_issuance_unavailable")
                return current
            current = following
        raise PermissionError("completion_issuance_unavailable")

    @staticmethod
    def _validate_issuance(record: IdentitySession, receipt: OnboardingCompletion) -> None:
        if (
            record.user_id != receipt.user_id
            or record.audience != receipt.audience
            or record.purpose != SessionPurpose.BUSINESS
            or record.security_version != receipt.security_version
            or record.assignment_id != receipt.assignment_id
            or record.membership_id != receipt.membership_id
            or record.platform_grant_id != receipt.platform_grant_id
        ):
            raise PermissionError("completion_issuance_denied")
