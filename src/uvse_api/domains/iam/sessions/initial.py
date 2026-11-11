"""Issue the initial scoped session only from a proved immutable completion.

The caller encloses activation or completion-recovery and this issuer in one
transaction/savepoint. No bearer is retained in receipt or issuance records.
"""

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, SessionPurpose
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof
from uvse_api.domains.iam.mfa.service import MfaService, read_mfa_snapshot
from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
from uvse_api.domains.iam.onboarding.completion_recovery_models import (
    CompletionRecoveryChallenge,
    CompletionSessionIssuance,
)
from uvse_api.domains.iam.sessions.business import fence_business_pair
from uvse_api.domains.iam.sessions.business_contracts import IssuedBusinessSession
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh import RefreshService
from uvse_api.domains.iam.sessions.service import _clock
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.notifications.contracts import SecurityNoticeQueue
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue


@dataclass(frozen=True, slots=True)
class SourceProof:
    session_id: UUID
    user_id: UUID
    audience: str
    security_version: int
    factor_id: UUID
    factor_revision: int
    method: str
    verified_at: datetime
    expires_at: datetime

    @classmethod
    def read(cls, proof: MfaSessionProof, expires_at: datetime) -> "SourceProof":
        return cls(
            proof.session_id,
            proof.user_id,
            proof.audience,
            proof.security_version,
            proof.factor_id,
            proof.factor_revision,
            proof.method,
            proof.verified_at,
            expires_at,
        )


class InitialSessionIssuer:
    def __init__(
        self,
        session: Session,
        *,
        authority: Callable[[OnboardingCompletion], bool],
        mfa: MfaService,
        notices: SecurityNoticeQueue,
    ) -> None:
        self.session, self.authority, self.mfa, self.notices = session, authority, mfa, notices

    def _initial_proof(self, receipt: OnboardingCompletion) -> SourceProof:
        original = self.session.get(
            IdentitySession, receipt.confirmation_session_id, populate_existing=True
        )
        proof = self.session.get(
            MfaSessionProof, receipt.confirmation_session_id, populate_existing=True
        )
        factor = self.session.scalar(
            select(MfaFactor)
            .where(MfaFactor.user_id == receipt.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        mfa = read_mfa_snapshot(self.session, receipt.user_id)
        clock = _clock(self.session)
        if (
            original is None
            or proof is None
            or factor is None
            or original.user_id != receipt.user_id
            or original.audience != receipt.audience
            or original.purpose != SessionPurpose.ONBOARDING
            or original.revoked_at is None
            or original.security_version + 1 != receipt.security_version
            or clock >= original.expires_at
            or proof.user_id != receipt.user_id
            or proof.audience != receipt.audience
            or proof.method != "totp"
            or proof.security_version != original.security_version
            or proof.factor_id != factor.id
            or proof.factor_revision != factor.revision
            or factor.state != "verified"
            or not proof.verified_at
            <= receipt.completed_at
            <= clock
            < proof.verified_at + timedelta(seconds=300)
            or not mfa.recovery_codes_acknowledged
            or self.session.get(WalletPin, receipt.user_id, populate_existing=True) is None
        ):
            raise PermissionError("initial_session_proof_denied")

        return SourceProof.read(proof, original.expires_at)

    def _recovery_proof(
        self, receipt: OnboardingCompletion, actor: AuthenticatedActor
    ) -> SourceProof:
        challenge = self.session.scalar(
            select(CompletionRecoveryChallenge)
            .where(
                CompletionRecoveryChallenge.session_id == actor.session_id,
                CompletionRecoveryChallenge.user_id == receipt.user_id,
                CompletionRecoveryChallenge.completion_id == receipt.id,
            )
            .execution_options(populate_existing=True)
        )
        proof = self.session.get(MfaSessionProof, actor.session_id, populate_existing=True)
        if (
            proof is None
            or proof.method != "totp"
            or actor.user_id != receipt.user_id
            or actor.audience != receipt.audience
            or actor.purpose != SessionPurpose.ACTIVATION_RECOVERY
            or challenge is None
            or challenge.consumed_at is not None
            or challenge.cancelled_at is not None
            or not challenge.created_at
            <= proof.verified_at
            <= _clock(self.session)
            < challenge.expires_at
            or not self.mfa.require_recent(actor)
        ):
            raise PermissionError("initial_session_proof_denied")

        return SourceProof.read(
            proof,
            min(
                challenge.expires_at, actor.expires_at, receipt.completed_at + timedelta(minutes=10)
            ),
        )

    def issue(
        self,
        receipt: OnboardingCompletion,
        *,
        request_id: UUID,
        replacement_of: UUID | None = None,
        recovery_actor: AuthenticatedActor | None = None,
    ) -> IssuedBusinessSession:
        require_transaction(self.session)
        if not self.authority(receipt):
            raise PermissionError("initial_session_authority_denied")
        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == receipt.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        persisted = self.session.scalar(
            select(OnboardingCompletion)
            .where(
                OnboardingCompletion.id == receipt.id,
                OnboardingCompletion.user_id == receipt.user_id,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if (
            identity is None
            or persisted is None
            or identity.status != "active"
            or identity.security_version != persisted.security_version
        ):
            raise PermissionError("initial_session_authority_denied")
        receipt = persisted
        mappings = list(
            self.session.scalars(
                select(CompletionSessionIssuance).where(
                    CompletionSessionIssuance.completion_id == receipt.id
                )
            )
        )
        if replacement_of is None:
            if recovery_actor is not None or mappings:
                raise PermissionError("initial_session_already_issued")
            source = self._initial_proof(receipt)
        else:
            old = self.session.get(IdentitySession, replacement_of, populate_existing=True)
            if (
                recovery_actor is None
                or old is None
                or old.revoked_at is None
                or not any(
                    row.session_id == replacement_of and row.user_id == receipt.user_id
                    for row in mappings
                )
            ):
                raise PermissionError("initial_session_proof_denied")
            source = self._recovery_proof(receipt, recovery_actor)
        clock = _clock(self.session)
        secret = token_urlsafe(32)
        with self.session.begin_nested():
            record = IdentitySession(
                user_id=receipt.user_id,
                token_digest=hashlib.sha256(secret.encode("ascii")).hexdigest(),
                audience=receipt.audience,
                purpose=SessionPurpose.BUSINESS.value,
                security_version=receipt.security_version,
                assignment_id=receipt.assignment_id,
                membership_id=receipt.membership_id,
                platform_grant_id=receipt.platform_grant_id,
                created_at=clock,
                expires_at=clock + timedelta(minutes=15),
            )
            self.session.add(record)
            self.session.flush()
            self.session.add(
                CompletionSessionIssuance(
                    completion_id=receipt.id,
                    user_id=receipt.user_id,
                    session_id=record.id,
                    replacement_of=replacement_of,
                    created_at=clock,
                )
            )
            self.session.add(
                MfaSessionProof(
                    session_id=record.id,
                    user_id=source.user_id,
                    audience=source.audience,
                    security_version=record.security_version,
                    factor_id=source.factor_id,
                    factor_revision=source.factor_revision,
                    method=source.method,
                    verified_at=source.verified_at,
                )
            )
            self.session.flush()
            refresh = RefreshService(self.session, self.notices).attach(
                session_id=record.id, audience=Audience(receipt.audience), request_id=request_id
            )
            issued = IssuedBusinessSession(
                record.id,
                record.expires_at,
                SecretStr(secret),
                refresh,
                min(source.expires_at, source.verified_at + timedelta(seconds=300)),
            )
            evidence = fence_business_pair(self.session, issued)
            audit = append_audit(
                self.session,
                actor_type="user",
                actor_id=receipt.user_id,
                action="sessions.initial_issued",
                resource_type="session",
                resource_id=record.id,
                request_id=request_id,
                outcome="success",
                details={"audience": receipt.audience, "purpose": "business"},
            )
            enqueue(
                self.session,
                audit=audit,
                event_type="sessions.initial_issued",
                resource_type="session",
                resource_id=record.id,
            )
            if replacement_of is not None:
                self.notices.enqueue_notice(
                    recipient=identity.email,
                    notice_kind="sessions.recovered",
                    resource_type="identity",
                    resource_id=identity.id,
                    audience=Audience(receipt.audience),
                    request_id=request_id,
                )
            if not self.authority(receipt):
                raise PermissionError("initial_session_authority_denied")
            current = (
                self._recovery_proof(receipt, recovery_actor)
                if recovery_actor is not None
                else self._initial_proof(receipt)
            )
            if current != source:
                raise PermissionError("initial_session_proof_denied")
            fence_business_pair(
                self.session,
                issued,
                expected=evidence,
                deadline=source.verified_at + timedelta(seconds=300),
            )
        return issued
