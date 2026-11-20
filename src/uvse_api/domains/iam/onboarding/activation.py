"""Final exact-version confirmation and atomic account activation.

Completion evidence contains no bearer. The application must enclose confirm()
and its initial business-session issuer in one encompassing savepoint/transaction;
a caught issuer failure must roll back this command as well. Lost responses use
a separate proof-bound recovery workflow, never generic bearer replay.
"""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.contracts import get_kyc_snapshot, get_legal_policy
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, SessionPurpose
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof, RecoveryBundle
from uvse_api.domains.iam.mfa.service import MfaService
from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
from uvse_api.domains.iam.onboarding.binding import (
    OnboardingSource,
    RegistrationActivationAuthority,
    read_onboarding_source,
)
from uvse_api.domains.iam.onboarding.binding_models import OnboardingBinding
from uvse_api.domains.iam.onboarding.contracts import (
    AccountSummary,
    ConfirmationRejected,
    FinalConfirmationRequest,
    LegalAcceptanceSummary,
    OnboardingSummary,
    PersonalSummary,
    build_summary,
    validate_final_confirmation,
)
from uvse_api.domains.iam.onboarding.models import OnboardingProgress
from uvse_api.domains.iam.onboarding.service import read_onboarding_state
from uvse_api.domains.iam.onboarding.subject import lock_onboarding_subject
from uvse_api.domains.iam.profiles.service import read_profile
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import _clock
from uvse_api.domains.notifications.contracts import SecurityNoticeQueue
from uvse_api.domains.organizations.contracts import (
    OrganizationActivation,
    PlacementActivationAuthority,
)
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.security.proofs import ProofProtector


def confirmation_key_digest(
    protector: ProofProtector,
    *,
    user_id: UUID,
    audience: Audience,
    idempotency_key: str,
) -> str:
    if not re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", idempotency_key):
        raise ValueError("confirmation_key_invalid")
    return protector.digest(
        idempotency_key, f"onboarding-confirmation-key:{user_id}:{audience.value}"
    )


@dataclass(frozen=True, slots=True)
class ActivationResult:
    source: OnboardingSource
    receipt_id: UUID
    confirmed_state_version: int


@dataclass(frozen=True, slots=True)
class _ProofFence:
    factor_id: UUID
    factor_revision: int
    counter: int
    security_version: int
    verified_at: datetime
    recovery_bundle_id: UUID


class OnboardingActivation:
    def __init__(
        self,
        session: Session,
        *,
        mfa: MfaService,
        notices: SecurityNoticeQueue,
        organizations: OrganizationActivation,
        authority: PlacementActivationAuthority,
        protector: ProofProtector,
        completion_authority: Callable[[OnboardingCompletion], bool] | None = None,
    ) -> None:
        self.session, self.mfa, self.notices = session, mfa, notices
        self.organizations, self.authority, self.protector = organizations, authority, protector
        self.completion_authority = completion_authority

    def _source(self, actor: AuthenticatedActor) -> OnboardingSource:
        return read_onboarding_source(
            self.session, actor, organizations=self.organizations, authority=self.authority
        )

    def summary(self, actor: AuthenticatedActor) -> OnboardingSummary:
        require_transaction(self.session)
        source = self._source(actor)
        kyc = get_kyc_snapshot(self.session, actor.user_id, lock=True)
        state = read_onboarding_state(self.session, actor=actor, source=source)
        identity = lock_onboarding_subject(self.session, actor)
        profile = read_profile(self.session, user_id=actor.user_id)
        policy = get_legal_policy(self.session)
        consents = policy.current_consents(actor.user_id)
        documents = {doc.id: doc for doc in policy.current_documents()}
        if profile is None or identity.username is None or len(consents) != 2:
            raise ConfirmationRejected("missing_required_gates")
        scope = source.scope
        account = AccountSummary(
            source_type=source.source_type,
            audience=actor.audience,
            invited_role=source.target_role,
            organization_name=scope.name if scope else None,
            scope_id=scope.organization_id if scope else None,
            invitation_id=source.invitation_id,
            membership_id=source.placement_id if source.placement_type == "membership" else None,
            assignment_id=source.placement_id
            if source.placement_type == "admin_assignment"
            else None,
            platform_grant_id=source.placement_id
            if source.placement_type == "platform_grant"
            else None,
        )
        return build_summary(
            state,
            personal=PersonalSummary(
                full_name=" ".join(
                    part
                    for part in (profile.first_name, profile.middle_name, profile.last_name)
                    if part
                ),
                username=identity.username,
                email=identity.email,
                phone=profile.phone,
            ),
            account=account,
            legal_acceptances=tuple(
                LegalAcceptanceSummary(
                    document_type=consent.document_type,
                    document_id=consent.document_id,
                    title=documents[consent.document_id].title,
                    version=consent.version,
                    accepted_at=consent.accepted_at,
                )
                for consent in consents
            ),
            kyc_document_types=tuple(document.document_type.value for document in kyc.documents),
        )

    def _capture_proof(self, actor: AuthenticatedActor) -> _ProofFence:
        if not self.mfa.require_recent(actor):
            raise PermissionError("activation_recent_totp_required")
        proof = self.session.get(MfaSessionProof, actor.session_id, populate_existing=True)
        factor = self.session.scalar(
            select(MfaFactor)
            .where(MfaFactor.user_id == actor.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        status = self.mfa.snapshot(actor.user_id)
        if (
            proof is None
            or factor is None
            or status.recovery_bundle_id is None
            or not status.recovery_codes_acknowledged
        ):
            raise PermissionError("activation_recent_totp_required")
        return _ProofFence(
            factor.id,
            factor.revision,
            factor.last_counter,
            proof.security_version,
            proof.verified_at,
            status.recovery_bundle_id,
        )

    def _final_fence(
        self,
        actor: AuthenticatedActor,
        source: OnboardingSource,
        fence: _ProofFence,
        receipt: OnboardingCompletion,
    ) -> None:
        # Activation deliberately revoked the pending actor and bumped its identity
        # version. Validate the captured, locked proof at the final database clock;
        # never fabricate a live onboarding actor or accept a global MFA boolean.
        if self.completion_authority is None or not self.completion_authority(receipt):
            raise PermissionError("activation_final_authority_required")
        proof = self.session.get(MfaSessionProof, actor.session_id, populate_existing=True)
        factor = self.session.get(MfaFactor, fence.factor_id, populate_existing=True)
        bundle = self.session.get(RecoveryBundle, fence.recovery_bundle_id, populate_existing=True)
        record = self.session.get(IdentitySession, actor.session_id, populate_existing=True)
        identity = self.session.get(Identity, actor.user_id, populate_existing=True)
        clock = _clock(self.session)
        if (
            proof is None
            or factor is None
            or bundle is None
            or record is None
            or identity is None
            or identity.status != "active"
            or identity.activated_at is None
            or identity.activated_at > clock
            or identity.security_version != fence.security_version + 1
            or record.user_id != actor.user_id
            or record.audience != actor.audience
            or record.purpose != SessionPurpose.ONBOARDING
            or record.security_version != fence.security_version
            or record.revoked_at is None
            or record.expires_at != actor.expires_at
            or clock >= actor.expires_at
            or proof.user_id != actor.user_id
            or proof.audience != actor.audience
            or proof.method != "totp"
            or proof.factor_id != fence.factor_id
            or proof.factor_revision != fence.factor_revision
            or proof.security_version != fence.security_version
            or proof.verified_at != fence.verified_at
            or not fence.verified_at <= clock < fence.verified_at + timedelta(seconds=300)
            or factor.user_id != actor.user_id
            or factor.state != "verified"
            or factor.revision != fence.factor_revision
            or factor.last_counter != fence.counter
            or bundle.user_id != actor.user_id
            or bundle.factor_id != fence.factor_id
            or bundle.factor_revision != fence.factor_revision
            or bundle.acknowledged_at is None
            or bundle.invalidated_at is not None
            or source.starts_at > clock
            or (source.expires_at is not None and source.expires_at <= clock)
        ):
            raise PermissionError("activation_proof_expired")

    def _activate_source(
        self, actor: AuthenticatedActor, source: OnboardingSource, request_id: UUID
    ) -> None:
        if source.source_type == "invitation":
            binding = self.session.get(OnboardingBinding, actor.user_id, populate_existing=True)
            if binding is None or binding.id != source.binding_evidence_id or source.scope is None:
                raise PermissionError("onboarding_source_denied")
            if source.placement_version is None:
                raise PermissionError("onboarding_source_denied")
            self.organizations.activate(
                placement_id=source.placement_id,
                placement_type=source.placement_type,
                user_id=actor.user_id,
                organization_id=source.scope.organization_id,
                target_role=source.target_role,
                authority=RegistrationActivationAuthority(
                    self.session, actor, binding, self.authority
                ),
                expected_version=source.placement_version,
                request_id=request_id,
            )
            return
        grant = self.session.scalar(
            select(PlatformGrant)
            .where(PlatformGrant.id == source.placement_id, PlatformGrant.user_id == actor.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        clock = _clock(self.session)
        lock_onboarding_subject(self.session, actor, require_verified=True)
        if (
            grant is None
            or grant.status != "pending"
            or grant.revoked_at is not None
            or grant.starts_at > clock
            or (grant.expires_at is not None and grant.expires_at <= clock)
        ):
            raise PermissionError("onboarding_source_denied")
        grant.status = "active"
        self.session.flush()
        audit = append_audit(
            self.session,
            actor_type="user",
            actor_id=actor.user_id,
            action="onboarding.platform_grant_activated",
            resource_type="platform_grant",
            resource_id=grant.id,
            request_id=request_id,
            outcome="success",
            details={"state": "active"},
        )
        enqueue(
            self.session,
            audit=audit,
            event_type="onboarding.platform_grant_activated",
            resource_type="platform_grant",
            resource_id=grant.id,
        )

    def confirm(
        self,
        actor: AuthenticatedActor,
        *,
        confirmation: FinalConfirmationRequest,
        idempotency_key: str,
        request_id: UUID,
    ) -> ActivationResult:
        require_transaction(self.session)
        if self.completion_authority is None:
            raise PermissionError("activation_final_authority_required")
        key_digest = confirmation_key_digest(
            self.protector,
            user_id=actor.user_id,
            audience=actor.audience,
            idempotency_key=idempotency_key,
        )
        source = self._source(actor)
        get_kyc_snapshot(self.session, actor.user_id, lock=True)
        state = read_onboarding_state(self.session, actor=actor, source=source)
        validate_final_confirmation(state, confirmation)
        fence = self._capture_proof(actor)
        identity = lock_onboarding_subject(self.session, actor, require_verified=True)
        progress = self.session.get(OnboardingProgress, actor.user_id, populate_existing=True)
        if progress is None or progress.state_version != confirmation.state_version:
            raise ConfirmationRejected("stale_state_version")
        fingerprint = self.protector.digest(
            json.dumps(
                {
                    "state_version": confirmation.state_version,
                    "confirmed": True,
                    "source_type": source.source_type,
                    "binding_evidence_id": str(source.binding_evidence_id),
                    "placement_id": str(source.placement_id),
                    "placement_type": source.placement_type,
                    "target_role": source.target_role,
                    "invitation_id": str(source.invitation_id) if source.invitation_id else None,
                    "invitation_revision": source.invitation_revision,
                    "placement_version": source.placement_version,
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
            f"onboarding-confirmation-request:{actor.user_id}:{actor.audience.value}",
        )
        with self.session.begin_nested():
            self._activate_source(actor, source, request_id)
            if not self.mfa.require_recent(actor):
                raise PermissionError("activation_recent_totp_required")
            clock = _clock(self.session)
            identity.status, identity.activated_at = "active", clock
            identity.security_version += 1
            for record in self.session.scalars(
                select(IdentitySession)
                .where(
                    IdentitySession.user_id == actor.user_id,
                    IdentitySession.purpose == SessionPurpose.ONBOARDING,
                )
                .order_by(IdentitySession.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            ):
                if record.revoked_at is None:
                    record.revoked_at = clock
            receipt = OnboardingCompletion(
                id=uuid4(),
                user_id=actor.user_id,
                audience=actor.audience.value,
                source_type=source.source_type,
                organization_id=source.scope.organization_id if source.scope else None,
                invitation_id=source.invitation_id,
                binding_id=source.binding_evidence_id
                if source.source_type == "invitation"
                else None,
                bootstrap_audit_id=source.binding_evidence_id
                if source.source_type == "bootstrap"
                else None,
                membership_id=source.placement_id
                if source.placement_type == "membership"
                else None,
                assignment_id=source.placement_id
                if source.placement_type == "admin_assignment"
                else None,
                platform_grant_id=source.placement_id
                if source.placement_type == "platform_grant"
                else None,
                target_role=source.target_role,
                invitation_revision=source.invitation_revision,
                placement_version=source.placement_version,
                confirmed_state_version=confirmation.state_version,
                confirmed_evidence_digest=progress.evidence_digest,
                security_version=identity.security_version,
                confirmation_session_id=actor.session_id,
                key_digest=key_digest,
                request_fingerprint=fingerprint,
                completed_at=clock,
            )
            self.session.add(receipt)
            self.session.flush()
            audit = append_audit(
                self.session,
                actor_type="user",
                actor_id=actor.user_id,
                action="onboarding.completed",
                resource_type="identity",
                resource_id=actor.user_id,
                request_id=request_id,
                outcome="success",
                details={"version": confirmation.state_version, "audience": actor.audience.value},
            )
            enqueue(
                self.session,
                audit=audit,
                event_type="onboarding.completed",
                resource_type="identity",
                resource_id=actor.user_id,
            )
            self.notices.enqueue_notice(
                recipient=identity.email,
                notice_kind="onboarding.completed",
                resource_type="identity",
                resource_id=actor.user_id,
                audience=actor.audience,
                request_id=request_id,
            )
            self._final_fence(actor, source, fence, receipt)
        return ActivationResult(source, receipt.id, confirmation.state_version)
