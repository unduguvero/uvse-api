"""Current returning eligibility, own workspace choices and one-use scoped issuance."""

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta
from secrets import token_urlsafe
from typing import Literal
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.contracts import (
    AcceptedLegalReference,
    PublishedLegalDocument,
    get_legal_policy,
)
from uvse_api.domains.iam.authentication.contracts import ProvedLogin
from uvse_api.domains.iam.authentication.service import LoginChallengeService
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof, RecoveryBundle
from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.sessions.business import BusinessEvidence, fence_business_pair
from uvse_api.domains.iam.sessions.business_contracts import IssuedBusinessSession
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh import RefreshService
from uvse_api.domains.iam.sessions.service import _clock, live_session
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.notifications.contracts import SecurityNoticeQueue
from uvse_api.domains.organizations.contracts import (
    PLATFORM_PERMISSIONS,
    ROLE_PERMISSIONS,
    OrganizationScope,
    ScopedRole,
    get_organization_context_directory,
)
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.security.proofs import ProofProtector

ContextKind = Literal["membership", "admin_assignment", "platform_grant"]
MEMBER_CAPABILITIES = ("member.home.read", "memberships.read_self", "organizations.read")


@dataclass(frozen=True, slots=True)
class ContextReference:
    kind: ContextKind
    id: UUID


@dataclass(frozen=True, slots=True)
class WorkspaceChoice:
    reference: ContextReference
    role: str
    scope: OrganizationScope | None
    capabilities: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class LoginPreview:
    user_id: UUID
    audience: Audience
    expires_at: datetime
    missing_gates: tuple[str, ...]
    allowed_actions: tuple[str, ...]
    legal_documents: tuple[PublishedLegalDocument, ...]
    contexts: tuple[WorkspaceChoice, ...]
    next_cursor: UUID | None
    preferred_context: ContextReference | None
    selected_context: ContextReference | None


class ReturningLoginService:
    def __init__(
        self, session: Session, protector: ProofProtector, notices: SecurityNoticeQueue
    ) -> None:
        self.session = session
        self.challenges = LoginChallengeService(session, protector)
        self.notices = notices
        self.legal = get_legal_policy(session)
        self.directory = get_organization_context_directory(session)

    def resolve(self, proof: ProvedLogin, reference: ContextReference) -> WorkspaceChoice | None:
        if reference.kind == "platform_grant":
            if proof.audience != Audience.ADMIN:
                return None
            grant = self.session.scalar(
                select(PlatformGrant)
                .where(PlatformGrant.id == reference.id, PlatformGrant.user_id == proof.user_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            now = _clock(self.session)
            if (
                grant is None
                or grant.status != "active"
                or grant.revoked_at is not None
                or grant.starts_at > now
                or (grant.expires_at is not None and grant.expires_at <= now)
            ):
                return None
            return WorkspaceChoice(
                reference, "platform_admin", None, tuple(sorted(PLATFORM_PERMISSIONS))
            )
        expected = "membership" if proof.audience == Audience.CLIENT else "admin_assignment"
        if reference.kind != expected:
            return None
        context = self.directory.resolve(
            user_id=proof.user_id, kind=reference.kind, context_id=reference.id
        )
        if context is None:
            return None
        capabilities = (
            MEMBER_CAPABILITIES
            if reference.kind == "membership"
            else tuple(sorted(ROLE_PERMISSIONS[ScopedRole(context.role)]))
        )
        return WorkspaceChoice(reference, context.role, context.scope, capabilities)

    def missing(self, proof: ProvedLogin) -> tuple[str, ...]:
        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == proof.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        profile = self.session.scalar(
            select(Profile)
            .where(Profile.user_id == proof.user_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        factor = self.session.scalar(
            select(MfaFactor)
            .where(MfaFactor.user_id == proof.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        bundle = self.session.scalar(
            select(RecoveryBundle)
            .where(
                RecoveryBundle.user_id == proof.user_id,
                RecoveryBundle.factor_id == proof.factor_id,
                RecoveryBundle.factor_revision == proof.factor_revision,
                RecoveryBundle.invalidated_at.is_(None),
            )
            .order_by(RecoveryBundle.created_at.desc(), RecoveryBundle.id.desc())
            .limit(1)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        pin = self.session.scalar(
            select(WalletPin)
            .where(WalletPin.user_id == proof.user_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        completion = self.session.scalar(
            select(OnboardingCompletion)
            .where(OnboardingCompletion.user_id == proof.user_id)
            .execution_options(populate_existing=True)
        )
        consent = self.legal.current_consents(proof.user_id)
        now = _clock(self.session)
        gates = {
            "activated_identity": identity is not None
            and identity.status == "active"
            and identity.activated_at is not None
            and identity.activated_at <= now
            and identity.security_version == proof.security_version,
            "verified_email": identity is not None
            and identity.email_verified_at is not None
            and identity.email_verified_at <= now,
            "profile": profile is not None and profile.updated_at <= now,
            "verified_factor": factor is not None
            and factor.id == proof.factor_id
            and factor.revision == proof.factor_revision
            and factor.state == "verified"
            and factor.verified_at is not None
            and factor.verified_at <= now,
            "recovery_acknowledged": bundle is not None
            and bundle.created_at <= now
            and bundle.acknowledged_at is not None
            and bundle.acknowledged_at <= now,
            "wallet_pin": pin is not None and pin.created_at <= now,
            "completed_setup": completion is not None and completion.completed_at <= now,
            "current_legal": len(consent) == 2 and all(row.accepted_at <= now for row in consent),
        }
        return tuple(key for key, ready in gates.items() if not ready)

    @staticmethod
    def _reference(record: IdentitySession) -> ContextReference | None:
        if record.membership_id is not None:
            return ContextReference("membership", record.membership_id)
        if record.assignment_id is not None:
            return ContextReference("admin_assignment", record.assignment_id)
        if record.platform_grant_id is not None:
            return ContextReference("platform_grant", record.platform_grant_id)
        return None

    def preview(
        self, *, token: str, audience: Audience, cursor: UUID | None = None, limit: int = 50
    ) -> LoginPreview:
        require_transaction(self.session)
        documents = (
            self.legal.current_documents()
        )  # Publication FIRST, before inspect's identity/factor locks.
        proof = self.challenges.inspect(token=token, audience=audience)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("context_page_invalid")
        kind: ContextKind = "membership" if audience == Audience.CLIENT else "admin_assignment"
        page = self.directory.page(user_id=proof.user_id, kind=kind, cursor=cursor, limit=limit)
        choices = [
            WorkspaceChoice(
                ContextReference(kind, item.id),
                item.role,
                item.scope,
                MEMBER_CAPABILITIES
                if kind == "membership"
                else tuple(sorted(ROLE_PERMISSIONS[ScopedRole(item.role)])),
            )
            for item in page.contexts
        ]
        extra = page.next_cursor is not None
        if audience == Audience.ADMIN:
            grants = self.session.scalars(
                select(PlatformGrant.id).where(PlatformGrant.user_id == proof.user_id)
            )
            for grant_id in grants:
                if cursor is None or grant_id > cursor:
                    choice = self.resolve(proof, ContextReference("platform_grant", grant_id))
                    if choice is not None:
                        choices.append(choice)
        choices.sort(key=lambda item: item.reference.id)
        more = extra or len(choices) > limit
        choices = choices[:limit]
        next_cursor = choices[-1].reference.id if more and choices else None
        latest = self.session.scalar(
            select(IdentitySession)
            .where(
                IdentitySession.user_id == proof.user_id,
                IdentitySession.audience == audience.value,
                IdentitySession.purpose == "business",
                IdentitySession.created_at <= _clock(self.session),
            )
            .order_by(IdentitySession.created_at.desc(), IdentitySession.id.desc())
            .limit(1)
        )
        preferred = self._reference(latest) if latest is not None else None
        if preferred is not None and self.resolve(proof, preferred) is None:
            preferred = None
        missing = self.missing(proof)
        # Eligibility reads may wait on profile/PIN/bundle locks. Contexts that
        # expired during those later waits must not be returned as current.
        choices = [choice for choice in choices if self.resolve(proof, choice.reference) == choice]
        if preferred is not None and self.resolve(proof, preferred) is None:
            preferred = None
        selected = preferred or (
            choices[0].reference if cursor is None and not more and len(choices) == 1 else None
        )
        actions = ["logout", "discover_contexts"]
        if "current_legal" in missing:
            actions.append("accept_legal")
        if not set(missing) - {"current_legal"} and (choices or preferred):
            actions.append("complete_login")
        if self.challenges.inspect(token=token, audience=audience) != proof:
            raise PermissionError("login_challenge_denied")
        return LoginPreview(
            proof.user_id,
            audience,
            proof.expires_at,
            missing,
            tuple(actions),
            documents if "current_legal" in missing else (),
            tuple(choices),
            next_cursor,
            preferred,
            selected,
        )

    def complete(
        self,
        *,
        token: str,
        audience: Audience,
        context: ContextReference,
        acceptances: tuple[AcceptedLegalReference, ...] = (),
        request_id: UUID,
    ) -> IssuedBusinessSession:
        require_transaction(self.session)
        self.legal.current_documents()  # Mandatory publication → identity lock order.

        evidence: BusinessEvidence | None = None

        def issue(proof: ProvedLogin) -> tuple[IssuedBusinessSession, ProvedLogin, WorkspaceChoice]:
            if acceptances:
                self.legal.record_consents(proof.user_id, acceptances, request_id)
            choice = self.resolve(proof, context)
            if choice is None or self.missing(proof):
                raise PermissionError("login_eligibility_denied")
            now = _clock(self.session)
            if now >= proof.expires_at:
                raise PermissionError("login_challenge_denied")
            secret = token_urlsafe(32)
            record = IdentitySession(
                user_id=proof.user_id,
                audience=audience.value,
                purpose="business",
                security_version=proof.security_version,
                token_digest=hashlib.sha256(secret.encode("ascii")).hexdigest(),
                created_at=now,
                expires_at=now + timedelta(seconds=900),
                membership_id=context.id if context.kind == "membership" else None,
                assignment_id=context.id if context.kind == "admin_assignment" else None,
                platform_grant_id=context.id if context.kind == "platform_grant" else None,
            )
            self.session.add(record)
            self.session.flush()
            self.session.add(
                MfaSessionProof(
                    session_id=record.id,
                    user_id=proof.user_id,
                    factor_id=proof.factor_id,
                    factor_revision=proof.factor_revision,
                    security_version=proof.security_version,
                    audience=audience.value,
                    method="totp",
                    verified_at=proof.verified_at,
                )
            )
            self.session.flush()
            refresh = RefreshService(self.session, self.notices).attach(
                session_id=record.id, audience=audience, request_id=request_id
            )
            issued = IssuedBusinessSession(
                record.id, record.expires_at, SecretStr(secret), refresh, proof.expires_at
            )
            nonlocal evidence
            evidence = fence_business_pair(self.session, issued)
            audit = append_audit(
                self.session,
                actor_type="user",
                actor_id=proof.user_id,
                action="sessions.signed_in",
                resource_type="session",
                resource_id=record.id,
                request_id=request_id,
                outcome="success",
                details={"audience": audience.value, "purpose": "business"},
            )
            enqueue(
                self.session,
                audit=audit,
                event_type="sessions.signed_in",
                resource_type="session",
                resource_id=record.id,
            )
            identity = self.session.get(Identity, proof.user_id, populate_existing=True)
            if identity is None:
                raise PermissionError("login_eligibility_denied")
            self.notices.enqueue_notice(
                recipient=identity.email,
                notice_kind="sessions.signed_in",
                resource_type="identity",
                resource_id=identity.id,
                audience=audience,
                request_id=request_id,
            )
            self.session.flush()
            if (
                self.resolve(proof, context) != choice
                or self.missing(proof)
                or live_session(self.session, record.id) is None
                or _clock(self.session) >= proof.expires_at
            ):
                raise PermissionError("login_eligibility_denied")
            fence_business_pair(self.session, issued, expected=evidence, deadline=proof.expires_at)
            return issued, proof, choice

        # Consumption adds its own mandatory audit/outbox after the consumer.
        # Fence the selected authority after those writes too, inside an outer
        # savepoint so a caught denial cannot retain a consumed proof or bearer.
        with self.session.begin_nested():
            issued, proof, choice = self.challenges.consume(
                token=token, audience=audience, request_id=request_id, consumer=issue
            )
            if (
                self.resolve(proof, context) != choice
                or self.missing(proof)
                or live_session(self.session, issued.session_id) is None
                or _clock(self.session) >= proof.expires_at
            ):
                raise PermissionError("login_eligibility_denied")
            fence_business_pair(self.session, issued, expected=evidence, deadline=proof.expires_at)
            return issued
