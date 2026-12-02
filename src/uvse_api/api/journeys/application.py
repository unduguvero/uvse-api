"""Compose IAM, legal, organization and delivery providers in one command transaction."""

import hashlib
import hmac
import json
from datetime import timedelta
from functools import cached_property
from typing import TYPE_CHECKING, Literal
from uuid import UUID

from fastapi import Request
from fastapi.responses import JSONResponse
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import (
    AdditionalAdminAssignmentRequest,
    AdditionalAdminAssignmentResponse,
    AdminInvitationView,
    ChallengeResponse,
    ClientInvitationListResponse,
    ClientInvitationResponse,
    ClientInvitationResponseRequest,
    ClientInvitationView,
    ConfirmEmailRequest,
    ConsentRequest,
    ContinuationResponse,
    CreateInvitationRequest,
    CurrentLegalResponse,
    DeliveryView,
    InvitationHistoryEvent,
    InvitationHistoryResponse,
    InvitationListResponse,
    InvitationView,
    LegalDocumentView,
    NextAction,
    OnboardingStateResponse,
    PasswordResetConfirmRequest,
    PasswordResetStartRequest,
    ProfileAvatarView,
    ProfileView,
    ProfileWriteRequest,
    RegisterRequest,
    ResolveInvitationRequest,
    ResumeRequest,
)
from uvse_api.api.journeys.transport import JourneyError, error_response, request_id
from uvse_api.core.config import Settings, get_settings
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.compliance.contracts import get_kyc_snapshot, get_legal_policy
from uvse_api.domains.iam.contracts import (
    Audience,
    AuthenticatedActor,
    ResourceScope,
    SessionPurpose,
)
from uvse_api.domains.iam.credentials.reset_service import (
    PasswordResetService,
    PasswordResetStarted,
)
from uvse_api.domains.iam.credentials.service import provision_password, verify_identity_password
from uvse_api.domains.iam.grants.models import BootstrapReservation, PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.identities.service import create_identity, normalize_email
from uvse_api.domains.iam.invitations.models import Invitation
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.mfa.service import MfaService, read_mfa_snapshot
from uvse_api.domains.iam.onboarding.authority import OnboardingAuthority
from uvse_api.domains.iam.onboarding.binding import (
    OnboardingSource,
    bind_registration,
    read_onboarding_source,
)
from uvse_api.domains.iam.onboarding.service import read_onboarding_state
from uvse_api.domains.iam.policies.service import PersistedAuthorizationBackend
from uvse_api.domains.iam.profiles.avatar_service import profile_avatar_descriptor
from uvse_api.domains.iam.profiles.service import read_profile, save_profile
from uvse_api.domains.iam.registration.models import RegistrationReceipt
from uvse_api.domains.iam.sessions.service import (
    _clock,
    issue_onboarding_session,
    resolve_token,
    revoke_own_session,
)
from uvse_api.domains.iam.verification.service import EmailVerificationService
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.organizations.contracts import get_organization_activation
from uvse_api.domains.organizations.service import (
    SqlOrganizationAuthority,
    SqlOrganizationEnrollment,
)
from uvse_api.infrastructure.idempotency.service import StoredResult, execute_once
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.infrastructure.security.rate_limits import consume_budget

if TYPE_CHECKING:
    from uvse_api.domains.iam.invitations.service import InvitationService


class Workflow:
    def __init__(self, session: Session, request: Request) -> None:
        self.session, self.request = session, request
        self.request_id = request_id(request)
        self.organizations = SqlOrganizationAuthority(session)
        self.authorizer = PersistedAuthorizationBackend(session, self.organizations)
        self.legal = get_legal_policy(session)

    @property
    def settings(self) -> Settings:
        return get_settings()

    @property
    def protector(self) -> ProofProtector:
        settings = get_settings()
        if settings.proof_encryption_key is None or settings.proof_integrity_key is None:
            raise JourneyError("proof_configuration_required", 503)
        try:
            return ProofProtector(
                settings.proof_encryption_key.get_secret_value(),
                settings.proof_integrity_key.get_secret_value(),
            )
        except ValueError:
            raise JourneyError("proof_configuration_required", 503) from None

    @property
    def verification(self) -> EmailVerificationService:
        return EmailVerificationService(self.session, self.protector, self.email_queue)

    @property
    def email_queue(self) -> SqlEmailQueue:
        return SqlEmailQueue(self.session, self.protector)

    @cached_property
    def invitations(self) -> "InvitationService":
        from uvse_api.domains.iam.invitations.service import InvitationService

        return InvitationService(
            self.session,
            self.organizations,
            SqlOrganizationEnrollment(self.session),
            self.email_queue,
            self.authorizer,
        )

    def budget(self, operation: str, subject: str, *, limit: int = 10) -> None:
        # Socket peer only: proxy headers require a separately trusted deployment boundary.
        peer = self.request.client.host if self.request.client else "unknown"
        for name, value, maximum in (("peer", peer, 100), ("subject", subject, limit)):
            result = consume_budget(
                self.session,
                self.protector,
                operation=f"{operation}:{name}",
                subject=value,
                limit=maximum,
                window_seconds=900,
            )
            if not result.allowed:
                # Stop before allocating a novel subject when the peer is denied.
                # execute() returns inside the outer UOW so earlier budgets commit.
                raise JourneyError("rate_limited", 429, result.retry_after_seconds)

    @staticmethod
    def resume_subject(email: str) -> str:
        try:
            return normalize_email(email)
        except ValueError:
            return "invalid-email"

    def start_password_reset(self, body: PasswordResetStartRequest) -> PasswordResetStarted:
        return PasswordResetService(self.session, self.protector, self.email_queue).start(
            email=body.email,
            audience=body.audience,
            request_id=self.request_id,
        )

    def confirm_password_reset(self, body: PasswordResetConfirmRequest) -> bool:
        return PasswordResetService(self.session, self.protector, self.email_queue).confirm(
            challenge_id=body.challenge_id,
            code=body.code,
            new_password=body.new_password.get_secret_value(),
            request_id=self.request_id,
        )

    def actor(self, audience: Audience, *, business: bool = False) -> AuthenticatedActor:
        if business:
            self.hold_business_legal()
        value = self.request.headers.get("authorization", "")
        scheme, _, token = value.partition(" ")
        actor = (
            resolve_token(self.session, token, expected_audience=audience)
            if scheme.lower() == "bearer"
            else None
        )
        if actor is None:
            raise JourneyError("authentication_required", 401)
        expected = SessionPurpose.BUSINESS if business else SessionPurpose.ONBOARDING
        if actor.purpose != expected:
            raise JourneyError("session_purpose_denied", 403)
        if business:
            self.require_current_legal(actor.user_id)
        if not business:
            identity = self.session.get(Identity, actor.user_id, populate_existing=True)
            if identity is None or identity.status != "pending":
                raise JourneyError("onboarding_unavailable", 403)
        return actor

    def hold_business_legal(self) -> None:
        """Take the publication lock before any resource or identity locks."""
        try:
            self.legal.current_documents()
        except ValueError:
            raise JourneyError("legal_unavailable", 503) from None

    def require_current_legal(self, user_id: UUID) -> None:
        self.hold_business_legal()
        if not self.legal.has_current_consent(user_id):
            raise JourneyError("legal_acceptance_required", 403)

    def current_legal(self) -> CurrentLegalResponse:
        return CurrentLegalResponse(
            documents=[
                LegalDocumentView.model_validate(row) for row in self.legal.current_documents()
            ]
        )

    def resolve(self, body: ResolveInvitationRequest) -> InvitationView:
        return InvitationView.model_validate(
            self.invitations.resolve(proof=body.proof, audience=body.audience, email=body.email)
        )

    def _continuation(self, user_id: UUID, audience: Audience) -> ContinuationResponse:
        issued = issue_onboarding_session(
            self.session, user_id=user_id, audience=audience, request_id=self.request_id
        )
        identity = self.session.get(Identity, user_id, populate_existing=True)
        if identity is None or identity.status != "pending":
            raise JourneyError("onboarding_unavailable", 403)
        next_action = self._next_action(identity)
        return ContinuationResponse(
            access_token=issued.token.get_secret_value(),
            session_id=issued.session_id,
            user_id=user_id,
            audience=audience,
            expires_at=issued.expires_at,
            next_action=next_action,
        )

    def _next_action(self, identity: Identity) -> NextAction:
        if not self.legal.has_current_consent(identity.id):
            return "accept_legal"
        if identity.email_verified_at is None or identity.email_verified_at > _clock(self.session):
            return "verify_email"
        if read_profile(self.session, user_id=identity.id) is None:
            return "complete_profile"
        mfa = read_mfa_snapshot(self.session, identity.id)
        if not mfa.totp_verified:
            return "verify_totp"
        if not mfa.recovery_codes_acknowledged:
            return "acknowledge_recovery_codes"
        if self.session.get(WalletPin, identity.id, populate_existing=True) is None:
            return "set_wallet_pin"
        return "review_summary"

    def register(self, body: RegisterRequest, key: str) -> ContinuationResponse:
        self._hold_legal_publication()
        key_digest = hashlib.sha256(key.encode()).hexdigest()
        self.session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": f"uvse.register:{key_digest}"},
        )
        invitation = self.invitations.lock_for_acceptance(
            proof=body.invitation_proof, audience=body.audience, allow_accepted=True
        )
        fingerprint = self.protector.digest(
            json.dumps(
                {
                    "invitation_id": str(invitation.id),
                    "audience": body.audience.value,
                    "password": body.password.get_secret_value(),
                    "acceptances": sorted(
                        [ref.model_dump(mode="json") for ref in body.legal_acceptances],
                        key=lambda ref: str(ref["document_type"]),
                    ),
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
            context="registration-request",
        )
        receipt = self.session.get(RegistrationReceipt, invitation.id)
        if invitation.state == "accepted":
            if (
                receipt is None
                or receipt.key_digest != key_digest
                or not hmac.compare_digest(receipt.request_fingerprint, fingerprint)
            ):
                raise JourneyError("registration_replay_denied", 409)
            identity = self.session.scalar(
                select(Identity)
                .where(Identity.id == receipt.user_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if (
                identity is None
                or identity.status != "pending"
                or verify_identity_password(
                    self.session, email=identity.email, password=body.password.get_secret_value()
                )
                != receipt.user_id
            ):
                raise JourneyError("registration_replay_denied", 409)
            return self._continuation(receipt.user_id, body.audience)
        if (
            self.session.scalar(
                select(RegistrationReceipt.invitation_id).where(
                    RegistrationReceipt.key_digest == key_digest
                )
            )
            is not None
        ):
            raise JourneyError("idempotency_conflict", 409)
        identity = create_identity(
            self.session, email=invitation.recipient_email, request_id=self.request_id
        )
        # Possession of the recipient-bound, single-use invitation proof confirms this address.
        identity.email_verified_at = _clock(self.session)
        provision_password(
            self.session,
            identity_id=identity.id,
            password=body.password.get_secret_value(),
            request_id=self.request_id,
            actor_type="user",
            actor_id=identity.id,
        )
        self.legal.record_consents(
            identity.id, tuple(ref.reference() for ref in body.legal_acceptances), self.request_id
        )
        placement = self.invitations.accept(
            invitation,
            user_id=identity.id,
            enrollment=SqlOrganizationEnrollment(self.session),
            request_id=self.request_id,
        )
        self.session.add(
            RegistrationReceipt(
                invitation_id=invitation.id,
                key_digest=key_digest,
                request_fingerprint=fingerprint,
                user_id=identity.id,
            )
        )
        self.session.flush()
        bind_registration(
            self.session,
            user_id=identity.id,
            invitation_id=invitation.id,
            audience=body.audience,
            placement=placement,
        )
        return self._continuation(identity.id, body.audience)

    def resume(self, body: ResumeRequest) -> ContinuationResponse:
        self._hold_legal_publication()
        user_id = verify_identity_password(
            self.session, email=body.email, password=body.password.get_secret_value()
        )
        if user_id is None:
            raise JourneyError("credentials_invalid", 401)
        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if identity is None or identity.status != "pending":
            raise JourneyError("credentials_invalid", 401)

        invited = self.session.scalar(
            select(RegistrationReceipt.invitation_id)
            .join(Invitation, Invitation.id == RegistrationReceipt.invitation_id)
            .where(
                RegistrationReceipt.user_id == user_id,
                Invitation.accepted_by == user_id,
                Invitation.state == "accepted",
                Invitation.audience == body.audience,
            )
        )
        bootstrap = self.session.scalar(
            select(BootstrapReservation.id)
            .join(PlatformGrant, PlatformGrant.id == BootstrapReservation.grant_id)
            .where(
                BootstrapReservation.user_id == user_id,
                PlatformGrant.user_id == user_id,
                PlatformGrant.status == "pending",
                PlatformGrant.revoked_at.is_(None),
            )
        )
        if invited is None and not (body.audience == Audience.ADMIN and bootstrap is not None):
            raise JourneyError("credentials_invalid", 401)
        return self._continuation(user_id, body.audience)

    def source(self, actor: AuthenticatedActor) -> OnboardingSource:
        authority = OnboardingAuthority(self.session, actor, self.invitations)
        authority.hold()
        return read_onboarding_source(
            self.session,
            actor,
            organizations=get_organization_activation(self.session),
            authority=authority,
        )

    def state(self, audience: Audience) -> OnboardingStateResponse:
        actor = self.actor(audience)
        source = self.source(actor)
        evidence = read_onboarding_state(self.session, actor=actor, source=source)
        identity = self.session.get(Identity, actor.user_id, populate_existing=True)
        if identity is None:
            raise JourneyError("authentication_required", 401)
        challenge = self.verification.status(user_id=actor.user_id, audience=audience)
        kyc = get_kyc_snapshot(self.session, actor.user_id, lock=True)
        recent = (
            MfaService(self.session, self.protector).require_recent(actor)
            if evidence.gates.email_verified and self.legal.has_current_consent(actor.user_id)
            else False
        )
        recent_proof = (
            self.session.get(MfaSessionProof, actor.session_id, populate_existing=True)
            if recent
            else None
        )
        response = OnboardingStateResponse(
            user_id=actor.user_id,
            audience=audience,
            email_verified=evidence.gates.email_verified,
            mfa_recent=recent,
            mfa_proof_expires_at=recent_proof.verified_at + timedelta(seconds=300)
            if recent_proof
            else None,
            kyc_status=kyc.status.value,
            kyc_revision=kyc.revision,
            legal_current=self.legal.has_current_consent(actor.user_id),
            next_action=self._next_action(identity),
            verification=ChallengeResponse.model_validate(challenge) if challenge else None,
            state_version=evidence.state_version,
            gates=evidence.gates,
            allowed_actions=list(
                dict.fromkeys(
                    [
                        self._next_action(identity),
                        *(["edit_profile"] if evidence.gates.profile_complete else []),
                    ]
                )
            ),
            profile=self._profile_view(actor.user_id),
        )
        self.actor(audience)  # Revalidate expiration/security state after provider waits.
        return response

    def _hold_legal_publication(self) -> None:
        # Obtain this shared lock before identity locks in every setup command.
        # Missing initial documents still permit restricted bootstrap resume.
        try:
            self.legal.current_documents()
        except ValueError as error:
            if str(error) != "legal_unavailable":
                raise

    def _profile_view(self, user_id: UUID) -> ProfileView | None:
        profile = read_profile(self.session, user_id=user_id)
        identity = self.session.get(Identity, user_id, populate_existing=True)
        if profile is None or identity is None:
            return None
        avatar = profile_avatar_descriptor(self.session, user_id=user_id)
        return ProfileView(
            first_name=profile.first_name,
            middle_name=profile.middle_name,
            last_name=profile.last_name,
            phone=profile.phone,
            revision=profile.revision,
            email=identity.email,
            email_verified=identity.email_verified_at is not None
            and identity.email_verified_at <= _clock(self.session),
            username=identity.username,
            avatar=ProfileAvatarView.model_validate(avatar) if avatar is not None else None,
        )

    def get_profile(self, audience: Audience) -> ProfileView | None:
        self.state(audience)  # Locks/revalidates the actual restricted subject.
        return self._profile_view(self.actor(audience).user_id)

    def put_profile(self, audience: Audience, body: ProfileWriteRequest) -> ProfileView:
        actor = self.actor(audience)
        save_profile(
            self.session,
            actor=actor,
            first_name=body.first_name,
            middle_name=body.middle_name,
            last_name=body.last_name,
            phone=body.phone,
            expected_revision=body.expected_revision,
            request_id=self.request_id,
        )
        self.state(audience)  # Synchronize the revision in the same transaction.
        result = self._profile_view(actor.user_id)
        if result is None:
            raise JourneyError("profile_unavailable", 409)
        return result

    def consent(self, audience: Audience, body: ConsentRequest) -> OnboardingStateResponse:
        actor = self.actor(audience)
        self.legal.record_consents(
            actor.user_id, tuple(ref.reference() for ref in body.legal_acceptances), self.request_id
        )
        return self.state(audience)

    def issue_verification(self, audience: Audience) -> ChallengeResponse:
        self._hold_legal_publication()
        actor = self.actor(audience)
        snapshot = self.verification.issue(
            user_id=actor.user_id, audience=audience, request_id=self.request_id
        )
        self.actor(audience)
        return ChallengeResponse.model_validate(snapshot)

    def confirm_verification(
        self, audience: Audience, body: ConfirmEmailRequest
    ) -> OnboardingStateResponse | JSONResponse:
        self._hold_legal_publication()
        actor = self.actor(audience)
        valid = self.verification.confirm(
            user_id=actor.user_id,
            audience=audience,
            challenge_id=body.challenge_id,
            code=body.code,
            request_id=self.request_id,
        )
        self.actor(audience)
        if not valid:
            return error_response(self.request, JourneyError("verification_invalid", 400))
        return self.state(audience)

    def logout(self, audience: Audience) -> None:
        scheme, _, token = self.request.headers.get("authorization", "").partition(" ")
        actor = (
            resolve_token(self.session, token, expected_audience=audience)
            if scheme.lower() == "bearer"
            else None
        )
        if actor is None:
            raise JourneyError("authentication_required", 401)
        revoke_own_session(
            self.session, actor, session_id=actor.session_id, request_id=self.request_id
        )

    def _authorize_invitation(
        self, actor: AuthenticatedActor, organization_id: UUID, role: str
    ) -> None:
        resource = ResourceScope("organization", organization_id, organization_id)
        actions = ["invitations.create"]
        if role != "member":
            actions.append(f"assignments.grant.{role}")
        if not all(self.authorizer.authorize(actor, action, resource) for action in actions):
            raise JourneyError("access_denied", 403)

    def create_invitation(self, body: CreateInvitationRequest, key: str) -> AdminInvitationView:
        actor = self.actor(Audience.ADMIN, business=True)
        self._authorize_invitation(actor, body.organization_id, body.target_role)

        def create(_session: Session) -> StoredResult:
            row = self.invitations.create(
                actor=actor,
                recipient_email=body.recipient_email,
                target_role=body.target_role,
                organization_id=body.organization_id,
                expires_in_hours=body.expires_in_hours,
                request_id=self.request_id,
            )
            return StoredResult(201, {"id": str(row.id)})

        stored = execute_once(
            self.session,
            principal_id=actor.user_id,
            operation="invitations.create",
            key=key,
            payload=body.model_dump(mode="json"),
            command=create,
        )
        return self.get_invitation(UUID(str(stored.body["id"])))

    def list_invitations(self, organization_id: UUID, limit: int) -> InvitationListResponse:
        actor = self.actor(Audience.ADMIN, business=True)
        return InvitationListResponse(
            invitations=[
                self._invitation_view(row)
                for row in self.invitations.list(
                    actor=actor, organization_id=organization_id, limit=limit
                )
            ]
        )

    def accept_additional_admin_assignment(
        self, body: AdditionalAdminAssignmentRequest, key: str
    ) -> AdditionalAdminAssignmentResponse:
        from uvse_api.domains.iam.invitations.service import InvitationMfaRequired

        actor = self.actor(Audience.ADMIN, business=True)

        def accept(_session: Session) -> StoredResult:
            mfa = MfaService(self.session, self.protector)
            try:
                result = self.invitations.accept_existing_admin(
                    actor=actor,
                    proof=body.proof,
                    expected_revision=body.expected_revision,
                    activation=get_organization_activation(self.session),
                    require_recent_mfa=lambda: mfa.require_recent(actor),
                    request_id=self.request_id,
                )
            except InvitationMfaRequired:
                raise JourneyError("mfa_recent_proof_required", 403) from None
            response = AdditionalAdminAssignmentResponse.model_validate(result)
            return StoredResult(200, response.model_dump(mode="json"))

        stored = execute_once(
            self.session,
            principal_id=actor.user_id,
            operation="invitations.admin.accept_additional_assignment",
            key=key,
            payload={
                "invitation_proof_digest": hashlib.sha256(body.proof.encode("ascii")).hexdigest(),
                "expected_revision": body.expected_revision,
            },
            command=accept,
        )
        return AdditionalAdminAssignmentResponse.model_validate(stored.body)

    def list_client_invitations(
        self, cursor: UUID | None, limit: int
    ) -> ClientInvitationListResponse:
        actor = self.actor(Audience.CLIENT, business=True)
        rows = self.invitations.list_for_client(actor, cursor=cursor, limit=limit)
        visible = rows[:limit]
        return ClientInvitationListResponse(
            invitations=[
                ClientInvitationView(
                    id=row.id,
                    organization_id=row.organization_id,
                    organization_kind=kind,
                    organization_name=name,
                    revision=row.revision,
                    expires_at=row.expires_at,
                )
                for row, kind, name in visible
            ],
            next_cursor=visible[-1][0].id if len(rows) > limit and visible else None,
        )

    def respond_client_invitation(
        self,
        invitation_id: UUID,
        body: ClientInvitationResponseRequest,
        key: str,
    ) -> ClientInvitationResponse:
        actor = self.actor(Audience.CLIENT, business=True)

        def respond(_session: Session) -> StoredResult:
            result = self.invitations.respond_as_client(
                actor,
                invitation_id=invitation_id,
                expected_revision=body.expected_revision,
                action=body.action,
                request_id=self.request_id,
            )
            return StoredResult(
                200,
                {
                    "id": str(result.id),
                    "state": result.state,
                    "revision": result.revision,
                    "membership_state": result.membership_state,
                    "placement_state": result.placement_state,
                },
            )

        stored = execute_once(
            self.session,
            principal_id=actor.user_id,
            operation="invitations.client.respond",
            key=key,
            payload={
                "invitation_id": str(invitation_id),
                "action": body.action,
                "expected_revision": body.expected_revision,
            },
            command=respond,
        )
        return ClientInvitationResponse.model_validate(stored.body)

    def get_invitation(self, invitation_id: UUID) -> AdminInvitationView:
        return self._invitation_view(
            self.invitations.detail(
                actor=self.actor(Audience.ADMIN, business=True), invitation_id=invitation_id
            )
        )

    def _invitation_view(self, row: Invitation) -> AdminInvitationView:
        delivery = (
            self.email_queue.status(row.latest_delivery_id) if row.latest_delivery_id else None
        )
        view = AdminInvitationView.model_validate(row)
        state = (
            "expired"
            if row.state == "pending" and row.expires_at <= _clock(self.session)
            else row.state
        )
        return view.model_copy(
            update={
                "state": state,
                "delivery": DeliveryView.model_validate(delivery) if delivery else None,
            }
        )

    def invitation_history(self, invitation_id: UUID) -> InvitationHistoryResponse:
        self.get_invitation(invitation_id)
        rows = self.session.scalars(
            select(AuditRecord)
            .where(
                AuditRecord.resource_type == "invitation", AuditRecord.resource_id == invitation_id
            )
            .order_by(AuditRecord.occurred_at.desc(), AuditRecord.id)
            .limit(100)
        )
        result = InvitationHistoryResponse(
            events=[InvitationHistoryEvent.model_validate(row) for row in rows]
        )
        self.get_invitation(invitation_id)
        return result

    def change_invitation(
        self, invitation_id: UUID, action: Literal["reissue", "revoke", "resend"], key: str
    ) -> AdminInvitationView:
        actor = self.actor(Audience.ADMIN, business=True)
        self.invitations.detail(actor=actor, invitation_id=invitation_id)

        def change(_session: Session) -> StoredResult:
            if action in {"reissue", "resend"}:
                row = self.invitations.reissue(
                    actor=actor,
                    invitation_id=invitation_id,
                    expires_in_hours=72,
                    request_id=self.request_id,
                )
            else:
                row = self.invitations.revoke(
                    actor=actor, invitation_id=invitation_id, request_id=self.request_id
                )
            return StoredResult(200, {"id": str(row.id)})

        execute_once(
            self.session,
            principal_id=actor.user_id,
            operation=f"invitations.{action}",
            key=key,
            payload={"id": str(invitation_id)},
            command=change,
        )
        return self.get_invitation(invitation_id)
