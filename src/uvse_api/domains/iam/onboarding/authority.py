"""Retain actual subject and original issuer authority before reading setup evidence."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.compliance.contracts import get_legal_policy
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.grants.models import BootstrapReservation, PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.invitations.models import Invitation
from uvse_api.domains.iam.invitations.service import InvitationService
from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
from uvse_api.domains.iam.onboarding.binding_models import OnboardingBinding
from uvse_api.domains.iam.onboarding.subject import lock_onboarding_subject
from uvse_api.domains.iam.sessions.service import _clock
from uvse_api.domains.organizations.contracts import (
    EnrollmentPlacementSnapshot,
    get_organization_activation,
)
from uvse_api.infrastructure.database.transactions import require_transaction


class OnboardingAuthority:
    def __init__(
        self, session: Session, actor: AuthenticatedActor, invitations: InvitationService
    ) -> None:
        self.session, self.actor, self.invitations = session, actor, invitations

    def hold(self) -> None:
        get_legal_policy(self.session).current_documents()
        binding = self.session.get(OnboardingBinding, self.actor.user_id, populate_existing=True)
        invitation = (
            self.session.get(Invitation, binding.invitation_id, populate_existing=True)
            if binding
            else None
        )
        subjects = {self.actor.user_id}
        if invitation is not None:
            subjects.add(invitation.issuer_user_id)
        # Identity rows precede session/source locks and have one deterministic order.
        list(
            self.session.scalars(
                select(Identity)
                .where(Identity.id.in_(subjects))
                .order_by(Identity.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        lock_onboarding_subject(self.session, self.actor)

    def authorize_activation(
        self,
        *,
        placement_id: UUID,
        placement_type: str,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
    ) -> bool:
        self.hold()
        binding = self.session.get(OnboardingBinding, self.actor.user_id, populate_existing=True)
        if (
            binding is None
            or user_id != self.actor.user_id
            or binding.audience != self.actor.audience
        ):
            return False
        if (
            placement_id != (binding.membership_id or binding.assignment_id)
            or placement_type != ("membership" if binding.membership_id else "admin_assignment")
            or organization_id != binding.organization_id
            or target_role != binding.target_role
        ):
            return False
        invitation = self.session.scalar(
            select(Invitation)
            .where(Invitation.id == binding.invitation_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        identity = self.session.get(Identity, user_id, populate_existing=True)
        if (
            invitation is None
            or identity is None
            or invitation.recipient_email != identity.email
            or invitation.state != "accepted"
            or invitation.accepted_by != user_id
            or invitation.audience != binding.audience
            or invitation.target_role != binding.target_role
            or invitation.organization_id != binding.organization_id
            or invitation.organization_kind != binding.organization_kind
        ):
            return False
        allowed = self.invitations.onboarding_issuer_allowed(invitation)
        clock = _clock(self.session)
        lock_onboarding_subject(self.session, self.actor)
        return allowed and invitation.expires_at > clock


class ActiveCompletionAuthority:
    """Current exact authority for initial issuance and bounded completion recovery."""

    def __init__(self, session: Session, invitations: InvitationService) -> None:
        self.session, self.invitations = session, invitations

    def __call__(self, receipt: OnboardingCompletion) -> bool:
        require_transaction(self.session)
        try:
            get_legal_policy(self.session).current_documents()
        except ValueError as error:
            if str(error) != "legal_unavailable":
                raise
        invitation = (
            self.session.get(Invitation, receipt.invitation_id, populate_existing=True)
            if receipt.invitation_id
            else None
        )
        subjects = {receipt.user_id}
        if invitation:
            subjects.add(invitation.issuer_user_id)
        list(
            self.session.scalars(
                select(Identity)
                .where(Identity.id.in_(subjects))
                .order_by(Identity.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        identity = self.session.get(Identity, receipt.user_id, populate_existing=True)
        if (
            identity is None
            or identity.status != "active"
            or identity.security_version != receipt.security_version
        ):
            return False
        placement: EnrollmentPlacementSnapshot | None = None
        grant: PlatformGrant | None = None
        if receipt.source_type == "bootstrap":
            reservation = self.session.scalar(
                select(BootstrapReservation)
                .where(
                    BootstrapReservation.id == 1, BootstrapReservation.user_id == receipt.user_id
                )
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            if (
                reservation is None
                or reservation.grant_id != receipt.platform_grant_id
                or reservation.audit_record_id != receipt.bootstrap_audit_id
                or receipt.audience != Audience.ADMIN
            ):
                return False
            grant = self.session.scalar(
                select(PlatformGrant)
                .where(
                    PlatformGrant.id == reservation.grant_id,
                    PlatformGrant.user_id == receipt.user_id,
                )
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            if grant is None or grant.status != "active" or grant.revoked_at is not None:
                return False
        elif receipt.source_type == "invitation":
            binding = self.session.scalar(
                select(OnboardingBinding)
                .where(
                    OnboardingBinding.id == receipt.binding_id,
                    OnboardingBinding.user_id == receipt.user_id,
                )
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            invitation = self.session.scalar(
                select(Invitation)
                .where(Invitation.id == receipt.invitation_id)
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            if (
                binding is None
                or invitation is None
                or binding.invitation_id != receipt.invitation_id
                or binding.audience != receipt.audience
                or binding.membership_id != receipt.membership_id
                or binding.assignment_id != receipt.assignment_id
                or binding.organization_id != receipt.organization_id
                or binding.target_role != receipt.target_role
                or invitation.state != "accepted"
                or invitation.accepted_by != receipt.user_id
                or invitation.recipient_email != identity.email
                or invitation.revision != receipt.invitation_revision
                or invitation.audience != receipt.audience
                or invitation.organization_id != receipt.organization_id
                or invitation.organization_kind != binding.organization_kind
                or invitation.target_role != receipt.target_role
            ):
                return False
            if not self.invitations.onboarding_issuer_allowed(invitation):
                return False
            placement_id = receipt.membership_id or receipt.assignment_id
            if receipt.organization_id is None or placement_id is None:
                return False
            try:
                placement = get_organization_activation(self.session).active(
                    placement_id=placement_id,
                    placement_type="membership" if receipt.membership_id else "admin_assignment",
                    user_id=receipt.user_id,
                    organization_id=receipt.organization_id,
                    target_role=receipt.target_role,
                )
            except (PermissionError, ValueError):
                return False
            if (
                receipt.placement_version is None
                or placement.version != receipt.placement_version + 1
            ):
                return False
        else:
            return False
        if invitation is not None and (
            invitation.issuer_user_id not in subjects
            or not self.invitations.onboarding_issuer_allowed(invitation)
        ):
            return False
        clock = _clock(self.session)
        return bool(
            identity.activated_at is not None
            and identity.activated_at <= clock
            and receipt.completed_at <= clock
            and (invitation is None or invitation.expires_at > clock)
            and (
                grant is None
                or (
                    grant.starts_at <= clock
                    and (grant.expires_at is None or grant.expires_at > clock)
                )
            )
            and (
                placement is None
                or (
                    placement.starts_at <= clock
                    and (placement.expires_at is None or placement.expires_at > clock)
                )
            )
        )
