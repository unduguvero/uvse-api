"""Exact original registration and bootstrap evidence for pending onboarding.

Missing historical bindings fail closed. They may only be reconstructed by the
explicit migration from an unambiguous immutable audit chain, never by selecting
whatever placement currently matches the user's role or organization.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.compliance.contracts import get_legal_policy
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.grants.models import BootstrapReservation, PlatformGrant
from uvse_api.domains.iam.invitations.models import Invitation
from uvse_api.domains.iam.onboarding.binding_models import OnboardingBinding
from uvse_api.domains.iam.onboarding.subject import lock_onboarding_subject
from uvse_api.domains.iam.registration.models import RegistrationReceipt
from uvse_api.domains.iam.sessions.service import _clock
from uvse_api.domains.organizations.contracts import (
    OrganizationActivation,
    OrganizationScope,
    PlacementActivationAuthority,
    PlacementSnapshot,
)
from uvse_api.infrastructure.database.transactions import require_transaction

# Migration-only candidate selection. Copy the explicit SELECT into the revision;
# never call it as a runtime fallback for a missing immutable binding.
HISTORICAL_BINDING_CANDIDATES_SQL = """
WITH accepted AS (
    SELECT a.*, count(*) OVER (PARTITION BY request_id) AS chain_count
    FROM uvse_audit_record a
    WHERE action = 'invitation.accepted' AND outcome = 'success'
), placed AS (
    SELECT a.*, count(*) OVER (PARTITION BY request_id) AS chain_count
    FROM uvse_audit_record a
    WHERE action = 'invitation.placement_created' AND outcome = 'success'
)
SELECT r.user_id, i.id AS invitation_id, i.audience,
       CASE WHEN p.resource_type = 'membership' THEN p.resource_id END AS membership_id,
       CASE WHEN p.resource_type = 'admin_assignment' THEN p.resource_id END AS assignment_id,
       i.organization_id, i.organization_kind, i.target_role, r.created_at
FROM uvse_registration_receipt r
JOIN uvse_identity u ON u.id = r.user_id
JOIN uvse_invitation i ON i.id = r.invitation_id
JOIN accepted a ON a.resource_id = i.id
JOIN placed p ON p.request_id = a.request_id
LEFT JOIN uvse_membership m ON p.resource_type = 'membership' AND m.id = p.resource_id
LEFT JOIN uvse_admin_assignment d ON p.resource_type = 'admin_assignment' AND d.id = p.resource_id
WHERE a.chain_count = 1 AND p.chain_count = 1
  AND a.actor_type = 'user' AND p.actor_type = 'user'
  AND a.actor_id = r.user_id AND p.actor_id = r.user_id
  AND a.resource_type = 'invitation'
  AND a.scope_id = i.organization_id AND p.scope_id = i.organization_id
  AND a.details->>'state' = 'accepted' AND p.details->>'state' = 'pending'
  AND a.details->>'audience' = i.audience
  AND a.details->>'version' = i.revision::text
  AND i.state = 'accepted' AND i.accepted_by = r.user_id
  AND i.recipient_email = u.email
  AND (
    (i.audience = 'client' AND i.target_role = 'member' AND m.user_id = r.user_id
     AND ((i.organization_kind = 'cbo' AND m.cbo_id = i.organization_id AND m.group_id IS NULL)
       OR (i.organization_kind = 'group' AND m.group_id = i.organization_id)))
    OR
    (i.audience = 'admin' AND d.user_id = r.user_id AND d.role = i.target_role
     AND d.organization_id = i.organization_id AND d.scope_kind = i.organization_kind)
  )
"""


@dataclass(frozen=True, slots=True)
class OnboardingSource:
    source_type: Literal["invitation", "bootstrap"]
    user_id: UUID
    audience: Audience
    placement_id: UUID
    placement_type: str
    target_role: str
    scope: OrganizationScope | None
    invitation_id: UUID | None
    invitation_revision: int | None
    binding_evidence_id: UUID
    placement_version: int | None
    starts_at: datetime
    expires_at: datetime | None


def bind_registration(
    session: Session,
    *,
    user_id: UUID,
    invitation_id: UUID,
    audience: Audience,
    placement: PlacementSnapshot,
) -> OnboardingBinding:
    """Capture only the trusted accept() result, after the receipt has been flushed."""
    require_transaction(session)
    receipt = session.get(RegistrationReceipt, invitation_id, populate_existing=True)
    invitation = session.get(Invitation, invitation_id, populate_existing=True)
    if (
        receipt is None
        or invitation is None
        or receipt.user_id != user_id
        or invitation.state != "accepted"
        or invitation.accepted_by != user_id
        or invitation.audience != audience
        or invitation.organization_id != placement.organization_id
        or placement.placement_type
        != ("membership" if invitation.target_role == "member" else "admin_assignment")
    ):
        raise PermissionError("onboarding_source_denied")
    membership_id = placement.id if placement.placement_type == "membership" else None
    assignment_id = placement.id if placement.placement_type == "admin_assignment" else None
    existing = session.get(OnboardingBinding, user_id, populate_existing=True)
    if existing is not None:
        if (
            existing.invitation_id != invitation_id
            or existing.audience != audience
            or existing.membership_id != membership_id
            or existing.assignment_id != assignment_id
            or existing.organization_id != invitation.organization_id
            or existing.organization_kind != invitation.organization_kind
            or existing.target_role != invitation.target_role
        ):
            raise PermissionError("onboarding_binding_conflict")
        return existing
    binding = OnboardingBinding(
        user_id=user_id,
        invitation_id=invitation_id,
        audience=audience.value,
        membership_id=membership_id,
        assignment_id=assignment_id,
        organization_id=invitation.organization_id,
        organization_kind=invitation.organization_kind,
        target_role=invitation.target_role,
    )
    with session.begin_nested():
        session.add(binding)
        session.flush()
    return binding


def _invitation(
    session: Session, actor: AuthenticatedActor, binding: OnboardingBinding
) -> Invitation:
    receipt = session.scalar(
        select(RegistrationReceipt)
        .where(
            RegistrationReceipt.invitation_id == binding.invitation_id,
            RegistrationReceipt.user_id == actor.user_id,
        )
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    invitation = session.scalar(
        select(Invitation)
        .where(Invitation.id == binding.invitation_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    if (
        receipt is None
        or invitation is None
        or binding.user_id != actor.user_id
        or binding.audience != actor.audience
        or invitation.audience != binding.audience
        or invitation.accepted_by != actor.user_id
        or invitation.state != "accepted"
        or invitation.organization_id != binding.organization_id
        or invitation.organization_kind != binding.organization_kind
        or invitation.target_role != binding.target_role
    ):
        raise PermissionError("onboarding_source_denied")
    return invitation


class RegistrationActivationAuthority:
    def __init__(
        self,
        session: Session,
        actor: AuthenticatedActor,
        binding: OnboardingBinding,
        delegate: PlacementActivationAuthority,
    ) -> None:
        self.session, self.actor, self.binding, self.delegate = session, actor, binding, delegate

    def authorize_activation(
        self,
        *,
        placement_id: UUID,
        placement_type: str,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
    ) -> bool:
        lock_onboarding_subject(self.session, self.actor)
        _invitation(self.session, self.actor, self.binding)
        return bool(
            user_id == self.actor.user_id
            and placement_id == (self.binding.membership_id or self.binding.assignment_id)
            and placement_type
            == ("membership" if self.binding.membership_id is not None else "admin_assignment")
            and organization_id == self.binding.organization_id
            and target_role == self.binding.target_role
            and self.delegate.authorize_activation(
                placement_id=placement_id,
                placement_type=placement_type,
                user_id=user_id,
                organization_id=organization_id,
                target_role=target_role,
            )
        )


def read_onboarding_source(
    session: Session,
    actor: AuthenticatedActor,
    *,
    organizations: OrganizationActivation,
    authority: PlacementActivationAuthority,
) -> OnboardingSource:
    """The delegate must additionally check the invitation issuer's current authority."""
    require_transaction(session)
    get_legal_policy(session).current_documents()  # Publication → identity → source → scope.
    lock_onboarding_subject(session, actor)
    binding = session.scalar(
        select(OnboardingBinding)
        .where(OnboardingBinding.user_id == actor.user_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    reservation = session.scalar(
        select(BootstrapReservation)
        .where(BootstrapReservation.id == 1, BootstrapReservation.user_id == actor.user_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    if binding is not None and reservation is not None:
        raise PermissionError("onboarding_source_ambiguous")
    if binding is not None:
        invitation = _invitation(session, actor, binding)
        placement_id = binding.membership_id or binding.assignment_id
        if placement_id is None:
            raise PermissionError("onboarding_source_denied")
        placement = organizations.pending(
            placement_id=placement_id,
            placement_type="membership"
            if binding.membership_id is not None
            else "admin_assignment",
            user_id=actor.user_id,
            organization_id=binding.organization_id,
            target_role=binding.target_role,
            authority=RegistrationActivationAuthority(session, actor, binding, authority),
        )
        lock_onboarding_subject(session, actor)  # Expiry after a scope or placement lock wait.
        return OnboardingSource(
            "invitation",
            actor.user_id,
            actor.audience,
            placement.id,
            placement.placement_type,
            binding.target_role,
            placement.scope,
            binding.invitation_id,
            invitation.revision,
            binding.id,
            placement.version,
            placement.starts_at,
            placement.expires_at,
        )
    if reservation is None or actor.audience != Audience.ADMIN:
        raise PermissionError("onboarding_source_unavailable")
    if (
        session.scalar(
            select(RegistrationReceipt.invitation_id).where(
                RegistrationReceipt.user_id == actor.user_id
            )
        )
        is not None
    ):
        raise PermissionError("onboarding_source_ambiguous")
    grant = session.scalar(
        select(PlatformGrant)
        .where(PlatformGrant.id == reservation.grant_id, PlatformGrant.user_id == actor.user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    lock_onboarding_subject(session, actor)
    clock = _clock(session)
    if (
        grant is None
        or grant.status != "pending"
        or grant.revoked_at is not None
        or grant.starts_at > clock
        or (grant.expires_at is not None and grant.expires_at <= clock)
    ):
        raise PermissionError("onboarding_source_denied")
    return OnboardingSource(
        "bootstrap",
        actor.user_id,
        actor.audience,
        grant.id,
        "platform_grant",
        "platform_admin",
        None,
        None,
        None,
        reservation.audit_record_id,
        None,
        grant.starts_at,
        grant.expires_at,
    )
