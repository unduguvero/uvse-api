"""Proof-bound invitations with live selected authority and pending-only enrollment.

All commands participate in the caller's transaction. Proofs are random,
case-sensitive base64url and are only sent through the encrypted mail queue.
Only a valid pending, audience-bound proof can disclose its assigned address.
"""

import hashlib
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from secrets import token_urlsafe
from typing import Literal
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, SessionTransaction

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.iam.contracts import (
    Audience,
    AuthenticatedActor,
    AuthorizationBackend,
    ResourceScope,
    SessionPurpose,
)
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.identities.service import normalize_email
from uvse_api.domains.iam.invitations.models import Invitation
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.service import _clock, live_session, matches_actor
from uvse_api.domains.notifications.contracts import EmailQueue
from uvse_api.domains.organizations.contracts import (
    PLATFORM_PERMISSIONS,
    ROLE_PERMISSIONS,
    OrganizationActivation,
    OrganizationAuthority,
    OrganizationEnrollment,
    OrganizationKind,
    OrganizationScope,
    PlacementSnapshot,
    ScopedRole,
)
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue

_PROOF = re.compile(r"[A-Za-z0-9_-]{43}")
_ROLE_KINDS = {
    ScopedRole.FOUNDATION_ADMIN.value: OrganizationKind.FOUNDATION,
    ScopedRole.BRANCH_ADMIN.value: OrganizationKind.BRANCH,
    ScopedRole.CBO_ADMIN.value: OrganizationKind.CBO,
    ScopedRole.GROUP_LEADER.value: OrganizationKind.GROUP,
}


class InvitationUnavailable(ValueError):
    """The public proof is invalid, expired, consumed, revoked or unauthorized."""


class InvitationDenied(PermissionError):
    """The selected current Admin authority cannot manage this invitation."""


class InvitationMfaRequired(PermissionError):
    """New Admin authority requires recent authenticator proof."""


@dataclass(frozen=True, slots=True)
class AdminAssignmentAcceptance:
    id: UUID
    assignment_id: UUID
    organization_id: UUID
    role: str
    revision: int


@dataclass(slots=True)
class _ExistingAdminPlacement:
    invitation_id: UUID
    actor: AuthenticatedActor
    require_recent_mfa: Callable[[], bool]
    assignment_id: UUID | None = None


@dataclass(frozen=True, slots=True)
class InvitationPublic:
    id: UUID
    audience: Audience
    target_role: str
    masked_email: str
    scope_name: str
    expires_at: datetime
    revision: int
    assigned_email: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class ClientInvitation:
    id: UUID
    organization_id: UUID
    organization_kind: Literal["cbo", "group"]
    organization_name: str
    revision: int
    expires_at: datetime
    next_cursor: UUID | None = None


@dataclass(frozen=True, slots=True)
class ClientInvitationResponse:
    id: UUID
    state: str
    revision: int
    membership_state: str | None
    placement_state: str | None = None


def _digest(proof: str) -> str:
    if not _PROOF.fullmatch(proof):
        raise InvitationUnavailable("invitation_unavailable")
    return hashlib.sha256(proof.encode("ascii")).hexdigest()


def _actions(target_role: str) -> tuple[str, str]:
    if target_role == "member":
        return "invitations.create", "memberships.manage"
    if target_role not in _ROLE_KINDS:
        raise ValueError("invitation_role_invalid")
    return "invitations.create", f"assignments.grant.{target_role}"


def _matching_role(scope: OrganizationScope, target_role: str) -> bool:
    if target_role == "member":
        return scope.kind in {OrganizationKind.CBO, OrganizationKind.GROUP}
    return _ROLE_KINDS.get(target_role) == scope.kind


class InvitationService:
    def __init__(
        self,
        session: Session,
        organizations: OrganizationAuthority,
        enrollment: OrganizationEnrollment,
        email_queue: EmailQueue,
        authorizer: AuthorizationBackend,
    ) -> None:
        self.session = session
        self.organizations = organizations
        self.enrollment = enrollment
        self.email_queue = email_queue
        self.authorizer = authorizer
        # Only proof-validated, transaction-locked rows can grant a placement.
        self._authorized_proofs: dict[UUID, tuple[str, SessionTransaction | None]] = {}
        self._authorized_admin_placement: _ExistingAdminPlacement | None = None
        self._authorized_client_placements: dict[
            UUID, tuple[AuthenticatedActor, UUID, SessionTransaction | None]
        ] = {}

    def has_pending_for_organizations(self, organization_ids: list[UUID], at: datetime) -> bool:
        return (
            self.session.scalar(
                select(Invitation.id)
                .where(
                    Invitation.organization_id.in_(organization_ids),
                    Invitation.state == "pending",
                    Invitation.expires_at > at,
                )
                .limit(1)
            )
            is not None
        )

    def _scope(self, organization_id: UUID) -> OrganizationScope:
        scope = self.organizations.scope(organization_id, lock=True)
        if scope is None:
            raise InvitationUnavailable("invitation_unavailable")
        return scope

    def _selected_actor(self, actor: AuthenticatedActor) -> IdentitySession:
        # Share locks serialize a command against logout, suspension and selected
        # authority changes. The persisted actor is reloaded after any waits.
        self.session.scalar(
            select(Identity)
            .where(Identity.id == actor.user_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        self.session.scalar(
            select(IdentitySession)
            .where(IdentitySession.id == actor.session_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        pair = live_session(self.session, actor.session_id)
        if pair is None:
            raise InvitationDenied("invitation_denied")
        record, identity = pair
        clock = _clock(self.session)
        if (
            not matches_actor(record, actor)
            or record.audience != Audience.ADMIN
            or record.purpose != SessionPurpose.BUSINESS
            or identity.status != "active"
            or identity.activated_at is None
            or identity.activated_at > clock
            or record.membership_id is not None
            or (record.assignment_id is None) == (record.platform_grant_id is None)
        ):
            raise InvitationDenied("invitation_denied")
        return record

    def _selected_client(self, actor: AuthenticatedActor) -> tuple[IdentitySession, Identity]:
        self.session.scalar(
            select(Identity)
            .where(Identity.id == actor.user_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        self.session.scalar(
            select(IdentitySession)
            .where(IdentitySession.id == actor.session_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        pair = live_session(self.session, actor.session_id)
        if pair is None:
            raise InvitationDenied("invitation_denied")
        record, identity = pair
        clock = _clock(self.session)
        if (
            not matches_actor(record, actor)
            or record.audience != Audience.CLIENT
            or record.purpose != SessionPurpose.BUSINESS
            or identity.status != "active"
            or identity.activated_at is None
            or identity.activated_at > clock
            or identity.email_verified_at is None
            or record.membership_id is None
            or record.assignment_id is not None
            or record.platform_grant_id is not None
            or self.organizations.membership(record.membership_id, actor.user_id, now=clock) is None
        ):
            raise InvitationDenied("invitation_denied")
        return record, identity

    def list_for_client(
        self,
        actor: AuthenticatedActor,
        *,
        cursor: UUID | None,
        limit: int,
    ) -> tuple[tuple[Invitation, Literal["cbo", "group"], str], ...]:
        require_transaction(self.session)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invitation_limit_invalid")
        _, identity = self._selected_client(actor)
        clock = _clock(self.session)
        if cursor is not None:
            cursor_owner = self.session.scalar(
                select(Invitation.id).where(
                    Invitation.id == cursor,
                    Invitation.recipient_email == identity.email,
                    Invitation.audience == Audience.CLIENT,
                    Invitation.target_role == "member",
                )
            )
            if cursor_owner is None:
                raise ValueError("invitation_cursor_invalid")
        base_statement = select(Invitation).where(
            Invitation.recipient_email == identity.email,
            Invitation.audience == Audience.CLIENT,
            Invitation.target_role == "member",
            Invitation.state == "pending",
            Invitation.expires_at > clock,
        )
        visible: list[tuple[Invitation, Literal["cbo", "group"], str]] = []
        scan_cursor = cursor
        while len(visible) <= limit:
            statement = base_statement
            if scan_cursor is not None:
                statement = statement.where(Invitation.id > scan_cursor)
            statement = (
                statement.order_by(Invitation.id)
                .limit(min(100, limit + 1))
                .with_for_update(read=True, of=Invitation)
                .execution_options(populate_existing=True)
            )
            rows = list(self.session.scalars(statement))
            for row in rows:
                scan_cursor = row.id
                scope = self.organizations.scope(row.organization_id, lock=True)
                if scope is not None and scope.kind is OrganizationKind.CBO:
                    visible.append((row, "cbo", scope.name))
                elif scope is not None and scope.kind is OrganizationKind.GROUP:
                    visible.append((row, "group", scope.name))
                if len(visible) > limit:
                    break
            if len(rows) < min(100, limit + 1):
                break
        return tuple(visible)

    def respond_as_client(
        self,
        actor: AuthenticatedActor,
        *,
        invitation_id: UUID,
        expected_revision: int,
        action: str,
        request_id: UUID,
    ) -> ClientInvitationResponse:
        require_transaction(self.session)
        if action not in {"accept", "decline"}:
            raise ValueError("invitation_response_invalid")
        with self.session.begin_nested():
            _, identity = self._selected_client(actor)
            row = self.session.scalar(
                select(Invitation)
                .where(Invitation.id == invitation_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            clock = _clock(self.session)
            if (
                row is None
                or row.recipient_email != identity.email
                or row.audience != Audience.CLIENT
                or row.target_role != "member"
                or row.state != "pending"
                or row.expires_at <= clock
                or not self._issuer_allowed(row)
            ):
                raise InvitationUnavailable("invitation_unavailable")
            if type(expected_revision) is not int or expected_revision != row.revision:
                raise ValueError("invitation_revision_conflict")
            membership_state: str | None = None
            placement_state: str | None = None
            with self.session.begin_nested():
                self.email_queue.cancel_email(
                    resource_type="invitation", resource_id=row.id, request_id=request_id
                )
                if action == "decline":
                    row.state = "declined"
                    row.declined_by = actor.user_id
                    row.declined_at = clock
                    row.revision += 1
                else:
                    scope = self._scope(row.organization_id)
                    if scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}:
                        raise InvitationUnavailable("invitation_unavailable")
                    self._authorized_client_placements[row.id] = (
                        actor,
                        actor.user_id,
                        self.session.get_transaction(),
                    )
                    try:
                        placement = self.enrollment.accept_existing(
                            invitation_id=row.id,
                            user_id=actor.user_id,
                            organization_id=row.organization_id,
                            target_role=row.target_role,
                            authority=self,
                            request_id=request_id,
                        )
                    finally:
                        self._authorized_client_placements.pop(row.id, None)
                    membership_state = placement.state
                    placement_state = placement.placement_state
                    row.state = "accepted"
                    row.accepted_by = actor.user_id
                    row.accepted_at = clock
                    row.revision += 1
                self._selected_client(actor)
                self._effects(
                    row,
                    actor_id=actor.user_id,
                    action=f"invitation.{action}ed"
                    if action == "decline"
                    else "invitation.accepted",
                    request_id=request_id,
                )
            return ClientInvitationResponse(
                row.id, row.state, row.revision, membership_state, placement_state
            )

    def _issuer_allowed(self, row: Invitation) -> bool:
        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == row.issuer_user_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        if identity is None:
            return False
        permissions: frozenset[str]
        grant: PlatformGrant | None = None
        issuer_scope: OrganizationScope | None = None
        if row.issuer_platform_grant_id is not None and row.issuer_assignment_id is None:
            grant = self.session.scalar(
                select(PlatformGrant)
                .where(
                    PlatformGrant.id == row.issuer_platform_grant_id,
                    PlatformGrant.user_id == row.issuer_user_id,
                )
                .with_for_update(read=True)
                .execution_options(populate_existing=True)
            )
            clock = _clock(self.session)
            if (
                grant is None
                or grant.status != "active"
                or grant.revoked_at is not None
                or grant.starts_at > clock
                or (grant.expires_at is not None and grant.expires_at <= clock)
            ):
                return False
            permissions = PLATFORM_PERMISSIONS
        elif row.issuer_assignment_id is not None and row.issuer_platform_grant_id is None:
            assignment = self.organizations.assignment(
                row.issuer_assignment_id, row.issuer_user_id, now=_clock(self.session), lock=True
            )
            if assignment is None:
                return False
            issuer_scope = assignment.scope
            permissions = ROLE_PERMISSIONS[assignment.role]
        else:
            return False
        scope = self.organizations.scope(row.organization_id, lock=True)
        clock = _clock(self.session)  # Expiry follows all blocking authority/scope reads.
        if (
            scope is None
            or identity.status != "active"
            or identity.activated_at is None
            or identity.activated_at > clock
            or not _matching_role(scope, row.target_role)
            or row.organization_kind != scope.kind
            or any(action not in permissions for action in _actions(row.target_role))
        ):
            return False
        # Assignment expiry can elapse while the organization lock was blocked.
        if row.issuer_assignment_id is not None:
            refreshed = self.organizations.assignment(
                row.issuer_assignment_id, row.issuer_user_id, now=clock, lock=True
            )
            if refreshed is None:
                return False
            issuer_scope = refreshed.scope
        if row.issuer_platform_grant_id is not None:
            if grant is None or (grant.expires_at is not None and grant.expires_at <= clock):
                return False
        return issuer_scope is None or (
            issuer_scope.organization_id in scope.ancestry
            and issuer_scope.foundation_id == scope.foundation_id
        )

    def onboarding_issuer_allowed(self, invitation: Invitation) -> bool:
        """Trusted setup orchestration rechecks the original persisted issuer authority."""
        return self._issuer_allowed(invitation)

    def _admin_scope(
        self, actor: AuthenticatedActor, organization_id: UUID, target_role: str
    ) -> tuple[IdentitySession, OrganizationScope]:
        record = self._selected_actor(actor)
        # Reuse the durable issuer check without inventing a synthetic actor.
        candidate = Invitation(
            issuer_user_id=actor.user_id,
            issuer_assignment_id=record.assignment_id,
            issuer_platform_grant_id=record.platform_grant_id,
            organization_id=organization_id,
            organization_kind="",  # Replaced from the actual locked scope below.
            target_role=target_role,
        )
        scope = self.organizations.scope(organization_id)
        if scope is None:
            raise InvitationUnavailable("invitation_unavailable")
        if not _matching_role(scope, target_role):
            raise ValueError("invitation_role_scope_invalid")
        candidate.organization_kind = scope.kind.value
        if not self._issuer_allowed(candidate):
            raise InvitationDenied("invitation_denied")
        resource = ResourceScope(
            "organization", scope.organization_id, scope.organization_id, scope.foundation_id
        )
        if any(
            not self.authorizer.authorize(actor, action, resource)
            for action in _actions(target_role)
        ):
            raise InvitationDenied("invitation_denied")
        return record, scope

    def _effects(self, row: Invitation, *, actor_id: UUID, action: str, request_id: UUID) -> None:
        audit = append_audit(
            self.session,
            actor_type="user",
            actor_id=actor_id,
            action=action,
            resource_type="invitation",
            resource_id=row.id,
            scope_id=row.organization_id,
            request_id=request_id,
            outcome="success",
            details={"state": row.state, "version": row.revision, "audience": row.audience},
        )
        enqueue(
            self.session,
            audit=audit,
            event_type=action,
            resource_type="invitation",
            resource_id=row.id,
        )

    def _queue(self, row: Invitation, secret: str, request_id: UUID) -> None:
        row.latest_delivery_id = self.email_queue.enqueue_email(
            recipient=row.recipient_email,
            template="invitation",
            secret=SecretStr(secret),
            resource_type="invitation",
            resource_id=row.id,
            audience=Audience(row.audience),
            request_id=request_id,
            valid_until=row.expires_at,
        )

    def create(
        self,
        *,
        actor: AuthenticatedActor,
        recipient_email: str,
        target_role: str,
        organization_id: UUID,
        expires_in_hours: int,
        request_id: UUID,
    ) -> Invitation:
        require_transaction(self.session)
        if type(expires_in_hours) is not int or not 1 <= expires_in_hours <= 168:
            raise ValueError("invitation_expiry_invalid")
        email = normalize_email(recipient_email)
        record, scope = self._admin_scope(actor, organization_id, target_role)
        secret = token_urlsafe(32)
        clock = _clock(self.session)
        row = Invitation(
            recipient_email=email,
            audience=Audience.CLIENT if target_role == "member" else Audience.ADMIN,
            target_role=target_role,
            organization_id=organization_id,
            organization_kind=scope.kind.value,
            issuer_user_id=actor.user_id,
            issuer_assignment_id=record.assignment_id,
            issuer_platform_grant_id=record.platform_grant_id,
            proof_digest=_digest(secret),
            revision=1,
            state="pending",
            created_at=clock,
            expires_at=clock + timedelta(hours=expires_in_hours),
        )
        with self.session.begin_nested():
            self.session.add(row)
            self.session.flush()
            self._admin_scope(actor, organization_id, target_role)
            self._queue(row, secret, request_id)
            self._admin_scope(actor, organization_id, target_role)
            self._effects(
                row, actor_id=actor.user_id, action="invitation.created", request_id=request_id
            )
        return row

    def list(
        self, *, actor: AuthenticatedActor, organization_id: UUID, limit: int = 100
    ) -> tuple[Invitation, ...]:
        require_transaction(self.session)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invitation_limit_invalid")
        self._selected_actor(actor)
        scope = self._scope(organization_id)
        resource = ResourceScope(
            "organization", scope.organization_id, scope.organization_id, scope.foundation_id
        )
        if not self.authorizer.authorize(actor, "invitations.create", resource):
            raise InvitationDenied("invitation_denied")
        role_candidates = [role for role in ("member", *_ROLE_KINDS) if _matching_role(scope, role)]
        allowed_roles: list[str] = []
        for role in role_candidates:
            try:
                self._admin_scope(actor, organization_id, role)
            except InvitationDenied:
                continue
            allowed_roles.append(role)
        # Both actual organization and permitted roles are filtered in SQL,
        # before the result limit. No cross-scope pages are fetched or exposed.
        return tuple(
            self.session.scalars(
                select(Invitation)
                .where(
                    Invitation.organization_id == organization_id,
                    Invitation.target_role.in_(allowed_roles),
                )
                .order_by(Invitation.created_at.desc(), Invitation.id)
                .limit(limit)
            )
        )

    def detail(self, *, actor: AuthenticatedActor, invitation_id: UUID) -> Invitation:
        require_transaction(self.session)
        row = self.session.scalar(
            select(Invitation)
            .where(Invitation.id == invitation_id)
            .execution_options(populate_existing=True)
        )
        if row is None:
            raise InvitationUnavailable("invitation_unavailable")
        self._admin_scope(actor, row.organization_id, row.target_role)
        return row

    def _locked(self, invitation_id: UUID) -> Invitation:
        row = self.session.scalar(
            select(Invitation)
            .where(Invitation.id == invitation_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if row is None:
            raise InvitationUnavailable("invitation_unavailable")
        return row

    def reissue(
        self,
        *,
        actor: AuthenticatedActor,
        invitation_id: UUID,
        expires_in_hours: int,
        request_id: UUID,
    ) -> Invitation:
        require_transaction(self.session)
        if type(expires_in_hours) is not int or not 1 <= expires_in_hours <= 168:
            raise ValueError("invitation_expiry_invalid")
        row = self._locked(invitation_id)
        record, _ = self._admin_scope(actor, row.organization_id, row.target_role)
        if row.state != "pending":
            raise InvitationUnavailable("invitation_unavailable")
        with self.session.begin_nested():
            self.email_queue.cancel_email(
                resource_type="invitation", resource_id=row.id, request_id=request_id
            )
            secret = token_urlsafe(32)
            row.proof_digest = _digest(secret)
            row.revision += 1
            row.issuer_user_id = actor.user_id
            row.issuer_assignment_id = record.assignment_id
            row.issuer_platform_grant_id = record.platform_grant_id
            row.expires_at = _clock(self.session) + timedelta(hours=expires_in_hours)
            self._queue(row, secret, request_id)
            self._admin_scope(actor, row.organization_id, row.target_role)
            self._effects(
                row, actor_id=actor.user_id, action="invitation.reissued", request_id=request_id
            )
        return row

    def revoke(
        self, *, actor: AuthenticatedActor, invitation_id: UUID, request_id: UUID
    ) -> Invitation:
        require_transaction(self.session)
        row = self._locked(invitation_id)
        self._admin_scope(actor, row.organization_id, row.target_role)
        if row.state in {"accepted", "declined"}:
            raise InvitationUnavailable("invitation_unavailable")
        if row.state == "revoked":
            return row
        with self.session.begin_nested():
            self.email_queue.cancel_email(
                resource_type="invitation", resource_id=row.id, request_id=request_id
            )
            self._admin_scope(actor, row.organization_id, row.target_role)
            clock = _clock(self.session)
            row.state = "revoked"
            row.revoked_at = clock
            self._effects(
                row, actor_id=actor.user_id, action="invitation.revoked", request_id=request_id
            )
        return row

    def lock_for_acceptance(
        self,
        *,
        proof: str,
        audience: Audience,
        allow_accepted: bool = False,
        recipient_email: str | None = None,
    ) -> Invitation:
        require_transaction(self.session)
        row = self.session.scalar(
            select(Invitation)
            .where(Invitation.proof_digest == _digest(proof), Invitation.audience == audience)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if row is None:
            raise InvitationUnavailable("invitation_unavailable")
        # A consumed proof is only a lookup for a separately authenticated
        # registration receipt. It grants no placement or new acceptance.
        if allow_accepted and row.state == "accepted":
            return row
        if (
            row.state != "pending"
            or not self._issuer_allowed(row)
            or row.expires_at <= _clock(self.session)
        ):
            raise InvitationUnavailable("invitation_unavailable")
        if recipient_email is not None:
            try:
                canonical_email = normalize_email(recipient_email)
            except ValueError:
                raise InvitationUnavailable("invitation_unavailable") from None
            if canonical_email != row.recipient_email:
                raise InvitationUnavailable("invitation_unavailable")
        self._authorized_proofs[row.id] = (row.proof_digest, self.session.get_transaction())
        return row

    def resolve(
        self, *, proof: str, audience: Audience, email: str | None = None
    ) -> InvitationPublic:
        row = self.lock_for_acceptance(proof=proof, audience=audience, recipient_email=email)
        scope = self._scope(row.organization_id)
        local, _, domain = row.recipient_email.partition("@")
        masked_email = f"{local[:1]}***@{domain}"
        return InvitationPublic(
            row.id,
            Audience(row.audience),
            row.target_role,
            masked_email,
            scope.name,
            row.expires_at,
            row.revision,
            assigned_email=row.recipient_email if email is None else None,
        )

    def authorize_placement(
        self,
        *,
        invitation_id: UUID,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
    ) -> bool:
        row = self._locked(invitation_id)
        if (
            self._authorized_proofs.get(row.id)
            != (row.proof_digest, self.session.get_transaction())
            or row.state != "pending"
            or row.organization_id != organization_id
            or row.target_role != target_role
            or not self._issuer_allowed(row)
            or row.expires_at <= _clock(self.session)
        ):
            return False
        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if (
            identity is None
            or identity.email != row.recipient_email
            or row.expires_at <= _clock(self.session)
        ):
            return False
        capability = self._authorized_admin_placement
        if capability is None or capability.invitation_id != row.id:
            return identity.status == "pending"
        if (
            row.audience != Audience.ADMIN
            or row.issuer_user_id == user_id
            or capability.actor.user_id != user_id
            or identity.email_verified_at is None
        ):
            return False
        if not capability.require_recent_mfa():
            raise InvitationMfaRequired()
        try:
            record = self._selected_actor(capability.actor)
        except InvitationDenied:
            return False
        if record.assignment_id is not None:
            return (
                self.organizations.assignment(
                    record.assignment_id, user_id, now=_clock(self.session), lock=True
                )
                is not None
            )
        return self.authorizer.authorize(
            capability.actor,
            "organizations.read",
            ResourceScope("organization", organization_id, organization_id),
        )

    def authorize_activation(
        self,
        *,
        placement_id: UUID,
        placement_type: str,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
    ) -> bool:
        capability = self._authorized_admin_placement
        return (
            capability is not None
            and placement_type == "admin_assignment"
            and placement_id == capability.assignment_id
            and self.authorize_placement(
                invitation_id=capability.invitation_id,
                user_id=user_id,
                organization_id=organization_id,
                target_role=target_role,
            )
        )

    def accept_existing_admin(
        self,
        *,
        actor: AuthenticatedActor,
        proof: str,
        expected_revision: int,
        activation: OrganizationActivation,
        require_recent_mfa: Callable[[], bool],
        request_id: UUID,
    ) -> AdminAssignmentAcceptance:
        """Redeem an exact invitation without replacing the existing Admin identity or scopes."""
        require_transaction(self.session)
        row = self.session.scalar(
            select(Invitation)
            .where(Invitation.proof_digest == _digest(proof), Invitation.audience == Audience.ADMIN)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if row is None or row.state != "pending":
            raise InvitationUnavailable("invitation_unavailable")
        # Lock both identities by UUID, including for reciprocal invitations.
        identities = {
            identity.id: identity
            for identity in self.session.scalars(
                select(Identity)
                .where(Identity.id.in_((row.issuer_user_id, actor.user_id)))
                .order_by(Identity.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        }
        recipient = identities.get(actor.user_id)
        if recipient is None or recipient.email != row.recipient_email:
            raise InvitationUnavailable("invitation_unavailable")
        if not require_recent_mfa():
            raise InvitationMfaRequired()
        if row.issuer_user_id == actor.user_id:
            raise InvitationDenied("invitation_denied")
        if row.expires_at <= _clock(self.session) or not self._issuer_allowed(row):
            raise InvitationUnavailable("invitation_unavailable")
        if type(expected_revision) is not int or expected_revision != row.revision:
            raise ValueError("invitation_revision_conflict")

        capability = _ExistingAdminPlacement(row.id, actor, require_recent_mfa)
        self._authorized_admin_placement = capability
        self._authorized_proofs[row.id] = (row.proof_digest, self.session.get_transaction())
        try:
            with self.session.begin_nested():
                try:
                    placement = self.enrollment.enroll(
                        invitation_id=row.id,
                        user_id=actor.user_id,
                        organization_id=row.organization_id,
                        target_role=row.target_role,
                        authority=self,
                        request_id=request_id,
                    )
                except IntegrityError as error:
                    constraint = getattr(getattr(error.orig, "diag", None), "constraint_name", None)
                    if constraint != "uq_admin_assignment_current":
                        raise
                    raise ValueError("invitation_assignment_conflict") from error
                capability.assignment_id = placement.id
                activated = activation.activate(
                    placement_id=placement.id,
                    placement_type=placement.placement_type,
                    user_id=actor.user_id,
                    organization_id=row.organization_id,
                    target_role=row.target_role,
                    authority=self,
                    expected_version=1,
                    request_id=request_id,
                )
                self.email_queue.cancel_email(
                    resource_type="invitation", resource_id=row.id, request_id=request_id
                )
                if not self.authorize_activation(
                    placement_id=activated.id,
                    placement_type=activated.placement_type,
                    user_id=actor.user_id,
                    organization_id=row.organization_id,
                    target_role=row.target_role,
                ):
                    raise InvitationUnavailable("invitation_unavailable")
                clock = _clock(self.session)
                row.state = "accepted"
                row.accepted_by = actor.user_id
                row.accepted_at = clock
                row.revision += 1
                self._effects(
                    row, actor_id=actor.user_id, action="invitation.accepted", request_id=request_id
                )
                return AdminAssignmentAcceptance(
                    row.id, activated.id, row.organization_id, row.target_role, row.revision
                )
        finally:
            self._authorized_proofs.pop(row.id, None)
            self._authorized_admin_placement = None

    def authorize_client_placement(
        self,
        *,
        invitation_id: UUID,
        user_id: UUID,
        organization_id: UUID,
        target_role: str,
    ) -> bool:
        row = self._locked(invitation_id)
        capability = self._authorized_client_placements.get(row.id)
        if (
            capability is None
            or capability[1] != user_id
            or capability[2] is not self.session.get_transaction()
            or row.state != "pending"
            or row.organization_id != organization_id
            or row.target_role != target_role
            or row.audience != Audience.CLIENT
            or not self._issuer_allowed(row)
            or row.expires_at <= _clock(self.session)
        ):
            return False
        try:
            _, identity = self._selected_client(capability[0])
        except InvitationDenied:
            return False
        return identity.id == user_id and identity.email == row.recipient_email

    def accept(
        self,
        invitation: Invitation,
        *,
        user_id: UUID,
        enrollment: OrganizationEnrollment,
        request_id: UUID,
    ) -> PlacementSnapshot:
        require_transaction(self.session)
        row = self._locked(invitation.id)
        with self.session.begin_nested():
            try:
                placement = enrollment.enroll(
                    invitation_id=row.id,
                    user_id=user_id,
                    organization_id=row.organization_id,
                    target_role=row.target_role,
                    authority=self,
                    request_id=request_id,
                )
            except PermissionError:
                if row.expires_at <= _clock(self.session):
                    raise InvitationUnavailable("invitation_unavailable") from None
                raise
            self.email_queue.cancel_email(
                resource_type="invitation", resource_id=row.id, request_id=request_id
            )
            if not self.authorize_placement(
                invitation_id=row.id,
                user_id=user_id,
                organization_id=row.organization_id,
                target_role=row.target_role,
            ):
                raise InvitationUnavailable("invitation_unavailable")
            clock = _clock(self.session)
            row.state = "accepted"
            row.accepted_by = user_id
            row.accepted_at = clock
            self._effects(
                row, actor_id=user_id, action="invitation.accepted", request_id=request_id
            )
        self._authorized_proofs.pop(row.id, None)
        return placement
