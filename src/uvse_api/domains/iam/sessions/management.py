"""Identity self-security and caller-owned membership session controls."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.iam.contracts import (
    Audience,
    AuthenticatedActor,
    LockedMembershipSessions,
    SessionPurpose,
)
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.management_contracts import OwnSessionPage, OwnSessionView
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily
from uvse_api.domains.iam.sessions.revocation import revoke_locked_sessions
from uvse_api.domains.iam.sessions.service import (
    _clock,
    _is_live,
    matches_actor,
    revoke_own_session,
)
from uvse_api.domains.notifications.contracts import SecurityNoticeQueue
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue


def _session_state(row: IdentitySession) -> tuple[object, ...]:
    return (
        row.id,
        row.user_id,
        row.audience,
        row.purpose,
        row.security_version,
        row.token_digest,
        row.credential_generation,
        row.created_at,
        row.expires_at,
        row.membership_id,
        row.assignment_id,
        row.platform_grant_id,
    )


def _family_state(row: RefreshFamily) -> tuple[object, ...]:
    return (
        row.id,
        row.session_id,
        row.user_id,
        row.audience,
        row.purpose,
        row.security_version,
        row.version,
        row.created_at,
        row.idle_expires_at,
        row.absolute_expires_at,
        row.factor_id,
        row.factor_revision,
        row.authenticated_at,
        row.last_refreshed_at,
        row.device_id,
        row.device_label,
        row.device_platform,
    )


class _LockedMembershipSessions:
    def __init__(self, session: Session, records: list[IdentitySession]) -> None:
        self.session, self.records = session, records

    def revoke(self, *, clock: datetime, reason: Literal["security_changed"]) -> bool:
        return revoke_locked_sessions(
            self.session,
            self.records,
            clock=clock,
            reason=reason,
        )


class SqlMembershipSessionAccess:
    """Lock Client identity and bound sessions in the shared revocation order."""

    def __init__(self, session: Session) -> None:
        self.session = session

    def lock(self, user_id: UUID, membership_id: UUID) -> LockedMembershipSessions:
        require_transaction(self.session)
        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if identity is None:
            raise PermissionError("session_revocation_denied")
        records = list(
            self.session.scalars(
                select(IdentitySession)
                .where(
                    IdentitySession.user_id == user_id,
                    IdentitySession.membership_id == membership_id,
                    IdentitySession.audience == Audience.CLIENT.value,
                    IdentitySession.purpose == SessionPurpose.BUSINESS.value,
                    IdentitySession.revoked_at.is_(None),
                )
                .order_by(IdentitySession.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        return _LockedMembershipSessions(self.session, records)


class SessionManagement:
    def __init__(self, session: Session, notices: SecurityNoticeQueue) -> None:
        self.session, self.notices = session, notices

    def _locked(
        self, actor: AuthenticatedActor, *, target: UUID | None = None, all_sessions: bool = False
    ) -> tuple[Identity, IdentitySession, list[IdentitySession], list[RefreshFamily]]:
        require_transaction(self.session)
        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == actor.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        query = select(IdentitySession).where(IdentitySession.user_id == actor.user_id)
        if not all_sessions:
            query = query.where(
                IdentitySession.id.in_({actor.session_id, target or actor.session_id})
            )
        records = list(
            self.session.scalars(
                query.order_by(IdentitySession.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        families = list(
            self.session.scalars(
                select(RefreshFamily)
                .where(RefreshFamily.session_id.in_([row.id for row in records]))
                .order_by(RefreshFamily.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        source = next((row for row in records if row.id == actor.session_id), None)
        clock = _clock(self.session)
        if (
            identity is None
            or source is None
            or actor.purpose != SessionPurpose.BUSINESS
            or not matches_actor(source, actor)
            or not _is_live(source, identity, clock)
        ):
            raise PermissionError("session_management_denied")
        family = next((row for row in families if row.session_id == source.id), None)
        if family is not None and not (
            family.user_id == source.user_id
            and family.audience == source.audience
            and family.purpose == source.purpose
            and family.security_version == source.security_version
            and family.version == source.credential_generation
            and family.revoked_at is None
            and family.created_at <= clock < min(family.idle_expires_at, family.absolute_expires_at)
        ):
            raise PermissionError("session_management_denied")
        return identity, source, records, families

    def _fence(
        self,
        actor: AuthenticatedActor,
        identity: Identity,
        records: list[IdentitySession],
        states: dict[UUID, tuple[object, ...]],
        family_states: dict[UUID, tuple[object, ...]],
        *,
        version: int,
        revoked: set[UUID],
    ) -> None:
        self.session.flush()
        self.session.refresh(identity)
        for row in records:
            self.session.refresh(row)
            if _session_state(row) != states[row.id] or (
                (row.revoked_at is not None) != (row.id in revoked)
            ):
                raise PermissionError("session_management_denied")
        actual_families = list(
            self.session.scalars(
                select(RefreshFamily)
                .where(RefreshFamily.session_id.in_([row.id for row in records]))
                .order_by(RefreshFamily.id)
                .execution_options(populate_existing=True)
            )
        )
        if {row.id for row in actual_families} != set(family_states):
            raise PermissionError("session_management_denied")
        for family in actual_families:
            if _family_state(family) != family_states[family.id] or (
                (family.revoked_at is not None) != (family.session_id in revoked)
            ):
                raise PermissionError("session_management_denied")
        source = next(row for row in records if row.id == actor.session_id)
        clock = _clock(self.session)  # Sample after every response/effect query and lock wait.
        source_family = next((row for row in actual_families if row.session_id == source.id), None)
        if (
            identity.id != actor.user_id
            or identity.status != "active"
            or identity.security_version != version
            or not matches_actor(source, actor)
            or not source.created_at <= clock < source.expires_at
            or (
                source_family is not None
                and not source_family.created_at
                <= clock
                < min(source_family.idle_expires_at, source_family.absolute_expires_at)
            )
        ):
            raise PermissionError("session_management_denied")

    def list_own(
        self, actor: AuthenticatedActor, *, cursor: UUID | None = None, limit: int = 50
    ) -> OwnSessionPage:
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid_page_limit")
        identity, source, records, families = self._locked(actor)
        states = {row.id: _session_state(row) for row in records}
        family_states = {row.id: _family_state(row) for row in families}
        version = identity.security_version
        query = (
            select(IdentitySession, RefreshFamily)
            .outerjoin(RefreshFamily, RefreshFamily.session_id == IdentitySession.id)
            .where(
                IdentitySession.user_id == actor.user_id,
                IdentitySession.audience == actor.audience,
                IdentitySession.purpose == SessionPurpose.BUSINESS,
            )
        )
        if cursor is not None:
            query = query.where(IdentitySession.id > cursor)
        rows = list(
            self.session.execute(
                query.order_by(IdentitySession.id)
                .limit(limit + 1)
                .execution_options(populate_existing=True)
            )
        )
        clock = _clock(self.session)
        items = []
        for row, family in rows[:limit]:
            status: Literal["active", "expired", "revoked"] = "active"
            revoked_at = row.revoked_at or (family.revoked_at if family else None)
            if revoked_at is not None or row.security_version != version:
                status = "revoked"
            elif clock >= (
                min(family.idle_expires_at, family.absolute_expires_at)
                if family
                else row.expires_at
            ):
                status = "expired"
            items.append(
                OwnSessionView(
                    row.id,
                    Audience(row.audience),
                    "business",
                    row.id == source.id,
                    row.created_at,
                    row.expires_at,
                    family.id if family else None,
                    family.last_refreshed_at if family else None,
                    family.idle_expires_at if family else None,
                    family.absolute_expires_at if family else None,
                    family.device_id if family else None,
                    family.device_label if family else None,
                    family.device_platform if family else None,
                    revoked_at,
                    status,
                )
            )
        self._fence(
            actor,
            identity,
            records,
            states,
            family_states,
            version=version,
            revoked=set(),
        )
        return OwnSessionPage(tuple(items), items[-1].session_id if len(rows) > limit else None)

    def revoke_own(self, actor: AuthenticatedActor, *, session_id: UUID, request_id: UUID) -> bool:
        require_transaction(self.session)
        with self.session.begin_nested():
            identity, source, records, families = self._locked(actor, target=session_id)
            target = next((row for row in records if row.id == session_id), None)
            if (
                target is None
                or target.audience != actor.audience
                or target.purpose != SessionPurpose.BUSINESS
            ):
                raise PermissionError("session_management_denied")
            states = {row.id: _session_state(row) for row in records}
            family_states = {row.id: _family_state(row) for row in families}
            version = identity.security_version
            revoked = {row.id for row in records if row.revoked_at is not None} | {target.id}
            changed = revoke_own_session(
                self.session, actor, session_id=target.id, request_id=request_id
            )
            self._fence(
                actor,
                identity,
                records,
                states,
                family_states,
                version=version,
                revoked=revoked,
            )
            return changed

    def logout_all(self, actor: AuthenticatedActor, *, request_id: UUID) -> None:
        require_transaction(self.session)
        with self.session.begin_nested():
            identity, source, records, families = self._locked(actor, all_sessions=True)
            states = {row.id: _session_state(row) for row in records}
            family_states = {row.id: _family_state(row) for row in families}
            version = identity.security_version + 1
            count = sum(row.revoked_at is None for row in records)
            revoke_locked_sessions(
                self.session, records, clock=_clock(self.session), reason="user_revoked"
            )
            identity.security_version = version
            self.session.flush()
            audit = append_audit(
                self.session,
                actor_type="user",
                actor_id=actor.user_id,
                action="sessions.logged_out_all",
                resource_type="identity",
                resource_id=actor.user_id,
                request_id=request_id,
                outcome="success",
                details={
                    "count": count,
                    "audience": actor.audience.value,
                    "version": version,
                    "reason_code": "user_revoked",
                },
            )
            enqueue(
                self.session,
                audit=audit,
                event_type="sessions.logged_out_all",
                resource_type="identity",
                resource_id=actor.user_id,
            )
            self.notices.enqueue_notice(
                recipient=identity.email,
                notice_kind="sessions.logged_out_all",
                resource_type="identity",
                resource_id=identity.id,
                audience=actor.audience,
                request_id=request_id,
            )
            self._fence(
                actor,
                identity,
                records,
                states,
                family_states,
                version=version,
                revoked={row.id for row in records},
            )
