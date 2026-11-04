"""Internal one-use refresh engine; every mutation stays in the caller's transaction."""

import hashlib
import re
from secrets import token_urlsafe
from typing import Literal
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.contracts import get_legal_policy
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.lifetimes import session_lifetime
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_contracts import (
    IssuedRefresh,
    RefreshDenied,
    RotatedCredentials,
)
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily, RefreshToken
from uvse_api.domains.iam.sessions.refresh_policy import current_evidence
from uvse_api.domains.iam.sessions.service import _clock
from uvse_api.domains.notifications.contracts import SecurityNoticeQueue
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue

_REFRESH = re.compile(r"uvr1_[A-Za-z0-9_-]{43}")


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


class RefreshService:
    def __init__(self, session: Session, notices: SecurityNoticeQueue) -> None:
        self.session = session
        self.notices = notices
        self.legal = get_legal_policy(session)

    def _locked_session(
        self, session_id: UUID, audience: Audience
    ) -> tuple[IdentitySession, Identity]:
        # This unlocked hint grants nothing; exact owner/state are reread under locks.
        user_id = self.session.scalar(
            select(IdentitySession.user_id).where(IdentitySession.id == session_id)
        )
        identity = (
            self.session.scalar(
                select(Identity)
                .where(Identity.id == user_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if user_id is not None
            else None
        )
        record = self.session.scalar(
            select(IdentitySession)
            .where(IdentitySession.id == session_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        clock = _clock(self.session)
        if (
            identity is None
            or record is None
            or record.user_id != identity.id
            or record.audience != audience
            or record.purpose != "business"
            or record.security_version != identity.security_version
            or identity.status != "active"
            or record.revoked_at is not None
            or record.created_at > clock
        ):
            raise PermissionError("refresh_denied")
        return record, identity

    def _event(
        self,
        action: str,
        record: IdentitySession,
        family: RefreshFamily,
        request_id: UUID,
        *,
        notice: bool = False,
    ) -> None:
        audit = append_audit(
            self.session,
            actor_type="user",
            actor_id=record.user_id,
            action=action,
            resource_type="refresh_family",
            resource_id=family.id,
            request_id=request_id,
            outcome="success",
            details={"audience": record.audience, "purpose": "business"},
        )
        enqueue(
            self.session,
            audit=audit,
            event_type=action,
            resource_type="refresh_family",
            resource_id=family.id,
        )
        if notice:
            identity = self.session.get(Identity, record.user_id, populate_existing=True)
            if identity is None:
                raise PermissionError("refresh_denied")
            self.notices.enqueue_notice(
                recipient=identity.email,
                notice_kind=action,
                resource_type="identity",
                resource_id=record.user_id,
                audience=Audience(record.audience),
                request_id=request_id,
            )
        self.session.flush()

    def attach(
        self,
        *,
        session_id: UUID,
        audience: Audience,
        request_id: UUID,
        device_id: UUID | None = None,
        device_label: str | None = None,
        device_platform: Literal["android", "ios", "web"] | None = None,
    ) -> IssuedRefresh:
        """Trusted issuer only: persist actual same-session TOTP evidence, never backfill."""
        require_transaction(self.session)
        if (
            (device_id is not None and not isinstance(device_id, UUID))
            or (
                device_label is not None
                and (
                    not 1 <= len(device_label.strip()) <= 80
                    or any(ord(char) < 32 for char in device_label)
                )
            )
            or device_platform not in {None, "android", "ios", "web"}
        ):
            raise ValueError("invalid_device_metadata")
        self.legal.current_documents()  # Publication BEFORE identity/session/factor.
        with self.session.begin_nested():
            record, identity = self._locked_session(session_id, Audience(audience))
            existing = self.session.scalar(
                select(RefreshFamily.id).where(RefreshFamily.session_id == record.id)
            )
            if existing is not None or record.credential_generation != 1:
                raise PermissionError("refresh_denied")
            evidence = current_evidence(self.session, record, identity)
            original_digest, original_expiry = record.token_digest, record.expires_at
            clock = _clock(self.session)
            policy = session_lifetime(audience)
            idle_deadline = min(clock + policy.idle, clock + policy.absolute)
            family = RefreshFamily(
                session_id=record.id,
                user_id=record.user_id,
                audience=record.audience,
                purpose="business",
                security_version=record.security_version,
                factor_id=evidence.factor_id,
                factor_revision=evidence.factor_revision,
                authenticated_at=evidence.authenticated_at,
                created_at=clock,
                absolute_expires_at=clock + policy.absolute,
                idle_expires_at=idle_deadline,
                last_refreshed_at=clock,
                device_id=device_id,
                device_label=device_label.strip() if device_label else None,
                device_platform=device_platform,
            )
            self.session.add(family)
            self.session.flush()
            secret = "uvr1_" + token_urlsafe(32)
            credential = RefreshToken(
                family_id=family.id,
                generation=1,
                token_digest=_digest(secret),
                parent_id=None,
                parent_generation=None,
                created_at=clock,
                expires_at=family.idle_expires_at,
            )
            self.session.add(credential)
            self.session.flush()
            self._event("sessions.refresh_enabled", record, family, request_id)
            self.session.refresh(family)
            self.session.refresh(credential)
            if (
                current_evidence(self.session, record, identity) != evidence
                or record.token_digest != original_digest
                or record.expires_at != original_expiry
                or record.credential_generation != 1
                or family.version != 1
                or family.revoked_at is not None
                or family.idle_expires_at != idle_deadline
                or credential.token_digest != _digest(secret)
                or credential.consumed_at is not None
                or _clock(self.session)
                >= min(record.expires_at, family.idle_expires_at, family.absolute_expires_at)
            ):
                raise PermissionError("refresh_denied")
            return IssuedRefresh(
                family.id,
                record.id,
                family.idle_expires_at,
                family.absolute_expires_at,
                SecretStr(secret),
            )

    def rotate(
        self, *, token: str, audience: Audience, request_id: UUID
    ) -> RotatedCredentials | RefreshDenied:
        require_transaction(self.session)
        audience = Audience(audience)
        if not isinstance(token, str) or not _REFRESH.fullmatch(token):
            return RefreshDenied()
        # Hold the publication lock even when no legal version is available;
        # an actual consumed same-audience credential can still revoke its family.
        legal_available = True
        try:
            self.legal.current_documents()
        except ValueError:
            legal_available = False
        hint = self.session.execute(
            select(RefreshToken.family_id, RefreshFamily.session_id)
            .join(RefreshFamily, RefreshFamily.id == RefreshToken.family_id)
            .where(RefreshToken.token_digest == _digest(token), RefreshFamily.audience == audience)
        ).one_or_none()
        if hint is None:
            return RefreshDenied()
        with self.session.begin_nested():
            try:
                record, identity = self._locked_session(hint.session_id, audience)
            except PermissionError:
                return RefreshDenied()
            family = self.session.scalar(
                select(RefreshFamily)
                .where(RefreshFamily.id == hint.family_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            credential = self.session.scalar(
                select(RefreshToken)
                .where(
                    RefreshToken.family_id == hint.family_id,
                    RefreshToken.token_digest == _digest(token),
                )
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            clock = _clock(self.session)
            if (
                family is None
                or credential is None
                or family.session_id != record.id
                or family.user_id != record.user_id
                or family.audience != audience
                or family.purpose != "business"
                or family.security_version != record.security_version
                or family.revoked_at is not None
                or not family.created_at
                <= clock
                < min(family.idle_expires_at, family.absolute_expires_at)
            ):
                return RefreshDenied()
            if credential.consumed_at is not None:
                family.revoked_at = record.revoked_at = clock
                family.revocation_reason = "refresh_reused"
                self._event("sessions.refresh_reused", record, family, request_id, notice=True)
                return RefreshDenied(replay_detected=True)
            if not legal_available:
                raise PermissionError("legal_unavailable")
            if (
                credential.generation != family.version
                or family.version != record.credential_generation
                or not credential.created_at <= clock < credential.expires_at
            ):
                raise PermissionError("refresh_denied")
            evidence = current_evidence(self.session, record, identity, family)
            # Eligibility can wait on factor/profile/authority locks. Sample again.
            clock = _clock(self.session)
            old_deadline = min(
                credential.expires_at, family.idle_expires_at, family.absolute_expires_at
            )
            if clock >= old_deadline:
                raise PermissionError("refresh_denied")
            policy = session_lifetime(audience)
            absolute_deadline = family.absolute_expires_at
            expected_generation = family.version + 1
            idle_deadline = min(clock + policy.idle, absolute_deadline)
            access_deadline = min(clock + policy.access, absolute_deadline)
            access, refresh = token_urlsafe(32), "uvr1_" + token_urlsafe(32)
            credential.consumed_at = clock
            self.session.flush()  # Release the partial one-current-token constraint.
            family.version += 1
            family.last_refreshed_at = clock
            family.idle_expires_at = idle_deadline
            record.credential_generation += 1
            record.token_digest = _digest(access)
            record.expires_at = access_deadline
            successor = RefreshToken(
                family_id=family.id,
                generation=family.version,
                token_digest=_digest(refresh),
                parent_id=credential.id,
                parent_generation=credential.generation,
                created_at=clock,
                expires_at=family.idle_expires_at,
            )
            self.session.add(successor)
            self.session.flush()
            self._event("sessions.refreshed", record, family, request_id)
            self.session.refresh(successor)
            if (
                current_evidence(self.session, record, identity, family) != evidence
                or family.absolute_expires_at != absolute_deadline
                or family.idle_expires_at != idle_deadline
                or family.version != expected_generation
                or record.credential_generation != expected_generation
                or record.token_digest != _digest(access)
                or record.expires_at != access_deadline
                or successor.token_digest != _digest(refresh)
                or successor.generation != expected_generation
                or successor.consumed_at is not None
                or record.revoked_at is not None
                or family.revoked_at is not None
                or _clock(self.session)
                >= min(
                    old_deadline,
                    record.expires_at,
                    family.idle_expires_at,
                    family.absolute_expires_at,
                )
            ):
                raise PermissionError("refresh_denied")
            return RotatedCredentials(
                family.id,
                record.id,
                record.expires_at,
                family.idle_expires_at,
                family.absolute_expires_at,
                SecretStr(access),
                SecretStr(refresh),
                old_deadline,
            )
