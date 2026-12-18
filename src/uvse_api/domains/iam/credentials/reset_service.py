"""One-time email proof for resetting a password without revealing account existence."""

import hmac
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from secrets import randbelow
from typing import Literal, Protocol
from uuid import UUID, uuid4

from pydantic import SecretStr
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.credentials.models import PasswordCredential
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.credentials.reset_models import PasswordResetChallenge
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.identities.service import normalize_email
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.revocation import revoke_locked_sessions
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.security.proofs import ProofProtector

_CODE = re.compile(r"^[0-9]{6}$")


class PasswordResetEmailQueue(Protocol):
    def enqueue_email(
        self,
        *,
        recipient: str,
        template: str,
        secret: SecretStr,
        resource_type: str,
        resource_id: UUID,
        audience: Audience,
        request_id: UUID,
        valid_until: datetime | None = None,
    ) -> UUID: ...

    def cancel_email(self, *, resource_type: str, resource_id: UUID, request_id: UUID) -> int: ...


@dataclass(frozen=True, slots=True)
class PasswordResetStarted:
    challenge_id: UUID
    expires_at: datetime


type FormerMemberExitLookup = Callable[[UUID], tuple[UUID, datetime] | None]

_FORMER_MEMBER_RESET_REQUESTED = "credential.former_member_password_reset_requested"


class PasswordResetService:
    def __init__(
        self, session: Session, protector: ProofProtector, email_queue: PasswordResetEmailQueue
    ) -> None:
        self.session = session
        self.protector = protector
        self.email_queue = email_queue

    def start(self, *, email: str, audience: Audience, request_id: UUID) -> PasswordResetStarted:
        require_transaction(self.session)
        try:
            canonical = normalize_email(email)
        except ValueError:
            clock = self._clock()
            return PasswordResetStarted(uuid4(), clock + timedelta(minutes=10))

        identity = self.session.scalar(
            select(Identity)
            .where(Identity.email == canonical)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        clock = self._clock()
        credential = (
            self.session.get(PasswordCredential, identity.id, populate_existing=True)
            if identity is not None
            else None
        )
        if (
            identity is None
            or identity.status not in {"pending", "active"}
            or identity.email_verified_at is None
            or credential is None
        ):
            return PasswordResetStarted(uuid4(), clock + timedelta(minutes=10))

        current = list(
            self.session.scalars(
                select(PasswordResetChallenge)
                .where(
                    PasswordResetChallenge.user_id == identity.id,
                    PasswordResetChallenge.audience == audience.value,
                    PasswordResetChallenge.consumed_at.is_(None),
                    PasswordResetChallenge.invalidated_at.is_(None),
                )
                .order_by(PasswordResetChallenge.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        for row in current:
            row.invalidated_at = clock
            self.email_queue.cancel_email(
                resource_type="password_reset_challenge",
                resource_id=row.id,
                request_id=request_id,
            )

        challenge_id = uuid4()
        code = f"{randbelow(1_000_000):06d}"
        expires_at = clock + timedelta(minutes=10)
        row = PasswordResetChallenge(
            id=challenge_id,
            user_id=identity.id,
            audience=audience.value,
            contact_digest=self.protector.digest(
                identity.email, f"password-reset-contact:{challenge_id}"
            ),
            code_digest=self.protector.digest(
                code, f"password-reset-code:{challenge_id}:{audience.value}"
            ),
            attempts=0,
            created_at=clock,
            expires_at=expires_at,
        )
        self.session.add(row)
        self.session.flush()
        audit = append_audit(
            self.session,
            actor_type="system",
            action="credential.password_reset_requested",
            resource_type="password_reset_challenge",
            resource_id=challenge_id,
            request_id=request_id,
            outcome="success",
            details={"audience": audience.value},
        )
        enqueue(
            self.session,
            audit=audit,
            event_type=audit.action,
            resource_type="password_reset_challenge",
            resource_id=challenge_id,
        )
        self.email_queue.enqueue_email(
            recipient=identity.email,
            template="password_reset",
            secret=SecretStr(code),
            resource_type="password_reset_challenge",
            resource_id=challenge_id,
            audience=audience,
            request_id=request_id,
            valid_until=expires_at,
        )
        return PasswordResetStarted(challenge_id, expires_at)

    def start_former_member(
        self,
        *,
        email: str,
        audience: Audience,
        request_id: UUID,
        exit_lookup: FormerMemberExitLookup,
    ) -> PasswordResetStarted:
        """Issue an email proof only for a closed Client with verified exit evidence.

        The normal reset endpoint deliberately does not accept closed identities. This
        sandbox-only adapter uses the same durable challenge and encrypted email queue,
        but records an immutable purpose marker that only the former-member confirmer
        accepts.
        """
        require_transaction(self.session)
        try:
            canonical = normalize_email(email)
        except ValueError:
            clock = self._clock()
            return PasswordResetStarted(uuid4(), clock + timedelta(minutes=10))

        identity = self.session.scalar(
            select(Identity)
            .where(Identity.email == canonical)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        clock = self._clock()
        if identity is None or audience != Audience.CLIENT:
            return PasswordResetStarted(uuid4(), clock + timedelta(minutes=10))

        exit_evidence = exit_lookup(identity.id)
        credential = self.session.get(PasswordCredential, identity.id, populate_existing=True)
        # AuditRecord.occurred_at defaults to the transaction start in PostgreSQL.
        transaction_started_at: datetime = self.session.execute(
            select(func.transaction_timestamp())
        ).scalar_one()
        if (
            identity.status != "closed"
            or identity.email_verified_at is None
            or identity.email_verified_at > clock
            or credential is None
            or exit_evidence is None
            or not exit_evidence[1] < transaction_started_at <= clock
        ):
            return PasswordResetStarted(uuid4(), clock + timedelta(minutes=10))

        current = list(
            self.session.scalars(
                select(PasswordResetChallenge)
                .where(
                    PasswordResetChallenge.user_id == identity.id,
                    PasswordResetChallenge.audience == Audience.CLIENT.value,
                    PasswordResetChallenge.consumed_at.is_(None),
                    PasswordResetChallenge.invalidated_at.is_(None),
                )
                .order_by(PasswordResetChallenge.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        for row in current:
            row.invalidated_at = clock
            self.email_queue.cancel_email(
                resource_type="password_reset_challenge",
                resource_id=row.id,
                request_id=request_id,
            )

        challenge_id = uuid4()
        code = f"{randbelow(1_000_000):06d}"
        expires_at = clock + timedelta(minutes=10)
        row = PasswordResetChallenge(
            id=challenge_id,
            user_id=identity.id,
            audience=Audience.CLIENT.value,
            contact_digest=self.protector.digest(
                identity.email, f"password-reset-contact:{challenge_id}"
            ),
            code_digest=self.protector.digest(
                code, f"password-reset-code:{challenge_id}:{Audience.CLIENT.value}"
            ),
            attempts=0,
            created_at=clock,
            expires_at=expires_at,
        )
        self.session.add(row)
        self.session.flush()
        audit = append_audit(
            self.session,
            actor_type="system",
            action=_FORMER_MEMBER_RESET_REQUESTED,
            resource_type="password_reset_challenge",
            resource_id=challenge_id,
            request_id=request_id,
            outcome="success",
            details={
                "audience": Audience.CLIENT.value,
                "purpose": "former_member",
                "exit_case_id": str(exit_evidence[0]),
            },
        )
        enqueue(
            self.session,
            audit=audit,
            event_type=audit.action,
            resource_type="password_reset_challenge",
            resource_id=challenge_id,
        )
        self.email_queue.enqueue_email(
            recipient=identity.email,
            template="password_reset",
            secret=SecretStr(code),
            resource_type="password_reset_challenge",
            resource_id=challenge_id,
            audience=Audience.CLIENT,
            request_id=request_id,
            valid_until=expires_at,
        )
        return PasswordResetStarted(challenge_id, expires_at)

    def confirm(
        self, *, challenge_id: UUID, code: str, new_password: str, request_id: UUID
    ) -> bool:
        return self._confirm(
            challenge_id=challenge_id,
            code=code,
            new_password=new_password,
            request_id=request_id,
            exit_lookup=None,
        )

    def confirm_former_member(
        self,
        *,
        challenge_id: UUID,
        code: str,
        new_password: str,
        request_id: UUID,
        exit_lookup: FormerMemberExitLookup,
    ) -> bool:
        """Confirm only a purpose-marked challenge created after verified exit."""
        return self._confirm(
            challenge_id=challenge_id,
            code=code,
            new_password=new_password,
            request_id=request_id,
            exit_lookup=exit_lookup,
        )

    def _confirm(
        self,
        *,
        challenge_id: UUID,
        code: str,
        new_password: str,
        request_id: UUID,
        exit_lookup: FormerMemberExitLookup | None,
    ) -> bool:
        require_transaction(self.session)
        candidate = self.session.scalar(
            select(PasswordResetChallenge)
            .where(PasswordResetChallenge.id == challenge_id)
            .execution_options(populate_existing=True)
        )
        if candidate is None:
            self.protector.digest(code, f"password-reset-code:{challenge_id}:unknown")
            return False

        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == candidate.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        row = self.session.scalar(
            select(PasswordResetChallenge)
            .where(
                PasswordResetChallenge.id == challenge_id,
                PasswordResetChallenge.user_id == candidate.user_id,
                PasswordResetChallenge.audience == candidate.audience,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        clock = self._clock()
        if identity is None or row is None:
            return False
        former_member_marker = self.session.scalar(
            select(AuditRecord).where(
                AuditRecord.action == _FORMER_MEMBER_RESET_REQUESTED,
                AuditRecord.resource_type == "password_reset_challenge",
                AuditRecord.resource_id == row.id,
                AuditRecord.outcome == "success",
            )
        )
        exit_evidence = exit_lookup(identity.id) if exit_lookup is not None else None
        if exit_lookup is None:
            purpose_valid = former_member_marker is None
            identity_status_valid = identity.status in {"pending", "active"}
        else:
            purpose_valid = (
                former_member_marker is not None
                and former_member_marker.actor_type == "system"
                and former_member_marker.details.get("audience") == Audience.CLIENT.value
                and former_member_marker.details.get("purpose") == "former_member"
                and exit_evidence is not None
                and former_member_marker.details.get("exit_case_id") == str(exit_evidence[0])
                and exit_evidence[1] < former_member_marker.occurred_at <= row.created_at <= clock
            )
            identity_status_valid = (
                identity.status == "closed" and row.audience == Audience.CLIENT.value
            )
        contact_verified = identity.email_verified_at is not None and (
            exit_lookup is None or identity.email_verified_at <= clock
        )
        presented_digest = self.protector.digest(
            code, f"password-reset-code:{challenge_id}:{row.audience}"
        )
        contact_matches = hmac.compare_digest(
            row.contact_digest,
            self.protector.digest(identity.email, f"password-reset-contact:{challenge_id}"),
        )
        if (
            row.consumed_at is not None
            or row.invalidated_at is not None
            or row.expires_at <= clock
            or row.attempts >= 5
            or not identity_status_valid
            or not purpose_valid
            or not contact_verified
            or not contact_matches
        ):
            if row.consumed_at is None and row.invalidated_at is None:
                row.invalidated_at = clock
                self.email_queue.cancel_email(
                    resource_type="password_reset_challenge",
                    resource_id=row.id,
                    request_id=request_id,
                )
            self._audit(row, request_id, outcome="denied")
            return False

        row.attempts += 1
        valid = bool(_CODE.fullmatch(code)) and hmac.compare_digest(
            row.code_digest, presented_digest
        )
        if not valid:
            if row.attempts >= 5:
                row.invalidated_at = clock
                self.email_queue.cancel_email(
                    resource_type="password_reset_challenge",
                    resource_id=row.id,
                    request_id=request_id,
                )
            self._audit(row, request_id, outcome="denied")
            return False

        credential = self.session.scalar(
            select(PasswordCredential)
            .where(PasswordCredential.user_id == identity.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        clock_after_credential_lock = self._clock() if exit_lookup is not None else clock
        if credential is None or not clock <= clock_after_credential_lock < row.expires_at:
            row.invalidated_at = clock
            self.email_queue.cancel_email(
                resource_type="password_reset_challenge",
                resource_id=row.id,
                request_id=request_id,
            )
            self._audit(row, request_id, outcome="denied")
            return False

        clock = clock_after_credential_lock
        credential.password_hash = hash_password(new_password)
        row.consumed_at = clock
        identity.security_version += 1
        sessions = list(
            self.session.scalars(
                select(IdentitySession)
                .where(IdentitySession.user_id == identity.id)
                .order_by(IdentitySession.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        revoke_locked_sessions(self.session, sessions, clock=clock, reason="security_changed")
        others = list(
            self.session.scalars(
                select(PasswordResetChallenge)
                .where(
                    PasswordResetChallenge.user_id == identity.id,
                    PasswordResetChallenge.id != row.id,
                    PasswordResetChallenge.consumed_at.is_(None),
                    PasswordResetChallenge.invalidated_at.is_(None),
                )
                .order_by(PasswordResetChallenge.id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
        )
        for other in others:
            other.invalidated_at = clock
            self.email_queue.cancel_email(
                resource_type="password_reset_challenge",
                resource_id=other.id,
                request_id=request_id,
            )
        self.email_queue.cancel_email(
            resource_type="password_reset_challenge",
            resource_id=row.id,
            request_id=request_id,
        )
        audit = append_audit(
            self.session,
            actor_type="user",
            actor_id=identity.id,
            action="credential.password_reset_completed",
            resource_type="identity",
            resource_id=identity.id,
            request_id=request_id,
            outcome="success",
            details={"audience": row.audience, "version": identity.security_version},
        )
        enqueue(
            self.session,
            audit=audit,
            event_type=audit.action,
            resource_type="identity",
            resource_id=identity.id,
        )
        self.session.flush()
        return True

    def _audit(
        self,
        row: PasswordResetChallenge,
        request_id: UUID,
        *,
        outcome: Literal["success", "denied", "failure"],
    ) -> None:
        audit = append_audit(
            self.session,
            actor_type="system",
            action="credential.password_reset_denied",
            resource_type="password_reset_challenge",
            resource_id=row.id,
            request_id=request_id,
            outcome=outcome,
            details={"audience": row.audience, "count": row.attempts},
        )
        enqueue(
            self.session,
            audit=audit,
            event_type=audit.action,
            resource_type="password_reset_challenge",
            resource_id=row.id,
        )

    def _clock(self) -> datetime:
        clock: datetime = self.session.execute(select(func.clock_timestamp())).scalar_one()
        return clock
