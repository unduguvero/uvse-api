"""Single-use email proof, independent of activation and business authentication."""

import hmac
import math
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from pydantic import SecretStr
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.verification.models import EmailVerificationChallenge
from uvse_api.domains.notifications.contracts import EmailQueue
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.security.proofs import ProofProtector


@dataclass(frozen=True, slots=True)
class ChallengeSnapshot:
    challenge_id: UUID
    expires_at: datetime
    retry_after_seconds: int
    attempts_remaining: int


class EmailVerificationService:
    def __init__(
        self, session: Session, protector: ProofProtector, email_queue: EmailQueue
    ) -> None:
        self.session, self.protector, self.email_queue = session, protector, email_queue

    def _clock(self) -> datetime:
        clock: datetime = self.session.execute(select(func.clock_timestamp())).scalar_one()
        return clock

    def _identity(self, user_id: UUID, *, lock: bool = True) -> Identity | None:
        statement = select(Identity).where(Identity.id == user_id)
        if lock:
            statement = statement.with_for_update()
        return self.session.scalar(statement.execution_options(populate_existing=True))

    @staticmethod
    def _snapshot(row: EmailVerificationChallenge, clock: datetime) -> ChallengeSnapshot:
        cooldown = math.ceil(
            max(0, (row.created_at + timedelta(seconds=60) - clock).total_seconds())
        )
        return ChallengeSnapshot(row.id, row.expires_at, cooldown, max(0, 5 - row.attempts))

    def issue(self, *, user_id: UUID, audience: Audience, request_id: UUID) -> ChallengeSnapshot:
        require_transaction(self.session)
        identity = self._identity(user_id)
        if (
            identity is None
            or identity.status != "pending"
            or identity.email_verified_at is not None
            or audience not in {Audience.CLIENT, Audience.ADMIN}
        ):
            raise ValueError("verification_unavailable")
        latest = self.session.scalar(
            select(EmailVerificationChallenge)
            .where(
                EmailVerificationChallenge.user_id == user_id,
                EmailVerificationChallenge.audience == audience.value,
            )
            .order_by(
                EmailVerificationChallenge.created_at.desc(), EmailVerificationChallenge.id.desc()
            )
            .limit(1)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        clock = self._clock()
        if latest is not None and latest.created_at + timedelta(seconds=60) > clock:
            raise ValueError("verification_cooldown")
        if latest is not None and latest.consumed_at is None and latest.invalidated_at is None:
            latest.invalidated_at = clock
            self.email_queue.cancel_email(
                resource_type="verification_challenge", resource_id=latest.id, request_id=request_id
            )
            self.session.flush()
        challenge_id = uuid4()
        code = f"{secrets.randbelow(1_000_000):06d}"
        row = EmailVerificationChallenge(
            id=challenge_id,
            user_id=user_id,
            audience=audience.value,
            contact_digest=self.protector.digest(identity.email, f"email-contact:{user_id}"),
            code_digest=self.protector.digest(code, f"email-code:{challenge_id}:{audience.value}"),
            attempts=0,
            created_at=clock,
            expires_at=clock + timedelta(minutes=10),
        )
        self.session.add(row)
        self.session.flush()
        audit = append_audit(
            self.session,
            actor_type="user",
            actor_id=user_id,
            action="email_verification.issued",
            resource_type="verification_challenge",
            resource_id=row.id,
            request_id=request_id,
            outcome="success",
            details={"audience": audience.value},
        )
        enqueue(
            self.session,
            audit=audit,
            event_type=audit.action,
            resource_type="verification_challenge",
            resource_id=row.id,
        )
        self.email_queue.enqueue_email(
            recipient=identity.email,
            template="verify_email",
            secret=SecretStr(code),
            resource_type="verification_challenge",
            resource_id=row.id,
            audience=audience,
            request_id=request_id,
            valid_until=row.expires_at,
        )
        return self._snapshot(row, clock)

    def status(self, *, user_id: UUID, audience: Audience) -> ChallengeSnapshot | None:
        identity = self._identity(user_id, lock=False)
        if (
            identity is None
            or identity.status != "pending"
            or identity.email_verified_at is not None
        ):
            return None
        row = self.session.scalar(
            select(EmailVerificationChallenge)
            .where(
                EmailVerificationChallenge.user_id == user_id,
                EmailVerificationChallenge.audience == audience.value,
                EmailVerificationChallenge.consumed_at.is_(None),
                EmailVerificationChallenge.invalidated_at.is_(None),
            )
            .execution_options(populate_existing=True)
        )
        if row is None:
            return None
        if not hmac.compare_digest(
            row.contact_digest, self.protector.digest(identity.email, f"email-contact:{user_id}")
        ):
            return None
        return self._snapshot(row, self._clock())

    def confirm(
        self, *, user_id: UUID, audience: Audience, challenge_id: UUID, code: str, request_id: UUID
    ) -> bool:
        require_transaction(self.session)
        identity = self._identity(user_id)
        if (
            identity is None
            or identity.status != "pending"
            or identity.email_verified_at is not None
        ):
            return False
        row = self.session.scalar(
            select(EmailVerificationChallenge)
            .where(
                EmailVerificationChallenge.id == challenge_id,
                EmailVerificationChallenge.user_id == user_id,
                EmailVerificationChallenge.audience == audience.value,
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        clock = self._clock()
        if row is None or row.consumed_at is not None or row.invalidated_at is not None:
            return False
        same_contact = hmac.compare_digest(
            row.contact_digest, self.protector.digest(identity.email, f"email-contact:{user_id}")
        )
        if row.expires_at <= clock or row.attempts >= 5 or not same_contact:
            if row.attempts < 5:
                row.invalidated_at = clock
                audit = append_audit(
                    self.session,
                    actor_type="user",
                    actor_id=user_id,
                    action="email_verification.denied",
                    resource_type="verification_challenge",
                    resource_id=row.id,
                    request_id=request_id,
                    outcome="denied",
                    details={"audience": audience.value, "count": row.attempts},
                )
                enqueue(
                    self.session,
                    audit=audit,
                    event_type=audit.action,
                    resource_type="verification_challenge",
                    resource_id=row.id,
                )
            self.email_queue.cancel_email(
                resource_type="verification_challenge", resource_id=row.id, request_id=request_id
            )
            self.session.flush()
            return False
        row.attempts += 1
        valid = bool(re.fullmatch(r"[0-9]{6}", code)) and hmac.compare_digest(
            row.code_digest, self.protector.digest(code, f"email-code:{row.id}:{audience.value}")
        )
        if valid:
            row.consumed_at = clock
            identity.email_verified_at = clock
        if valid or row.attempts >= 5:
            self.email_queue.cancel_email(
                resource_type="verification_challenge", resource_id=row.id, request_id=request_id
            )
        audit = append_audit(
            self.session,
            actor_type="user",
            actor_id=user_id,
            action="email_verification.confirmed" if valid else "email_verification.denied",
            resource_type="verification_challenge",
            resource_id=row.id,
            request_id=request_id,
            outcome="success" if valid else "denied",
            details={"audience": audience.value, "count": row.attempts},
        )
        enqueue(
            self.session,
            audit=audit,
            event_type=audit.action,
            resource_type="verification_challenge",
            resource_id=row.id,
        )
        self.session.flush()
        return valid
