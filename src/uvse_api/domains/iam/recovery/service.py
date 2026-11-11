"""Restricted email-proof and photo-ID submission for lost-factor recovery."""

import hashlib
import hmac
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from secrets import randbelow, token_urlsafe
from typing import Literal
from uuid import UUID, uuid4

import pyotp
from pydantic import SecretStr
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.iam.contracts import (
    Audience,
    AuthenticatedActor,
    AuthorizationBackend,
    ResourceScope,
    SessionPurpose,
)
from uvse_api.domains.iam.credentials.service import verify_identity_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor, RecoveryBundle, RecoveryCode
from uvse_api.domains.iam.mfa.service import totp_counter
from uvse_api.domains.iam.recovery.models import (
    FactorRecoveryCase,
    FactorRecoveryEnrollment,
    FactorRecoveryEvidence,
    FactorRecoveryReview,
)
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily
from uvse_api.domains.notifications.contracts import EmailQueue
from uvse_api.domains.organizations.contracts import OrganizationAuthority
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.security.proofs import ProofProtector
from uvse_api.integrations.private_storage.cipher import PrivateAssetCipher
from uvse_api.integrations.private_storage.images import canonical_image

_TOKEN = re.compile(r"^[A-Za-z0-9_-]{43}$")


@dataclass(frozen=True, slots=True)
class RecoveryStart:
    request_token: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class RecoveryUploadCapability:
    upload_token: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class RecoverySubmission:
    case_id: UUID
    state: str
    version: int
    submitted_at: datetime


@dataclass(frozen=True, slots=True)
class RecoveryReviewItem:
    case_id: UUID
    subject_id: UUID
    audience: str
    organization_id: UUID
    submitted_at: datetime
    version: int


@dataclass(frozen=True, slots=True)
class RecoveryEvidence:
    content: bytes
    media_type: str
    case_id: UUID


@dataclass(frozen=True, slots=True)
class RecoveryEnrollmentIssued:
    enrollment_token: str
    enrollment_id: UUID
    expires_at: datetime
    secret: SecretStr
    otpauth_uri: SecretStr


@dataclass(frozen=True, slots=True)
class RecoveryEnrollmentVerified:
    bundle_id: UUID
    recovery_codes: tuple[SecretStr, ...]


class FactorRecoveryService:
    def __init__(
        self,
        session: Session,
        protector: ProofProtector,
        email_queue: EmailQueue,
        cipher: PrivateAssetCipher | None,
        organizations: OrganizationAuthority,
        authorizer: AuthorizationBackend,
    ) -> None:
        self.session = session
        self.protector = protector
        self.email_queue = email_queue
        self.cipher = cipher
        self.organizations = organizations
        self.authorizer = authorizer

    def _clock(self) -> datetime:
        value: datetime = self.session.execute(select(func.clock_timestamp())).scalar_one()
        return value

    def _record(
        self,
        *,
        actor_id: UUID,
        action: str,
        case: FactorRecoveryCase,
        request_id: UUID,
        outcome: Literal["success", "denied", "failure"] = "success",
        reason_code: str | None = None,
    ) -> None:
        details: dict[str, str | int | bool | None] = {
            "audience": case.audience,
            "state": case.state,
            "version": case.version,
        }
        if reason_code is not None:
            details["reason_code"] = reason_code
        audit = append_audit(
            self.session,
            actor_type="user",
            actor_id=actor_id,
            action=action,
            resource_type="factor_recovery_case",
            resource_id=case.id,
            scope_id=case.organization_id,
            request_id=request_id,
            outcome=outcome,
            details=details,
        )
        enqueue(
            self.session,
            audit=audit,
            event_type=action,
            resource_type="factor_recovery_case",
            resource_id=case.id,
        )

    def _subject_scope(
        self, user_id: UUID, audience: Audience, clock: datetime
    ) -> tuple[UUID, UUID | None, UUID | None] | None:
        if audience == Audience.CLIENT:
            placement = self.organizations.current_membership(user_id, now=clock, lock=True)
            if placement is None:
                return None
            return placement.scope.organization_id, placement.id, None
        assignment = self.organizations.current_assignment(user_id, now=clock, lock=True)
        if assignment is None:
            # Platform-grant-only recovery needs a separate platform recovery
            # reviewer bootstrap and therefore fails closed here.
            return None
        return assignment.scope.organization_id, None, assignment.id

    def start(
        self,
        *,
        email: str,
        password: str,
        audience: Audience,
        request_id: UUID,
    ) -> RecoveryStart:
        require_transaction(self.session)
        request_token = token_urlsafe(32)
        clock = self._clock()
        expires_at = clock + timedelta(minutes=10)
        user_id = verify_identity_password(self.session, email=email, password=password)
        if user_id is None:
            return RecoveryStart(request_token, expires_at)

        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        factor = self.session.scalar(
            select(MfaFactor)
            .where(MfaFactor.user_id == user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        clock = self._clock()
        if (
            identity is None
            or identity.status != "active"
            or identity.activated_at is None
            or identity.activated_at > clock
            or identity.email_verified_at is None
            or identity.email_verified_at > clock
            or factor is None
            or factor.state != "verified"
            or factor.verified_at is None
            or factor.verified_at > clock
        ):
            return RecoveryStart(request_token, clock + timedelta(minutes=10))
        scope = self._subject_scope(user_id, audience, clock)
        if scope is None:
            return RecoveryStart(request_token, clock + timedelta(minutes=10))
        organization_id, membership_id, assignment_id = scope

        for previous in self.session.scalars(
            select(FactorRecoveryCase)
            .where(
                FactorRecoveryCase.user_id == user_id,
                FactorRecoveryCase.state.in_(("requested", "under_review", "approved")),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        ):
            # Evidence under review is no longer governed by the upload
            # capability expiry. Preserve it until an independent reviewer
            # decides the case; only unsubmitted requests may expire here.
            if previous.state == "under_review" or previous.expires_at > clock:
                return RecoveryStart(request_token, clock + timedelta(minutes=10))
            previous.state = "expired"
            previous.version += 1
            self.email_queue.cancel_email(
                resource_type="factor_recovery_case", resource_id=previous.id, request_id=request_id
            )

        case_id = uuid4()
        code = f"{randbelow(1_000_000):06d}"
        case = FactorRecoveryCase(
            id=case_id,
            user_id=user_id,
            audience=audience.value,
            organization_id=organization_id,
            membership_id=membership_id,
            assignment_id=assignment_id,
            factor_id=factor.id,
            factor_revision=factor.revision,
            security_version=identity.security_version,
            state="requested",
            request_token_digest=self.protector.digest(request_token, "factor-recovery-request"),
            email_code_digest=self.protector.digest(code, f"factor-recovery-email:{case_id}"),
            attempts=0,
            created_at=clock,
            expires_at=expires_at,
            version=1,
        )
        self.session.add(case)
        self.session.flush()
        self.email_queue.enqueue_email(
            recipient=identity.email,
            template="factor_recovery",
            secret=SecretStr(code),
            resource_type="factor_recovery_case",
            resource_id=case.id,
            audience=audience,
            request_id=request_id,
            valid_until=case.expires_at,
        )
        self._record(
            actor_id=user_id,
            action="factor_recovery.requested",
            case=case,
            request_id=request_id,
        )
        return RecoveryStart(request_token, case.expires_at)

    def _locked_case(
        self,
        token: str,
        *,
        purpose: str,
        state: str,
    ) -> tuple[Identity, MfaFactor, FactorRecoveryCase, datetime] | None:
        if not _TOKEN.fullmatch(token):
            return None
        digest = self.protector.digest(token, purpose)
        ref = self.session.execute(
            select(FactorRecoveryCase.id, FactorRecoveryCase.user_id).where(
                FactorRecoveryCase.request_token_digest == digest
                if purpose == "factor-recovery-request"
                else FactorRecoveryCase.upload_token_digest == digest
            )
        ).one_or_none()
        if ref is None:
            return None
        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == ref.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        factor = self.session.scalar(
            select(MfaFactor)
            .where(MfaFactor.user_id == ref.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        case = self.session.scalar(
            select(FactorRecoveryCase)
            .where(FactorRecoveryCase.id == ref.id, FactorRecoveryCase.user_id == ref.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        clock = self._clock()
        if (
            identity is None
            or factor is None
            or case is None
            or case.state != state
            or identity.status != "active"
            or identity.activated_at is None
            or identity.activated_at > clock
            or identity.security_version != case.security_version
            or factor.id != case.factor_id
            or factor.revision != case.factor_revision
            or factor.state != "verified"
            or factor.verified_at is None
            or factor.verified_at > clock
            or case.expires_at <= clock
        ):
            return None
        scope = self._subject_scope(identity.id, Audience(case.audience), clock)
        if scope is None or scope != (case.organization_id, case.membership_id, case.assignment_id):
            return None
        return identity, factor, case, clock

    def verify_email(
        self, *, request_token: str, code: str, request_id: UUID
    ) -> RecoveryUploadCapability | None:
        require_transaction(self.session)
        locked = self._locked_case(
            request_token, purpose="factor-recovery-request", state="requested"
        )
        if locked is None:
            return None
        identity, _factor, case, clock = locked
        valid = (
            bool(re.fullmatch(r"[0-9]{6}", code))
            and case.attempts < 5
            and hmac.compare_digest(
                case.email_code_digest,
                self.protector.digest(code, f"factor-recovery-email:{case.id}"),
            )
        )
        if not valid:
            case.attempts = min(5, case.attempts + 1)
            if case.attempts >= 5:
                case.state = "expired"
                self.email_queue.cancel_email(
                    resource_type="factor_recovery_case", resource_id=case.id, request_id=request_id
                )
            case.version += 1
            self.session.flush()
            self._record(
                actor_id=identity.id,
                action="factor_recovery.email_denied",
                case=case,
                request_id=request_id,
                outcome="denied",
            )
            return None

        upload_token = token_urlsafe(32)
        case.email_verified_at = clock
        case.email_code_digest = self.protector.digest(
            token_urlsafe(32), "factor-recovery-consumed-code"
        )
        case.upload_token_digest = self.protector.digest(upload_token, "factor-recovery-upload")
        case.version += 1
        self.session.flush()
        self.email_queue.cancel_email(
            resource_type="factor_recovery_case", resource_id=case.id, request_id=request_id
        )
        self._record(
            actor_id=identity.id,
            action="factor_recovery.email_verified",
            case=case,
            request_id=request_id,
        )
        return RecoveryUploadCapability(upload_token, case.expires_at)

    def _review_authorized(
        self, actor: AuthenticatedActor, case: FactorRecoveryCase, *, lock: bool = False
    ) -> bool:
        if (
            actor.audience != Audience.ADMIN
            or actor.purpose != SessionPurpose.BUSINESS
            or actor.user_id == case.user_id
        ):
            return False
        scope = self.organizations.scope(case.organization_id, lock=lock)
        return scope is not None and self.authorizer.authorize(
            actor,
            "factor_recovery.review",
            ResourceScope(
                resource_type="factor_recovery_case",
                resource_id=case.id,
                organization_id=scope.organization_id,
                tenant_id=scope.foundation_id,
            ),
        )

    def review_queue(
        self,
        actor: AuthenticatedActor,
        *,
        organization_id: UUID,
        limit: int = 50,
    ) -> list[RecoveryReviewItem]:
        require_transaction(self.session)
        if not 1 <= limit <= 100:
            raise ValueError("factor_recovery_limit_invalid")
        scope = self.organizations.scope(organization_id, lock=True)
        if (
            actor.audience != Audience.ADMIN
            or actor.purpose != SessionPurpose.BUSINESS
            or scope is None
            or not self.authorizer.authorize(
                actor,
                "factor_recovery.review",
                ResourceScope(
                    resource_type="factor_recovery_case",
                    organization_id=scope.organization_id,
                    tenant_id=scope.foundation_id,
                ),
            )
        ):
            raise PermissionError("factor_recovery_access_denied")
        cases = self.session.scalars(
            select(FactorRecoveryCase)
            .where(
                FactorRecoveryCase.organization_id == organization_id,
                FactorRecoveryCase.state == "under_review",
            )
            .order_by(FactorRecoveryCase.submitted_at, FactorRecoveryCase.id)
            .limit(limit)
            .execution_options(populate_existing=True)
        )
        result: list[RecoveryReviewItem] = []
        for case in cases:
            if not self._review_authorized(actor, case):
                continue
            if case.submitted_at is None:
                continue
            result.append(
                RecoveryReviewItem(
                    case_id=case.id,
                    subject_id=case.user_id,
                    audience=case.audience,
                    organization_id=case.organization_id,
                    submitted_at=case.submitted_at,
                    version=case.version,
                )
            )
        return result

    def read_evidence(
        self,
        actor: AuthenticatedActor,
        *,
        case_id: UUID,
        request_id: UUID,
    ) -> RecoveryEvidence:
        require_transaction(self.session)
        if self.cipher is None:
            raise ValueError("private_storage_configuration_required")
        case = self.session.scalar(
            select(FactorRecoveryCase)
            .where(FactorRecoveryCase.id == case_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        evidence = self.session.scalar(
            select(FactorRecoveryEvidence)
            .where(FactorRecoveryEvidence.case_id == case_id)
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        if (
            case is None
            or evidence is None
            or case.state != "under_review"
            or evidence.user_id != case.user_id
            or not self._review_authorized(actor, case, lock=True)
        ):
            raise PermissionError("factor_recovery_access_denied")
        content = self.cipher.open_recovery(
            evidence.ciphertext, asset_id=evidence.id, user_id=evidence.user_id
        )
        if not self._review_authorized(actor, case, lock=True):
            raise PermissionError("factor_recovery_access_denied")
        self._record(
            actor_id=actor.user_id,
            action="factor_recovery.evidence_viewed",
            case=case,
            request_id=request_id,
        )
        return RecoveryEvidence(content, evidence.media_type, case.id)

    def review(
        self,
        actor: AuthenticatedActor,
        *,
        case_id: UUID,
        decision: str,
        expected_version: int,
        reason_code: str,
        request_id: UUID,
    ) -> RecoveryReviewItem:
        require_transaction(self.session)
        if decision not in {"approved", "rejected"} or not re.fullmatch(
            r"[a-z][a-z0-9_.:-]{0,63}", reason_code
        ):
            raise ValueError("factor_recovery_review_invalid")
        case = self.session.scalar(
            select(FactorRecoveryCase)
            .where(FactorRecoveryCase.id == case_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if case is None or not self._review_authorized(actor, case, lock=True):
            raise PermissionError("factor_recovery_access_denied")
        if case.state != "under_review" or case.version != expected_version:
            raise ValueError("factor_recovery_revision_conflict")
        if (
            case.submitted_at is None
            or self.session.scalar(
                select(FactorRecoveryEvidence.id).where(FactorRecoveryEvidence.case_id == case.id)
            )
            is None
        ):
            raise ValueError("factor_recovery_evidence_required")
        next_version = case.version + 1
        clock = self._clock()
        self.session.add(
            FactorRecoveryReview(
                case_id=case.id,
                subject_id=case.user_id,
                reviewer_id=actor.user_id,
                decision=decision,
                reason_code=reason_code,
                version=next_version,
            )
        )
        case.state = decision
        case.version = next_version
        if decision == "approved":
            identity = self.session.scalar(
                select(Identity)
                .where(Identity.id == case.user_id)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if identity is None or identity.email_verified_at is None:
                raise PermissionError("factor_recovery_access_denied")
            reset_proof = token_urlsafe(32)
            reset_expiry = clock + timedelta(minutes=15)
            case.reset_token_digest = self.protector.digest(reset_proof, "factor-recovery-reset")
            case.reset_expires_at = reset_expiry
            case.expires_at = reset_expiry
            self.email_queue.enqueue_email(
                recipient=identity.email,
                template="factor_recovery_reset",
                secret=SecretStr(reset_proof),
                resource_type="factor_recovery_case",
                resource_id=case.id,
                audience=Audience(case.audience),
                request_id=request_id,
                valid_until=reset_expiry,
            )
        self.session.flush()
        if not self._review_authorized(actor, case, lock=True):
            raise PermissionError("factor_recovery_access_denied")
        self._record(
            actor_id=actor.user_id,
            action=f"factor_recovery.{decision}",
            case=case,
            request_id=request_id,
            reason_code=reason_code,
        )
        if case.submitted_at is None:
            raise ValueError("factor_recovery_evidence_required")
        return RecoveryReviewItem(
            case_id=case.id,
            subject_id=case.user_id,
            audience=case.audience,
            organization_id=case.organization_id,
            submitted_at=case.submitted_at,
            version=case.version,
        )

    def begin_reenrollment(
        self, *, reset_proof: str, request_id: UUID
    ) -> RecoveryEnrollmentIssued | None:
        require_transaction(self.session)
        if not _TOKEN.fullmatch(reset_proof):
            return None
        digest = self.protector.digest(reset_proof, "factor-recovery-reset")
        case_id = self.session.scalar(
            select(FactorRecoveryCase.id).where(FactorRecoveryCase.reset_token_digest == digest)
        )
        if case_id is None:
            return None
        case_ref = self.session.execute(
            select(FactorRecoveryCase.user_id, FactorRecoveryCase.factor_id).where(
                FactorRecoveryCase.id == case_id
            )
        ).one_or_none()
        if case_ref is None:
            return None
        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == case_ref.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        factor = self.session.scalar(
            select(MfaFactor)
            .where(MfaFactor.id == case_ref.factor_id, MfaFactor.user_id == case_ref.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        case = self.session.scalar(
            select(FactorRecoveryCase)
            .where(FactorRecoveryCase.id == case_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        clock = self._clock()
        if (
            identity is None
            or factor is None
            or case is None
            or case.state != "approved"
            or case.reset_token_digest != digest
            or case.reset_expires_at is None
            or case.reset_expires_at <= clock
            or case.factor_id != factor.id
            or factor.revision != case.factor_revision
            or factor.state != "verified"
            or identity.status != "active"
            or identity.security_version != case.security_version
            or identity.email_verified_at is None
            or self._subject_scope(identity.id, Audience(case.audience), clock)
            != (case.organization_id, case.membership_id, case.assignment_id)
        ):
            return None

        for record in self.session.scalars(
            select(IdentitySession)
            .where(IdentitySession.user_id == identity.id, IdentitySession.revoked_at.is_(None))
            .with_for_update()
            .execution_options(populate_existing=True)
        ):
            record.revoked_at = clock
        for family in self.session.scalars(
            select(RefreshFamily)
            .where(RefreshFamily.user_id == identity.id, RefreshFamily.revoked_at.is_(None))
            .with_for_update()
            .execution_options(populate_existing=True)
        ):
            family.revoked_at = clock
            family.revocation_reason = "security_changed"
            family.version += 1
        for bundle in self.session.scalars(
            select(RecoveryBundle)
            .where(RecoveryBundle.user_id == identity.id, RecoveryBundle.invalidated_at.is_(None))
            .with_for_update()
            .execution_options(populate_existing=True)
        ):
            bundle.invalidated_at = clock

        identity.security_version += 1
        factor.state = "cancelled"
        factor.sealed_secret = None
        factor.verified_at = None
        factor.last_counter = -1
        factor.attempts = 0
        factor.locked_until = None
        factor.revision += 1
        secret = pyotp.random_base32()
        enrollment_token = token_urlsafe(32)
        enrollment_id = uuid4()
        expires_at = min(case.reset_expires_at, clock + timedelta(minutes=10))
        enrollment = FactorRecoveryEnrollment(
            case_id=case.id,
            user_id=identity.id,
            factor_id=factor.id,
            enrollment_id=enrollment_id,
            enrollment_token_digest=self.protector.digest(
                enrollment_token, "factor-recovery-enrollment"
            ),
            sealed_secret=self.protector.seal(secret, f"factor-recovery-seed:{enrollment_id}"),
            state="pending",
            attempts=0,
            version=1,
            factor_revision=factor.revision,
            security_version=identity.security_version,
            expires_at=expires_at,
            created_at=clock,
        )
        self.session.add(enrollment)
        case.reset_token_digest = None
        case.factor_revision = factor.revision
        case.security_version = identity.security_version
        case.version += 1
        self.session.flush()
        self._record(
            actor_id=identity.id,
            action="factor_recovery.reset_consumed",
            case=case,
            request_id=request_id,
        )
        return RecoveryEnrollmentIssued(
            enrollment_token,
            enrollment_id,
            expires_at,
            SecretStr(secret),
            SecretStr(
                pyotp.TOTP(secret).provisioning_uri(name=identity.email, issuer_name="Undugu Vero")
            ),
        )

    def _locked_enrollment(
        self, enrollment_token: str
    ) -> tuple[Identity, MfaFactor, FactorRecoveryCase, FactorRecoveryEnrollment, datetime] | None:
        if not _TOKEN.fullmatch(enrollment_token):
            return None
        digest = self.protector.digest(enrollment_token, "factor-recovery-enrollment")
        ref = self.session.execute(
            select(
                FactorRecoveryEnrollment.id,
                FactorRecoveryEnrollment.user_id,
                FactorRecoveryEnrollment.case_id,
            ).where(FactorRecoveryEnrollment.enrollment_token_digest == digest)
        ).one_or_none()
        if ref is None:
            return None
        identity = self.session.scalar(
            select(Identity)
            .where(Identity.id == ref.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        enrollment = self.session.scalar(
            select(FactorRecoveryEnrollment)
            .where(FactorRecoveryEnrollment.id == ref.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        factor = self.session.scalar(
            select(MfaFactor)
            .where(MfaFactor.user_id == ref.user_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        case = self.session.scalar(
            select(FactorRecoveryCase)
            .where(FactorRecoveryCase.id == ref.case_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        clock = self._clock()
        if (
            identity is None
            or enrollment is None
            or factor is None
            or case is None
            or enrollment.user_id != identity.id
            or enrollment.factor_id != factor.id
            or enrollment.enrollment_token_digest != digest
            or enrollment.state not in {"pending", "verified"}
            or enrollment.expires_at <= clock
            or enrollment.security_version != identity.security_version
            or enrollment.factor_revision != factor.revision
            or case.state != "approved"
            or case.security_version != identity.security_version
            or case.factor_revision != factor.revision
            or identity.status != "active"
            or self._subject_scope(identity.id, Audience(case.audience), clock)
            != (case.organization_id, case.membership_id, case.assignment_id)
        ):
            return None
        return identity, factor, case, enrollment, clock

    def _new_recovery_bundle(
        self,
        *,
        user_id: UUID,
        factor: MfaFactor,
        clock: datetime,
    ) -> tuple[RecoveryBundle, tuple[SecretStr, ...]]:
        for old in self.session.scalars(
            select(RecoveryBundle)
            .where(RecoveryBundle.user_id == user_id, RecoveryBundle.invalidated_at.is_(None))
            .with_for_update()
            .execution_options(populate_existing=True)
        ):
            old.invalidated_at = clock
        bundle = RecoveryBundle(
            user_id=user_id,
            factor_id=factor.id,
            factor_revision=factor.revision,
            created_at=clock,
        )
        self.session.add(bundle)
        self.session.flush()
        values = tuple(token_urlsafe(18) for _ in range(10))
        for value in values:
            self.session.add(
                RecoveryCode(
                    bundle_id=bundle.id,
                    digest=self.protector.digest(value, f"mfa-recovery:{bundle.id}"),
                )
            )
        return bundle, tuple(SecretStr(value) for value in values)

    def verify_reenrollment(
        self, *, enrollment_token: str, code: str, request_id: UUID
    ) -> RecoveryEnrollmentVerified | None:
        require_transaction(self.session)
        locked = self._locked_enrollment(enrollment_token)
        if locked is None:
            return None
        identity, factor, case, enrollment, clock = locked
        secret = self.protector.open(
            enrollment.sealed_secret, f"factor-recovery-seed:{enrollment.enrollment_id}"
        )
        counter = totp_counter(secret, code, clock.timestamp())
        if counter is None or (factor.state == "verified" and counter <= factor.last_counter):
            enrollment.attempts = min(5, enrollment.attempts + 1)
            enrollment.version += 1
            if enrollment.attempts >= 5:
                enrollment.state = "expired"
            self.session.flush()
            self._record(
                actor_id=identity.id,
                action="factor_recovery.enrollment_denied",
                case=case,
                request_id=request_id,
                outcome="denied",
            )
            return None

        if factor.state == "cancelled":
            factor.state = "verified"
            factor.sealed_secret = self.protector.seal(secret, f"mfa-seed:{factor.id}")
            factor.verified_at = clock
            factor.revision += 1
            case.factor_revision = factor.revision
            enrollment.factor_revision = factor.revision
        elif factor.state != "verified":
            return None
        factor.last_counter = counter
        factor.attempts = 0
        factor.locked_until = None
        bundle, codes = self._new_recovery_bundle(user_id=identity.id, factor=factor, clock=clock)
        enrollment.state = "verified"
        enrollment.recovery_bundle_id = bundle.id
        enrollment.version += 1
        case.version += 1
        self.session.flush()
        self._record(
            actor_id=identity.id,
            action="factor_recovery.enrollment_verified",
            case=case,
            request_id=request_id,
        )
        return RecoveryEnrollmentVerified(bundle.id, codes)

    def acknowledge_reenrollment(
        self, *, enrollment_token: str, bundle_id: UUID, request_id: UUID
    ) -> bool:
        require_transaction(self.session)
        locked = self._locked_enrollment(enrollment_token)
        if locked is None:
            return False
        identity, factor, case, enrollment, clock = locked
        if (
            enrollment.state != "verified"
            or enrollment.recovery_bundle_id != bundle_id
            or factor.state != "verified"
        ):
            return False
        bundle = self.session.scalar(
            select(RecoveryBundle)
            .where(
                RecoveryBundle.id == bundle_id,
                RecoveryBundle.user_id == identity.id,
                RecoveryBundle.factor_id == factor.id,
                RecoveryBundle.factor_revision == factor.revision,
                RecoveryBundle.invalidated_at.is_(None),
                RecoveryBundle.acknowledged_at.is_(None),
            )
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        count = self.session.scalar(
            select(func.count())
            .select_from(RecoveryCode)
            .where(RecoveryCode.bundle_id == bundle_id)
        )
        if bundle is None or count != 10:
            return False
        bundle.acknowledged_at = clock
        enrollment.state = "acknowledged"
        enrollment.version += 1
        case.state = "completed"
        case.version += 1
        self.session.flush()
        self._record(
            actor_id=identity.id,
            action="factor_recovery.completed",
            case=case,
            request_id=request_id,
        )
        return True

    def submit_evidence(
        self,
        *,
        upload_token: str,
        content: bytes,
        content_type: str,
        request_id: UUID,
    ) -> RecoverySubmission | None:
        require_transaction(self.session)
        if self.cipher is None:
            raise ValueError("private_storage_configuration_required")
        locked = self._locked_case(
            upload_token, purpose="factor-recovery-upload", state="requested"
        )
        if locked is None:
            return None
        identity, _factor, case, clock = locked
        image = canonical_image(content, content_type=content_type)
        evidence_id = uuid4()
        ciphertext = self.cipher.seal_recovery(
            image.content, asset_id=evidence_id, user_id=identity.id
        )
        case.state = "under_review"
        case.submitted_at = clock
        case.upload_token_digest = None
        case.version += 1
        self.session.add(
            FactorRecoveryEvidence(
                id=evidence_id,
                case_id=case.id,
                user_id=identity.id,
                ciphertext=ciphertext,
                byte_length=len(image.content),
                media_type=image.media_type,
                width=image.width,
                height=image.height,
                sha256=hashlib.sha256(image.content).hexdigest(),
                created_at=clock,
            )
        )
        self.session.flush()
        self._record(
            actor_id=identity.id,
            action="factor_recovery.evidence_submitted",
            case=case,
            request_id=request_id,
        )
        return RecoverySubmission(case.id, case.state, case.version, clock)
