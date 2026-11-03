"""Current eligibility from actual persisted session evidence, never a synthetic login proof."""

from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.compliance.contracts import get_legal_policy
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaFactor, MfaSessionProof, RecoveryBundle
from uvse_api.domains.iam.onboarding.activation_models import OnboardingCompletion
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.refresh_models import RefreshFamily
from uvse_api.domains.iam.sessions.service import _clock
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.contracts import (
    OrganizationScope,
    get_organization_context_directory,
)


@dataclass(frozen=True, slots=True)
class RefreshSelection:
    kind: str
    id: UUID
    role: str
    scope: OrganizationScope | None


@dataclass(frozen=True, slots=True)
class CurrentRefreshEvidence:
    factor_id: UUID
    factor_revision: int
    authenticated_at: datetime
    selection: RefreshSelection


def selected_context(session: Session, record: IdentitySession) -> RefreshSelection | None:
    if record.platform_grant_id is not None:
        if record.audience != Audience.ADMIN:
            return None
        grant = session.scalar(
            select(PlatformGrant)
            .where(
                PlatformGrant.id == record.platform_grant_id,
                PlatformGrant.user_id == record.user_id,
            )
            .with_for_update(read=True)
            .execution_options(populate_existing=True)
        )
        clock = _clock(session)
        if (
            grant is None
            or grant.status != "active"
            or grant.revoked_at is not None
            or grant.starts_at > clock
            or (grant.expires_at is not None and grant.expires_at <= clock)
        ):
            return None
        return RefreshSelection("platform_grant", grant.id, "platform_admin", None)
    context_id = (
        record.membership_id if record.audience == Audience.CLIENT else record.assignment_id
    )
    if context_id is None:
        return None
    kind = "membership" if record.audience == Audience.CLIENT else "admin_assignment"
    context = get_organization_context_directory(session).resolve(
        user_id=record.user_id, kind=kind, context_id=context_id
    )
    return RefreshSelection(kind, context.id, context.role, context.scope) if context else None


def current_evidence(
    session: Session,
    record: IdentitySession,
    identity: Identity,
    family: RefreshFamily | None = None,
) -> CurrentRefreshEvidence:
    """Publication/identity/session/family locks are acquired by the owning command first."""
    # Mandatory effects can modify rows through SQL/triggers without updating
    # the identity map. These rows are already locked by the owning command.
    session.refresh(identity)
    session.refresh(record)
    if family is not None:
        session.refresh(family)
    factor = session.scalar(
        select(MfaFactor)
        .where(MfaFactor.user_id == record.user_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if family is None:
        proof = session.get(MfaSessionProof, record.id, populate_existing=True)
        if (
            proof is None
            or proof.method != "totp"
            or proof.user_id != record.user_id
            or proof.audience != record.audience
            or proof.security_version != record.security_version
            or proof.verified_at > record.created_at
        ):
            raise PermissionError("refresh_denied")
        factor_id, revision, authenticated = (
            proof.factor_id,
            proof.factor_revision,
            proof.verified_at,
        )
    else:
        factor_id, revision, authenticated = (
            family.factor_id,
            family.factor_revision,
            family.authenticated_at,
        )
    profile = session.scalar(
        select(Profile)
        .where(Profile.user_id == record.user_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    bundle = session.scalar(
        select(RecoveryBundle)
        .where(
            RecoveryBundle.user_id == record.user_id,
            RecoveryBundle.factor_id == factor_id,
            RecoveryBundle.factor_revision == revision,
            RecoveryBundle.invalidated_at.is_(None),
        )
        .order_by(RecoveryBundle.created_at.desc(), RecoveryBundle.id.desc())
        .limit(1)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    pin = session.scalar(
        select(WalletPin)
        .where(WalletPin.user_id == record.user_id)
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    completion = session.scalar(
        select(OnboardingCompletion)
        .where(OnboardingCompletion.user_id == record.user_id)
        .execution_options(populate_existing=True)
    )
    consents = get_legal_policy(session).current_consents(record.user_id)
    selection = selected_context(session, record)
    clock = _clock(session)
    if (
        identity.id != record.user_id
        or identity.status != "active"
        or identity.activated_at is None
        or identity.activated_at > clock
        or identity.email_verified_at is None
        or identity.email_verified_at > clock
        or identity.security_version != record.security_version
        or record.purpose != "business"
        or record.revoked_at is not None
        or record.created_at > clock
        or factor is None
        or factor.id != factor_id
        or factor.revision != revision
        or factor.state != "verified"
        or factor.verified_at is None
        or factor.verified_at > clock
        or authenticated > record.created_at
        or authenticated > clock
        or profile is None
        or profile.updated_at > clock
        or bundle is None
        or bundle.created_at > clock
        or bundle.acknowledged_at is None
        or bundle.acknowledged_at > clock
        or pin is None
        or pin.created_at > clock
        or completion is None
        or completion.completed_at > clock
        or len(consents) != 2
        or any(row.accepted_at > clock for row in consents)
        or selection is None
        or (
            family is None
            and (
                clock - authenticated > timedelta(seconds=300)
                or clock - record.created_at > timedelta(seconds=300)
                or record.expires_at <= clock
            )
        )
    ):
        raise PermissionError("refresh_denied")
    return CurrentRefreshEvidence(factor_id, revision, authenticated, selection)
