"""Revision evidence from implemented owners; absent security remains false."""

import hashlib
import json

from sqlalchemy.orm import Session

from uvse_api.domains.compliance.contracts import (
    LegalDocumentType,
    get_kyc_snapshot,
    get_legal_policy,
)
from uvse_api.domains.iam.contracts import AuthenticatedActor
from uvse_api.domains.iam.mfa.service import read_mfa_snapshot
from uvse_api.domains.iam.onboarding.binding import OnboardingSource
from uvse_api.domains.iam.onboarding.contracts import KycStatus, OnboardingGates, OnboardingState
from uvse_api.domains.iam.onboarding.models import OnboardingProgress
from uvse_api.domains.iam.onboarding.subject import lock_onboarding_subject
from uvse_api.domains.iam.profiles.service import read_profile
from uvse_api.domains.iam.sessions.service import _clock
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.infrastructure.database.transactions import require_transaction


def read_onboarding_state(
    session: Session, *, actor: AuthenticatedActor, source: OnboardingSource | None = None
) -> OnboardingState:
    require_transaction(session)
    policy = get_legal_policy(session)
    try:
        documents = policy.current_documents()
    except ValueError as error:
        if str(error) != "legal_unavailable":
            raise
        documents = ()
    identity = lock_onboarding_subject(session, actor)
    consents = policy.current_consents(actor.user_id)
    accepted = {consent.document_type for consent in consents}
    profile = read_profile(session, user_id=actor.user_id)
    mfa = read_mfa_snapshot(session, actor.user_id)
    pin = session.get(WalletPin, actor.user_id, populate_existing=True)
    kyc = get_kyc_snapshot(session, actor.user_id, lock=True)
    clock = _clock(session)
    gates = OnboardingGates(
        email_verified=identity.email_verified_at is not None
        and identity.email_verified_at <= clock,
        privacy_policy_current=LegalDocumentType.PRIVACY_POLICY in accepted,
        terms_of_service_current=LegalDocumentType.TERMS_OF_SERVICE in accepted,
        profile_complete=profile is not None and identity.username is not None,
        totp_verified=mfa.totp_verified,
        recovery_codes_acknowledged=mfa.recovery_codes_acknowledged,
        wallet_pin_configured=pin is not None,
    )
    evidence = {
        "email": identity.email,
        "email_verified_at": identity.email_verified_at.isoformat()
        if identity.email_verified_at
        else None,
        "profile_revision": profile.revision if profile else 0,
        "username": identity.username,
        "legal_documents": [str(doc.id) for doc in documents],
        "consents": [str(consent.id) for consent in consents],
        "gates": gates.model_dump(),
        "source": {
            "id": str(source.binding_evidence_id),
            "kind": source.source_type,
            "placement": str(source.placement_id),
            "placement_version": source.placement_version,
            "invitation_revision": source.invitation_revision,
            "role": source.target_role,
            "scope": str(source.scope.organization_id) if source.scope else None,
            "scope_name": source.scope.name if source.scope else None,
            "scope_kind": source.scope.kind.value if source.scope else None,
            "foundation": str(source.scope.foundation_id) if source.scope else None,
            "ancestry": [str(item) for item in source.scope.ancestry] if source.scope else [],
            "starts_at": source.starts_at.isoformat(),
            "expires_at": source.expires_at.isoformat() if source.expires_at else None,
        }
        if source
        else None,
        "mfa_revision": mfa.revision,
        "recovery_bundle": str(mfa.recovery_bundle_id),
        "pin_revision": pin.revision if pin else 0,
        "kyc_revision": kyc.revision,
        "kyc_state": kyc.status.value,
    }
    digest = hashlib.sha256(
        json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    row = session.get(OnboardingProgress, actor.user_id, populate_existing=True)
    if row is None:
        row = OnboardingProgress(
            user_id=actor.user_id, state_version=1, evidence_digest=digest, updated_at=clock
        )
        session.add(row)
    elif row.evidence_digest != digest:
        row.state_version += 1
        row.evidence_digest = digest
        row.updated_at = clock
    session.flush()
    lock_onboarding_subject(session, actor)
    return OnboardingState(
        state_version=row.state_version, gates=gates, kyc_status=KycStatus(kyc.status.value)
    )
