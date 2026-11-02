"""Revision evidence from implemented owners; absent security remains false."""

import hashlib
import json

from sqlalchemy.orm import Session

from uvse_api.domains.compliance.contracts import LegalDocumentType, get_legal_policy
from uvse_api.domains.iam.contracts import AuthenticatedActor
from uvse_api.domains.iam.onboarding.contracts import OnboardingGates, OnboardingState
from uvse_api.domains.iam.onboarding.models import OnboardingProgress
from uvse_api.domains.iam.onboarding.subject import lock_onboarding_subject
from uvse_api.domains.iam.profiles.service import read_profile
from uvse_api.domains.iam.sessions.service import _clock
from uvse_api.infrastructure.database.transactions import require_transaction


def read_onboarding_state(session: Session, *, actor: AuthenticatedActor) -> OnboardingState:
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
    clock = _clock(session)
    gates = OnboardingGates(
        email_verified=identity.email_verified_at is not None
        and identity.email_verified_at <= clock,
        privacy_policy_current=LegalDocumentType.PRIVACY_POLICY in accepted,
        terms_of_service_current=LegalDocumentType.TERMS_OF_SERVICE in accepted,
        profile_complete=profile is not None,
    )
    evidence = {
        "email": identity.email,
        "email_verified_at": identity.email_verified_at.isoformat()
        if identity.email_verified_at
        else None,
        "profile_revision": profile.revision if profile else 0,
        "legal_documents": [str(doc.id) for doc in documents],
        "consents": [str(consent.id) for consent in consents],
        "gates": gates.model_dump(),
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
    return OnboardingState(state_version=row.state_version, gates=gates)
