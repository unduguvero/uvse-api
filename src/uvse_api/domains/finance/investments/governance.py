"""Prepare and publish an exact disclosure in the sponsoring organization."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.investments.models import (
    FinanceInvestmentDraft,
    FinanceInvestmentOpportunity,
    FinanceInvestmentVersion,
)
from uvse_api.infrastructure.database.transactions import require_transaction

_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_MICROSECOND = timedelta(microseconds=1)


def invest_draft_digest(draft: FinanceInvestmentDraft) -> str:
    fields = (
        "uvse-investment-draft-v1",
        str(draft.opportunity_id),
        str(draft.id),
        str(draft.version),
        str((draft.effective_at - _EPOCH) // _MICROSECOND) if draft.effective_at else "",
        str((draft.expires_at - _EPOCH) // _MICROSECOND),
        draft.title,
        draft.sponsor_name,
        draft.provider_name,
        draft.provider_reference,
        draft.provider_authorization_reference,
        draft.provider_authorization_sha256,
        draft.disclosure_reference,
        draft.terms_sha256,
        draft.risk_sha256,
    )
    encoded = (field.encode("utf-8") for field in fields)
    return sha256(
        b"".join(str(len(field)).encode() + b":" + field for field in encoded)
    ).hexdigest()


def latest_investment_version(
    session: Session, opportunity_id: UUID
) -> FinanceInvestmentVersion | None:
    return session.scalar(
        select(FinanceInvestmentVersion)
        .where(FinanceInvestmentVersion.opportunity_id == opportunity_id)
        .order_by(FinanceInvestmentVersion.version.desc())
        .limit(1)
    )


def record_investment_draft(
    session: Session,
    *,
    opportunity: FinanceInvestmentOpportunity,
    draft: FinanceInvestmentDraft,
    request_id: UUID,
) -> None:
    require_transaction(session)
    draft.terms_sha256 = sha256(draft.terms.encode()).hexdigest()
    draft.risk_sha256 = sha256(draft.risk_disclosure.encode()).hexdigest()
    draft.review_sha256 = invest_draft_digest(draft)
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=draft.drafter_id,
        action="finance.investment.disclosure.drafted",
        resource_type="finance_investment_opportunity_draft",
        resource_id=draft.id,
        scope_id=opportunity.scope_organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "assignment_id": str(draft.drafter_assignment_id),
            "version": draft.version,
            "terms_sha256": f"sha256:{draft.review_sha256}",
        },
    )
    draft.draft_audit_id = audit.id
    session.add(draft)
    session.flush()


def record_investment_publication(
    session: Session,
    *,
    opportunity: FinanceInvestmentOpportunity,
    draft: FinanceInvestmentDraft,
    reviewer_id: UUID,
    reviewer_session_id: UUID,
    reviewer_assignment_id: UUID,
    effective_at: datetime,
    request_id: UUID,
) -> FinanceInvestmentVersion:
    require_transaction(session)
    provider = append_audit(
        session,
        actor_type="user",
        actor_id=reviewer_id,
        action="finance.investment.provider_authorization.recorded",
        resource_type="finance_investment_opportunity_version",
        resource_id=draft.id,
        scope_id=opportunity.scope_organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "assignment_id": str(reviewer_assignment_id),
            "version": draft.version,
            "source_system": draft.provider_reference,
            "reason_code": draft.provider_authorization_reference,
            "terms_sha256": f"sha256:{draft.provider_authorization_sha256}",
        },
    )
    approval = append_audit(
        session,
        actor_type="user",
        actor_id=reviewer_id,
        action="finance.investment.disclosure.approved",
        resource_type="finance_investment_opportunity_version",
        resource_id=draft.id,
        scope_id=opportunity.scope_organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "assignment_id": str(reviewer_assignment_id),
            "version": draft.version,
            "terms_sha256": f"sha256:{draft.review_sha256}",
        },
    )
    row = FinanceInvestmentVersion(
        id=draft.id,
        opportunity_id=opportunity.id,
        version=draft.version,
        title=draft.title,
        sponsor_name=draft.sponsor_name,
        provider_name=draft.provider_name,
        provider_reference=draft.provider_reference,
        provider_authorization_reference=draft.provider_authorization_reference,
        disclosure_reference=draft.disclosure_reference,
        terms=draft.terms,
        terms_sha256=draft.terms_sha256,
        risk_disclosure=draft.risk_disclosure,
        risk_sha256=draft.risk_sha256,
        effective_at=effective_at,
        expires_at=draft.expires_at,
        approval_audit_id=approval.id,
        provider_audit_id=provider.id,
        reviewer_session_id=reviewer_session_id,
    )
    session.add(row)
    session.flush()
    return row
