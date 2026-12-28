"""Discover approved investment disclosures in the member's own scope."""

from uuid import UUID

from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session, aliased

from uvse_api.domains.finance.investments.models import (
    FinanceInvestmentDraft,
    FinanceInvestmentOpportunity,
    FinanceInvestmentVersion,
)


def read_investment_catalogue(
    session: Session,
    *,
    foundation_id: UUID,
    branch_id: UUID,
    limit: int,
    after: UUID | None = None,
) -> list[tuple[FinanceInvestmentOpportunity, FinanceInvestmentVersion]]:
    # Use the SELECT's own clock, after the caller has acquired membership and policy locks.
    now = func.statement_timestamp()
    version = FinanceInvestmentVersion
    opportunity = FinanceInvestmentOpportunity
    draft = FinanceInvestmentDraft
    later_version = aliased(version)
    later_draft = aliased(draft)
    superseded = (
        select(later_version.id)
        .join(
            later_draft,
            and_(
                later_draft.id == later_version.id,
                later_draft.opportunity_id == later_version.opportunity_id,
                later_draft.version == later_version.version,
            ),
        )
        .where(
            later_version.opportunity_id == version.opportunity_id,
            later_version.version > version.version,
            later_version.effective_at <= now,
            later_version.reviewer_session_id.is_not(None),
        )
        .correlate(version)
        .exists()
    )
    statement = (
        select(opportunity, version)
        .join(version, version.opportunity_id == opportunity.id)
        .join(
            draft,
            and_(
                draft.id == version.id,
                draft.opportunity_id == version.opportunity_id,
                draft.version == version.version,
            ),
        )
        .where(
            opportunity.scope_organization_id.in_((foundation_id, branch_id)),
            version.effective_at <= now,
            version.expires_at > now,
            version.reviewer_session_id.is_not(None),
            ~superseded,
        )
        .order_by(opportunity.id)
        .limit(limit)
    )
    if after is not None:
        statement = statement.where(opportunity.id > after)
    return [(row, disclosure) for row, disclosure in session.execute(statement)]
