"""Discover approved investment disclosures in the member's own scope."""

from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session, aliased

from uvse_api.domains.finance.investments.models import (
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
    later_version = aliased(version)
    superseded = (
        select(later_version.id)
        .where(
            later_version.opportunity_id == version.opportunity_id,
            later_version.version > version.version,
            later_version.effective_at <= now,
        )
        .correlate(version)
        .exists()
    )
    statement = (
        select(opportunity, version)
        .join(version, version.opportunity_id == opportunity.id)
        .where(
            opportunity.scope_organization_id.in_((foundation_id, branch_id)),
            version.effective_at <= now,
            version.expires_at > now,
            ~superseded,
        )
        .order_by(opportunity.id)
        .limit(limit)
    )
    if after is not None:
        statement = statement.where(opportunity.id > after)
    return [(row, disclosure) for row, disclosure in session.execute(statement)]
