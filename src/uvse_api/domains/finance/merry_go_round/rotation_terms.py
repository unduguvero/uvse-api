"""Read immutable terms effective for an MGR rotation."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.finance.contribution_programs.models import ContributionCycle
from uvse_api.domains.finance.merry_go_round.rotation_terms_models import (
    MerryGoRoundTermsOutcome,
    MerryGoRoundTermsProposal,
)


def effective_rotation_terms(
    session: Session, *, program_id: UUID, rotation: int
) -> tuple[MerryGoRoundTermsProposal, ContributionCycle] | None:
    row = session.execute(
        select(MerryGoRoundTermsProposal, ContributionCycle)
        .join(
            MerryGoRoundTermsOutcome,
            MerryGoRoundTermsOutcome.proposal_id == MerryGoRoundTermsProposal.id,
        )
        .join(ContributionCycle, ContributionCycle.id == MerryGoRoundTermsOutcome.cycle_id)
        .where(
            MerryGoRoundTermsProposal.program_id == program_id,
            MerryGoRoundTermsProposal.rotation_number <= rotation,
        )
        .order_by(MerryGoRoundTermsProposal.rotation_number.desc())
        .limit(1)
    ).one_or_none()
    return (row[0], row[1]) if row is not None else None
