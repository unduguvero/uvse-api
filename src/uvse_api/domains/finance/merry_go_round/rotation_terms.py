"""Read immutable terms effective for an MGR rotation."""

import calendar
from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.finance.contribution_programs.models import ContributionCycle
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient, MerryGoRoundRound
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


def advance_rotation_cadence(value: datetime, recurrence: str) -> datetime:
    if recurrence == "weekly":
        return value + timedelta(days=7)
    if recurrence != "monthly":
        raise ValueError("contribution_recurrence_invalid")
    month_index = value.year * 12 + value.month
    year, month_zero = divmod(month_index, 12)
    month = month_zero + 1
    day = min(value.day, calendar.monthrange(year, month)[1])
    return value.replace(year=year, month=month, day=day)


def terms_for_rotation_cycle(
    session: Session, cycle: ContributionCycle
) -> MerryGoRoundTermsProposal | None:
    rotation = session.scalar(
        select(MerryGoRoundRecipient.rotation_number)
        .join(MerryGoRoundRound, MerryGoRoundRound.recipient_id == MerryGoRoundRecipient.id)
        .where(
            MerryGoRoundRound.cycle_id == cycle.id, MerryGoRoundRound.program_id == cycle.program_id
        )
    )
    if rotation is None:
        return None
    terms = effective_rotation_terms(session, program_id=cycle.program_id, rotation=rotation)
    return terms[0] if terms is not None else None
