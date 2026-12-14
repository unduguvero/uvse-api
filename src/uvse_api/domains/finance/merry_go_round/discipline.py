"""MGR discipline proof shared by the reviewer and future-roster entry points."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from uvse_api.domains.finance.merry_go_round.discipline_models import (
    MerryGoRoundDisciplineCase,
    MerryGoRoundDisciplineDecision,
    MerryGoRoundDisciplineVote,
)


def discipline_grace(session: Session, observed_at: datetime | None) -> datetime | None:
    if observed_at is None:
        return None
    deadline = session.scalar(
        text("SELECT uvse_mgr_discipline_grace(:observed_at)"), {"observed_at": observed_at}
    )
    if not isinstance(deadline, datetime):
        raise RuntimeError("mgr_discipline_clock_unavailable")
    return deadline


def discipline_votes(session: Session, case_id: UUID) -> tuple[MerryGoRoundDisciplineVote, ...]:
    return tuple(
        session.scalars(
            select(MerryGoRoundDisciplineVote)
            .where(MerryGoRoundDisciplineVote.case_id == case_id)
            .order_by(MerryGoRoundDisciplineVote.office)
        )
    )


def current_discipline_vote(
    session: Session, vote: MerryGoRoundDisciplineVote, now: datetime
) -> bool:
    return bool(
        session.scalar(
            text("""
        SELECT uvse_mgr_discipline_vote_current(case_row, ballot, :now)
        FROM uvse_finance_mgr_discipline_case case_row
        JOIN uvse_finance_mgr_discipline_vote ballot ON ballot.case_id = case_row.id
        WHERE case_row.id = :case_id AND ballot.office = :office
    """),
            {"case_id": vote.case_id, "office": vote.office, "now": now},
        )
    )


def pending_discipline_case(session: Session, *, program_id: UUID, member_id: UUID) -> bool:
    """Keep the threshold pending across rotation boundaries."""
    return (
        session.scalar(
            select(MerryGoRoundDisciplineCase.id)
            .where(
                MerryGoRoundDisciplineCase.program_id == program_id,
                MerryGoRoundDisciplineCase.member_id == member_id,
                ~select(MerryGoRoundDisciplineDecision.case_id)
                .where(MerryGoRoundDisciplineDecision.case_id == MerryGoRoundDisciplineCase.id)
                .exists(),
                ~select(MerryGoRoundDisciplineVote.case_id)
                .where(
                    MerryGoRoundDisciplineVote.case_id == MerryGoRoundDisciplineCase.id,
                    MerryGoRoundDisciplineVote.approved.is_(False),
                )
                .exists(),
            )
            .limit(1)
        )
        is not None
    )


def future_rotation_discipline_exclusions(
    session: Session, *, group_id: UUID, program_id: UUID, rotation_number: int
) -> set[UUID]:
    """Resolve confirmed exclusions for an unsealed roster within the exact Group."""
    if rotation_number < 1:
        raise ValueError("mgr_rotation_invalid")
    return set(
        session.scalars(
            text("""
        SELECT DISTINCT case_row.member_id
        FROM uvse_finance_mgr_discipline_case case_row
        JOIN uvse_finance_mgr_discipline_decision decision ON decision.case_id = case_row.id AND decision.confirmed
        JOIN uvse_finance_contribution_program program ON program.id = :program_id
            AND program.program_type = 'merry_go_round' AND program.scope_organization_id = case_row.group_id
        WHERE case_row.group_id = :group_id
            AND (case_row.program_id <> program.id OR case_row.rotation_number < :rotation)
            AND NOT EXISTS (
                SELECT 1 FROM uvse_finance_merry_go_round_recipient recipient
                WHERE recipient.program_id = program.id AND recipient.rotation_number = :rotation
            )
    """),
            {"group_id": group_id, "program_id": program_id, "rotation": rotation_number},
        )
    )
