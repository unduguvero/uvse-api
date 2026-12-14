"""MGR discipline proof shared by the reviewer and future-roster entry points."""

from datetime import datetime
from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.orm import Session, aliased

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
    successor = aliased(MerryGoRoundDisciplineVote)
    return tuple(
        session.scalars(
            select(MerryGoRoundDisciplineVote)
            .where(
                MerryGoRoundDisciplineVote.case_id == case_id,
                ~select(successor.audit_id)
                .where(successor.supersedes_audit_id == MerryGoRoundDisciplineVote.audit_id)
                .exists(),
            )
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
        WHERE case_row.id = :case_id AND ballot.audit_id = :audit_id
    """),
            {"case_id": vote.case_id, "audit_id": vote.audit_id, "now": now},
        )
    )


def discipline_office_open(
    session: Session, *, case_id: UUID, office: str, voter_id: UUID, now: datetime
) -> bool:
    return (
        session.scalar(
            text("""
        SELECT uvse_mgr_discipline_office_open(case_row, :office, :voter_id, :now)
        FROM uvse_finance_mgr_discipline_case case_row WHERE case_row.id = :case_id
    """),
            {"case_id": case_id, "office": office, "voter_id": voter_id, "now": now},
        )
        is True
    )


def independent_discipline_reviewer(session: Session, *, case_id: UUID, reviewer_id: UUID) -> bool:
    return (
        session.scalar(
            text("""
        SELECT uvse_mgr_discipline_reviewer_independent(case_row, :reviewer_id)
        FROM uvse_finance_mgr_discipline_case case_row WHERE case_row.id = :case_id
    """),
            {"case_id": case_id, "reviewer_id": reviewer_id},
        )
        is True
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


def try_lock_discipline_roster(session: Session, group_id: UUID) -> bool:
    """Serialize CBO decisions and roster sealing without waiting on other Group work."""
    return (
        session.scalar(
            text("SELECT uvse_try_lock_mgr_discipline_roster(:group_id)"), {"group_id": group_id}
        )
        is True
    )


def rotation_discipline_exclusions(
    session: Session, *, group_id: UUID, program_id: UUID, rotation_number: int
) -> set[UUID]:
    """Use the exclusions effective when this roster sealed, or at present if unsealed."""
    if rotation_number < 1:
        raise ValueError("mgr_rotation_invalid")
    return set(
        session.scalars(
            text("""
        SELECT uvse_mgr_discipline_exclusions(:group_id, :program_id, :rotation, (
            SELECT coalesce(seal.fence_order, 0) FROM uvse_finance_mgr_discipline_roster_seal seal
            WHERE seal.program_id = :program_id AND seal.rotation_number = :rotation
        ))
    """),
            {"group_id": group_id, "program_id": program_id, "rotation": rotation_number},
        )
    )
