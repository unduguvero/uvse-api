"""Read-only audits for persisted MGR rotation membership."""

from collections import defaultdict
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.finance.contribution_programs.models import ContributionProgram
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient


@dataclass(frozen=True, slots=True)
class MerryGoRoundOverlapFinding:
    """One identity assigned to more than one currently protected MGR program."""

    identity_id: UUID
    program_ids: tuple[UUID, ...]


def find_active_merry_go_round_overlaps(
    session: Session,
) -> tuple[MerryGoRoundOverlapFinding, ...]:
    """Find roster-1 identities in multiple approved, active or paused MGR programs.

    This function performs SELECTs only. It intentionally reports the persisted
    initial roster for each protected program and never repairs historical rows.
    Rows from later randomized rotations in the same program do not count as
    separate memberships.
    """
    rows = session.execute(
        select(MerryGoRoundRecipient.identity_id, ContributionProgram.id)
        .join(ContributionProgram, ContributionProgram.id == MerryGoRoundRecipient.program_id)
        .where(
            ContributionProgram.program_type == "merry_go_round",
            ContributionProgram.state.in_(("approved", "active", "paused")),
            MerryGoRoundRecipient.rotation_number == 1,
        )
        .order_by(MerryGoRoundRecipient.identity_id, ContributionProgram.id)
    ).all()
    programs_by_identity: dict[UUID, set[UUID]] = defaultdict(set)
    for identity_id, program_id in rows:
        programs_by_identity[identity_id].add(program_id)
    findings = (
        MerryGoRoundOverlapFinding(identity_id, tuple(sorted(program_ids, key=str)))
        for identity_id, program_ids in sorted(
            programs_by_identity.items(), key=lambda item: str(item[0])
        )
        if len(program_ids) > 1
    )
    return tuple(findings)
