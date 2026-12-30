"""Resolve only a member's own historical personal goal custody."""

from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.finance.contribution_programs.models import ContributionProgram
from uvse_api.domains.organizations.contracts import MembershipSnapshot


def portable_goal_branch(
    session: Session, program: ContributionProgram, membership: MembershipSnapshot
) -> UUID | None:
    if (
        program.program_type != "personal_goal"
        or program.owner_type != "member"
        or program.owner_identity_id != membership.user_id
        or program.initiator_identity_id != membership.user_id
        or program.beneficiary_type != "member"
        or program.beneficiary_identity_id != membership.user_id
    ):
        return None
    branch_id = session.scalar(
        select(func.uvse_member_portable_goal_branch(program.id, membership.id, membership.user_id))
    )
    return branch_id if isinstance(branch_id, UUID) else None
