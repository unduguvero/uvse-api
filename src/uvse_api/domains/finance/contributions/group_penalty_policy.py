"""Read one Group penalty policy or the policy of a sealed MGR rotation."""

from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from uvse_api.domains.finance.contributions.group_penalty_policy_models import (
    FinanceGroupPenaltyPolicyProposal,
    FinanceGroupPenaltyPolicyVersion,
)
from uvse_api.domains.finance.contributions.service import DEFAULT_LATE_PENALTY_MINOR


def try_lock_group_penalty_policy(session: Session, group_id: UUID) -> bool:
    return (
        session.scalar(
            text("SELECT uvse_try_lock_group_mgr_penalty_policy(:group_id)"), {"group_id": group_id}
        )
        is True
    )


def group_penalty_policy(session: Session, group_id: UUID) -> tuple[int, int]:
    rule = FinanceGroupPenaltyPolicyVersion
    proposal = FinanceGroupPenaltyPolicyProposal
    row = session.execute(
        select(rule.version, proposal.amount_minor)
        .join(proposal, proposal.id == rule.proposal_id)
        .where(rule.group_id == group_id)
        .order_by(rule.version.desc())
        .limit(1)
    ).one_or_none()
    return (row.version, row.amount_minor) if row else (1, DEFAULT_LATE_PENALTY_MINOR)


def group_penalty_for_cycle(session: Session, *, cycle_id: UUID, group_id: UUID) -> tuple[int, int]:
    """Use the version pinned for every turn, or the historical default without a snapshot."""
    row = session.execute(
        text(
            "SELECT policy_version, amount_minor FROM uvse_mgr_penalty_for_cycle(:cycle_id, :group_id)"
        ),
        {"cycle_id": cycle_id, "group_id": group_id},
    ).one()
    return int(row.policy_version), int(row.amount_minor)
