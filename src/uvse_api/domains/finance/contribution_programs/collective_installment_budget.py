"""Approval evidence retained against the goal budget across plan revisions."""

from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.finance.contribution_programs.collective_installment_models import (
    CollectiveGoalInstallment,
    CollectiveGoalInstallmentDecision,
)


def approved_collective_goal_budget(session: Session, goal_id: UUID) -> int:
    """Return approved reservation minor units while the caller holds the goal lock."""
    return int(
        session.scalar(
            select(func.coalesce(func.sum(CollectiveGoalInstallment.amount_minor), 0))
            .join(
                CollectiveGoalInstallmentDecision,
                CollectiveGoalInstallmentDecision.installment_id == CollectiveGoalInstallment.id,
            )
            .where(
                CollectiveGoalInstallment.goal_id == goal_id,
                CollectiveGoalInstallmentDecision.decision == "approve",
            )
        )
        or 0
    )
