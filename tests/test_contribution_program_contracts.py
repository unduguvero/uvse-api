"""Contracts must not advertise contribution products without a defined workflow."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from pydantic import ValidationError

from uvse_api.api.journeys.finance_contribution_programs import ProgramProposal


def test_welfare_proposals_are_rejected_until_the_workflow_is_defined() -> None:
    with pytest.raises(ValidationError):
        ProgramProposal.model_validate(
            {
                "scope_organization_id": str(uuid4()),
                "program_type": "welfare",
                "title": "Community support fund",
                "target_minor": "25000",
                "due_at": datetime.now(UTC) + timedelta(days=14),
            }
        )


def test_organization_goal_proposals_remain_supported() -> None:
    proposal = ProgramProposal.model_validate(
        {
            "scope_organization_id": str(uuid4()),
            "program_type": "organization_goal",
            "title": "Community roof",
            "target_minor": "25000",
            "due_at": datetime.now(UTC) + timedelta(days=14),
        }
    )

    assert proposal.program_type == "organization_goal"
