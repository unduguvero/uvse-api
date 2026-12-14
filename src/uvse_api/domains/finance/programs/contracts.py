"""Stable domain inputs for versioned Grow program catalogue content."""

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from uvse_api.domains.organizations.contracts import MembershipSnapshot


@dataclass(frozen=True, slots=True)
class GrowProgramEligibilityRules:
    """Machine-evaluable membership cohort rules for one immutable version."""

    eligible_organization_ids: tuple[UUID, ...] = ()

    def __post_init__(self) -> None:
        if len(set(self.eligible_organization_ids)) != len(self.eligible_organization_ids):
            raise ValueError("grow_program_eligibility_rules_invalid")


def grow_program_eligibility_rules_to_storage(
    rules: GrowProgramEligibilityRules | None,
) -> dict[str, list[str]] | None:
    """Return the only supported persisted rule shape."""
    if rules is None:
        return None
    return {
        "eligible_organization_ids": [
            str(organization_id) for organization_id in rules.eligible_organization_ids
        ]
    }


def grow_program_eligibility_rules_from_storage(
    value: object,
) -> GrowProgramEligibilityRules:
    """Decode structured rules; legacy SQL NULL means active publisher scope only."""
    if value is None:
        return GrowProgramEligibilityRules()
    if not isinstance(value, dict) or set(value) != {"eligible_organization_ids"}:
        raise ValueError("grow_program_eligibility_rules_invalid")
    organization_ids = value["eligible_organization_ids"]
    if not isinstance(organization_ids, list) or any(
        not isinstance(item, str) for item in organization_ids
    ):
        raise ValueError("grow_program_eligibility_rules_invalid")
    try:
        parsed = tuple(UUID(item) for item in organization_ids)
        return GrowProgramEligibilityRules(parsed)
    except (ValueError, TypeError):
        raise ValueError("grow_program_eligibility_rules_invalid") from None


def evaluate_grow_program_membership_eligibility(
    *,
    publisher_organization_id: UUID,
    membership: MembershipSnapshot,
    stored_rules: object,
) -> tuple[bool, str]:
    """Check current active scope and the exact optional CBO/Group allow-list."""
    member_scope_ids = set(membership.scope.ancestry) | {membership.scope.organization_id}
    if publisher_organization_id not in member_scope_ids:
        return False, "member_outside_publisher_scope"

    rules = grow_program_eligibility_rules_from_storage(stored_rules)
    if not rules.eligible_organization_ids:
        return True, "active_member_in_publisher_scope"
    if membership.cbo_id in rules.eligible_organization_ids or (
        membership.group_id is not None and membership.group_id in rules.eligible_organization_ids
    ):
        return True, "member_in_allowed_cohort"
    return False, "member_not_in_allowed_cohort"


@dataclass(frozen=True, slots=True)
class GrowProgramContent:
    title: str
    objective: str
    sponsor: str
    eligibility: str
    capacity: int | None
    enrollment_mode: str
    enrollment_opens_at: datetime
    enrollment_closes_at: datetime
    schedule: str
    budget_minor: int | None
    benefits: str
    terms: str
    eligibility_rules: GrowProgramEligibilityRules | None = None
