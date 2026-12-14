"""Stable domain inputs for versioned Grow program catalogue content."""

from calendar import monthrange
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from typing import Literal, cast
from uuid import UUID

from uvse_api.domains.finance.money import MAX_MINOR_UNITS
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
class GrowProgramRecurringContribution:
    """Disclosed recurring savings terms with a bounded exact maximum commitment."""

    amount_minor: int
    frequency: Literal["weekly", "monthly"]
    first_due_at: datetime
    installments: int

    def __post_init__(self) -> None:
        if (
            type(self.amount_minor) is not int
            or type(self.installments) is not int
            or not 1 <= self.installments <= 2_147_483_647
            or not 1 <= self.amount_minor <= MAX_MINOR_UNITS // self.installments
            or self.frequency not in {"weekly", "monthly"}
            or self.first_due_at.utcoffset() is None
        ):
            raise ValueError("grow_program_recurring_terms_invalid")

    def require_supported_schedule(self) -> None:
        """Validate the full range when accepting or scheduling a new commitment."""
        self.due_at(self.installments)

    def due_at(self, installment: int) -> datetime:
        """Anchor every installment to the same first due date in UTC."""
        if type(installment) is not int or not 1 <= installment <= self.installments:
            raise ValueError("grow_program_recurring_installment_invalid")
        try:
            start = self.first_due_at.astimezone(UTC)
            offset = installment - 1
            if self.frequency == "weekly":
                return start + timedelta(weeks=offset)
            year, month = divmod(start.year * 12 + start.month - 1 + offset, 12)
            month += 1
            return start.replace(
                year=year, month=month, day=min(start.day, monthrange(year, month)[1])
            )
        except (OverflowError, ValueError):
            raise ValueError("grow_program_recurring_window_out_of_range") from None

    def first_installment_at_or_after(self, when: datetime) -> int | None:
        """Skip all dates preceding consent without walking old installments."""
        if when.utcoffset() is None:
            raise ValueError("grow_program_recurring_window_requires_timezone")
        start = self.first_due_at.astimezone(UTC)
        current = when.astimezone(UTC)
        if current <= start:
            return 1
        if self.frequency == "weekly":
            offset = (current - start) // timedelta(weeks=1)
        else:
            offset = (current.year - start.year) * 12 + current.month - start.month
        installment = offset + 1
        if installment <= self.installments and self.due_at(installment) < current:
            installment += 1
        return installment if installment <= self.installments else None

    def storage(self) -> dict[str, str | int]:
        return {
            "amount_minor": str(self.amount_minor),
            "frequency": self.frequency,
            "first_due_at": self.first_due_at.astimezone(UTC).isoformat(),
            "installments": self.installments,
        }


def grow_program_recurring_from_storage(value: object) -> GrowProgramRecurringContribution | None:
    if value is None:
        return None
    if not isinstance(value, dict) or value.keys() != {
        "amount_minor",
        "frequency",
        "first_due_at",
        "installments",
    }:
        raise ValueError("grow_program_recurring_terms_invalid")
    amount, first_due, frequency, count = (
        value["amount_minor"],
        value["first_due_at"],
        value["frequency"],
        value["installments"],
    )
    if (
        not isinstance(amount, str)
        or not isinstance(first_due, str)
        or frequency not in ("weekly", "monthly")
        or type(count) is not int
    ):
        raise ValueError("grow_program_recurring_terms_invalid")
    try:
        terms = GrowProgramRecurringContribution(
            int(amount),
            cast(Literal["weekly", "monthly"], frequency),
            datetime.fromisoformat(first_due),
            count,
        )
    except ValueError:
        raise ValueError("grow_program_recurring_terms_invalid") from None
    if terms.storage() != value:
        raise ValueError("grow_program_recurring_terms_invalid")
    return terms


def grow_program_terms_digest(
    terms: str, contribution: GrowProgramRecurringContribution | None
) -> str:
    """Keep historical text-only acceptance digests and bind structured terms when present."""
    if contribution is None:
        return sha256(terms.encode("utf-8")).hexdigest()
    canonical = "\0".join(
        (
            "uvse.grow.program-terms.v2",
            str(contribution.amount_minor),
            contribution.frequency,
            contribution.first_due_at.astimezone(UTC).isoformat(),
            str(contribution.installments),
            terms,
        )
    )
    return sha256(canonical.encode("utf-8")).hexdigest()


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
    recurring_contribution: GrowProgramRecurringContribution | None = None

    def __post_init__(self) -> None:
        if (
            self.recurring_contribution is not None
            and self.recurring_contribution.first_due_at < self.enrollment_opens_at
        ):
            raise ValueError("grow_program_recurring_terms_before_enrollment")
