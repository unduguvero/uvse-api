"""Exact minor-unit allocation of a declared class budget."""

from collections.abc import Mapping
from uuid import UUID

from uvse_api.domains.finance.money import MAX_MINOR_UNITS


def allocate_gross_dividend_minor(
    budget_minor: int, units_by_entitlement: Mapping[UUID, int]
) -> dict[UUID, int]:
    """Allocate the complete budget in proportion to each paid-up entitlement."""
    if type(budget_minor) is not int or not 0 < budget_minor <= MAX_MINOR_UNITS:
        raise ValueError("capital_dividend_budget_invalid")
    if not units_by_entitlement or any(
        type(units) is not int or units <= 0 for units in units_by_entitlement.values()
    ):
        raise ValueError("capital_dividend_entitlement_units_invalid")

    total_units = sum(units_by_entitlement.values())
    allocations: dict[UUID, int] = {}
    remainders: dict[UUID, int] = {}
    for entitlement_id, units in units_by_entitlement.items():
        allocations[entitlement_id], remainders[entitlement_id] = divmod(
            budget_minor * units, total_units
        )

    unallocated_minor = budget_minor - sum(allocations.values())
    ordered = sorted(remainders, key=lambda item: (-remainders[item], item.int))
    for entitlement_id in ordered[:unallocated_minor]:
        allocations[entitlement_id] += 1
    return allocations
