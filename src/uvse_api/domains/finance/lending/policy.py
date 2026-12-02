"""Pure policy checks for secured member loan products and guarantors."""

from dataclasses import dataclass
from uuid import UUID

from uvse_api.domains.finance.money import MAX_MINOR_UNITS


@dataclass(frozen=True, slots=True)
class LoanProductTerms:
    """Approved product terms; ``None`` means the authority has not supplied a value."""

    interest_enabled: bool | None = None
    interest_rate_basis_points: int | None = None
    collateral_multiple: int = 3
    four_x_approved: bool = False
    tenor_days: int | None = None
    repayment_frequency: str | None = None
    product_limit_minor: int | None = None
    affordability_policy_reference: str | None = None
    collateral_policy_reference: str | None = None
    penalty_policy_reference: str | None = None
    grace_period_days: int | None = None
    approval_policy_reference: str | None = None
    provider_custody_approval_reference: str | None = None
    compliance_approval_reference: str | None = None
    operational_readiness_reference: str | None = None
    governance_approval_reference: str | None = None


@dataclass(frozen=True, slots=True)
class GuarantorRecoveryCapacity:
    """Amount a guarantor can cover after applying both guarantee and asset limits."""

    guarantor_id: UUID
    guarantee_remaining_minor: int
    eligible_assets_minor: int


@dataclass(frozen=True, slots=True)
class GuarantorRecoveryAllocation:
    """Stable proportional allocation for one guarantor, in KES minor units."""

    guarantor_id: UUID
    amount_minor: int


@dataclass(frozen=True, slots=True)
class LoanRecoveryAllocation:
    """Borrower-first recovery result with any uncovered liability retained."""

    borrower_amount_minor: int
    guarantor_allocations: tuple[GuarantorRecoveryAllocation, ...]
    unrecovered_amount_minor: int


def allocate_borrower_first_recovery(
    *,
    outstanding_minor: int,
    borrower_eligible_assets_minor: int,
    guarantors: tuple[GuarantorRecoveryCapacity, ...],
) -> LoanRecoveryAllocation:
    """Apply borrower assets first, then guarantor capacities proportionally.

    Guarantor weights are capped by both each remaining guarantee and the eligible
    unencumbered asset amount. Integer remainders go to guarantors in stable UUID
    order, and no allocation can exceed either cap or the outstanding liability.
    """
    amounts = (outstanding_minor, borrower_eligible_assets_minor)
    if any(type(amount) is not int or not 0 <= amount <= MAX_MINOR_UNITS for amount in amounts):
        raise ValueError("finance_loan_recovery_amount_invalid")
    if len({item.guarantor_id for item in guarantors}) != len(guarantors):
        raise ValueError("finance_loan_recovery_guarantor_duplicate")
    for item in guarantors:
        if any(
            type(amount) is not int or not 0 <= amount <= MAX_MINOR_UNITS
            for amount in (item.guarantee_remaining_minor, item.eligible_assets_minor)
        ):
            raise ValueError("finance_loan_recovery_amount_invalid")

    borrower_amount = min(outstanding_minor, borrower_eligible_assets_minor)
    remaining = outstanding_minor - borrower_amount
    capacities = {
        item.guarantor_id: min(item.guarantee_remaining_minor, item.eligible_assets_minor)
        for item in guarantors
    }
    total_capacity = sum(capacities.values())
    distributable = min(remaining, total_capacity)
    allocations = (
        {
            guarantor_id: distributable * capacity // total_capacity
            for guarantor_id, capacity in capacities.items()
        }
        if total_capacity
        else {}
    )
    remainder = distributable - sum(allocations.values())
    for guarantor_id in sorted(capacities, key=str):
        if remainder == 0:
            break
        if allocations[guarantor_id] < capacities[guarantor_id]:
            allocations[guarantor_id] += 1
            remainder -= 1
    if remainder:
        raise RuntimeError("finance_loan_recovery_allocation_inconsistent")

    result = tuple(
        GuarantorRecoveryAllocation(guarantor_id, amount)
        for guarantor_id, amount in sorted(allocations.items(), key=lambda item: str(item[0]))
        if amount
    )
    recovered = borrower_amount + sum(item.amount_minor for item in result)
    if recovered > outstanding_minor:
        raise RuntimeError("finance_loan_recovery_over_allocation")
    return LoanRecoveryAllocation(
        borrower_amount_minor=borrower_amount,
        guarantor_allocations=result,
        unrecovered_amount_minor=outstanding_minor - recovered,
    )


def loan_product_readiness_gaps(terms: LoanProductTerms) -> tuple[str, ...]:
    """Return missing or contradictory approved inputs before a product can be enabled."""
    gaps: list[str] = []
    if terms.interest_enabled is None:
        gaps.append("interest_activation")
    if terms.interest_enabled is not False and terms.interest_rate_basis_points is None:
        gaps.append("interest_rate")
    elif terms.interest_rate_basis_points is not None and terms.interest_rate_basis_points < 0:
        gaps.append("interest_rate")
    elif terms.interest_enabled is False and terms.interest_rate_basis_points not in (None, 0):
        gaps.append("interest_configuration")
    if terms.collateral_multiple not in (3, 4):
        gaps.append("collateral_multiple")
    elif terms.collateral_multiple == 4 and not terms.four_x_approved:
        gaps.append("collateral_multiple_approval")

    if terms.tenor_days is None or terms.tenor_days <= 0:
        gaps.append("tenor")
    if terms.repayment_frequency is None or not terms.repayment_frequency.strip():
        gaps.append("repayment_frequency")
    if terms.product_limit_minor is None or not 0 < terms.product_limit_minor <= MAX_MINOR_UNITS:
        gaps.append("product_limit")
    if terms.grace_period_days is None or terms.grace_period_days < 0:
        gaps.append("grace_period")
    for field, reference in (
        ("affordability_policy", terms.affordability_policy_reference),
        ("collateral_policy", terms.collateral_policy_reference),
        ("penalty_policy", terms.penalty_policy_reference),
        ("approval_policy", terms.approval_policy_reference),
        ("provider_custody_approval", terms.provider_custody_approval_reference),
        ("compliance_approval", terms.compliance_approval_reference),
        ("operational_readiness", terms.operational_readiness_reference),
        ("governance_approval", terms.governance_approval_reference),
    ):
        if reference is None or not reference.strip():
            gaps.append(field)
    return tuple(gaps)


def calculate_maximum_principal_minor(
    *,
    eligible_collateral_minor: int,
    collateral_multiple: int = 3,
    four_x_approved: bool = False,
) -> int:
    """Compute the approved 3x baseline limit or explicitly approved 4x limit."""
    if (
        type(eligible_collateral_minor) is not int
        or eligible_collateral_minor <= 0
        or eligible_collateral_minor > MAX_MINOR_UNITS
    ):
        raise ValueError("finance_loan_collateral_invalid")
    if collateral_multiple == 4:
        if not four_x_approved:
            raise ValueError("finance_loan_four_x_not_approved")
    elif collateral_multiple != 3:
        raise ValueError("finance_loan_collateral_multiple_invalid")
    if eligible_collateral_minor > MAX_MINOR_UNITS // collateral_multiple:
        raise ValueError("finance_loan_collateral_limit_overflow")
    return eligible_collateral_minor * collateral_multiple


def evaluate_loan_application(
    *,
    borrower_is_member: bool,
    borrower_membership_active: bool,
    borrower_restricted: bool,
    active_loan_exists: bool,
    product_enabled: bool,
    terms: LoanProductTerms,
) -> str | None:
    """Return the first policy blocker for a new member loan application."""
    if not borrower_is_member:
        return "finance_loan_member_borrower_required"
    if not borrower_membership_active:
        return "finance_loan_membership_inactive"
    if borrower_restricted:
        return "finance_loan_member_restricted"
    if active_loan_exists:
        return "finance_loan_active_loan_exists"
    if not product_enabled:
        return "finance_loan_product_disabled"
    if loan_product_readiness_gaps(terms):
        return "finance_loan_product_terms_incomplete"
    return None


def evaluate_guarantor_scope(
    *,
    borrower_cbo_id: UUID,
    borrower_branch_id: UUID,
    guarantor_cbo_id: UUID,
    guarantor_branch_id: UUID,
    guarantor_membership_active: bool,
    active_guarantee_exists: bool,
    same_branch_exception_allowed: bool,
) -> tuple[bool, str | None]:
    """Enforce one active guarantee and same-CBO membership by default."""
    if not guarantor_membership_active:
        return False, "finance_loan_guarantor_membership_inactive"
    if active_guarantee_exists:
        return False, "finance_loan_guarantor_already_committed"
    if guarantor_cbo_id == borrower_cbo_id:
        return True, None
    if guarantor_branch_id == borrower_branch_id and same_branch_exception_allowed:
        return True, None
    return False, "finance_loan_guarantor_scope_denied"
