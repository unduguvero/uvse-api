from collections.abc import Mapping
from dataclasses import replace
from uuid import UUID

import pytest

from uvse_api.domains.finance.lending.policy import (
    GuarantorRecoveryAllocation,
    GuarantorRecoveryCapacity,
    LoanProductTerms,
    allocate_borrower_first_recovery,
    calculate_maximum_principal_minor,
    evaluate_guarantor_scope,
    evaluate_loan_application,
    loan_product_readiness_gaps,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS

_COMPLETE_TERMS = LoanProductTerms(
    interest_enabled=False,
    tenor_days=30,
    repayment_frequency="approved-frequency",
    product_limit_minor=1_000,
    affordability_policy_reference="affordability-policy",
    collateral_policy_reference="collateral-policy",
    penalty_policy_reference="penalty-policy",
    grace_period_days=0,
    approval_policy_reference="approval-policy",
    provider_custody_approval_reference="custody-approval",
    compliance_approval_reference="compliance-approval",
    operational_readiness_reference="operational-readiness",
    governance_approval_reference="governance-approval",
)


def _evaluate_new_application(overrides: Mapping[str, bool]) -> str | None:
    decision = {
        "borrower_is_member": True,
        "borrower_membership_active": True,
        "borrower_restricted": False,
        "active_loan_exists": False,
        "product_enabled": True,
    }
    decision.update(overrides)
    return evaluate_loan_application(
        borrower_is_member=decision["borrower_is_member"],
        borrower_membership_active=decision["borrower_membership_active"],
        borrower_restricted=decision["borrower_restricted"],
        active_loan_exists=decision["active_loan_exists"],
        product_enabled=decision["product_enabled"],
        terms=_COMPLETE_TERMS,
    )


def test_collateral_limit_uses_three_times_unencumbered_eligible_value_by_default() -> None:
    assert calculate_maximum_principal_minor(eligible_collateral_minor=120_000) == 360_000


def test_four_times_collateral_requires_explicit_product_approval() -> None:
    with pytest.raises(ValueError, match="finance_loan_four_x_not_approved"):
        calculate_maximum_principal_minor(
            eligible_collateral_minor=120_000,
            collateral_multiple=4,
        )

    assert (
        calculate_maximum_principal_minor(
            eligible_collateral_minor=120_000,
            collateral_multiple=4,
            four_x_approved=True,
        )
        == 480_000
    )


@pytest.mark.parametrize("amount", [-1, 0])
def test_collateral_limit_rejects_nonpositive_eligible_collateral(amount: int) -> None:
    with pytest.raises(ValueError, match="finance_loan_collateral_invalid"):
        calculate_maximum_principal_minor(eligible_collateral_minor=amount)


def test_collateral_limit_rejects_unsupported_multiple_and_overflow() -> None:
    with pytest.raises(ValueError, match="finance_loan_collateral_multiple_invalid"):
        calculate_maximum_principal_minor(
            eligible_collateral_minor=100_000,
            collateral_multiple=2,
        )
    with pytest.raises(ValueError, match="finance_loan_collateral_limit_overflow"):
        calculate_maximum_principal_minor(eligible_collateral_minor=MAX_MINOR_UNITS)


def test_product_readiness_fails_closed_without_each_approved_term() -> None:
    gaps = loan_product_readiness_gaps(LoanProductTerms())

    assert gaps == (
        "interest_activation",
        "interest_rate",
        "tenor",
        "repayment_frequency",
        "product_limit",
        "grace_period",
        "affordability_policy",
        "collateral_policy",
        "penalty_policy",
        "approval_policy",
        "provider_custody_approval",
        "compliance_approval",
        "operational_readiness",
        "governance_approval",
    )


def test_product_readiness_requires_four_x_approval_before_activation() -> None:
    terms = replace(_COMPLETE_TERMS, collateral_multiple=4)

    assert loan_product_readiness_gaps(terms) == ("collateral_multiple_approval",)
    approved = replace(terms, four_x_approved=True)
    assert loan_product_readiness_gaps(approved) == ()


def test_explicitly_approved_zero_interest_is_distinct_from_missing_pricing() -> None:
    terms = LoanProductTerms(
        interest_enabled=False,
        interest_rate_basis_points=0,
        tenor_days=30,
        repayment_frequency="approved-frequency",
        product_limit_minor=1_000,
        affordability_policy_reference="affordability-policy",
        collateral_policy_reference="collateral-policy",
        penalty_policy_reference="penalty-policy",
        grace_period_days=0,
        approval_policy_reference="approval-policy",
        provider_custody_approval_reference="custody-approval",
        compliance_approval_reference="compliance-approval",
        operational_readiness_reference="operational-readiness",
        governance_approval_reference="governance-approval",
    )

    assert loan_product_readiness_gaps(terms) == ()


def test_interest_must_be_explicitly_disabled_or_have_an_approved_rate() -> None:
    terms = LoanProductTerms(interest_enabled=True)

    assert "interest_activation" not in loan_product_readiness_gaps(terms)
    assert "interest_rate" in loan_product_readiness_gaps(terms)


def test_explicitly_disabled_interest_cannot_include_a_nonzero_rate() -> None:
    assert "interest_configuration" in loan_product_readiness_gaps(
        LoanProductTerms(interest_enabled=False, interest_rate_basis_points=1)
    )


def test_guarantor_must_be_active_and_in_same_cbo_unless_branch_exception_is_allowed() -> None:
    branch = UUID("00000000-0000-0000-0000-000000000001")
    borrower_cbo = UUID("00000000-0000-0000-0000-000000000002")
    guarantor_cbo = UUID("00000000-0000-0000-0000-000000000003")

    assert evaluate_guarantor_scope(
        borrower_cbo_id=borrower_cbo,
        borrower_branch_id=branch,
        guarantor_cbo_id=borrower_cbo,
        guarantor_branch_id=branch,
        guarantor_membership_active=True,
        active_guarantee_exists=False,
        same_branch_exception_allowed=False,
    ) == (True, None)
    assert evaluate_guarantor_scope(
        borrower_cbo_id=borrower_cbo,
        borrower_branch_id=branch,
        guarantor_cbo_id=guarantor_cbo,
        guarantor_branch_id=branch,
        guarantor_membership_active=True,
        active_guarantee_exists=False,
        same_branch_exception_allowed=False,
    ) == (False, "finance_loan_guarantor_scope_denied")
    assert evaluate_guarantor_scope(
        borrower_cbo_id=borrower_cbo,
        borrower_branch_id=branch,
        guarantor_cbo_id=guarantor_cbo,
        guarantor_branch_id=branch,
        guarantor_membership_active=True,
        active_guarantee_exists=False,
        same_branch_exception_allowed=True,
    ) == (True, None)


def test_inactive_or_already_committed_guarantor_is_denied_even_in_scope() -> None:
    cbo = UUID("00000000-0000-0000-0000-000000000002")
    branch = UUID("00000000-0000-0000-0000-000000000001")
    for active, has_guarantee in ((False, False), (True, True)):
        assert (
            evaluate_guarantor_scope(
                borrower_cbo_id=cbo,
                borrower_branch_id=branch,
                guarantor_cbo_id=cbo,
                guarantor_branch_id=branch,
                guarantor_membership_active=active,
                active_guarantee_exists=has_guarantee,
                same_branch_exception_allowed=False,
            )[0]
            is False
        )


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        ({"borrower_is_member": False}, "finance_loan_member_borrower_required"),
        ({"borrower_membership_active": False}, "finance_loan_membership_inactive"),
        ({"borrower_restricted": True}, "finance_loan_member_restricted"),
        ({"active_loan_exists": True}, "finance_loan_active_loan_exists"),
        ({"product_enabled": False}, "finance_loan_product_disabled"),
    ],
)
def test_new_loan_application_obeys_member_restriction_and_active_limit(
    overrides: Mapping[str, bool], expected: str
) -> None:
    assert _evaluate_new_application(overrides) == expected


def test_loan_application_fails_closed_if_enabled_product_terms_are_incomplete() -> None:
    assert (
        evaluate_loan_application(
            borrower_is_member=True,
            borrower_membership_active=True,
            borrower_restricted=False,
            active_loan_exists=False,
            product_enabled=True,
            terms=LoanProductTerms(),
        )
        == "finance_loan_product_terms_incomplete"
    )


def test_recovery_uses_borrower_assets_before_guarantors_and_preserves_shortfall() -> None:
    first = UUID("00000000-0000-0000-0000-000000000001")
    second = UUID("00000000-0000-0000-0000-000000000002")

    result = allocate_borrower_first_recovery(
        outstanding_minor=100,
        borrower_eligible_assets_minor=20,
        guarantors=(
            GuarantorRecoveryCapacity(first, 10, 15),
            GuarantorRecoveryCapacity(second, 50, 60),
        ),
    )

    assert result.borrower_amount_minor == 20
    assert result.guarantor_allocations == (
        GuarantorRecoveryAllocation(first, 10),
        GuarantorRecoveryAllocation(second, 50),
    )
    assert result.unrecovered_amount_minor == 20


def test_guarantor_recovery_is_proportional_rounded_and_order_independent() -> None:
    first = UUID("00000000-0000-0000-0000-000000000001")
    second = UUID("00000000-0000-0000-0000-000000000002")
    capacities = (
        GuarantorRecoveryCapacity(first, 8, 8),
        GuarantorRecoveryCapacity(second, 17, 17),
    )

    forward = allocate_borrower_first_recovery(
        outstanding_minor=17,
        borrower_eligible_assets_minor=0,
        guarantors=capacities,
    )
    reversed_input = allocate_borrower_first_recovery(
        outstanding_minor=17,
        borrower_eligible_assets_minor=0,
        guarantors=tuple(reversed(capacities)),
    )

    expected = (
        # The one-minor-unit rounding remainder goes to the lower stable UUID.
        (first, 6),
        (second, 11),
    )
    assert (
        tuple((item.guarantor_id, item.amount_minor) for item in forward.guarantor_allocations)
        == expected
    )
    assert reversed_input == forward
    assert forward.unrecovered_amount_minor == 0


def test_recovery_rejects_duplicate_guarantors_and_invalid_amounts() -> None:
    guarantor = UUID("00000000-0000-0000-0000-000000000001")
    capacity = GuarantorRecoveryCapacity(guarantor, 10, 10)

    with pytest.raises(ValueError, match="finance_loan_recovery_guarantor_duplicate"):
        allocate_borrower_first_recovery(
            outstanding_minor=10,
            borrower_eligible_assets_minor=0,
            guarantors=(capacity, capacity),
        )
    with pytest.raises(ValueError, match="finance_loan_recovery_amount_invalid"):
        allocate_borrower_first_recovery(
            outstanding_minor=10,
            borrower_eligible_assets_minor=-1,
            guarantors=(),
        )
