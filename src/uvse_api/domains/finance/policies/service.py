"""Exact KES fee and source-approval policy calculations."""

from dataclasses import dataclass

from uvse_api.domains.finance.money import MAX_MINOR_UNITS


@dataclass(frozen=True, slots=True)
class FeeBreakdown:
    payout_minor: int
    platform_fee_minor: int
    provider_charge_minor: int
    total_debit_minor: int


@dataclass(frozen=True, slots=True)
class ApprovalTierValue:
    minimum_amount_minor: int
    additional_approvals: int


def calculate_withdrawal_quote(
    payout_minor: int,
    *,
    threshold_minor: int,
    rate_basis_points: int,
) -> FeeBreakdown:
    """Calculate a full-payout percentage fee with half-up KES-cent rounding."""
    if (
        type(payout_minor) is not int
        or not 1 <= payout_minor <= MAX_MINOR_UNITS
        or type(threshold_minor) is not int
        or not 0 <= threshold_minor <= MAX_MINOR_UNITS
        or type(rate_basis_points) is not int
        or not 0 <= rate_basis_points <= 10_000
    ):
        raise ValueError("finance_amount_invalid")

    fee_minor = 0
    if payout_minor > threshold_minor:
        fee_minor = (payout_minor * rate_basis_points + 5_000) // 10_000
    total_debit = payout_minor + fee_minor
    if total_debit > MAX_MINOR_UNITS:
        raise ValueError("finance_amount_invalid")
    return FeeBreakdown(
        payout_minor=payout_minor,
        platform_fee_minor=fee_minor,
        provider_charge_minor=0,
        total_debit_minor=total_debit,
    )


def required_source_approvals(
    amount_minor: int,
    tiers: tuple[ApprovalTierValue, ...],
) -> int:
    """Return one required source approval plus the highest reached tier."""
    if type(amount_minor) is not int or not 1 <= amount_minor <= MAX_MINOR_UNITS:
        raise ValueError("finance_amount_invalid")
    previous_minimum = -1
    previous_additional = 0
    for tier in tiers:
        if (
            type(tier.minimum_amount_minor) is not int
            or not 0 <= tier.minimum_amount_minor <= MAX_MINOR_UNITS
            or type(tier.additional_approvals) is not int
            or tier.additional_approvals < 0
            or tier.minimum_amount_minor <= previous_minimum
            or tier.additional_approvals < previous_additional
        ):
            raise ValueError("finance_approval_tiers_invalid")
        previous_minimum = tier.minimum_amount_minor
        previous_additional = tier.additional_approvals

    return 1 + max(
        (tier.additional_approvals for tier in tiers if amount_minor >= tier.minimum_amount_minor),
        default=0,
    )
