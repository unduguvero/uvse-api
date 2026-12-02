"""Member-scoped enforcement for optional Branch finance requirements."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.finance.activation.models import (
    ACTIVATION_FEE_MINOR,
    FinanceActivationFee,
)
from uvse_api.domains.finance.policies.models import (
    FinanceEligibilityMemberSnapshot,
)
from uvse_api.domains.finance.policies.service import get_effective_eligibility_policy
from uvse_api.domains.organizations.contracts import MembershipSnapshot

RequirementCode = Literal["kyc", "activation_fee"]


@dataclass(frozen=True, slots=True)
class MemberEligibilityStatus:
    """Effective member requirement state and the reasons ordinary debits are blocked."""

    policy_id: UUID | None
    effective_at: datetime | None
    kyc_required: bool
    kyc_satisfied: bool
    activation_fee_required: bool
    activation_fee_satisfied: bool
    pending_requirements: tuple[RequirementCode, ...]

    @property
    def restricted(self) -> bool:
        return bool(self.pending_requirements)


def evaluate_member_eligibility(
    session: Session,
    *,
    membership: MembershipSnapshot,
    branch_organization_id: UUID,
    kyc_verified_for_scope: bool,
    now: datetime,
) -> MemberEligibilityStatus:
    """Evaluate effective Branch policy and the satisfaction records for one membership."""
    if (
        branch_organization_id not in membership.scope.ancestry
        or membership.cbo_id not in membership.scope.ancestry
    ):
        raise ValueError("finance_eligibility_scope_changed")

    policy = get_effective_eligibility_policy(
        session, branch_organization_id=branch_organization_id, now=now
    )
    if policy is None:
        return MemberEligibilityStatus(None, None, False, True, False, True, ())
    if policy.effective_at is None:
        raise ValueError("finance_eligibility_policy_invalid")

    snapshot = session.scalar(
        select(FinanceEligibilityMemberSnapshot).where(
            FinanceEligibilityMemberSnapshot.policy_id == policy.id,
            FinanceEligibilityMemberSnapshot.branch_organization_id == branch_organization_id,
            FinanceEligibilityMemberSnapshot.membership_id == membership.id,
            FinanceEligibilityMemberSnapshot.member_user_id == membership.user_id,
            FinanceEligibilityMemberSnapshot.cbo_organization_id == membership.cbo_id,
        )
    )
    if snapshot is not None:
        if (
            snapshot.kyc_required != policy.kyc_required
            or snapshot.activation_fee_required != policy.activation_fee_required
            or snapshot.effective_at != policy.effective_at
        ):
            raise ValueError("finance_eligibility_snapshot_invalid")
        kyc_required = snapshot.kyc_required
        activation_fee_required = snapshot.activation_fee_required
        effective_at = snapshot.effective_at
    else:
        # New members may not have an advance-notice snapshot; the published policy's
        # effective time still governs their financial access.
        kyc_required = policy.kyc_required
        activation_fee_required = policy.activation_fee_required
        effective_at = policy.effective_at

    if effective_at > now:
        return MemberEligibilityStatus(
            policy.id,
            effective_at,
            kyc_required,
            True,
            activation_fee_required,
            True,
            (),
        )

    kyc_satisfied = not kyc_required or kyc_verified_for_scope
    fee = session.scalar(
        select(FinanceActivationFee).where(
            FinanceActivationFee.membership_id == membership.id,
            FinanceActivationFee.member_user_id == membership.user_id,
            FinanceActivationFee.cbo_organization_id == membership.cbo_id,
            FinanceActivationFee.branch_organization_id == branch_organization_id,
        )
    )
    activation_fee_satisfied = not activation_fee_required or (
        fee is not None
        and fee.funded_minor == ACTIVATION_FEE_MINOR
        and fee.completed_at is not None
    )
    pending: list[RequirementCode] = []
    if kyc_required and not kyc_satisfied:
        pending.append("kyc")
    if activation_fee_required and not activation_fee_satisfied:
        pending.append("activation_fee")
    return MemberEligibilityStatus(
        policy.id,
        effective_at,
        kyc_required,
        kyc_satisfied,
        activation_fee_required,
        activation_fee_satisfied,
        tuple(pending),
    )
