"""Exact KES fee and source-approval policy calculations."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.models import (
    FinanceCboSubscriptionPolicy,
    FinanceEligibilityPolicy,
)
from uvse_api.domains.finance.subscriptions.schedule import advance_cbo_subscription_period
from uvse_api.domains.organizations.contracts import (
    OrganizationAuthority,
    OrganizationKind,
    OrganizationScope,
)
from uvse_api.infrastructure.database.transactions import require_transaction

MAX_CBO_NOTICE_DELAY_DAYS = 365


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


def create_eligibility_policy_draft(
    session: Session,
    *,
    authority: OrganizationAuthority,
    branch_scope: OrganizationScope,
    expected_version: int,
    kyc_required: bool,
    activation_fee_required: bool,
    grace_period_seconds: int,
    notice_effective_at: datetime | None,
    actor_id: UUID,
    request_id: UUID,
) -> FinanceEligibilityPolicy:
    """Create a versioned, Branch-scoped draft without enabling any requirement."""
    require_transaction(session)
    if (
        branch_scope.kind is not OrganizationKind.BRANCH
        or type(expected_version) is not int
        or expected_version < 0
        or type(kyc_required) is not bool
        or type(activation_fee_required) is not bool
    ):
        raise ValueError("finance_eligibility_policy_invalid")
    if type(grace_period_seconds) is not int or grace_period_seconds < 0:
        raise ValueError("finance_eligibility_schedule_invalid")
    if kyc_required or activation_fee_required:
        if not isinstance(notice_effective_at, datetime):
            raise ValueError("finance_eligibility_notice_required")
        _require_aware(notice_effective_at)
    elif notice_effective_at is not None:
        raise ValueError("finance_eligibility_schedule_invalid")

    current_scope = authority.scope(branch_scope.organization_id, lock=True)
    if (
        current_scope is None
        or current_scope.kind is not OrganizationKind.BRANCH
        or current_scope != branch_scope
    ):
        raise ValueError("finance_eligibility_scope_changed")
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, :seed))"),
        {"key": f"finance:eligibility-policy:{branch_scope.organization_id}", "seed": 0},
    )

    latest_version = (
        session.scalar(
            select(func.max(FinanceEligibilityPolicy.version)).where(
                FinanceEligibilityPolicy.branch_organization_id == branch_scope.organization_id
            )
        )
        or 0
    )
    if expected_version != latest_version:
        raise ValueError("finance_eligibility_revision_conflict")

    policy_id = uuid4()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action="finance.eligibility_policy.draft.created",
        resource_type="finance_eligibility_policy",
        resource_id=policy_id,
        scope_id=branch_scope.organization_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "eligibility_requirements", "version": latest_version + 1},
    )
    row = FinanceEligibilityPolicy(
        id=policy_id,
        branch_organization_id=branch_scope.organization_id,
        branch_organization_kind=OrganizationKind.BRANCH.value,
        version=latest_version + 1,
        state="draft",
        kyc_required=kyc_required,
        activation_fee_required=activation_fee_required,
        grace_period_seconds=grace_period_seconds,
        notice_effective_at=notice_effective_at,
        created_by=actor_id,
        created_audit_record_id=audit.id,
    )
    session.add(row)
    session.flush()
    return row


def publish_eligibility_policy(
    session: Session,
    *,
    policy_id: UUID,
    actor_id: UUID,
    request_id: UUID,
) -> FinanceEligibilityPolicy:
    """Publish a draft and derive its effective date from the recorded notice and grace."""
    require_transaction(session)
    row = session.scalar(
        select(FinanceEligibilityPolicy)
        .where(FinanceEligibilityPolicy.id == policy_id)
        .with_for_update()
    )
    if row is None:
        raise ValueError("finance_eligibility_policy_not_found")
    if row.state != "draft":
        raise ValueError("finance_eligibility_revision_conflict")

    now = session.scalar(select(func.clock_timestamp()))
    if now is None:
        raise ValueError("finance_clock_unavailable")
    if row.kyc_required or row.activation_fee_required:
        if row.notice_effective_at is None or row.notice_effective_at <= now:
            raise ValueError("finance_eligibility_notice_not_future")
        try:
            effective_at = row.notice_effective_at + timedelta(seconds=row.grace_period_seconds)
        except OverflowError:
            raise ValueError("finance_eligibility_schedule_invalid") from None
    else:
        effective_at = now

    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action="finance.eligibility_policy.published",
        resource_type="finance_eligibility_policy",
        resource_id=row.id,
        scope_id=row.branch_organization_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "eligibility_requirements", "version": row.version},
    )
    row.state = "published"
    row.published_at = now
    row.effective_at = effective_at
    row.published_audit_record_id = audit.id
    session.flush()
    return row


def _require_representable_subscription_cadence(effective_at: datetime, period_months: int) -> None:
    # Posting the first obligation also computes the next due date in the same transaction.
    try:
        _require_aware(effective_at)
        advance_cbo_subscription_period(effective_at.astimezone(UTC), period_months, periods=2)
    except (OverflowError, ValueError):
        raise ValueError("finance_cbo_subscription_policy_invalid") from None


def create_cbo_subscription_policy_draft(
    session: Session,
    *,
    authority: OrganizationAuthority,
    foundation_scope: OrganizationScope,
    expected_version: int,
    amount_minor: int,
    period_months: int,
    rationale: str,
    effective_at: datetime,
    actor_id: UUID,
    request_id: UUID,
    reminder_after_days: int | None = None,
    escalation_after_days: int | None = None,
) -> FinanceCboSubscriptionPolicy:
    """Create one audited Foundation override without changing current obligations."""
    require_transaction(session)
    notice_schedule_unset = reminder_after_days is None and escalation_after_days is None
    notice_schedule_ordered = (
        type(reminder_after_days) is int
        and type(escalation_after_days) is int
        and 1 <= reminder_after_days < escalation_after_days <= MAX_CBO_NOTICE_DELAY_DAYS
    )
    if (
        foundation_scope.kind is not OrganizationKind.FOUNDATION
        or type(expected_version) is not int
        or expected_version < 0
        or type(amount_minor) is not int
        or not 1 <= amount_minor <= MAX_MINOR_UNITS
        or type(period_months) is not int
        or not 1 <= period_months <= 2_147_483_647
        or not (notice_schedule_unset or notice_schedule_ordered)
        or not isinstance(rationale, str)
        or not rationale.strip()
        or len(rationale.strip()) > 500
    ):
        raise ValueError("finance_cbo_subscription_policy_invalid")
    _require_representable_subscription_cadence(effective_at, period_months)
    current_scope = authority.scope(foundation_scope.organization_id, lock=True)
    if (
        current_scope is None
        or current_scope.kind is not OrganizationKind.FOUNDATION
        or current_scope != foundation_scope
    ):
        raise ValueError("finance_cbo_subscription_scope_changed")
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, :seed))"),
        {
            "key": f"finance:cbo-subscription-policy:{foundation_scope.organization_id}",
            "seed": 0,
        },
    )
    now = session.scalar(select(func.clock_timestamp()))
    if now is None:
        raise ValueError("finance_clock_unavailable")
    if effective_at < now:
        raise ValueError("finance_cbo_subscription_effective_not_future")

    latest = session.scalar(
        select(FinanceCboSubscriptionPolicy)
        .where(
            FinanceCboSubscriptionPolicy.foundation_organization_id
            == foundation_scope.organization_id
        )
        .order_by(FinanceCboSubscriptionPolicy.version.desc())
        .limit(1)
        .with_for_update()
    )
    latest_version = latest.version if latest is not None else 0
    if expected_version != latest_version:
        raise ValueError("finance_cbo_subscription_revision_conflict")
    previous_policy_id = (
        latest.id
        if latest is not None
        else session.scalar(
            select(FinanceCboSubscriptionPolicy.id).where(
                FinanceCboSubscriptionPolicy.foundation_organization_id.is_(None),
                FinanceCboSubscriptionPolicy.version == 1,
                FinanceCboSubscriptionPolicy.state == "published",
            )
        )
    )
    if previous_policy_id is None:
        raise ValueError("finance_cbo_subscription_default_unavailable")

    policy_id = uuid4()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action="finance.cbo_subscription_policy.draft.created",
        resource_type="finance_cbo_subscription_policy",
        resource_id=policy_id,
        scope_id=foundation_scope.organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "purpose": "cbo_subscription",
            "version": latest_version + 1,
        },
    )
    row = FinanceCboSubscriptionPolicy(
        id=policy_id,
        foundation_organization_id=foundation_scope.organization_id,
        foundation_organization_kind=OrganizationKind.FOUNDATION.value,
        version=latest_version + 1,
        state="draft",
        amount_minor=amount_minor,
        period_months=period_months,
        reminder_after_days=reminder_after_days,
        escalation_after_days=escalation_after_days,
        rationale=rationale.strip(),
        previous_policy_id=previous_policy_id,
        created_by=actor_id,
        created_audit_record_id=audit.id,
        effective_at=effective_at,
    )
    session.add(row)
    session.flush()
    return row


def publish_cbo_subscription_policy(
    session: Session,
    *,
    policy_id: UUID,
    foundation_organization_id: UUID,
    expected_version: int,
    actor_id: UUID,
    request_id: UUID,
) -> FinanceCboSubscriptionPolicy:
    """Publish one future-dated Foundation policy as immutable configuration."""
    require_transaction(session)
    row = session.scalar(
        select(FinanceCboSubscriptionPolicy)
        .where(
            FinanceCboSubscriptionPolicy.id == policy_id,
            FinanceCboSubscriptionPolicy.foundation_organization_id == foundation_organization_id,
        )
        .with_for_update()
    )
    if row is None:
        raise ValueError("finance_cbo_subscription_policy_not_found")
    if row.state != "draft" or row.version != expected_version:
        raise ValueError("finance_cbo_subscription_revision_conflict")
    now = session.scalar(select(func.clock_timestamp()))
    if now is None:
        raise ValueError("finance_clock_unavailable")
    if row.effective_at < now:
        raise ValueError("finance_cbo_subscription_effective_not_future")
    _require_representable_subscription_cadence(row.effective_at, row.period_months)
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action="finance.cbo_subscription_policy.published",
        resource_type="finance_cbo_subscription_policy",
        resource_id=row.id,
        scope_id=foundation_organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "purpose": "cbo_subscription",
            "version": row.version,
        },
    )
    row.state = "published"
    row.published_at = now
    row.published_audit_record_id = audit.id
    session.flush()
    return row


def get_effective_cbo_subscription_policy(
    session: Session, *, foundation_organization_id: UUID, now: datetime
) -> FinanceCboSubscriptionPolicy | None:
    """Resolve an effective Foundation override, then the approved global default."""
    _require_aware(now)
    local = session.scalar(
        select(FinanceCboSubscriptionPolicy)
        .where(
            FinanceCboSubscriptionPolicy.foundation_organization_id == foundation_organization_id,
            FinanceCboSubscriptionPolicy.state == "published",
            FinanceCboSubscriptionPolicy.effective_at <= now,
        )
        .order_by(
            FinanceCboSubscriptionPolicy.effective_at.desc(),
            FinanceCboSubscriptionPolicy.version.desc(),
        )
        .limit(1)
    )
    if local is not None:
        return local
    return session.scalar(
        select(FinanceCboSubscriptionPolicy)
        .where(
            FinanceCboSubscriptionPolicy.foundation_organization_id.is_(None),
            FinanceCboSubscriptionPolicy.state == "published",
            FinanceCboSubscriptionPolicy.effective_at <= now,
        )
        .order_by(FinanceCboSubscriptionPolicy.version.desc())
        .limit(1)
    )


def get_effective_eligibility_policy(
    session: Session, *, branch_organization_id: UUID, now: datetime
) -> FinanceEligibilityPolicy | None:
    """Return the latest effective policy for one Branch; no policy means optional gates are off."""
    _require_aware(now)
    return session.scalar(
        select(FinanceEligibilityPolicy)
        .where(
            FinanceEligibilityPolicy.branch_organization_id == branch_organization_id,
            FinanceEligibilityPolicy.state == "published",
            FinanceEligibilityPolicy.effective_at <= now,
        )
        .order_by(
            FinanceEligibilityPolicy.effective_at.desc(),
            FinanceEligibilityPolicy.version.desc(),
        )
        .limit(1)
    )


def _require_aware(value: datetime) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("finance_eligibility_schedule_invalid")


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
