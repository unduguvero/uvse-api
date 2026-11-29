"""Create policy-snapshotted CBO subscription periods in bounded transactions."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import Engine, case, func, or_, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.policies.models import FinanceCboSubscriptionPolicy
from uvse_api.domains.finance.policies.service import get_effective_cbo_subscription_policy
from uvse_api.domains.finance.subscriptions.models import (
    FinanceCboSubscription,
    FinanceCboSubscriptionObligation,
)
from uvse_api.domains.finance.subscriptions.schedule import advance_cbo_subscription_period
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.models import AdminAssignment, Organization
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.security.proofs import ProofProtector

_NOTICE_KIND = "finance.cbo_subscription.obligation_due"
_MAX_CBO_LIMIT = 500
_MAX_OBLIGATION_LIMIT = 2_000


def _effective_policy(
    session: Session, *, foundation_id: UUID, effective_at: datetime
) -> FinanceCboSubscriptionPolicy | None:
    return get_effective_cbo_subscription_policy(
        session, foundation_organization_id=foundation_id, now=effective_at
    )


def _notify_active_admins(
    session: Session,
    protector: ProofProtector,
    *,
    cbo_id: UUID,
    obligation: FinanceCboSubscriptionObligation,
    audit_id: UUID,
    now: datetime,
) -> None:
    administrators = session.scalars(
        select(Identity)
        .join(AdminAssignment, AdminAssignment.user_id == Identity.id)
        .where(
            AdminAssignment.organization_id == cbo_id,
            AdminAssignment.scope_kind == "cbo",
            AdminAssignment.role == "cbo_admin",
            AdminAssignment.state == "active",
            AdminAssignment.starts_at <= now,
            or_(AdminAssignment.expires_at.is_(None), AdminAssignment.expires_at > now),
            Identity.status == "active",
        )
        .order_by(Identity.id)
        .with_for_update(read=True, of=(Identity, AdminAssignment))
    )
    for administrator in administrators:
        event = NotificationEvent(
            event_id=audit_id,
            recipient_id=administrator.id,
            audience=Audience.ADMIN,
            notice_kind=_NOTICE_KIND,
            resource_type="finance_cbo_subscription_obligation",
            resource_id=obligation.id,
            organization_id=cbo_id,
        )
        NotificationInboxService(session).enqueue(event, audit_record_id=audit_id)
        SqlEmailQueue(session, protector).enqueue_event_email(
            recipient=administrator.email,
            event=event,
            audit_record_id=audit_id,
        )


def _start_subscription(
    session: Session,
    *,
    cbo: Organization,
    branch: Organization,
    foundation: Organization,
    anchor: datetime,
    policy: FinanceCboSubscriptionPolicy,
    scan_at: datetime,
) -> FinanceCboSubscription:
    anchor_policy = _effective_policy(session, foundation_id=foundation.id, effective_at=anchor)
    if anchor_policy is None:
        raise RuntimeError("finance_cbo_subscription_anchor_policy_missing")
    next_due_at = advance_cbo_subscription_period(anchor, anchor_policy.period_months, 1)
    subscription_id = uuid4()
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.cbo_subscription.started",
        resource_type="finance_cbo_subscription",
        resource_id=subscription_id,
        scope_id=cbo.id,
        request_id=uuid4(),
        outcome="success",
        details={"purpose": "cbo_subscription", "version": anchor_policy.version},
    )
    subscription = FinanceCboSubscription(
        id=subscription_id,
        cbo_organization_id=cbo.id,
        cbo_organization_kind="cbo",
        branch_organization_id=branch.id,
        branch_organization_kind="branch",
        foundation_organization_id=foundation.id,
        foundation_organization_kind="foundation",
        anchor_at=anchor,
        anchor_policy_id=anchor_policy.id,
        anchor_policy_scope_id=anchor_policy.foundation_organization_id,
        anchor_policy_version=anchor_policy.version,
        next_period_number=1,
        next_period_start_at=anchor,
        next_due_at=next_due_at,
        cadence_anchor_at=anchor,
        cadence_period_number=1,
        cadence_period_months=anchor_policy.period_months,
        last_scanned_at=scan_at,
        cursor_version=1,
        created_audit_record_id=audit.id,
    )
    session.add(subscription)
    session.flush()
    return subscription


def _initial_policy_and_anchor(
    session: Session,
    *,
    foundation_id: UUID,
    cbo_created_at: datetime,
    now: datetime,
) -> tuple[datetime, FinanceCboSubscriptionPolicy] | None:
    """Use the earliest approved policy covering a CBO, independent of worker delay."""
    policy_at_creation = _effective_policy(
        session, foundation_id=foundation_id, effective_at=cbo_created_at
    )
    if policy_at_creation is not None:
        return cbo_created_at, policy_at_creation

    first_effective_at = session.scalar(
        select(FinanceCboSubscriptionPolicy.effective_at)
        .where(
            FinanceCboSubscriptionPolicy.state == "published",
            FinanceCboSubscriptionPolicy.effective_at >= cbo_created_at,
            FinanceCboSubscriptionPolicy.effective_at <= now,
            or_(
                FinanceCboSubscriptionPolicy.foundation_organization_id.is_(None),
                FinanceCboSubscriptionPolicy.foundation_organization_id == foundation_id,
            ),
        )
        .order_by(FinanceCboSubscriptionPolicy.effective_at)
        .limit(1)
    )
    if first_effective_at is None:
        return None
    policy = _effective_policy(
        session, foundation_id=foundation_id, effective_at=first_effective_at
    )
    if policy is None:
        return None
    return first_effective_at, policy


def _create_obligation(
    session: Session,
    protector: ProofProtector,
    *,
    subscription: FinanceCboSubscription,
    policy: FinanceCboSubscriptionPolicy,
    now: datetime,
    due_at: datetime,
) -> FinanceCboSubscriptionObligation:
    obligation_id = uuid4()
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.cbo_subscription.obligation_created",
        resource_type="finance_cbo_subscription_obligation",
        resource_id=obligation_id,
        scope_id=subscription.cbo_organization_id,
        request_id=uuid4(),
        outcome="success",
        details={
            "amount_minor": policy.amount_minor,
            "purpose": "cbo_subscription",
            "version": policy.version,
        },
    )
    obligation = FinanceCboSubscriptionObligation(
        id=obligation_id,
        subscription_id=subscription.id,
        cbo_organization_id=subscription.cbo_organization_id,
        foundation_organization_id=subscription.foundation_organization_id,
        period_number=subscription.next_period_number,
        policy_id=policy.id,
        policy_scope_id=policy.foundation_organization_id,
        policy_version=policy.version,
        amount_minor=policy.amount_minor,
        period_months=policy.period_months,
        currency="KES",
        period_start_at=subscription.next_period_start_at,
        due_at=due_at,
        created_audit_record_id=audit.id,
    )
    session.add(obligation)
    session.flush()
    _notify_active_admins(
        session,
        protector,
        cbo_id=subscription.cbo_organization_id,
        obligation=obligation,
        audit_id=audit.id,
        now=now,
    )
    return obligation


def _refresh_cadence_for_policy(
    session: Session,
    *,
    subscription: FinanceCboSubscription,
    policy: FinanceCboSubscriptionPolicy,
    scan_at: datetime,
) -> None:
    """Apply an effective period-length change at its boundary without due-date drift."""
    subscription.cadence_anchor_at = subscription.next_period_start_at
    subscription.cadence_period_number = 1
    subscription.cadence_period_months = policy.period_months
    subscription.next_due_at = advance_cbo_subscription_period(
        subscription.next_period_start_at, policy.period_months, 1
    )
    subscription.last_scanned_at = scan_at
    subscription.cursor_version += 1
    session.flush()


def materialize_cbo_subscription_obligations(
    session: Session,
    *,
    protector: ProofProtector,
    now: datetime,
    limit: int = 50,
    obligation_limit: int = 500,
) -> int:
    """Materialize due periods once; caller owns the transaction and worker replay."""
    require_transaction(session)
    if type(limit) is not int or not 1 <= limit <= _MAX_CBO_LIMIT:
        raise ValueError("finance_cbo_subscription_cbo_limit_invalid")
    if type(obligation_limit) is not int or not 1 <= obligation_limit <= _MAX_OBLIGATION_LIMIT:
        raise ValueError("finance_cbo_subscription_obligation_limit_invalid")
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("finance_cbo_subscription_timezone_required")

    scan_at = session.scalar(select(func.clock_timestamp()))
    if scan_at is None:
        raise RuntimeError("finance_clock_unavailable")

    candidate_ids = list(
        session.scalars(
            select(Organization.id)
            .outerjoin(
                FinanceCboSubscription,
                FinanceCboSubscription.cbo_organization_id == Organization.id,
            )
            .where(
                Organization.kind == "cbo",
                Organization.state == "active",
                Organization.created_at <= now,
                or_(
                    FinanceCboSubscription.id.is_(None),
                    FinanceCboSubscription.next_due_at <= now,
                    FinanceCboSubscription.next_period_start_at <= now,
                ),
            )
            .order_by(
                case((FinanceCboSubscription.id.is_(None), 0), else_=1),
                FinanceCboSubscription.last_scanned_at.asc().nulls_first(),
                FinanceCboSubscription.next_due_at.asc().nulls_first(),
                Organization.id,
            )
            .limit(limit)
            .with_for_update(of=Organization, skip_locked=True)
        )
    )

    generated = 0
    for cbo_id in candidate_ids:
        if generated >= obligation_limit:
            break
        cbo = session.scalar(
            select(Organization)
            .where(Organization.id == cbo_id, Organization.kind == "cbo")
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )
        if cbo is None or cbo.state != "active" or cbo.parent_id is None:
            continue
        branch = session.get(Organization, cbo.parent_id)
        if branch is None or branch.kind != "branch" or branch.parent_id is None:
            continue
        foundation = session.get(Organization, branch.parent_id)
        if foundation is None or foundation.kind != "foundation":
            continue

        subscription = session.scalar(
            select(FinanceCboSubscription)
            .where(FinanceCboSubscription.cbo_organization_id == cbo.id)
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )
        if subscription is None:
            initial = _initial_policy_and_anchor(
                session,
                foundation_id=foundation.id,
                cbo_created_at=cbo.created_at,
                now=now,
            )
            if initial is None:
                continue
            anchor, initial_policy = initial
            subscription = _start_subscription(
                session,
                cbo=cbo,
                branch=branch,
                foundation=foundation,
                anchor=anchor,
                policy=initial_policy,
                scan_at=scan_at,
            )

        while generated < obligation_limit and subscription.next_period_start_at <= now:
            period_start = subscription.next_period_start_at
            period_policy = _effective_policy(
                session, foundation_id=foundation.id, effective_at=period_start
            )
            if period_policy is None:
                break
            if period_policy.period_months != subscription.cadence_period_months:
                _refresh_cadence_for_policy(
                    session,
                    subscription=subscription,
                    policy=period_policy,
                    scan_at=scan_at,
                )
            expected_due = advance_cbo_subscription_period(
                subscription.cadence_anchor_at,
                subscription.cadence_period_months,
                subscription.cadence_period_number,
            )
            if expected_due != subscription.next_due_at:
                raise RuntimeError("finance_cbo_subscription_cursor_due_mismatch")
            if subscription.next_due_at > now:
                break

            due_at = subscription.next_due_at
            _create_obligation(
                session,
                protector,
                subscription=subscription,
                policy=period_policy,
                now=now,
                due_at=due_at,
            )
            next_policy = _effective_policy(
                session, foundation_id=foundation.id, effective_at=due_at
            )
            if next_policy is None:
                next_policy = period_policy
            if next_policy.period_months == subscription.cadence_period_months:
                next_cadence_anchor = subscription.cadence_anchor_at
                next_cadence_period_number = subscription.cadence_period_number + 1
                next_cadence_period_months = subscription.cadence_period_months
            else:
                next_cadence_anchor = due_at
                next_cadence_period_number = 1
                next_cadence_period_months = next_policy.period_months
            subscription.next_period_number += 1
            subscription.next_period_start_at = due_at
            subscription.cadence_anchor_at = next_cadence_anchor
            subscription.cadence_period_number = next_cadence_period_number
            subscription.cadence_period_months = next_cadence_period_months
            subscription.next_due_at = advance_cbo_subscription_period(
                next_cadence_anchor,
                next_cadence_period_months,
                next_cadence_period_number,
            )
            subscription.last_scanned_at = scan_at
            subscription.cursor_version += 1
            session.flush()
            generated += 1

        if subscription.last_scanned_at != scan_at:
            subscription.last_scanned_at = scan_at
            subscription.cursor_version += 1
            session.flush()

    return generated


def run_cbo_subscription_scheduler(
    engine: Engine,
    protector: ProofProtector,
    *,
    now: datetime | None = None,
    limit: int = 50,
    obligation_limit: int = 500,
) -> int:
    """One short transactional scheduler batch, safe to retry after process failure."""
    from uvse_api.infrastructure.database.transactions import unit_of_work

    with unit_of_work(engine) as session:
        business_now = now or session.scalar(select(func.clock_timestamp()))
        if business_now is None:
            raise RuntimeError("finance_clock_unavailable")
        return materialize_cbo_subscription_obligations(
            session,
            protector=protector,
            now=business_now,
            limit=limit,
            obligation_limit=obligation_limit,
        )
