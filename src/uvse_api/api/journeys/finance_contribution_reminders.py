"""Bounded transactional worker for contribution deadline reminders."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import Engine, func, or_, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.contributions.models import (
    ContributionObligation,
    ContributionPayment,
    ContributionReminder,
    ContributionSubscription,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.contracts import OrganizationKind
from uvse_api.domains.organizations.models import Membership
from uvse_api.infrastructure.security.proofs import ProofProtector

_NOTICE_KINDS = {
    259_200: "finance.contribution.deadline_72h",
    86_400: "finance.contribution.deadline_24h",
    21_600: "finance.contribution.deadline_6h",
    3_600: "finance.contribution.deadline_1h",
}


def _member_is_active_for_obligation(
    session: Session,
    *,
    obligation: ContributionObligation,
    member_id: UUID,
    now: datetime,
) -> bool:
    membership_scope = (
        Membership.group_id == obligation.organization_id
        if obligation.organization_kind == OrganizationKind.GROUP.value
        else Membership.cbo_id == obligation.organization_id
    )
    return (
        session.scalar(
            select(Membership.id)
            .where(
                Membership.user_id == member_id,
                membership_scope,
                Membership.state == "active",
                Membership.starts_at <= now,
                or_(Membership.expires_at.is_(None), Membership.expires_at > now),
            )
            .limit(1)
        )
        is not None
    )


def dispatch_contribution_reminders(
    engine: Engine, protector: ProofProtector, *, limit: int = 50
) -> int:
    """Claim and process at most ``limit`` due stages, enqueueing notices atomically."""
    if not 1 <= limit <= 500:
        raise ValueError("finance_contribution_reminder_limit_invalid")
    processed = 0
    with Session(engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("finance_clock_unavailable")
        candidate_obligation_ids = list(
            session.scalars(
                select(ContributionReminder.obligation_id)
                .where(
                    ContributionReminder.state == "pending",
                    ContributionReminder.scheduled_at <= now,
                )
                .distinct()
                .order_by(ContributionReminder.obligation_id)
                .limit(limit)
            )
        )
        if not candidate_obligation_ids:
            return 0

        # Match mutation commands' lock order: obligation first, reminder rows second.
        obligations = list(
            session.scalars(
                select(ContributionObligation)
                .where(ContributionObligation.id.in_(candidate_obligation_ids))
                .order_by(ContributionObligation.id)
                .with_for_update(skip_locked=True)
                .execution_options(populate_existing=True)
            )
        )
        locked_obligations = {row.id: row for row in obligations}
        reminders = list(
            session.scalars(
                select(ContributionReminder)
                .where(
                    ContributionReminder.obligation_id.in_(locked_obligations),
                    ContributionReminder.state == "pending",
                    ContributionReminder.scheduled_at <= now,
                )
                .order_by(ContributionReminder.scheduled_at, ContributionReminder.id)
                .limit(limit)
                .with_for_update(skip_locked=True)
                .execution_options(populate_existing=True)
            )
        )
        for reminder in reminders:
            obligation = locked_obligations.get(reminder.obligation_id)
            if (
                obligation is None
                or not obligation.enrollment_required
                or obligation.state != "open"
                or obligation.due_at is None
                or obligation.due_at <= now
            ):
                reminder.state = "skipped"
                reminder.completed_at = now
                processed += 1
                continue

            total_paid = int(
                session.scalar(
                    select(func.coalesce(func.sum(ContributionPayment.amount_minor), 0)).where(
                        ContributionPayment.obligation_id == obligation.id
                    )
                )
                or 0
            )
            if total_paid >= obligation.target_minor:
                reminder.state = "skipped"
                reminder.completed_at = now
                processed += 1
                continue

            notice_kind = _NOTICE_KINDS.get(reminder.lead_time_seconds)
            if notice_kind is None:
                raise RuntimeError("finance_contribution_reminder_stage_invalid")
            subscriptions = list(
                session.scalars(
                    select(ContributionSubscription)
                    .where(
                        ContributionSubscription.obligation_id == obligation.id,
                        ContributionSubscription.state == "active",
                        ContributionSubscription.assigned_amount_minor.is_not(None),
                    )
                    .order_by(ContributionSubscription.id)
                    .with_for_update()
                )
            )
            queued = 0
            for subscription in subscriptions:
                identity = session.scalar(
                    select(Identity)
                    .where(
                        Identity.id == subscription.member_id,
                        Identity.status == "active",
                    )
                    .with_for_update(read=True)
                )
                if identity is None or not _member_is_active_for_obligation(
                    session,
                    obligation=obligation,
                    member_id=subscription.member_id,
                    now=now,
                ):
                    continue
                paid_minor = int(
                    session.scalar(
                        select(func.coalesce(func.sum(ContributionPayment.amount_minor), 0)).where(
                            ContributionPayment.obligation_id == obligation.id,
                            ContributionPayment.payer_id == subscription.member_id,
                        )
                    )
                    or 0
                )
                assigned_minor = subscription.assigned_amount_minor
                if assigned_minor is None or paid_minor >= assigned_minor:
                    continue
                audit = append_audit(
                    session,
                    actor_type="system",
                    action=notice_kind,
                    resource_type="finance_contribution_subscription",
                    resource_id=subscription.id,
                    scope_id=obligation.organization_id,
                    request_id=uuid4(),
                    outcome="success",
                    details={
                        "purpose": "contribution_deadline",
                        "count": reminder.lead_time_seconds,
                    },
                )
                event = NotificationEvent(
                    event_id=audit.id,
                    recipient_id=subscription.member_id,
                    audience=Audience.CLIENT,
                    notice_kind=notice_kind,
                    resource_type="finance_contribution_subscription",
                    resource_id=subscription.id,
                    organization_id=obligation.organization_id,
                )
                NotificationInboxService(session).enqueue(event, audit_record_id=audit.id)
                SqlEmailQueue(session, protector).enqueue_event_email(
                    recipient=identity.email,
                    event=event,
                    audit_record_id=audit.id,
                )
                queued += 1
            reminder.state = "completed" if queued else "skipped"
            reminder.completed_at = now
            processed += 1
    return processed
