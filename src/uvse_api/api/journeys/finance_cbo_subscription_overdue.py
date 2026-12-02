"""Bounded, payment-aware CBO subscription reminders and Branch escalation."""

from datetime import datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import Engine, func, or_, select
from sqlalchemy.orm import Session, aliased

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.policies.models import FinanceCboSubscriptionPolicy
from uvse_api.domains.finance.subscriptions.models import (
    FinanceCboSubscriptionNotice,
    FinanceCboSubscriptionObligation,
    FinanceCboSubscriptionPayment,
    FinanceCboSubscriptionReceipt,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.contracts import OrganizationKind, ScopedRole
from uvse_api.domains.organizations.models import AdminAssignment, Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.database.transactions import require_transaction, unit_of_work
from uvse_api.infrastructure.security.proofs import ProofProtector

NoticeType = Literal["reminder", "escalation"]
_REMAINING_SCOPE = "finance_cbo_subscription_obligation"
_NOTICE_KIND = {
    "reminder": "finance.cbo_subscription.overdue_reminder",
    "escalation": "finance.cbo_subscription.overdue_escalation",
}


def _emit(
    session: Session,
    protector: ProofProtector,
    *,
    obligation: FinanceCboSubscriptionObligation,
    notice_type: NoticeType,
    organization_id: UUID,
    role: ScopedRole,
    remaining_minor: int,
    now: datetime,
) -> None:
    notice_kind = _NOTICE_KIND[notice_type]
    audit = append_audit(
        session,
        actor_type="system",
        action=notice_kind,
        resource_type=_REMAINING_SCOPE,
        resource_id=obligation.id,
        scope_id=organization_id,
        request_id=uuid4(),
        outcome="success",
        details={"purpose": "cbo_subscription", "amount_minor": remaining_minor},
    )
    session.add(
        FinanceCboSubscriptionNotice(
            obligation_id=obligation.id,
            notice_type=notice_type,
            audit_record_id=audit.id,
            remaining_minor=remaining_minor,
            recorded_at=now,
        )
    )
    session.flush()
    assignments = list(
        session.scalars(
            select(Identity)
            .join(AdminAssignment, AdminAssignment.user_id == Identity.id)
            .where(
                AdminAssignment.organization_id == organization_id,
                AdminAssignment.role == role.value,
                AdminAssignment.state == "active",
                AdminAssignment.starts_at <= now,
                or_(AdminAssignment.expires_at.is_(None), AdminAssignment.expires_at > now),
                Identity.status == "active",
            )
            .order_by(Identity.id)
            .with_for_update(read=True, of=(Identity, AdminAssignment))
        )
    )
    inbox = NotificationInboxService(session)
    email = SqlEmailQueue(session, protector)
    for administrator in assignments:
        event = NotificationEvent(
            event_id=audit.id,
            recipient_id=administrator.id,
            audience=Audience.ADMIN,
            notice_kind=notice_kind,
            resource_type=_REMAINING_SCOPE,
            resource_id=obligation.id,
            organization_id=organization_id,
        )
        inbox.enqueue(event, audit_record_id=audit.id)
        email.enqueue_event_email(
            recipient=administrator.email, event=event, audit_record_id=audit.id
        )


def materialize_cbo_subscription_overdue(
    session: Session, protector: ProofProtector, *, now: datetime, limit: int
) -> int:
    require_transaction(session)
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("finance_cbo_overdue_limit_invalid")
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("finance_cbo_overdue_timezone_required")

    obligation = FinanceCboSubscriptionObligation
    policy = FinanceCboSubscriptionPolicy
    notice = FinanceCboSubscriptionNotice
    receipt = FinanceCboSubscriptionReceipt
    branch = aliased(Organization)
    foundation = aliased(Organization)
    reminder_recorded = (
        select(notice.obligation_id)
        .where(notice.obligation_id == obligation.id, notice.notice_type == "reminder")
        .exists()
    )
    escalation_recorded = (
        select(notice.obligation_id)
        .where(notice.obligation_id == obligation.id, notice.notice_type == "escalation")
        .exists()
    )
    fully_paid = (
        select(receipt.obligation_id).where(receipt.obligation_id == obligation.id).exists()
    )
    eligible = (
        select(obligation, policy)
        .join(policy, policy.id == obligation.policy_id)
        .join(Organization, Organization.id == obligation.cbo_organization_id)
        .join(branch, branch.id == Organization.parent_id)
        .join(foundation, foundation.id == branch.parent_id)
        .where(
            Organization.state == "active",
            branch.state == "active",
            foundation.state == "active",
            foundation.id == obligation.foundation_organization_id,
            ~fully_paid,
            or_(
                (obligation.due_at + func.make_interval(0, 0, 0, policy.reminder_after_days) <= now)
                & ~reminder_recorded,
                (
                    obligation.due_at + func.make_interval(0, 0, 0, policy.escalation_after_days)
                    <= now
                )
                & ~escalation_recorded,
            ),
        )
        .order_by(obligation.due_at, obligation.id)
        .limit(limit)
        .with_for_update(skip_locked=True, of=obligation)
    )
    rows = session.execute(eligible).all()
    authority = SqlOrganizationAuthority(session)
    processed = 0
    for row, rule in rows:
        scope = authority.scope(row.cbo_organization_id, lock=True)
        if (
            scope is None
            or scope.kind is not OrganizationKind.CBO
            or scope.foundation_id != row.foundation_organization_id
            or session.get(receipt, row.id) is not None
        ):
            continue
        held = session.scalar(
            select(func.coalesce(func.sum(FinanceCboSubscriptionPayment.amount_minor), 0)).where(
                FinanceCboSubscriptionPayment.obligation_id == row.id,
                FinanceCboSubscriptionPayment.state == "held",
            )
        )
        remaining_minor = row.amount_minor - int(held or 0)
        if remaining_minor <= 0:
            continue
        steps: tuple[tuple[NoticeType, int | None, UUID, ScopedRole], ...] = (
            ("reminder", rule.reminder_after_days, scope.organization_id, ScopedRole.CBO_ADMIN),
            ("escalation", rule.escalation_after_days, scope.ancestry[1], ScopedRole.BRANCH_ADMIN),
        )
        for notice_type, days, organization_id, role in steps:
            if days is None or row.due_at + timedelta(days=days) > now:
                continue
            if session.get(notice, (row.id, notice_type)) is not None:
                continue
            _emit(
                session,
                protector,
                obligation=row,
                notice_type=notice_type,
                organization_id=organization_id,
                role=role,
                remaining_minor=remaining_minor,
                now=now,
            )
            processed += 1
            if processed == limit:
                return processed
    return processed


def run_cbo_subscription_overdue(
    engine: Engine,
    protector: ProofProtector,
    *,
    now: datetime | None = None,
    limit: int = 50,
) -> int:
    with unit_of_work(engine) as session:
        business_now = now or session.scalar(select(func.clock_timestamp()))
        if business_now is None:
            raise RuntimeError("finance_clock_unavailable")
        return materialize_cbo_subscription_overdue(
            session, protector, now=business_now, limit=limit
        )
