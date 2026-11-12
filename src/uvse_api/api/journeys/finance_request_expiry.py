"""Bounded expiry worker for held internal-transfer requests."""

from uuid import uuid4

from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import release_hold
from uvse_api.domains.finance.requests.models import FinanceRequest
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.delivery.service import SqlEmailQueue
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.infrastructure.security.proofs import ProofProtector


def expire_pending_finance_requests(
    engine: Engine, protector: ProofProtector, *, limit: int = 50
) -> int:
    """Expire due requests atomically, releasing holds and enqueueing notices."""
    if not 1 <= limit <= 500:
        raise ValueError("finance_expiry_limit_invalid")
    expired = 0
    with Session(engine) as session, session.begin():
        now = session.scalar(select(func.clock_timestamp()))
        if now is None:
            raise RuntimeError("finance_clock_unavailable")
        rows = session.scalars(
            select(FinanceRequest)
            .where(
                FinanceRequest.state == "pending_approval",
                FinanceRequest.expires_at <= now,
            )
            .order_by(FinanceRequest.expires_at, FinanceRequest.id)
            .limit(limit)
            .with_for_update(skip_locked=True)
            .execution_options(populate_existing=True)
        )
        for row in rows:
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.transfer.expired",
                resource_type="finance_request",
                resource_id=row.id,
                scope_id=row.source_organization_id,
                request_id=uuid4(),
                outcome="success",
            )
            hold = session.scalar(
                select(FinanceHold).where(
                    FinanceHold.source_type == "finance.request",
                    FinanceHold.source_id == row.id,
                )
            )
            if hold is not None:
                release_hold(session, hold_id=hold.id, state="expired")
            row.state = "expired"
            row.settled_audit_id = audit.id
            row.revision += 1
            session.flush()

            event = NotificationEvent(
                event_id=audit.id,
                recipient_id=row.requester_id,
                audience=Audience.CLIENT,
                notice_kind="finance.transfer.expired",
                resource_type="finance_request",
                resource_id=row.id,
                organization_id=row.source_organization_id,
            )
            NotificationInboxService(session).enqueue(event, audit_record_id=audit.id)
            recipient = session.get(Identity, row.requester_id, populate_existing=True)
            if recipient is None:
                raise RuntimeError("finance_notification_recipient_unavailable")
            SqlEmailQueue(session, protector).enqueue_event_email(
                recipient=recipient.email,
                event=event,
                audit_record_id=audit.id,
            )
            expired += 1
    return expired
