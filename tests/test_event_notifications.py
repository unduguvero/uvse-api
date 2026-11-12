"""Event inbox rows are transaction-bound, recipient-scoped and deduplicated."""

from uuid import UUID, uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.notifications.inbox.service import NotificationInboxService


@pytest.mark.postgres
def test_event_notice_is_idempotent_per_recipient_and_shares_source_audit(pg_engine) -> None:
    resource_id = uuid4()
    event_id = uuid4()
    with Session(pg_engine) as session, session.begin():
        first = create_identity(session, email="requester@example.com", request_id=uuid4())
        second = create_identity(session, email="approver@example.com", request_id=uuid4())
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=first.id,
            action="finance.transfer.requested",
            resource_type="finance_transfer_request",
            resource_id=resource_id,
            request_id=event_id,
            outcome="success",
        )
        service = NotificationInboxService(session)
        requester_event = NotificationEvent(
            event_id=event_id,
            recipient_id=first.id,
            audience=Audience.CLIENT,
            notice_kind="finance.transfer.request_submitted",
            resource_type="finance_transfer_request",
            resource_id=resource_id,
        )
        approver_event = NotificationEvent(
            event_id=event_id,
            recipient_id=second.id,
            audience=Audience.ADMIN,
            notice_kind="finance.transfer.approval_requested",
            resource_type="finance_transfer_request",
            resource_id=resource_id,
        )

        requester_notice_id = service.enqueue(requester_event, audit_record_id=audit.id)
        duplicate_notice_id = service.enqueue(requester_event, audit_record_id=audit.id)
        approver_notice_id = service.enqueue(approver_event, audit_record_id=audit.id)
        rows = list(
            session.scalars(select(NotificationInboxItem).order_by(NotificationInboxItem.id))
        )

        assert requester_notice_id == duplicate_notice_id
        assert len(rows) == 2
        assert {row.recipient_id for row in rows} == {first.id, second.id}
        assert all(row.audit_record_id == audit.id for row in rows)
        assert {row.category for row in rows} == {"finance"}
        assert {row.resource_id for row in rows} == {resource_id}
        assert approver_notice_id != requester_notice_id


@pytest.mark.postgres
def test_event_notice_rolls_back_with_caller_transaction(pg_engine) -> None:
    identity_id = create_identity_in_transaction(pg_engine)
    event_id = uuid4()
    resource_id = uuid4()
    with pytest.raises(RuntimeError), Session(pg_engine) as session, session.begin():
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.transfer.requested",
            resource_type="finance_transfer_request",
            resource_id=resource_id,
            request_id=event_id,
            outcome="success",
        )
        NotificationInboxService(session).enqueue(
            NotificationEvent(
                event_id=event_id,
                recipient_id=identity_id,
                audience=Audience.CLIENT,
                notice_kind="finance.transfer.request_submitted",
                resource_type="finance_transfer_request",
                resource_id=resource_id,
            ),
            audit_record_id=audit.id,
        )
        raise RuntimeError("rollback after notice")
    with Session(pg_engine) as session:
        assert list(session.scalars(select(NotificationInboxItem))) == []


def create_identity_in_transaction(pg_engine) -> UUID:
    with Session(pg_engine) as session, session.begin():
        return create_identity(session, email="rollback@example.com", request_id=uuid4()).id
