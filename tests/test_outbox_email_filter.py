"""An email dispatcher must leave unrelated durable events for their consumers."""

from uuid import uuid4

from sqlalchemy import Engine, select
from sqlalchemy.orm import Session


def test_email_claim_filter_does_not_lease_other_business_events(pg_engine: Engine) -> None:
    from uvse_api.domains.audit.contracts import append_audit
    from uvse_api.infrastructure.outbox.models import OutboxEvent
    from uvse_api.infrastructure.outbox.service import claim_events, enqueue

    with Session(pg_engine) as session, session.begin():
        evidence = append_audit(
            session,
            actor_type="system",
            action="test.seeded",
            resource_type="test",
            request_id=uuid4(),
            outcome="success",
        )
        for event_type in ["email.deliver", "identity.created"]:
            enqueue(
                session,
                audit=evidence,
                event_type=event_type,
                resource_type="test",
                resource_id=uuid4(),
            )
    with Session(pg_engine) as session, session.begin():
        leases = claim_events(session, event_type="email.deliver")
        assert len(leases) == 1 and leases[0].event_type == "email.deliver"
        untouched = session.scalars(
            select(OutboxEvent).where(OutboxEvent.event_type == "identity.created")
        ).one()
        assert untouched.status == "pending" and untouched.attempts == 0
