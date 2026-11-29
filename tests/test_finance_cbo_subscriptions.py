"""CBO subscription policy, period and durable obligation behavior."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest


def test_cbo_subscription_period_uses_original_calendar_anchor() -> None:
    from uvse_api.domains.finance.subscriptions.schedule import (
        advance_cbo_subscription_period,
    )

    anchor = datetime(2027, 1, 31, 9, 30, tzinfo=UTC)
    assert advance_cbo_subscription_period(anchor, period_months=1, periods=1) == datetime(
        2027, 2, 28, 9, 30, tzinfo=UTC
    )
    assert advance_cbo_subscription_period(anchor, period_months=1, periods=2) == datetime(
        2027, 3, 31, 9, 30, tzinfo=UTC
    )


def test_cbo_subscription_period_clamps_leap_month_and_rejects_invalid_input() -> None:
    from uvse_api.domains.finance.subscriptions.schedule import (
        advance_cbo_subscription_period,
    )

    anchor = datetime(2028, 1, 31, tzinfo=UTC)
    assert advance_cbo_subscription_period(anchor, period_months=1, periods=1) == datetime(
        2028, 2, 29, tzinfo=UTC
    )
    assert advance_cbo_subscription_period(anchor, period_months=1, periods=2) == datetime(
        2028, 3, 31, tzinfo=UTC
    )
    for period_months, periods in ((0, 1), (1, 0), (-1, 2)):
        with pytest.raises(ValueError, match="finance_cbo_subscription_schedule_invalid"):
            advance_cbo_subscription_period(anchor, period_months, periods)


def _subscription_protector():
    import base64
    import os

    from uvse_api.infrastructure.security.proofs import ProofProtector

    return ProofProtector(base64.urlsafe_b64encode(os.urandom(32)).decode(), "s" * 64)


def _create_cbo(session, *, name: str, created_at: datetime):
    from uvse_api.domains.organizations.models import Organization

    foundation = Organization(kind="foundation", name=f"{name} Foundation")
    session.add(foundation)
    session.flush()
    branch = Organization(
        kind="branch",
        name=f"{name} Branch",
        parent_id=foundation.id,
        parent_kind="foundation",
    )
    session.add(branch)
    session.flush()
    cbo = Organization(
        kind="cbo",
        name=f"{name} CBO",
        parent_id=branch.id,
        parent_kind="branch",
        created_at=created_at,
    )
    session.add(cbo)
    session.flush()
    return foundation, cbo


@pytest.mark.postgres
def test_subscription_scheduler_creates_one_due_obligation_and_notifies_cbo_admin(
    pg_engine,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from conftest import migration_config
    from sqlalchemy import func, select, text
    from sqlalchemy.exc import DBAPIError
    from sqlalchemy.orm import Session

    from alembic import command
    from uvse_api.api.journeys.finance_cbo_subscription_worker import (
        run_cbo_subscription_scheduler,
    )
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.finance.holds.models import FinanceHold
    from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
    from uvse_api.domains.finance.policies.models import FinanceCboSubscriptionPolicy
    from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
    from uvse_api.domains.finance.subscriptions.models import (
        FinanceCboSubscription,
        FinanceCboSubscriptionObligation,
    )
    from uvse_api.domains.finance.subscriptions.schedule import (
        advance_cbo_subscription_period,
    )
    from uvse_api.domains.finance.wallets.models import FinanceWallet
    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.domains.iam.identities.service import create_identity
    from uvse_api.domains.notifications.delivery.models import EmailDelivery
    from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
    from uvse_api.domains.organizations.models import AdminAssignment

    with Session(pg_engine) as session, session.begin():
        policy = session.scalar(
            select(FinanceCboSubscriptionPolicy).where(
                FinanceCboSubscriptionPolicy.foundation_organization_id.is_(None)
            )
        )
        assert policy is not None
        created_at = max(datetime.now(UTC), policy.effective_at) + timedelta(seconds=1)
        foundation, cbo = _create_cbo(session, name="DueOnce", created_at=created_at)
        admin = create_identity(
            session, email=f"cbo-admin-{uuid4()}@example.com", request_id=uuid4()
        )
        admin.status = "active"
        admin.activated_at = created_at
        cbo_id = cbo.id
        admin_id = admin.id
        policy_id = policy.id
        policy_version = policy.version
        foundation_id = foundation.id
        session.add(
            AdminAssignment(
                user_id=admin.id,
                organization_id=cbo.id,
                scope_kind="cbo",
                role="cbo_admin",
                state="active",
                starts_at=created_at,
            )
        )
        _, inactive_cbo = _create_cbo(
            session, name="Inactive", created_at=created_at + timedelta(seconds=1)
        )
        inactive_cbo.state = "inactive"
        inactive_cbo_id = inactive_cbo.id
        anchor = max(cbo.created_at, policy.effective_at)
        due_at = advance_cbo_subscription_period(anchor, policy.period_months, 1)

    protector = _subscription_protector()
    assert (
        run_cbo_subscription_scheduler(
            pg_engine, protector, now=due_at - timedelta(microseconds=1), limit=10
        )
        == 0
    )
    barrier = Barrier(2)

    def concurrent_run() -> int:
        barrier.wait()
        return run_cbo_subscription_scheduler(pg_engine, protector, now=due_at, limit=10)

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: concurrent_run(), range(2)))
    assert sum(results) == 1
    assert run_cbo_subscription_scheduler(pg_engine, protector, now=due_at, limit=10) == 0

    with Session(pg_engine) as session:
        obligations = list(session.scalars(select(FinanceCboSubscriptionObligation)))
        assert len(obligations) == 1
        obligation = obligations[0]
        assert obligation.cbo_organization_id == cbo_id
        assert obligation.foundation_organization_id == foundation_id
        assert obligation.period_number == 1
        assert obligation.policy_id == policy_id
        assert obligation.policy_version == policy_version
        assert obligation.amount_minor == 300_000
        assert obligation.currency == "KES"
        assert obligation.period_start_at == anchor
        assert obligation.due_at == due_at
        assert session.scalar(select(func.count()).select_from(FinanceCboSubscription)) == 1
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceCboSubscription)
                .where(FinanceCboSubscription.cbo_organization_id == inactive_cbo_id)
            )
            == 0
        )
        notice = session.scalar(
            select(NotificationInboxItem).where(
                NotificationInboxItem.recipient_id == admin_id,
                NotificationInboxItem.resource_id == obligation.id,
                NotificationInboxItem.notice_kind == "finance.cbo_subscription.obligation_due",
            )
        )
        assert notice is not None
        assert notice.organization_id == cbo_id
        assert "3000" not in notice.message
        audit = session.get(AuditRecord, obligation.created_audit_record_id)
        assert audit is not None
        assert audit.action == "finance.cbo_subscription.obligation_created"
        assert audit.resource_id == obligation.id
        assert audit.scope_id == cbo_id
        assert (
            session.scalar(
                select(func.count())
                .select_from(EmailDelivery)
                .where(EmailDelivery.resource_id == obligation.id)
            )
            == 1
        )
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 0
        assert session.scalar(select(func.count()).select_from(FinanceHold)) == 0
        assert session.scalar(select(func.count()).select_from(FinanceWallet)) == 0
        assert session.scalar(select(func.count()).select_from(FinanceSavingsAccount)) == 0
        assert session.get(Identity, admin_id) is not None
        subscription = session.scalar(
            select(FinanceCboSubscription).where(
                FinanceCboSubscription.cbo_organization_id == cbo_id
            )
        )
        assert subscription is not None
        with pytest.raises(DBAPIError, match="CBO subscription obligations are immutable"):
            with session.begin_nested():
                session.execute(
                    text(
                        "UPDATE uvse_finance_cbo_subscription_obligation "
                        "SET amount_minor = amount_minor + 1 WHERE id = :id"
                    ),
                    {"id": obligation.id},
                )
        with pytest.raises(DBAPIError, match="CBO subscription cursor cannot skip a period"):
            with session.begin_nested():
                session.execute(
                    text(
                        "UPDATE uvse_finance_cbo_subscription "
                        "SET next_period_number = next_period_number + 2, "
                        "cursor_version = cursor_version + 1 WHERE id = :id"
                    ),
                    {"id": subscription.id},
                )

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        with pytest.raises(DBAPIError, match="CBO subscription history must be retained"):
            command.downgrade(config, "0078_cbo_sub_policy")


@pytest.mark.postgres
def test_subscription_scheduler_catches_up_and_applies_policy_at_next_period_boundary(
    pg_engine,
) -> None:
    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from uvse_api.api.journeys.finance_cbo_subscription_worker import (
        run_cbo_subscription_scheduler,
    )
    from uvse_api.domains.finance.policies.models import FinanceCboSubscriptionPolicy
    from uvse_api.domains.finance.policies.service import (
        create_cbo_subscription_policy_draft,
        publish_cbo_subscription_policy,
    )
    from uvse_api.domains.finance.subscriptions.models import FinanceCboSubscriptionObligation
    from uvse_api.domains.finance.subscriptions.schedule import (
        advance_cbo_subscription_period,
    )
    from uvse_api.domains.iam.identities.service import create_identity
    from uvse_api.domains.organizations.contracts import OrganizationKind, OrganizationScope
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    with Session(pg_engine) as session, session.begin():
        baseline = session.scalar(
            select(FinanceCboSubscriptionPolicy).where(
                FinanceCboSubscriptionPolicy.foundation_organization_id.is_(None)
            )
        )
        assert baseline is not None
        created_at = datetime(datetime.now(UTC).year + 1, 1, 31, tzinfo=UTC)
        foundation, cbo = _create_cbo(session, name="PolicyBoundary", created_at=created_at)
        admin = create_identity(
            session, email=f"foundation-admin-{uuid4()}@example.com", request_id=uuid4()
        )
        admin.status = "active"
        admin.activated_at = created_at
        scope = OrganizationScope(
            foundation.id,
            foundation.id,
            (foundation.id,),
            OrganizationKind.FOUNDATION,
            foundation.name,
        )
        anchor = max(cbo.created_at, baseline.effective_at)
        first_due = advance_cbo_subscription_period(anchor, baseline.period_months, 1)
        local = create_cbo_subscription_policy_draft(
            session,
            authority=SqlOrganizationAuthority(session),
            foundation_scope=scope,
            expected_version=0,
            amount_minor=111_000,
            period_months=2,
            rationale="Approved test policy effective at the next subscription boundary.",
            effective_at=first_due,
            actor_id=admin.id,
            request_id=uuid4(),
        )
        publish_cbo_subscription_policy(
            session,
            policy_id=local.id,
            foundation_organization_id=foundation.id,
            expected_version=1,
            actor_id=admin.id,
            request_id=uuid4(),
        )
        baseline_id = baseline.id
        local_id = local.id
        local_period_months = local.period_months
        foundation_id = foundation.id

    protector = _subscription_protector()
    assert run_cbo_subscription_scheduler(pg_engine, protector, now=first_due, limit=10) == 1
    second_due = advance_cbo_subscription_period(first_due, local_period_months, 1)
    assert run_cbo_subscription_scheduler(pg_engine, protector, now=second_due, limit=10) == 1
    third_due = advance_cbo_subscription_period(first_due, local_period_months, 2)
    assert run_cbo_subscription_scheduler(pg_engine, protector, now=third_due, limit=10) == 1

    with Session(pg_engine) as session:
        obligations = list(
            session.scalars(
                select(FinanceCboSubscriptionObligation).order_by(
                    FinanceCboSubscriptionObligation.period_number
                )
            )
        )
        assert len(obligations) == 3
        assert [row.foundation_organization_id for row in obligations] == [
            foundation_id,
            foundation_id,
            foundation_id,
        ]
        assert [row.amount_minor for row in obligations] == [300_000, 111_000, 111_000]
        assert [row.policy_id for row in obligations] == [baseline_id, local_id, local_id]
        assert [row.period_months for row in obligations] == [4, 2, 2]
        assert [row.period_start_at for row in obligations] == [anchor, first_due, second_due]
        assert [row.due_at for row in obligations] == [first_due, second_due, third_due]
