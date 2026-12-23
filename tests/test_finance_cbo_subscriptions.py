"""CBO subscription policy, period and durable obligation behavior."""

from datetime import UTC, datetime, timedelta, timezone
from typing import NamedTuple
from uuid import UUID, uuid4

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
def test_subscription_policy_draft_requires_representable_due_dates(pg_engine) -> None:
    from sqlalchemy import func, select
    from sqlalchemy.orm import Session

    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.finance.policies.models import FinanceCboSubscriptionPolicy
    from uvse_api.domains.finance.policies.service import create_cbo_subscription_policy_draft
    from uvse_api.domains.iam.identities.service import create_identity
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        foundation, _ = _create_cbo(session, name="DraftCalendar", created_at=now)
        admin = create_identity(session, email="draft-calendar@example.com", request_id=uuid4())
        authority = SqlOrganizationAuthority(session)
        scope = authority.scope(foundation.id)
        assert scope is not None

        def create(effective_at: datetime, period_months: int) -> FinanceCboSubscriptionPolicy:
            return create_cbo_subscription_policy_draft(
                session,
                authority=authority,
                foundation_scope=scope,
                expected_version=0,
                amount_minor=300_000,
                period_months=period_months,
                rationale="Synthetic subscription calendar boundary.",
                effective_at=effective_at,
                actor_id=admin.id,
                request_id=uuid4(),
            )

        audit_count = session.scalar(select(func.count()).select_from(AuditRecord))
        invalid_terms = (
            (now + timedelta(days=1), 2_147_483_647),
            (datetime(9999, 11, 1, tzinfo=UTC), 1),
            (datetime(9999, 12, 31, 23, tzinfo=timezone(-timedelta(hours=2))), 1),
            (now.replace(tzinfo=None) + timedelta(days=1), 1),
        )
        for effective_at, period_months in invalid_terms:
            with pytest.raises(ValueError, match="^finance_cbo_subscription_policy_invalid$"):
                create(effective_at, period_months)

        assert session.scalar(select(func.count()).select_from(AuditRecord)) == audit_count
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceCboSubscriptionPolicy)
                .where(FinanceCboSubscriptionPolicy.foundation_organization_id == foundation.id)
            )
            == 0
        )
        # The actual representable boundary is accepted without an arbitrary policy cap.
        assert create(datetime(9999, 10, 1, tzinfo=UTC), 1).state == "draft"


@pytest.mark.postgres
def test_subscription_policy_publication_rejects_legacy_unrepresentable_draft(pg_engine) -> None:
    from sqlalchemy import func, select
    from sqlalchemy.orm import Session

    from uvse_api.domains.audit.contracts import append_audit
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.finance.policies.models import FinanceCboSubscriptionPolicy
    from uvse_api.domains.finance.policies.service import publish_cbo_subscription_policy
    from uvse_api.domains.iam.identities.service import create_identity

    with Session(pg_engine) as session, session.begin():
        foundation, _ = _create_cbo(session, name="PublishCalendar", created_at=datetime.now(UTC))
        admin = create_identity(session, email="publish-calendar@example.com", request_id=uuid4())
        default_id = session.scalar(
            select(FinanceCboSubscriptionPolicy.id).where(
                FinanceCboSubscriptionPolicy.foundation_organization_id.is_(None)
            )
        )
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=admin.id,
            action="finance.cbo_subscription_policy.draft.created",
            resource_type="finance_cbo_subscription_policy",
            resource_id=uuid4(),
            scope_id=foundation.id,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "cbo_subscription", "version": 1},
        )
        draft = FinanceCboSubscriptionPolicy(
            id=audit.resource_id,
            foundation_organization_id=foundation.id,
            foundation_organization_kind="foundation",
            previous_policy_id=default_id,
            version=1,
            state="draft",
            amount_minor=300_000,
            period_months=1,
            rationale="Synthetic draft retained from before calendar validation.",
            created_by=admin.id,
            created_audit_record_id=audit.id,
            effective_at=datetime(9999, 11, 1, tzinfo=UTC),
        )
        session.add(draft)
        session.flush()
        audit_count = session.scalar(select(func.count()).select_from(AuditRecord))

        with pytest.raises(ValueError, match="^finance_cbo_subscription_policy_invalid$"):
            publish_cbo_subscription_policy(
                session,
                policy_id=draft.id,
                foundation_organization_id=foundation.id,
                expected_version=1,
                actor_id=admin.id,
                request_id=uuid4(),
            )

        session.refresh(draft)
        assert draft.state == "draft"
        assert draft.published_at is None and draft.published_audit_record_id is None
        assert session.scalar(select(func.count()).select_from(AuditRecord)) == audit_count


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


class SubscriptionFundingCase(NamedTuple):
    cbo_id: UUID
    foundation_id: UUID
    requester_id: UUID
    reviewer_id: UUID
    cbo_assignment_id: UUID
    branch_assignment_id: UUID
    wallet_id: UUID
    obligation_id: UUID
    due_at: datetime


@pytest.fixture
def subscription_funding_case(pg_engine) -> SubscriptionFundingCase:
    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from uvse_api.api.journeys.finance_cbo_subscription_worker import run_cbo_subscription_scheduler
    from uvse_api.domains.audit.contracts import append_audit
    from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
    from uvse_api.domains.finance.policies.models import FinanceDebitLimitPolicy
    from uvse_api.domains.finance.policies.service import (
        create_cbo_subscription_policy_draft,
        publish_cbo_subscription_policy,
    )
    from uvse_api.domains.finance.subscriptions.models import FinanceCboSubscriptionObligation
    from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
    from uvse_api.domains.iam.identities.service import create_identity
    from uvse_api.domains.organizations.contracts import OrganizationKind, OrganizationScope
    from uvse_api.domains.organizations.models import AdminAssignment
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        period_start = now + timedelta(hours=2)
        foundation, cbo = _create_cbo(session, name="Funding", created_at=period_start)
        cbo_id, foundation_id, branch_id = cbo.id, foundation.id, cbo.parent_id
        assert branch_id is not None
        requester = create_identity(session, email="funding-cbo@example.com", request_id=uuid4())
        reviewer = create_identity(session, email="funding-branch@example.com", request_id=uuid4())
        requester.status = reviewer.status = "active"
        requester.activated_at = reviewer.activated_at = now
        cbo_assignment = AdminAssignment(
            user_id=requester.id,
            organization_id=cbo_id,
            scope_kind="cbo",
            role="cbo_admin",
            state="active",
            starts_at=now,
        )
        branch_assignment = AdminAssignment(
            user_id=reviewer.id,
            organization_id=branch_id,
            scope_kind="branch",
            role="branch_admin",
            state="active",
            starts_at=now,
        )
        session.add_all([cbo_assignment, branch_assignment])
        session.flush()
        requester_id, reviewer_id = requester.id, reviewer.id
        cbo_assignment_id, branch_assignment_id = cbo_assignment.id, branch_assignment.id
        source = ensure_organization_wallet(
            session,
            scope=OrganizationScope(
                cbo_id, foundation_id, (cbo_id, branch_id, foundation_id), OrganizationKind.CBO
            ),
        )
        wallet_id = source.id
        authority = SqlOrganizationAuthority(session)
        foundation_scope = authority.scope(foundation_id)
        assert foundation_scope is not None
        policy = create_cbo_subscription_policy_draft(
            session,
            authority=authority,
            foundation_scope=foundation_scope,
            expected_version=0,
            amount_minor=300_000,
            period_months=4,
            reminder_after_days=7,
            escalation_after_days=14,
            rationale="Synthetic subscription timing for held-fund receipt checks.",
            effective_at=now + timedelta(hours=1),
            actor_id=reviewer_id,
            request_id=uuid4(),
        )
        publish_cbo_subscription_policy(
            session,
            policy_id=policy.id,
            foundation_organization_id=foundation_id,
            expected_version=1,
            actor_id=reviewer_id,
            request_id=uuid4(),
        )
        cash = ensure_account(
            session,
            code="subscription:fixture:cash",
            name="Test cash",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            actor_id=None,
            action="finance.test.funding",
            resource_type="finance_wallet",
            resource_id=wallet_id,
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            FinanceDebitLimitPolicy(
                version=1,
                time_zone="Africa/Nairobi",
                member_transaction_minor=100_000,
                member_daily_minor=100_000,
                member_monthly_minor=100_000,
                organization_transaction_minor=300_000,
                organization_daily_minor=300_000,
                organization_monthly_minor=300_000,
                created_audit_id=audit.id,
                published_audit_id=audit.id,
                created_at=now,
                published_at=now,
            )
        )
        post_journal(
            session,
            source_type="finance.test.funding",
            source_id=wallet_id,
            audit_record_id=audit.id,
            lines=(
                JournalLine(cash, "debit", 380_000),
                JournalLine(source.ledger_account_id, "credit", 380_000),
            ),
        )

    assert (
        run_cbo_subscription_scheduler(
            pg_engine, _subscription_protector(), now=now + timedelta(days=130), limit=10
        )
        == 1
    )
    with Session(pg_engine) as session:
        obligation = session.scalar(
            select(FinanceCboSubscriptionObligation).where(
                FinanceCboSubscriptionObligation.cbo_organization_id == cbo_id
            )
        )
        assert obligation is not None
        return SubscriptionFundingCase(
            cbo_id,
            foundation_id,
            requester_id,
            reviewer_id,
            cbo_assignment_id,
            branch_assignment_id,
            wallet_id,
            obligation.id,
            obligation.due_at,
        )


@pytest.mark.postgres
def test_subscription_partial_funding_holds_until_exact_settlement(
    pg_engine, subscription_funding_case: SubscriptionFundingCase
) -> None:
    from sqlalchemy import func, select
    from sqlalchemy.orm import Session

    from uvse_api.api.journeys.finance_cbo_subscription_funding import (
        cancel_subscription_funding,
        decide_subscription_funding,
        request_subscription_funding,
    )
    from uvse_api.api.journeys.finance_cbo_subscription_overdue import run_cbo_subscription_overdue
    from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalBatch
    from uvse_api.domains.finance.policies.debit_limits import authorize_wallet_debit
    from uvse_api.domains.finance.subscriptions.models import (
        FinanceCboSubscriptionNotice,
        FinanceCboSubscriptionPayment,
        FinanceCboSubscriptionReceipt,
    )
    from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance

    (
        cbo_id,
        foundation_id,
        requester_id,
        reviewer_id,
        cbo_assignment_id,
        branch_assignment_id,
        wallet_id,
        obligation_id,
        due_at,
    ) = subscription_funding_case

    with Session(pg_engine) as session, session.begin():
        first = request_subscription_funding(
            session,
            obligation_id=obligation_id,
            cbo_id=cbo_id,
            requester_id=requester_id,
            assignment_id=cbo_assignment_id,
            amount_minor=175_000,
            request_id=uuid4(),
        )
        first_id = first.id
        assert first.state == "pending"
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and (balance.posted_minor, balance.held_minor) == (380_000, 0)

    with Session(pg_engine) as session, session.begin():
        reviewed = decide_subscription_funding(
            session,
            payment_id=first_id,
            cbo_id=cbo_id,
            reviewer_id=reviewer_id,
            assignment_id=branch_assignment_id,
            approve=True,
            request_id=uuid4(),
            environment="test",
        )
        assert reviewed.state == "held"
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and (balance.posted_minor, balance.held_minor) == (
            380_000,
            175_000,
        )
        assert session.get(FinanceCboSubscriptionReceipt, obligation_id) is None
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 1
        wallet = session.get(FinanceWallet, wallet_id)
        assert wallet is not None
        with pytest.raises(ValueError, match="finance_debit_daily_limit_exceeded"):
            authorize_wallet_debit(
                session, source=wallet, total_debit_minor=125_001, environment="staging"
            )
        with pytest.raises(ValueError, match="finance_cbo_subscription_overpayment"):
            request_subscription_funding(
                session,
                obligation_id=obligation_id,
                cbo_id=cbo_id,
                requester_id=requester_id,
                assignment_id=cbo_assignment_id,
                amount_minor=125_001,
                request_id=uuid4(),
            )

        cancelled = cancel_subscription_funding(
            session,
            payment_id=first_id,
            cbo_id=cbo_id,
            requester_id=requester_id,
            assignment_id=cbo_assignment_id,
            request_id=uuid4(),
        )
        assert cancelled.state == "cancelled"
        assert (balance.posted_minor, balance.held_minor) == (380_000, 0)
        first = request_subscription_funding(
            session,
            obligation_id=obligation_id,
            cbo_id=cbo_id,
            requester_id=requester_id,
            assignment_id=cbo_assignment_id,
            amount_minor=175_000,
            request_id=uuid4(),
        )
        first_id = first.id
        reviewed = decide_subscription_funding(
            session,
            payment_id=first_id,
            cbo_id=cbo_id,
            reviewer_id=reviewer_id,
            assignment_id=branch_assignment_id,
            approve=True,
            request_id=uuid4(),
            environment="staging",
        )
        assert reviewed.state == "held"

    protector = _subscription_protector()
    assert (
        run_cbo_subscription_overdue(
            pg_engine,
            protector,
            now=due_at + timedelta(days=7),
            limit=10,
        )
        == 1
    )
    with Session(pg_engine) as session:
        reminder = session.get(FinanceCboSubscriptionNotice, (obligation_id, "reminder"))
        assert reminder is not None and reminder.remaining_minor == 125_000

    with Session(pg_engine) as session, session.begin():
        second = request_subscription_funding(
            session,
            obligation_id=obligation_id,
            cbo_id=cbo_id,
            requester_id=requester_id,
            assignment_id=cbo_assignment_id,
            amount_minor=125_000,
            request_id=uuid4(),
        )
        final = decide_subscription_funding(
            session,
            payment_id=second.id,
            cbo_id=cbo_id,
            reviewer_id=reviewer_id,
            assignment_id=branch_assignment_id,
            approve=True,
            request_id=uuid4(),
            environment="test",
        )
        assert final.state == "settled"
        first = session.get(FinanceCboSubscriptionPayment, first_id)
        assert first is not None and first.state == "settled"
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and (balance.posted_minor, balance.held_minor) == (80_000, 0)
        receipt = session.get(FinanceCboSubscriptionReceipt, obligation_id)
        assert receipt is not None and receipt.amount_minor == 300_000
        account = session.get(FinanceAccount, receipt.foundation_subscription_account_id)
        assert account is not None and account.code == f"subscription:foundation:{foundation_id}"
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 2

    assert (
        run_cbo_subscription_overdue(
            pg_engine,
            protector,
            now=due_at + timedelta(days=14),
            limit=10,
        )
        == 0
    )


@pytest.mark.postgres
@pytest.mark.parametrize(
    ("blocked_at", "expires", "approve"),
    [
        ("balance", "payment", True),
        ("ledger", "reviewer", True),
        ("admission", "requester", True),
        ("identity", "payment", False),
    ],
)
def test_subscription_review_rechecks_expiry_after_blocking_locks(
    pg_engine,
    subscription_funding_case: SubscriptionFundingCase,
    monkeypatch: pytest.MonkeyPatch,
    blocked_at: str,
    expires: str,
    approve: bool,
) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from time import monotonic, sleep

    from sqlalchemy import func, select, text
    from sqlalchemy.orm import Session

    from uvse_api.api.journeys import finance_cbo_subscription_funding as funding
    from uvse_api.domains.audit.records.models import AuditRecord
    from uvse_api.domains.finance.holds.models import FinanceHold
    from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalBatch
    from uvse_api.domains.finance.ledger.service import ensure_account
    from uvse_api.domains.finance.policies.debit_limits import lock_wallet_debit_admission
    from uvse_api.domains.finance.subscriptions.models import (
        FinanceCboSubscriptionPayment,
        FinanceCboSubscriptionReceipt,
    )
    from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
    from uvse_api.domains.iam.identities.models import Identity
    from uvse_api.domains.organizations.models import AdminAssignment

    case = subscription_funding_case
    test_window = timedelta(seconds=3)
    if expires == "payment":
        monkeypatch.setattr(funding, "_APPROVAL_WINDOW", test_window)
    with Session(pg_engine) as session, session.begin():
        account_id = ensure_account(
            session,
            code=f"subscription:foundation:{case.foundation_id}",
            name="Foundation subscription funds",
            account_type="liability",
            normal_side="credit",
        )
        payment = funding.request_subscription_funding(
            session,
            obligation_id=case.obligation_id,
            cbo_id=case.cbo_id,
            requester_id=case.requester_id,
            assignment_id=case.cbo_assignment_id,
            amount_minor=300_000,
            request_id=uuid4(),
        )
        payment_id = payment.id
        expires_at = payment.expires_at
        if expires != "payment":
            expiring_id = (
                case.branch_assignment_id if expires == "reviewer" else case.cbo_assignment_id
            )
            assignment = session.get(AdminAssignment, expiring_id)
            assert assignment is not None
            database_time: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
            expires_at = database_time + test_window
            assignment.expires_at = expires_at

    decision_request_id = uuid4()

    def review() -> None:
        with Session(pg_engine) as session, session.begin():
            funding.decide_subscription_funding(
                session,
                payment_id=payment_id,
                cbo_id=case.cbo_id,
                reviewer_id=case.reviewer_id,
                assignment_id=case.branch_assignment_id,
                approve=approve,
                request_id=decision_request_id,
                environment="staging",
            )

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as blocker, blocker.begin():
            match blocked_at:
                case "balance":
                    assert (
                        blocker.get(FinanceWalletBalance, case.wallet_id, with_for_update=True)
                        is not None
                    )
                case "ledger":
                    assert blocker.get(FinanceAccount, account_id, with_for_update=True) is not None
                case "admission":
                    assert lock_wallet_debit_admission(blocker, case.wallet_id)
                case "identity":
                    assert blocker.get(Identity, case.reviewer_id, with_for_update=True) is not None
            blocker_pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            pending = executor.submit(review)
            with pg_engine.connect().execution_options(isolation_level="AUTOCOMMIT") as observer:
                observed_before_expiry = False
                deadline = monotonic() + 9
                while monotonic() < deadline:
                    waiting, clock = observer.execute(
                        text(
                            "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted "
                            "AND :blocker = ANY(pg_blocking_pids(pid))), clock_timestamp()"
                        ),
                        {"blocker": blocker_pid},
                    ).one()
                    observed_before_expiry |= waiting and clock < expires_at
                    if observed_before_expiry and waiting and clock >= expires_at:
                        break
                    assert not pending.done(), "the subscription review did not wait on its lock"
                    sleep(0.02)
                else:
                    pytest.fail("the review did not remain blocked through the database deadline")

        if expires == "payment":
            with pytest.raises(ValueError, match="^finance_cbo_subscription_payment_not_pending$"):
                pending.result(timeout=10)
        else:
            with pytest.raises(
                PermissionError, match="^finance_cbo_subscription_funding_access_denied$"
            ):
                pending.result(timeout=10)

    with Session(pg_engine) as session:
        persisted = session.get(FinanceCboSubscriptionPayment, payment_id)
        assert persisted is not None and persisted.state == "pending"
        assert persisted.hold_id is None and persisted.decision_audit_id is None
        assert session.scalar(select(func.count()).select_from(FinanceHold)) == 0
        assert session.get(FinanceCboSubscriptionReceipt, case.obligation_id) is None
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 1
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.request_id == decision_request_id)
            )
            == 0
        )
        balance = session.get(FinanceWalletBalance, case.wallet_id)
        assert balance is not None and (balance.posted_minor, balance.held_minor) == (380_000, 0)


@pytest.mark.postgres
def test_subscription_overdue_worker_uses_policy_timing_and_recipient_scope(pg_engine) -> None:
    from concurrent.futures import ThreadPoolExecutor

    from conftest import migration_config
    from sqlalchemy import func, select, text
    from sqlalchemy.exc import DBAPIError
    from sqlalchemy.orm import Session

    from alembic import command
    from uvse_api.api.journeys.finance_cbo_subscription_overdue import run_cbo_subscription_overdue
    from uvse_api.api.journeys.finance_cbo_subscription_worker import run_cbo_subscription_scheduler
    from uvse_api.domains.finance.holds.models import FinanceHold
    from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
    from uvse_api.domains.finance.policies.service import (
        create_cbo_subscription_policy_draft,
        publish_cbo_subscription_policy,
    )
    from uvse_api.domains.finance.subscriptions.schedule import advance_cbo_subscription_period
    from uvse_api.domains.iam.identities.service import create_identity
    from uvse_api.domains.notifications.delivery.models import EmailDelivery
    from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
    from uvse_api.domains.organizations.models import AdminAssignment
    from uvse_api.domains.organizations.service import SqlOrganizationAuthority

    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        starts_at = now + timedelta(hours=2)
        foundation, cbo = _create_cbo(session, name="OverdueNotices", created_at=starts_at)
        branch_id = cbo.parent_id
        assert branch_id is not None
        administrators = {}
        for role, organization_id, kind in (
            ("foundation_admin", foundation.id, "foundation"),
            ("branch_admin", branch_id, "branch"),
            ("cbo_admin", cbo.id, "cbo"),
        ):
            user = create_identity(session, email=f"overdue-{role}@example.com", request_id=uuid4())
            user.status = "active"
            user.activated_at = now
            administrators[role] = user.id
            session.add(
                AdminAssignment(
                    user_id=user.id,
                    organization_id=organization_id,
                    scope_kind=kind,
                    role=role,
                    state="active",
                    starts_at=now,
                )
            )
        authority = SqlOrganizationAuthority(session)
        scope = authority.scope(foundation.id)
        assert scope is not None
        policy = create_cbo_subscription_policy_draft(
            session,
            authority=authority,
            foundation_scope=scope,
            expected_version=0,
            amount_minor=300_000,
            period_months=4,
            reminder_after_days=7,
            escalation_after_days=14,
            rationale="Synthetic overdue rules for PostgreSQL acceptance.",
            effective_at=now + timedelta(hours=1),
            actor_id=administrators["foundation_admin"],
            request_id=uuid4(),
        )
        publish_cbo_subscription_policy(
            session,
            policy_id=policy.id,
            foundation_organization_id=foundation.id,
            expected_version=1,
            actor_id=administrators["foundation_admin"],
            request_id=uuid4(),
        )
        cbo_id = cbo.id
        due = advance_cbo_subscription_period(starts_at, period_months=4, periods=1)

    protector = _subscription_protector()
    assert run_cbo_subscription_scheduler(pg_engine, protector, now=due, limit=5) == 1
    assert (
        run_cbo_subscription_overdue(
            pg_engine,
            protector,
            now=due + timedelta(days=7, microseconds=-1),
            limit=5,
        )
        == 0
    )
    target = due + timedelta(days=7)
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(
            executor.map(
                lambda _: run_cbo_subscription_overdue(pg_engine, protector, now=target, limit=5),
                range(2),
            )
        )
    assert sum(results) == 1
    assert run_cbo_subscription_overdue(pg_engine, protector, now=target, limit=5) == 0
    target = due + timedelta(days=14)
    assert run_cbo_subscription_overdue(pg_engine, protector, now=target, limit=5) == 1
    assert run_cbo_subscription_overdue(pg_engine, protector, now=target, limit=5) == 0

    with Session(pg_engine) as session:
        notices = {
            row.notice_kind: (row.recipient_id, row.organization_id, row.audit_record_id)
            for row in session.scalars(select(NotificationInboxItem))
        }
        reminder = notices["finance.cbo_subscription.overdue_reminder"]
        escalation = notices["finance.cbo_subscription.overdue_escalation"]
        assert reminder[:2] == (administrators["cbo_admin"], cbo_id)
        assert escalation[:2] == (administrators["branch_admin"], branch_id)
        assert reminder[2] != escalation[2]
        assert session.scalar(select(func.count()).select_from(EmailDelivery)) == 3
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 0
        assert session.scalar(select(func.count()).select_from(FinanceHold)) == 0

        with pytest.raises(DBAPIError, match="subscription notice evidence is immutable"):
            with session.begin_nested():
                session.execute(
                    text("UPDATE uvse_finance_cbo_subscription_notice SET remaining_minor = 1")
                )

    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        with pytest.raises(RuntimeError, match="subscription notice evidence must be retained"):
            command.downgrade(config, "0090_cbo_subscription_funding")
