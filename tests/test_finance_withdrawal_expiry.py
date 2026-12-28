"""Expire a proven ordinary withdrawal reservation only before provider dispatch."""

from concurrent.futures import ThreadPoolExecutor
from secrets import token_urlsafe
from time import monotonic, sleep
from typing import Literal
from uuid import UUID

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.orm import Session, sessionmaker
from test_finance_emergency_review import PaymentFixture, _payment
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_provider_payout_costs import _AcceptedProvider, _requested_payout
from test_finance_provider_payout_costs import (
    configured_sandbox_payout as configured_sandbox_payout,
)
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.api.journeys.finance_payouts import dispatch_next_payout
from uvse_api.api.journeys.finance_request_expiry import expire_pending_finance_requests
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.holds.service import create_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.policies.models import FinanceQuote
from uvse_api.domains.finance.requests.models import (
    FinancePayoutIntent,
    FinanceProviderEvent,
    FinanceRequest,
)
from uvse_api.domains.finance.wallets.destinations import record_sandbox_withdrawal_destination
from uvse_api.domains.finance.wallets.models import (
    FinanceWalletBalance,
    FinanceWithdrawalDestination,
)
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.infrastructure.outbox.models import OutboxEvent
from uvse_api.integrations.payments.providers import PayoutAcceptance, WithdrawalInstruction

pytestmark = [pytest.mark.postgres, pytest.mark.usefixtures("configured_sandbox_payout")]


class _NoDispatch(_AcceptedProvider):
    def initiate_payout(self, instruction: WithdrawalInstruction) -> PayoutAcceptance:
        pytest.fail("An ineligible synthetic payout reached the dispatch provider")


def _record_dispatch_evidence(session: Session, request_id: UUID) -> None:
    request = session.get_one(FinanceRequest, request_id)
    append_audit(
        session,
        actor_type="system",
        action="finance.withdrawal.dispatch_started",
        resource_type="finance_request",
        resource_id=request.id,
        scope_id=request.source_organization_id,
        request_id=request.id,
        outcome="success",
        details={"purpose": "mpesa_withdrawal_dispatch"},
    )


def _publish_short_ttl(setup: Setup, engine: Engine, *, seconds: int = 4) -> None:
    _add_recent_totp_proof(engine, setup.admin_headers)
    draft = setup.client.post(
        "/api/v1/admin/finance/policies/approval/drafts",
        headers=setup.admin_headers,
        json={
            "expected_version": 1,
            "approval_ttl_seconds": seconds,
            "tiers": [{"minimum_amount_minor": 0, "additional_approvals": 0}],
        },
    )
    assert draft.status_code == 201, draft.text
    published = setup.client.post(
        f"/api/v1/admin/finance/policies/approval/{draft.json()['policy_id']}/publish",
        headers=setup.admin_headers,
        json={"expected_version": 2},
    )
    assert published.status_code == 200, published.text


def _wait_until_due(engine: Engine, request_id: UUID) -> None:
    with Session(engine) as session:
        row = session.get_one(FinanceRequest, request_id)
        now = session.execute(select(func.clock_timestamp())).scalar_one()
    sleep(max(0, (row.expires_at - now).total_seconds()) + 0.025)


def _hold(session: Session, request_id: UUID) -> FinanceHold:
    return session.scalars(
        select(FinanceHold).where(
            FinanceHold.source_type == "finance.request", FinanceHold.source_id == request_id
        )
    ).one()


def test_expiry_ends_never_dispatched_withdrawal_and_releases_only_its_hold(
    setup: Setup, pg_engine: Engine
) -> None:
    _publish_short_ttl(setup, pg_engine)
    payout_id, wallet_id, request_id, _ = _requested_payout(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        unrelated = create_hold(
            session,
            wallet_id=wallet_id,
            source_type="test.expiry.unrelated",
            source_id=payout_id,
            amount_minor=300,
        ).id
        assert session.get_one(FinanceWalletBalance, wallet_id).held_minor == 102_300
        journals = session.scalar(select(func.count()).select_from(FinanceJournalBatch))
    assert expire_pending_finance_requests(pg_engine, setup.crypto) == 0
    _wait_until_due(pg_engine, request_id)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with Session(pg_engine) as blocker, blocker.begin():
            blocker.get_one(FinanceRequest, request_id, with_for_update=True)
            assert (
                pool.submit(expire_pending_finance_requests, pg_engine, setup.crypto).result(
                    timeout=4
                )
                == 0
            )
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(expire_pending_finance_requests, pg_engine, setup.crypto, limit=1)
        second = pool.submit(expire_pending_finance_requests, pg_engine, setup.crypto, limit=1)
        assert sorted((first.result(timeout=8), second.result(timeout=8))) == [0, 1]

    assert dispatch_next_payout(sessionmaker(pg_engine), _NoDispatch(), setup.crypto) is None
    assert expire_pending_finance_requests(pg_engine, setup.crypto) == 0
    with Session(pg_engine) as session:
        request = session.get_one(FinanceRequest, request_id)
        assert request.state == "expired" and request.revision == 2
        assert request.journal_batch_id is None and request.settled_at is None
        intent = session.get_one(FinancePayoutIntent, payout_id)
        assert intent.state == "cancelled" and intent.revision == 2
        assert intent.failure_code == "request_expired_before_dispatch"
        assert intent.dispatch_attempts == 0 and intent.dispatch_started_at is None
        assert intent.created_audit_id == request.created_audit_id
        assert intent.settled_audit_id == request.settled_audit_id
        hold = _hold(session, request_id)
        assert hold.state == "expired" and hold.finalized_at is not None
        assert hold.amount_minor == 102_000 and hold.wallet_id == wallet_id
        assert session.get_one(FinanceHold, unrelated).state == "active"
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (200_000, 300)
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journals
        audit = session.scalars(
            select(AuditRecord).where(
                AuditRecord.action == "finance.withdrawal.expired",
                AuditRecord.resource_id == request_id,
            )
        ).one()
        assert audit.id == request.settled_audit_id and audit.actor_type == "system"
        inbox = session.scalars(
            select(NotificationInboxItem).where(NotificationInboxItem.audit_record_id == audit.id)
        ).one()
        assert inbox.recipient_id == request.requester_id and inbox.audience == "client"
        assert inbox.notice_kind == "finance.withdrawal.expired"
        email = session.scalars(
            select(EmailDelivery)
            .join(OutboxEvent, OutboxEvent.id == EmailDelivery.outbox_id)
            .where(OutboxEvent.audit_record_id == audit.id)
        ).one()
        assert (email.template, email.state) == ("notification", "queued")


@pytest.mark.parametrize(
    "condition",
    [
        "dispatching",
        "hold_mismatch",
        "projection_drift",
        "provider_evidence",
        "dispatch_audit",
        "provider_reference",
    ],
)
def test_expiry_retains_funds_when_non_dispatch_and_exact_reservation_are_unproven(
    setup: Setup,
    pg_engine: Engine,
    condition: Literal[
        "dispatching",
        "hold_mismatch",
        "projection_drift",
        "provider_evidence",
        "dispatch_audit",
        "provider_reference",
    ],
) -> None:
    _publish_short_ttl(setup, pg_engine)
    payout_id, wallet_id, request_id, _ = _requested_payout(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        if condition == "hold_mismatch":
            _hold(session, request_id).amount_minor = 1000
        elif condition == "projection_drift":
            session.get_one(FinanceWalletBalance, wallet_id).held_minor += 50
        elif condition == "provider_evidence":
            request = session.get_one(FinanceRequest, request_id)
            session.add(
                FinanceProviderEvent(
                    payout_intent_id=payout_id,
                    provider_key="mpesa_daraja_b2c",
                    event_digest="d" * 64,
                    body_digest="1" * 64,
                    event_kind="result",
                    outcome_code="awaiting_result",
                    audit_record_id=request.created_audit_id,
                )
            )
        elif condition == "dispatch_audit":
            _record_dispatch_evidence(session, request_id)
        elif condition == "provider_reference":
            intent = session.get_one(FinancePayoutIntent, payout_id)
            intent.originator_conversation_id = "retained-synthetic-reference"

    def assert_preserved() -> None:
        assert expire_pending_finance_requests(pg_engine, setup.crypto) == 0
        with Session(pg_engine) as session:
            request = session.get_one(FinanceRequest, request_id)
            assert request.state == ("processing" if condition == "dispatching" else "approved")
            assert request.settled_at is None and request.journal_batch_id is None
            assert _hold(session, request_id).state == "active"
            balance = session.get_one(FinanceWalletBalance, wallet_id)
            assert balance.posted_minor == 200_000
            assert balance.held_minor == (102_050 if condition == "projection_drift" else 102_000)
            assert (
                session.scalar(
                    select(AuditRecord.id).where(AuditRecord.action == "finance.withdrawal.expired")
                )
                is None
            )

    if condition == "dispatching":

        class DispatchInProgress(_AcceptedProvider):
            def initiate_payout(self, instruction: WithdrawalInstruction) -> PayoutAcceptance:
                _wait_until_due(pg_engine, request_id)
                with Session(pg_engine) as session:
                    intent = session.get_one(FinancePayoutIntent, payout_id)
                    assert intent.state == "dispatching" and intent.dispatch_attempts == 1
                assert_preserved()
                return super().initiate_payout(instruction)

        assert (
            dispatch_next_payout(sessionmaker(pg_engine), DispatchInProgress(), setup.crypto)
            == payout_id
        )
    else:
        assert dispatch_next_payout(sessionmaker(pg_engine), _NoDispatch(), setup.crypto) is None
        _wait_until_due(pg_engine, request_id)
    assert_preserved()


@pytest.mark.parametrize("blocked_row", ["request", "destination"])
def test_dispatch_rechecks_deadline_after_waiting_on_a_row(
    setup: Setup, pg_engine: Engine, blocked_row: Literal["request", "destination"]
) -> None:
    _publish_short_ttl(setup, pg_engine, seconds=6)
    payout_id, wallet_id, request_id, _ = _requested_payout(setup, pg_engine)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with Session(pg_engine) as blocker, blocker.begin():
            blocker_pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            request = blocker.get_one(
                FinanceRequest, request_id, with_for_update=blocked_row == "request"
            )
            if blocked_row == "destination":
                destination = blocker.get_one(
                    FinanceQuote, request.quote_id
                ).withdrawal_destination_id
                assert destination is not None
                blocker.get_one(FinanceWithdrawalDestination, destination, with_for_update=True)
            dispatch = pool.submit(
                dispatch_next_payout, sessionmaker(pg_engine), _NoDispatch(), setup.crypto
            )
            deadline = monotonic() + 4.0
            with Session(pg_engine) as observer:
                while True:
                    # The worker can connect after the observer's first activity snapshot.
                    observer.execute(text("SELECT pg_stat_clear_snapshot()"))
                    if observer.scalar(
                        text("""
                            SELECT EXISTS (
                                SELECT 1 FROM pg_stat_activity
                                WHERE datname = current_database()
                                AND :blocker = ANY(pg_blocking_pids(pid))
                            )
                        """),
                        {"blocker": blocker_pid},
                    ):
                        break
                    if dispatch.done():
                        dispatch.result()
                        pytest.fail(f"Dispatch completed before waiting for the {blocked_row} row")
                    assert monotonic() < deadline, "Dispatch did not wait for the test lock"
                    sleep(0.025)
            _wait_until_due(pg_engine, request_id)
        assert dispatch.result(timeout=4) is None
    with Session(pg_engine) as session:
        request = session.get_one(FinanceRequest, request_id)
        intent = session.get_one(FinancePayoutIntent, payout_id)
        assert request.state == "approved" and intent.state == "ready"
        assert intent.dispatch_attempts == 0 and intent.dispatch_started_at is None
        assert _hold(session, request_id).state == "active"
        assert session.get_one(FinanceWalletBalance, wallet_id).held_minor == 102_000
    assert expire_pending_finance_requests(pg_engine, setup.crypto) == 1


def _pending_group_withdrawals(setup: Setup, engine: Engine) -> tuple[PaymentFixture, UUID, UUID]:
    fixture = _payment(setup, engine)
    phone = "+254712345678"
    with Session(engine) as session, session.begin():
        record_sandbox_withdrawal_destination(
            session, setup.crypto, wallet_id=fixture.source_wallet, phone=phone
        )

    def pending() -> UUID:
        quote = setup.client.post(
            "/api/v1/client/finance/quotes",
            headers={**fixture.requester, "Idempotency-Key": token_urlsafe(24)},
            json={
                "operation": "withdrawal",
                "source_wallet_id": str(fixture.source_wallet),
                "amount_minor": "1000",
                "recipient_phone": phone,
            },
        )
        assert quote.status_code == 201, quote.text
        response = setup.client.post(
            "/api/v1/client/finance/requests",
            headers={**fixture.requester, "Idempotency-Key": token_urlsafe(24)},
            json={"quote_id": quote.json()["quote_id"], "wallet_pin": "123456"},
        )
        assert response.status_code == 201, response.text
        assert response.json()["state"] == "pending_approval"
        return UUID(response.json()["request_id"])

    return fixture, pending(), pending()


@pytest.mark.parametrize("entry", ["worker", "client", "admin", "decision"])
def test_pending_withdrawal_expiry_uses_the_same_proof_in_worker_and_http(
    setup: Setup,
    pg_engine: Engine,
    entry: Literal["worker", "client", "admin", "decision"],
) -> None:
    _publish_short_ttl(setup, pg_engine)
    fixture, normal, disputed = _pending_group_withdrawals(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        _record_dispatch_evidence(session, disputed)
    _wait_until_due(pg_engine, disputed)

    if entry == "worker":
        assert expire_pending_finance_requests(pg_engine, setup.crypto) == 1
    elif entry == "client":
        response = setup.client.get("/api/v1/client/finance/requests", headers=fixture.requester)
        assert response.status_code == 200, response.text
        states = {row["request_id"]: row["state"] for row in response.json()["items"]}
        assert states[str(normal)] == "expired" and states[str(disputed)] == "pending_approval"
    elif entry == "admin":
        response = setup.client.get(
            "/api/v1/admin/finance/requests",
            params={"organization_id": str(fixture.scope_id)},
            headers=fixture.ordinary_reviewer,
        )
        assert response.status_code == 200, response.text
        assert not response.json()["items"]
    else:
        response = setup.client.post(
            f"/api/v1/admin/finance/requests/{disputed}/decision",
            headers={**fixture.ordinary_reviewer, "Idempotency-Key": token_urlsafe(24)},
            json={"approve": True},
        )
        assert (
            response.status_code == 409
            and response.json()["error"]["code"] == "finance_request_not_pending"
        )
        response = setup.client.post(
            f"/api/v1/admin/finance/requests/{normal}/decision",
            headers={**fixture.ordinary_reviewer, "Idempotency-Key": token_urlsafe(24)},
            json={"approve": True},
        )
        assert response.status_code == 200, response.text
        assert response.json()["request"]["state"] == "expired"

    with Session(pg_engine) as session:
        before, blocked = [
            session.get_one(FinanceRequest, request_id) for request_id in (normal, disputed)
        ]
        assert before.state == "expired" and before.settled_audit_id is not None
        assert blocked.state == "pending_approval" and blocked.settled_audit_id is None
        intent_states = dict(
            session.execute(
                select(FinancePayoutIntent.request_id, FinancePayoutIntent.state).where(
                    FinancePayoutIntent.request_id.in_((normal, disputed))
                )
            ).all()
        )
        assert intent_states == {normal: "cancelled", disputed: "ready"}
        assert (
            _hold(session, normal).state == "expired" and _hold(session, disputed).state == "active"
        )
        balance = session.get_one(FinanceWalletBalance, fixture.source_wallet)
        assert (balance.posted_minor, balance.held_minor) == (10_000, 1000)
        audit = session.get_one(AuditRecord, before.settled_audit_id)
        assert audit.action == "finance.withdrawal.expired"
        assert audit.actor_type == ("user" if entry == "decision" else "system")
        notice = session.scalars(
            select(NotificationInboxItem).where(NotificationInboxItem.audit_record_id == audit.id)
        ).one()
        assert (
            notice.notice_kind == "finance.withdrawal.expired"
            and notice.recipient_id == fixture.requester_id
        )


@pytest.mark.parametrize("entry", ["cancel_pending", "cancel_approved", "reject"])
def test_withdrawal_cancellation_and_rejection_require_untouched_exact_custody(
    setup: Setup,
    pg_engine: Engine,
    entry: Literal["cancel_pending", "cancel_approved", "reject"],
) -> None:
    fixture, normal, disputed = _pending_group_withdrawals(setup, pg_engine)

    def decide(request_id: UUID, *, approve: bool):
        return setup.client.post(
            f"/api/v1/admin/finance/requests/{request_id}/decision",
            headers={**fixture.ordinary_reviewer, "Idempotency-Key": token_urlsafe(24)},
            json={"approve": approve, "reason": "Synthetic withdrawal review"},
        )

    def cancel(request_id: UUID):
        return setup.client.post(
            f"/api/v1/client/finance/requests/{request_id}/cancel",
            headers={**fixture.requester, "Idempotency-Key": token_urlsafe(24)},
        )

    if entry == "cancel_approved":
        for request_id in (normal, disputed):
            approved = decide(request_id, approve=True)
            assert approved.status_code == 200, approved.text
            assert approved.json()["request"]["state"] == "approved"

    with Session(pg_engine) as session, session.begin():
        _record_dispatch_evidence(session, disputed)
    if entry == "reject":
        denial = decide(disputed, approve=False)
        assert denial.status_code == 409, denial.text
        assert denial.json()["error"]["code"] == "finance_request_not_pending"
        accepted = decide(normal, approve=False)
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["request"]["state"] == "rejected"
        action = "finance.withdrawal.rejected"
    else:
        denial = cancel(disputed)
        assert denial.status_code == 409, denial.text
        assert denial.json()["error"]["code"] == "finance_request_not_cancellable"
        accepted = cancel(normal)
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["state"] == "cancelled"
        action = "finance.withdrawal.cancelled"

    with Session(pg_engine) as session:
        assert (
            _hold(session, normal).state == "released"
            and _hold(session, disputed).state == "active"
        )
        balance = session.get_one(FinanceWalletBalance, fixture.source_wallet)
        assert (balance.posted_minor, balance.held_minor) == (10_000, 1000)
        intent_states = dict(
            session.execute(
                select(FinancePayoutIntent.request_id, FinancePayoutIntent.state).where(
                    FinancePayoutIntent.request_id.in_((normal, disputed))
                )
            ).all()
        )
        assert intent_states == {normal: "cancelled", disputed: "ready"}
        assert session.get_one(FinanceRequest, disputed).state == (
            "approved" if entry == "cancel_approved" else "pending_approval"
        )
        audit = session.scalars(select(AuditRecord).where(AuditRecord.action == action)).one()
        assert audit.resource_id == normal
