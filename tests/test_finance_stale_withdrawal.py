"""Keep a durable one-shot withdrawal and its reservation safe after worker loss."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Literal
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.orm import Session, sessionmaker
from test_finance_provider_corrections import _status_callback, _status_result
from test_finance_provider_payout_costs import _AcceptedProvider, _requested_payout
from test_finance_provider_payout_costs import (
    configured_sandbox_payout as configured_sandbox_payout,
)
from test_finance_withdrawal_expiry import _hold, _NoDispatch
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_provider_correction_evidence
from uvse_api.api.journeys.finance_payouts import (
    CallbackResult,
    dispatch_next_payout,
    provider_event_digest,
    recover_stale_withdrawal_dispatches,
    settle_verified_payout,
)
from uvse_api.api.journeys.finance_request_expiry import expire_pending_finance_requests
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.reconciliation.models import FinanceProviderCorrection
from uvse_api.domains.finance.requests.models import (
    FinancePayoutIntent,
    FinanceProviderEvent,
    FinanceRequest,
    FinanceStatusQuery,
)
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.notifications.delivery.models import EmailDelivery
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.infrastructure.outbox.models import OutboxEvent
from uvse_api.integrations.payments.providers import (
    PayoutAcceptance,
    ProviderOperationError,
    WithdrawalInstruction,
)

pytestmark = [pytest.mark.postgres, pytest.mark.usefixtures("configured_sandbox_payout")]


class _WorkerStopped(SystemExit):
    pass


class _InterruptedHandoff(_AcceptedProvider):
    def initiate_payout(self, instruction: WithdrawalInstruction) -> PayoutAcceptance:
        assert instruction.amount_minor == 100_000
        raise _WorkerStopped


def _age_handoff(engine: Engine, payout_id: UUID) -> None:
    with Session(engine) as session, session.begin():
        intent = session.get_one(FinancePayoutIntent, payout_id)
        assert intent.state == "dispatching" and intent.dispatch_attempts == 1
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        intent.dispatch_started_at = now - timedelta(minutes=6)


def _provider_result(
    setup: Setup,
    engine: Engine,
    payout_id: UUID,
    *,
    pending: bool = False,
    failed: bool = False,
) -> str:
    with Session(engine) as session, session.begin():
        intent = session.get_one(FinancePayoutIntent, payout_id, with_for_update=True)
        row = session.get_one(FinanceRequest, intent.request_id, with_for_update=True)
        receipt = None if pending or failed else "STALE-WITHDRAWAL-RECEIPT-01"
        result = CallbackResult(
            1 if pending else 0,
            17 if failed else 0,
            "cost-test-originator",
            "cost-test-conversation",
            receipt,
            None if pending or failed else 100_000,
            receipt,
        )
        return settle_verified_payout(
            session,
            setup.crypto,
            intent=intent,
            row=row,
            result=result,
            event_digest=provider_event_digest(payout_id, result),
            body_digest=("1" if pending else "3" if failed else "2") * 64,
            now=session.execute(select(func.clock_timestamp())).scalar_one(),
            request_id=uuid4(),
        )


def test_stale_withdrawal_recovery_is_single_and_preserves_exact_custody(
    setup: Setup, pg_engine: Engine
) -> None:
    sessions = sessionmaker(pg_engine)
    payout_id, wallet_id, request_id, _ = _requested_payout(setup, pg_engine)
    with pytest.raises(_WorkerStopped):
        dispatch_next_payout(sessions, _InterruptedHandoff(), setup.crypto)
    assert recover_stale_withdrawal_dispatches(sessions, setup.crypto) == 0
    _age_handoff(pg_engine, payout_id)

    with Session(pg_engine) as session:
        held = _hold(session, request_id)
        hold_snapshot = (held.id, held.wallet_id, held.amount_minor, held.expires_at)
        started_at = session.get_one(FinancePayoutIntent, payout_id).dispatch_started_at
        journals = session.scalar(select(func.count()).select_from(FinanceJournalBatch))

    with ThreadPoolExecutor(max_workers=2) as pool:
        with Session(pg_engine) as blocker, blocker.begin():
            blocker.get_one(FinanceRequest, request_id, with_for_update=True)
            assert (
                pool.submit(
                    recover_stale_withdrawal_dispatches, sessions, setup.crypto, limit=1
                ).result(timeout=5)
                == 0
            )
        winners = [
            pool.submit(recover_stale_withdrawal_dispatches, sessions, setup.crypto, limit=1)
            for _ in range(2)
        ]
        assert sorted(winner.result(timeout=8) for winner in winners) == [0, 1]

    assert recover_stale_withdrawal_dispatches(sessions, setup.crypto) == 0
    assert expire_pending_finance_requests(pg_engine, setup.crypto) == 0
    assert dispatch_next_payout(sessions, _NoDispatch(), setup.crypto) is None
    with Session(pg_engine) as session:
        intent = session.get_one(FinancePayoutIntent, payout_id)
        row = session.get_one(FinanceRequest, request_id)
        assert intent.state == row.state == "needs_reconciliation"
        assert (intent.dispatch_attempts, intent.dispatch_started_at) == (1, started_at)
        assert intent.failure_code == "provider_dispatch_stale"
        assert intent.settled_audit_id is row.settled_audit_id is row.journal_batch_id is None
        held = _hold(session, request_id)
        assert (held.id, held.wallet_id, held.amount_minor, held.expires_at) == hold_snapshot
        assert held.state == "active" and held.finalized_at is None
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (200_000, 102_000)
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journals
        audit = session.scalars(
            select(AuditRecord).where(
                AuditRecord.action == "finance.withdrawal.reconciliation_required",
                AuditRecord.resource_type == "finance_request",
                AuditRecord.resource_id == request_id,
            )
        ).one()
        assert (audit.actor_type, audit.outcome) == ("system", "success")
        assert audit.details["reason_code"] == "provider_dispatch_stale"
        inbox = session.scalars(
            select(NotificationInboxItem).where(NotificationInboxItem.audit_record_id == audit.id)
        ).one()
        assert (inbox.audience, inbox.recipient_id, inbox.notice_kind) == (
            "client",
            row.requester_id,
            "finance.withdrawal.reconciliation",
        )
        delivery = session.scalars(
            select(EmailDelivery)
            .join(OutboxEvent, OutboxEvent.id == EmailDelivery.outbox_id)
            .where(OutboxEvent.audit_record_id == audit.id)
        ).one()
        assert (delivery.template, delivery.state) == ("notification", "queued")


@pytest.mark.parametrize("order", ["acceptance_then_result", "result_then_acceptance", "conflict"])
def test_recovered_withdrawal_acceptance_keeps_reconciliation_and_never_overwrites(
    setup: Setup,
    pg_engine: Engine,
    order: Literal["acceptance_then_result", "result_then_acceptance", "conflict"],
) -> None:
    sessions = sessionmaker(pg_engine)
    payout_id, wallet_id, request_id, _ = _requested_payout(setup, pg_engine)

    class _DelayedProvider(_AcceptedProvider):
        def initiate_payout(self, instruction: WithdrawalInstruction) -> PayoutAcceptance:
            acceptance = super().initiate_payout(instruction)
            _age_handoff(pg_engine, payout_id)
            assert recover_stale_withdrawal_dispatches(sessions, setup.crypto) == 1
            if order == "conflict":
                with Session(pg_engine) as session, session.begin():
                    intent = session.get_one(FinancePayoutIntent, payout_id)
                    intent.originator_conversation_id = "retained-provider-originator"
                    intent.conversation_id = "retained-provider-conversation"
            if order != "acceptance_then_result":
                assert (
                    _provider_result(setup, pg_engine, payout_id, pending=True)
                    == "needs_reconciliation"
                )
            if order == "result_then_acceptance":
                assert _provider_result(setup, pg_engine, payout_id) == "settled"
            return acceptance

    assert dispatch_next_payout(sessions, _DelayedProvider(), setup.crypto) == payout_id
    assert dispatch_next_payout(sessions, _NoDispatch(), setup.crypto) is None

    with Session(pg_engine) as session:
        intent = session.get_one(FinancePayoutIntent, payout_id)
        row = session.get_one(FinanceRequest, request_id)
        hold = _hold(session, request_id)
        assert intent.dispatch_attempts == 1
        if order == "conflict":
            assert intent.originator_conversation_id == "retained-provider-originator"
            assert intent.conversation_id == "retained-provider-conversation"
        else:
            assert intent.originator_conversation_id == "cost-test-originator"
            assert intent.conversation_id == "cost-test-conversation"
        if order == "result_then_acceptance":
            assert (intent.state, row.state, hold.state) == ("settled", "posted", "consumed")
        else:
            assert intent.state == row.state == "needs_reconciliation"
            assert intent.failure_code == "provider_dispatch_stale"
            assert hold.state == "active" and hold.finalized_at is None

    if order == "conflict":
        return
    if order == "acceptance_then_result":
        assert _provider_result(setup, pg_engine, payout_id) == "settled"
    assert _provider_result(setup, pg_engine, payout_id) == "duplicate"
    with Session(pg_engine) as session:
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (98_000, 0)
        batch = session.scalars(
            select(FinanceJournalBatch).where(
                FinanceJournalBatch.source_type == "finance.withdrawal",
                FinanceJournalBatch.source_id == request_id,
            )
        ).one()
        assert batch.id == session.get_one(FinanceRequest, request_id).journal_batch_id


def test_pending_result_without_acceptance_remains_recoverable_and_terminal_failure_keeps_hold(
    setup: Setup, pg_engine: Engine
) -> None:
    sessions = sessionmaker(pg_engine)
    payout_id, wallet_id, request_id, _ = _requested_payout(setup, pg_engine)

    class _PendingWithoutAcceptance(_AcceptedProvider):
        def initiate_payout(self, instruction: WithdrawalInstruction) -> PayoutAcceptance:
            assert instruction.request_id == str(request_id)
            assert _provider_result(setup, pg_engine, payout_id, pending=True) == "processing"
            raise _WorkerStopped

    with pytest.raises(_WorkerStopped):
        dispatch_next_payout(sessions, _PendingWithoutAcceptance(), setup.crypto)
    _age_handoff(pg_engine, payout_id)
    assert recover_stale_withdrawal_dispatches(sessions, setup.crypto) == 1

    # Direct callback behavior with the separate sandbox correction option off.
    assert _provider_result(setup, pg_engine, payout_id, failed=True) == "needs_reconciliation"
    assert _provider_result(setup, pg_engine, payout_id, failed=True) == "duplicate"
    assert dispatch_next_payout(sessions, _NoDispatch(), setup.crypto) is None
    with Session(pg_engine) as session:
        intent = session.get_one(FinancePayoutIntent, payout_id)
        row = session.get_one(FinanceRequest, request_id)
        assert intent.state == row.state == "needs_reconciliation"
        assert intent.failure_code == "provider_dispatch_stale" and intent.dispatch_attempts == 1
        assert intent.originator_conversation_id == "cost-test-originator"
        assert intent.conversation_id == "cost-test-conversation"
        assert row.settled_audit_id is None and row.journal_batch_id is None
        hold = _hold(session, request_id)
        assert hold.state == "active" and hold.finalized_at is None
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (200_000, 102_000)


def test_withdrawal_rejection_after_a_pending_callback_keeps_the_reservation(
    setup: Setup, pg_engine: Engine
) -> None:
    sessions = sessionmaker(pg_engine)
    payout_id, wallet_id, request_id, _ = _requested_payout(setup, pg_engine)

    class _RejectedAfterPending(_AcceptedProvider):
        def initiate_payout(self, instruction: WithdrawalInstruction) -> PayoutAcceptance:
            assert instruction.request_id == str(request_id)
            assert _provider_result(setup, pg_engine, payout_id, pending=True) == "processing"
            raise ProviderOperationError("provider_rejected")

    assert dispatch_next_payout(sessions, _RejectedAfterPending(), setup.crypto) == payout_id
    assert dispatch_next_payout(sessions, _NoDispatch(), setup.crypto) is None
    with Session(pg_engine) as session:
        intent = session.get_one(FinancePayoutIntent, payout_id)
        row = session.get_one(FinanceRequest, request_id)
        assert intent.state == row.state == "needs_reconciliation"
        assert intent.failure_code == "provider_rejection_after_pending"
        assert intent.dispatch_attempts == 1 and row.journal_batch_id is None
        hold = _hold(session, request_id)
        assert hold.state == "active" and hold.finalized_at is None
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (200_000, 102_000)


def test_recovered_withdrawal_failed_status_query_keeps_hold_outside_correction_sandbox(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_provider_correction_evidence, "enabled", lambda _: False)
    sessions = sessionmaker(pg_engine)
    payout_id, wallet_id, request_id, member = _requested_payout(setup, pg_engine)

    class _RecoveredBeforeAcceptance(_AcceptedProvider):
        def initiate_payout(self, instruction: WithdrawalInstruction) -> PayoutAcceptance:
            acceptance = super().initiate_payout(instruction)
            _age_handoff(pg_engine, payout_id)
            assert recover_stale_withdrawal_dispatches(sessions, setup.crypto) == 1
            return acceptance

    assert dispatch_next_payout(sessions, _RecoveredBeforeAcceptance(), setup.crypto) == payout_id
    first = _status_callback(setup, pg_engine, payout_id, request_id, member)
    incomplete = _status_result(status="Completed", extra_parameters=(("Amount", "1000.00"),))
    assert setup.client.post(first, json=incomplete).status_code == 200
    with Session(pg_engine) as session:
        intent = session.get_one(FinancePayoutIntent, payout_id)
        assert intent.failure_code == "status_result_mismatch"
    later = _status_callback(setup, pg_engine, payout_id, request_id, member, query_suffix="-later")
    for _ in range(2):
        assert (
            setup.client.post(later, json=_status_result(query_suffix="-later")).status_code == 200
        )

    with Session(pg_engine) as session:
        intent = session.get_one(FinancePayoutIntent, payout_id)
        row = session.get_one(FinanceRequest, request_id)
        assert intent.state == row.state == "needs_reconciliation"
        assert intent.failure_code == "status_result_mismatch"
        assert intent.dispatch_attempts == 1 and row.journal_batch_id is None
        hold = _hold(session, request_id)
        assert hold.state == "active" and hold.finalized_at is None
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (200_000, 102_000)
        query = session.scalars(
            select(FinanceStatusQuery).where(
                FinanceStatusQuery.payout_intent_id == payout_id,
                FinanceStatusQuery.query_conversation_id == "correction-status-conversation-later",
            )
        ).one()
        assert (query.state, query.provider_status) == ("result_received", "failed")
        evidence = session.scalars(
            select(FinanceProviderEvent).where(
                FinanceProviderEvent.payout_intent_id == payout_id,
                FinanceProviderEvent.event_kind == "status_result",
                FinanceProviderEvent.outcome_code == "transaction_failed",
            )
        ).one()
        assert evidence.outcome_code == "transaction_failed"
        assert (
            session.scalar(
                select(FinanceProviderCorrection.id).where(
                    FinanceProviderCorrection.payout_intent_id == payout_id
                )
            )
            is None
        )
