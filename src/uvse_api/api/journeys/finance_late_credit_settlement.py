"""Internal settlement boundary for an authenticated, already accepted late-credit payout."""

import re
from datetime import datetime
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_payouts import (
    CallbackResult,
    _safe_provider_identifier,
    provider_event_digest,
)
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.service import consume_hold
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.member_exit.late_payout_models import (
    LATE_PAYOUT_RESOURCE,
    FormerMemberLatePayout,
)
from uvse_api.domains.finance.member_exit.payout_settlement_models import (
    LATE_PAYOUT_SETTLEMENT_SOURCE,
    FinanceExitPayoutSettlement,
)
from uvse_api.domains.finance.requests.models import FinancePayoutIntent, FinanceProviderEvent
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue


def _intent(session: Session, intent_id: UUID) -> FinancePayoutIntent | None:
    require_transaction(session)
    return session.scalar(
        select(FinancePayoutIntent)
        .where(
            FinancePayoutIntent.id == intent_id,
            FinancePayoutIntent.exit_payout_case_id.is_not(None),
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )


def _clock(session: Session) -> datetime:
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return now


def _audit_transition(
    session: Session,
    intent: FinancePayoutIntent,
    *,
    previous_state: str,
    reason: Literal["dispatch_claimed", "provider_acceptance_recorded", "dispatch_uncertain"],
) -> None:
    append_audit(
        session,
        actor_type="system",
        action="finance.member_exit.payout_transitioned",
        resource_type=LATE_PAYOUT_RESOURCE,
        resource_id=intent.exit_payout_case_id,
        request_id=uuid4(),
        outcome="success",
        details={
            "previous_state": previous_state,
            "state": intent.state,
            "reason_code": reason,
            "version": intent.revision,
        },
    )


def claim_late_credit_payout(session: Session, *, intent_id: UUID) -> FinancePayoutIntent | None:
    """Claim once. The caller must commit before any approved transport action."""
    intent = _intent(session, intent_id)
    if intent is None or intent.state != "prepared":
        return None
    now = _clock(session)
    intent.state = "dispatching"
    intent.dispatch_attempts = 1
    intent.dispatch_started_at = now
    intent.revision += 1
    _audit_transition(session, intent, previous_state="prepared", reason="dispatch_claimed")
    return intent


def record_late_credit_payout_acceptance(
    session: Session, *, intent_id: UUID, originator_conversation_id: str, conversation_id: str
) -> bool:
    """Record the authenticated dispatch response, separately from the payout result."""
    if not all(
        _safe_provider_identifier(ref) for ref in (originator_conversation_id, conversation_id)
    ):
        raise ValueError("late_credit_payout_correlation_invalid")
    intent = _intent(session, intent_id)
    if intent is None:
        return False
    if intent.originator_conversation_id is not None:
        if (intent.originator_conversation_id, intent.conversation_id) != (
            originator_conversation_id,
            conversation_id,
        ):
            raise ValueError("late_credit_payout_correlation_conflict")
        return False
    if intent.state not in {"dispatching", "needs_reconciliation"}:
        return False
    previous = intent.state
    intent.originator_conversation_id = originator_conversation_id
    intent.conversation_id = conversation_id
    if intent.state == "dispatching":
        intent.state = "processing"
    intent.revision += 1
    _audit_transition(
        session, intent, previous_state=previous, reason="provider_acceptance_recorded"
    )
    return True


def mark_late_credit_payout_uncertain(session: Session, *, intent_id: UUID) -> bool:
    """Quarantine an uncertain attempt with its original reservation intact."""
    intent = _intent(session, intent_id)
    if intent is None or intent.state not in {"dispatching", "processing"}:
        return False
    previous = intent.state
    intent.failure_code = "exit_payout_ambiguous"
    intent.state = "needs_reconciliation"
    intent.revision += 1
    _audit_transition(session, intent, previous_state=previous, reason="dispatch_uncertain")
    return True


def settle_verified_late_credit_payout(
    session: Session,
    *,
    intent_id: UUID,
    result: CallbackResult,
    body_digest: str,
    request_id: UUID,
) -> UUID:
    """Post once from separately verified success and previously accepted correlation.

    The provider adapter must authenticate the result before calling this function.
    Unknown attempts and failed or contradictory results remain reserved for review.
    """
    require_transaction(session)
    receipt = result.receipt_id
    if (
        result.result_type != 0
        or result.result_code != 0
        or receipt is None
        or len(receipt) > 40
        or not _safe_provider_identifier(receipt)
        or re.fullmatch(r"[0-9a-f]{64}", body_digest) is None
    ):
        raise ValueError("late_credit_payout_verified_success_required")
    with session.begin_nested():
        intent = _intent(session, intent_id)
        if (
            intent is None
            or intent.exit_payout_case_id is None
            or intent.exit_payout_hold_id is None
        ):
            raise ValueError("late_credit_payout_missing")
        case = session.get_one(FormerMemberLatePayout, intent.exit_payout_case_id)
        if (
            intent.originator_conversation_id != result.originator_conversation_id
            or intent.conversation_id != result.conversation_id
            or result.amount_minor != case.principal_minor
        ):
            raise ValueError("late_credit_payout_result_mismatch")
        event_digest = provider_event_digest(intent_id, result)
        if intent.state == "settled":
            proof = session.get_one(FinanceExitPayoutSettlement, intent_id)
            event = session.get_one(FinanceProviderEvent, proof.provider_event_id)
            if event.event_digest != event_digest:
                raise ValueError("late_credit_payout_result_conflict")
            return session.execute(
                select(FinanceJournalBatch.id).where(
                    FinanceJournalBatch.source_type == LATE_PAYOUT_SETTLEMENT_SOURCE,
                    FinanceJournalBatch.source_id == case.id,
                )
            ).scalar_one()
        if intent.state != "processing":
            raise ValueError("late_credit_payout_not_accepted")

        wallet = session.get_one(FinanceWallet, case.source_wallet_id)
        clearing = ensure_account(
            session,
            code="finance.mpesa.b2c_clearing",
            name="M-Pesa B2C clearing",
            account_type="asset",
            normal_side="debit",
        )
        lines = [
            JournalLine(wallet.ledger_account_id, "debit", case.gross_minor),
            JournalLine(clearing, "credit", case.principal_minor),
        ]
        if case.fee_minor:
            fees = ensure_account(
                session,
                code="finance.withdrawal.fee_income",
                name="Withdrawal fee income",
                account_type="income",
                normal_side="credit",
            )
            lines.append(JournalLine(fees, "credit", case.fee_minor))
        # Match the shared posting order before acquiring any wallet balance lock.
        session.execute(
            select(FinanceAccount.id)
            .where(FinanceAccount.id.in_([line.account_id for line in lines]))
            .order_by(FinanceAccount.id)
            .with_for_update()
        ).all()
        session.get_one(FinanceWallet, wallet.id, with_for_update=True, populate_existing=True)
        balance = session.get_one(
            FinanceWalletBalance, wallet.id, with_for_update=True, populate_existing=True
        )
        now = _clock(session)
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.member_exit.payout_settled",
            resource_type=LATE_PAYOUT_RESOURCE,
            resource_id=case.id,
            scope_id=None,
            request_id=request_id,
            outcome="success",
            details={"state": "settled"},
        )
        event_id = uuid4()
        session.add(
            FinanceProviderEvent(
                id=event_id,
                payout_intent_id=intent.id,
                provider_key=intent.provider_key,
                event_digest=event_digest,
                body_digest=body_digest,
                event_kind="result",
                outcome_code="success",
                provider_receipt_id=receipt,
                audit_record_id=audit.id,
            )
        )
        session.flush()
        session.add(
            FinanceExitPayoutSettlement(
                intent_id=intent.id,
                provider_event_id=event_id,
                audit_id=audit.id,
                originator_conversation_id=result.originator_conversation_id,
                conversation_id=result.conversation_id,
                principal_minor=case.principal_minor,
                posted_before_minor=balance.posted_minor,
                confirmed_at=now,
            )
        )
        session.flush()
        if not consume_hold(session, hold_id=intent.exit_payout_hold_id):
            raise ValueError("late_credit_payout_reservation_unavailable")
        batch_id = post_journal(
            session,
            source_type=LATE_PAYOUT_SETTLEMENT_SOURCE,
            source_id=case.id,
            audit_record_id=audit.id,
            lines=tuple(lines),
            posted_at=now,
        )
        intent.state = "settled"
        intent.provider_receipt_id = receipt
        intent.settled_at = now
        intent.settled_audit_id = audit.id
        intent.revision += 1
        enqueue(
            session,
            audit=audit,
            event_type="finance.member_exit.payout_settled",
            resource_type=LATE_PAYOUT_RESOURCE,
            resource_id=case.id,
        )
        return batch_id
