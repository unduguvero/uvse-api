"""Derive sandbox correction terms from authenticated callback and ledger facts."""

import hashlib
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import Settings
from uvse_api.domains.audit.contracts import append_audit, get_audit_reference
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalDirection, JournalLine
from uvse_api.domains.finance.reconciliation.models import FinanceProviderCorrection
from uvse_api.domains.finance.requests.models import (
    FinancePayoutIntent,
    FinancePayoutReversalEvent,
    FinancePayoutReversalIntent,
    FinanceProviderEvent,
    FinanceRequest,
    FinanceStatusQuery,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.infrastructure.outbox.service import enqueue

type CorrectionKind = Literal["payout_reversal", "terminal_failure_hold_release"]

RESOURCE = "finance_provider_correction"
_PROVIDER = "mpesa_daraja_b2c"


def enabled(settings: Settings) -> bool:
    return is_local_sandbox(settings)


class CorrectionJournalLine(Contract):
    account_id: UUID
    direction: JournalDirection
    amount_minor: str

    def posting_line(self) -> JournalLine:
        return JournalLine(self.account_id, self.direction, int(self.amount_minor))


class CorrectionTerms(Contract):
    kind: CorrectionKind
    request_id: UUID
    evidence_id: UUID
    evidence_sha256: str
    amount_minor: str
    platform_fee_minor: str
    journal_lines: tuple[CorrectionJournalLine, ...]
    hold_id: UUID | None
    wallet_account_id: UUID
    payout_revision: int
    request_revision: int
    evidence_source_revision: int
    original_journal_id: UUID | None

    def digest(self) -> str:
        return hashlib.sha256(
            b"uvse.finance.provider_correction.terms.v1\0" + self.model_dump_json().encode("ascii")
        ).hexdigest()


def reversal_terms(
    session: Session,
    payout: FinancePayoutIntent,
    payment: FinanceRequest,
    wallet: FinanceWallet,
    reversal: FinancePayoutReversalIntent,
    event: FinancePayoutReversalEvent,
) -> CorrectionTerms | None:
    audit = get_audit_reference(session, event.audit_record_id)
    if (
        audit is None
        or audit.actor_type != "system"
        or audit.action != "finance.withdrawal.reversal.provider_event"
        or audit.outcome != "success"
        or audit.resource_type != "finance_payout_reversal"
        or audit.resource_id != reversal.id
        or audit.details.get("state") != "verified_pending_approval"
        or payout.provider_key != _PROVIDER
        or payout.state != "settled"
        or payout.provider_receipt_id is None
        or payout.request_id != payment.id
        or payout.settled_at != payment.settled_at
        or payout.settled_audit_id != payment.settled_audit_id
        or payout.settled_audit_id is None
        or reversal.state != "needs_reconciliation"
        or reversal.originator_conversation_id is None
        or reversal.conversation_id is None
        or reversal.provider_key != payout.provider_key
        or reversal.payout_intent_id != payout.id
        or reversal.request_id != payment.id
        or reversal.member_id != payment.requester_id
        or reversal.source_wallet_id != payment.source_wallet_id
        or reversal.currency != payment.currency
        or reversal.amount_minor != payment.amount_minor
        or reversal.platform_fee_minor != payment.platform_fee_minor
        or reversal.total_debit_minor != payment.total_debit_minor
        or wallet.id != payment.source_wallet_id
        or not wallet.is_active_personal_for(payment.requester_id)
        or event.reversal_intent_id != reversal.id
        or event.provider_key != reversal.provider_key
        or event.event_kind != "result"
        or event.outcome_code != "verified_pending_approval"
        or event.provider_receipt_id is None
        or event.provider_receipt_id == payout.provider_receipt_id
    ):
        return None
    if (
        session.scalar(
            select(FinanceJournalBatch.id)
            .where(FinanceJournalBatch.id == payment.journal_batch_id)
            .with_for_update()
        )
        is None
        or session.scalar(
            select(
                func.uvse_provider_payout_original_journal_matches(
                    payment.id, payout.settled_audit_id
                )
            )
        )
        is not True
    ):
        return None

    preexisting_reversal_journal = (
        select(FinanceJournalBatch.id)
        .where(
            FinanceJournalBatch.source_type == "finance.withdrawal.reversal",
            FinanceJournalBatch.source_id == reversal.id,
        )
        .exists()
    )
    if session.scalar(select(preexisting_reversal_journal)):
        return None

    entries = session.scalars(
        select(FinanceJournalEntry)
        .where(FinanceJournalEntry.journal_batch_id == payment.journal_batch_id)
        .order_by(FinanceJournalEntry.line_number)
    ).all()
    other_account_ids = {entry.account_id for entry in entries} - {wallet.ledger_account_id}
    if (
        session.scalar(
            select(FinanceWallet.id)
            .where(FinanceWallet.ledger_account_id.in_(other_account_ids))
            .limit(1)
        )
        is not None
    ):
        return None
    return CorrectionTerms(
        kind="payout_reversal",
        request_id=payment.id,
        evidence_id=event.id,
        evidence_sha256=event.event_digest,
        amount_minor=str(payment.amount_minor),
        platform_fee_minor=str(payment.platform_fee_minor),
        journal_lines=tuple(
            CorrectionJournalLine(
                account_id=entry.account_id,
                direction="debit" if entry.direction == "credit" else "credit",
                amount_minor=str(entry.amount_minor),
            )
            for entry in entries
        ),
        hold_id=None,
        wallet_account_id=wallet.ledger_account_id,
        payout_revision=payout.revision,
        request_revision=payment.revision,
        evidence_source_revision=reversal.revision,
        original_journal_id=payment.journal_batch_id,
    )


def terminal_failure_terms(
    session: Session,
    payout: FinancePayoutIntent,
    payment: FinanceRequest,
    wallet: FinanceWallet,
    query: FinanceStatusQuery,
    event: FinanceProviderEvent,
) -> CorrectionTerms | None:
    audit = get_audit_reference(session, event.audit_record_id)
    if (
        audit is None
        or audit.actor_type != "system"
        or audit.action != "finance.withdrawal.status_query_callback"
        or audit.outcome != "success"
        or audit.resource_type != "finance_request"
        or audit.resource_id != payment.id
        or audit.scope_id != payment.source_organization_id
        or audit.details.get("state") != "failed"
        or payout.request_id != payment.id
        or payout.provider_key != _PROVIDER
        or payout.state != "needs_reconciliation"
        or payout.provider_receipt_id is not None
        or payout.settled_audit_id is not None
        or payout.originator_conversation_id is None
        or payout.conversation_id is None
        or payment.operation != "withdrawal"
        or payment.state != "needs_reconciliation"
        or payment.currency != "KES"
        or payment.journal_batch_id is not None
        or payment.settled_audit_id is not None
        or payment.settled_at is not None
        or payment.total_debit_minor != payment.amount_minor + payment.platform_fee_minor
        or wallet.id != payment.source_wallet_id
        or wallet.organization_id != payment.source_organization_id
        or (wallet.organization_id is None and wallet.identity_id != payment.requester_id)
        or query.payout_intent_id != payout.id
        or query.original_conversation_id != payout.originator_conversation_id
        or query.state != "result_received"
        or query.provider_status != "failed"
        or query.completed_audit_id != event.audit_record_id
        or query.query_originator_conversation_id is None
        or query.query_conversation_id is None
        or event.payout_intent_id != payout.id
        or event.provider_key != payout.provider_key
        or event.event_kind != "status_result"
        or event.outcome_code != "transaction_failed"
        or event.provider_receipt_id is not None
    ):
        return None
    newer_query_exists = (
        select(FinanceStatusQuery.id)
        .where(
            FinanceStatusQuery.payout_intent_id == payout.id,
            FinanceStatusQuery.id != query.id,
            FinanceStatusQuery.created_at >= query.created_at,
        )
        .exists()
    )
    settlement_exists = (
        select(FinanceJournalBatch.id)
        .where(
            FinanceJournalBatch.source_type == "finance.withdrawal",
            FinanceJournalBatch.source_id == payment.id,
        )
        .exists()
    )
    possible_settlement_exists = (
        select(FinanceProviderEvent.id)
        .where(
            FinanceProviderEvent.payout_intent_id == payout.id,
            FinanceProviderEvent.outcome_code.in_(
                ("success", "provider_receipt_reused", "status_completion_incomplete")
            ),
        )
        .exists()
    )
    if session.scalar(select(newer_query_exists | settlement_exists | possible_settlement_exists)):
        return None
    hold = session.scalar(
        select(FinanceHold)
        .where(
            FinanceHold.source_type == "finance.request",
            FinanceHold.source_id == payment.id,
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if (
        hold is None
        or hold.state != "active"
        or hold.wallet_id != wallet.id
        or hold.amount_minor != payment.total_debit_minor
    ):
        return None
    return CorrectionTerms(
        kind="terminal_failure_hold_release",
        request_id=payment.id,
        evidence_id=event.id,
        evidence_sha256=event.event_digest,
        amount_minor=str(hold.amount_minor),
        platform_fee_minor="0",
        journal_lines=(),
        hold_id=hold.id,
        wallet_account_id=wallet.ledger_account_id,
        payout_revision=payout.revision,
        request_revision=payment.revision,
        evidence_source_revision=query.revision,
        original_journal_id=None,
    )


def record_evidence(
    session: Session,
    payout: FinancePayoutIntent,
    terms: CorrectionTerms,
    *,
    source_id: UUID,
    request_id: UUID,
) -> None:
    correction_id = uuid4()
    terms_sha256 = terms.digest()
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.provider_correction.evidence_recorded",
        resource_type=RESOURCE,
        resource_id=correction_id,
        request_id=request_id,
        outcome="success",
        details={
            "purpose": terms.kind,
            "terms_sha256": f"sha256:{terms_sha256}",
        },
    )
    reversal = terms.kind == "payout_reversal"
    session.add(
        FinanceProviderCorrection(
            id=correction_id,
            payout_intent_id=payout.id,
            reversal_intent_id=source_id if reversal else None,
            reversal_event_id=terms.evidence_id if reversal else None,
            status_query_id=None if reversal else source_id,
            status_event_id=None if reversal else terms.evidence_id,
            evidence_audit_id=audit.id,
            kind=terms.kind,
            state="ready",
            version=1,
            terms=terms.model_dump(mode="json"),
            terms_sha256=terms_sha256,
        )
    )
    enqueue(
        session,
        audit=audit,
        event_type="finance.provider_correction.evidence_recorded",
        resource_type=RESOURCE,
        resource_id=correction_id,
    )
