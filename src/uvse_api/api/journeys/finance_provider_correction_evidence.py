"""Derive sandbox correction terms from authenticated callback and ledger facts."""

import hashlib
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract
from uvse_api.api.journeys.finance_payouts import CallbackResult, provider_event_digest
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import Settings
from uvse_api.domains.audit.contracts import append_audit, get_audit_reference
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import (
    JournalDirection,
    JournalLine,
    journal_fingerprint,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.reconciliation.models import FinanceProviderCorrection
from uvse_api.domains.finance.requests.models import (
    FinancePayoutIntent,
    FinancePayoutReversalEvent,
    FinancePayoutReversalIntent,
    FinanceProviderEvent,
    FinanceRequest,
    FinanceStatusQuery,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.infrastructure.outbox.service import enqueue

type CorrectionKind = Literal[
    "payout_reversal", "terminal_failure_hold_release", "duplicate_internal_posting"
]

RESOURCE = "finance_provider_correction"
_PROVIDER = "mpesa_daraja_b2c"
DUPLICATE_POSTING_SOURCE = "finance.withdrawal.duplicate_correction"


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


def _posted_credit_total(session: Session, account_id: UUID) -> int:
    return int(
        session.execute(
            select(
                func.coalesce(
                    func.sum(
                        case(
                            (
                                FinanceJournalEntry.direction == "credit",
                                FinanceJournalEntry.amount_minor,
                            ),
                            else_=-FinanceJournalEntry.amount_minor,
                        )
                    ),
                    0,
                )
            )
            .join(FinanceJournalBatch)
            .where(
                FinanceJournalEntry.account_id == account_id,
                FinanceJournalBatch.state == "posted",
            )
        ).scalar_one()
    )


def _uncompensated(
    session: Session, payout_id: UUID, journal_id: UUID, correction_id: UUID | None
) -> bool:
    reversal = select(FinancePayoutReversalIntent.id).where(
        FinancePayoutReversalIntent.payout_intent_id == payout_id
    )
    correction = select(FinanceProviderCorrection.id).where(
        FinanceProviderCorrection.payout_intent_id == payout_id
    )
    if correction_id is not None:
        correction = correction.where(FinanceProviderCorrection.id != correction_id)
    journal = select(FinanceJournalBatch.id).where(
        FinanceJournalBatch.source_type == DUPLICATE_POSTING_SOURCE,
        FinanceJournalBatch.source_id == journal_id,
    )
    return not session.execute(
        select(reversal.exists() | correction.exists() | journal.exists())
    ).scalar_one()


def doubled_withdrawal_lines(
    session: Session, payment: FinanceRequest, wallet: FinanceWallet, *, lock_ledger: bool = False
) -> tuple[JournalLine, ...] | None:
    """Recognize exactly two copies of the canonical withdrawal in an immutable batch."""
    if (
        payment.journal_batch_id is None
        or payment.settled_audit_id is None
        or payment.currency != "KES"
        or not 1 <= payment.amount_minor <= MAX_MINOR_UNITS
        or payment.platform_fee_minor < 0
        or payment.total_debit_minor != payment.amount_minor + payment.platform_fee_minor
        or payment.total_debit_minor > MAX_MINOR_UNITS // 2
    ):
        return None
    batch = session.get(
        FinanceJournalBatch,
        payment.journal_batch_id,
        with_for_update={"nowait": True} if lock_ledger else None,
        populate_existing=True,
    )
    if (
        batch is None
        or batch.state != "posted"
        or batch.source_type != "finance.withdrawal"
        or batch.source_id != payment.id
        or batch.audit_record_id != payment.settled_audit_id
    ):
        return None
    statement = (
        select(FinanceAccount)
        .where(
            (FinanceAccount.id == wallet.ledger_account_id)
            | FinanceAccount.code.in_(
                ("finance.mpesa.b2c_clearing", "finance.withdrawal.fee_income")
            )
        )
        .order_by(FinanceAccount.id)
        .execution_options(populate_existing=True)
    )
    if lock_ledger:
        statement = statement.with_for_update(nowait=True)
    accounts = session.scalars(statement).all()
    wallet_account = next((row for row in accounts if row.id == wallet.ledger_account_id), None)
    clearing = next((row for row in accounts if row.code == "finance.mpesa.b2c_clearing"), None)
    fee = next((row for row in accounts if row.code == "finance.withdrawal.fee_income"), None)
    if (
        wallet_account is None
        or (wallet_account.account_type, wallet_account.normal_side) != ("liability", "credit")
        or clearing is None
        or (clearing.account_type, clearing.normal_side) != ("asset", "debit")
        or (
            payment.platform_fee_minor
            and (fee is None or (fee.account_type, fee.normal_side) != ("income", "credit"))
        )
    ):
        return None
    credit_accounts = [(clearing, payment.amount_minor)]
    if fee is not None and payment.platform_fee_minor:
        credit_accounts.append((fee, payment.platform_fee_minor))
    participating = (wallet_account, *(row for row, _ in credit_accounts))
    if (
        len({row.id for row in participating}) != len(participating)
        or any((row.currency, row.state) != ("KES", "active") for row in participating)
        or session.scalar(
            select(FinanceWallet.id)
            .where(FinanceWallet.ledger_account_id.in_([row.id for row, _ in credit_accounts]))
            .limit(1)
        )
        is not None
    ):
        return None

    canonical = (
        JournalLine(wallet_account.id, "debit", payment.total_debit_minor),
        *(JournalLine(row.id, "credit", amount) for row, amount in credit_accounts),
    )
    doubled = tuple(sorted(canonical * 2, key=lambda line: line.account_id))
    ordered = session.execute(
        select(
            FinanceJournalEntry.line_number,
            FinanceJournalEntry.account_id,
            FinanceJournalEntry.direction,
            FinanceJournalEntry.amount_minor,
            FinanceJournalEntry.currency,
        )
        .where(FinanceJournalEntry.journal_batch_id == batch.id)
        .order_by(FinanceJournalEntry.line_number)
        .limit(len(doubled) + 1)
    ).all()
    if batch.fingerprint != journal_fingerprint(doubled) or ordered != [
        (number, line.account_id, line.direction, line.amount_minor, "KES")
        for number, line in enumerate(doubled, start=1)
    ]:
        return None

    return canonical


def duplicate_withdrawal_terms(
    session: Session,
    payout: FinancePayoutIntent,
    payment: FinanceRequest,
    wallet: FinanceWallet,
    *,
    correction_id: UUID | None = None,
) -> CorrectionTerms | None:
    """Prove one duplicated debit from the append-only sandbox settlement trail."""
    if (
        payout.request_id != payment.id
        or payout.provider_key != _PROVIDER
        or payout.state != "settled"
        or payout.failure_code is not None
        or payout.provider_receipt_id is None
        or payout.originator_conversation_id is None
        or payout.conversation_id is None
        or payout.settled_at is None
        or payout.settled_audit_id is None
        or payout.settled_at != payment.settled_at
        or payout.settled_audit_id != payment.settled_audit_id
        or payment.operation != "withdrawal"
        or payment.requester_audience != "client"
        or payment.state != "posted"
        or payment.currency != "KES"
        or payment.source_organization_id is not None
        or payment.source_kind is not None
        or payment.requester_appointment_id is not None
        or payment.requester_assignment_id is not None
        or payment.destination_wallet_id is not None
        or wallet.id != payment.source_wallet_id
        or not wallet.is_active_personal_for(payment.requester_id)
        or payment.journal_batch_id is None
        or not _uncompensated(session, payout.id, payment.journal_batch_id, correction_id)
    ):
        return None

    # The narrowly supported history has one conclusive callback and no status checks.
    # A late contradiction can append evidence without changing the settled revisions.
    events = session.scalars(
        select(FinanceProviderEvent)
        .where(FinanceProviderEvent.payout_intent_id == payout.id)
        .limit(2)
    ).all()
    if (
        len(events) != 1
        or session.scalar(
            select(FinanceStatusQuery.id)
            .where(FinanceStatusQuery.payout_intent_id == payout.id)
            .limit(1)
        )
        is not None
    ):
        return None
    event = events[0]
    # A provider transaction identifier is provable here only when it equals the receipt.
    original_result = CallbackResult(
        result_type=0,
        result_code=0,
        originator_conversation_id=payout.originator_conversation_id,
        conversation_id=payout.conversation_id,
        transaction_id=payout.provider_receipt_id,
        amount_minor=payment.amount_minor,
        receipt_id=payout.provider_receipt_id,
    )
    settled = get_audit_reference(session, payout.settled_audit_id)
    observed = get_audit_reference(session, event.audit_record_id)
    if (
        event.event_kind != "result"
        or event.outcome_code != "success"
        or event.provider_key != payout.provider_key
        or event.provider_receipt_id != payout.provider_receipt_id
        or event.event_digest != provider_event_digest(payout.id, original_result)
        or settled is None
        or observed is None
        or settled.request_id != observed.request_id
        or any(
            audit.actor_type != "system"
            or audit.outcome != "success"
            or audit.resource_type != "finance_request"
            or audit.resource_id != payment.id
            or audit.scope_id is not None
            for audit in (settled, observed)
        )
        or settled.action != "finance.withdrawal.settled"
        or settled.details.get("state") != "settled"
        or observed.action != "finance.withdrawal.provider_event"
        or observed.details.get("state") != "success"
    ):
        return None

    canonical = doubled_withdrawal_lines(session, payment, wallet, lock_ledger=True)
    if canonical is None:
        return None

    hold = session.scalar(
        select(FinanceHold)
        .where(
            FinanceHold.source_type == "finance.request",
            FinanceHold.source_id == payment.id,
        )
        .with_for_update(nowait=True)
        .execution_options(populate_existing=True)
    )
    balance = session.get(
        FinanceWalletBalance, wallet.id, with_for_update={"nowait": True}, populate_existing=True
    )
    active_holds = session.scalar(
        select(func.coalesce(func.sum(FinanceHold.amount_minor), 0)).where(
            FinanceHold.wallet_id == wallet.id, FinanceHold.state == "active"
        )
    )
    if (
        hold is None
        or hold.wallet_id != wallet.id
        or hold.amount_minor != payment.total_debit_minor
        or hold.state != "consumed"
        or balance is None
        or balance.held_minor != active_holds
        or balance.posted_minor != _posted_credit_total(session, wallet.ledger_account_id)
        or balance.posted_minor + payment.total_debit_minor > MAX_MINOR_UNITS
        or any(
            _posted_credit_total(session, line.account_id) < line.amount_minor
            for line in canonical
            if line.direction == "credit"
        )
    ):
        return None

    return CorrectionTerms(
        kind="duplicate_internal_posting",
        request_id=payment.id,
        evidence_id=event.id,
        evidence_sha256=event.event_digest,
        amount_minor=str(payment.amount_minor),
        platform_fee_minor=str(payment.platform_fee_minor),
        journal_lines=tuple(
            CorrectionJournalLine(
                account_id=line.account_id,
                direction="debit" if line.direction == "credit" else "credit",
                amount_minor=str(line.amount_minor),
            )
            for line in sorted(canonical, key=lambda line: line.account_id)
        ),
        hold_id=hold.id,
        wallet_account_id=wallet.ledger_account_id,
        payout_revision=payout.revision,
        request_revision=payment.revision,
        evidence_source_revision=payout.revision,
        original_journal_id=payment.journal_batch_id,
    )


def record_evidence(
    session: Session,
    payout: FinancePayoutIntent,
    terms: CorrectionTerms,
    *,
    source_id: UUID | None,
    request_id: UUID,
) -> FinanceProviderCorrection:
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
    terminal_failure = terms.kind == "terminal_failure_hold_release"
    duplicate = terms.kind == "duplicate_internal_posting"
    correction = FinanceProviderCorrection(
        id=correction_id,
        payout_intent_id=payout.id,
        reversal_intent_id=source_id if reversal else None,
        reversal_event_id=terms.evidence_id if reversal else None,
        status_query_id=source_id if terminal_failure else None,
        status_event_id=terms.evidence_id if terminal_failure else None,
        duplicate_original_journal_id=terms.original_journal_id if duplicate else None,
        duplicate_success_event_id=terms.evidence_id if duplicate else None,
        evidence_audit_id=audit.id,
        kind=terms.kind,
        state="ready",
        version=1,
        terms=terms.model_dump(mode="json"),
        terms_sha256=terms_sha256,
    )
    session.add(correction)
    enqueue(
        session,
        audit=audit,
        event_type="finance.provider_correction.evidence_recorded",
        resource_type=RESOURCE,
        resource_id=correction_id,
    )
    return correction
