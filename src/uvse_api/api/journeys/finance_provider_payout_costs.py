"""Independently recognize a sandbox payout provider charge evidenced by a statement."""

from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_provider_statements import (
    IdempotencyKey,
    _require_operator,
    _retain_operator_authority,
)
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit, get_audit_reference
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.merry_go_round.reversal_ledger import require_exact_journal
from uvse_api.domains.finance.reconciliation.models import (
    FinanceProviderPayoutCostPosting as CostPosting,
)
from uvse_api.domains.finance.reconciliation.models import (
    FinanceProviderStatementBatch as Batch,
)
from uvse_api.domains.finance.reconciliation.models import (
    FinanceProviderStatementLine as Line,
)
from uvse_api.domains.finance.reconciliation.models import (
    FinanceProviderStatementReference as Reference,
)
from uvse_api.domains.finance.reconciliation.models import (
    FinanceProviderStatementResult as Result,
)
from uvse_api.domains.finance.reconciliation.models import (
    FinanceProviderStatementRun as Run,
)
from uvse_api.domains.finance.requests.models import FinancePayoutIntent as Payout
from uvse_api.domains.finance.requests.models import FinanceRequest as Payment
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    prefix="/admin/finance/provider-statements/{batch_id}/payout-costs",
    tags=["Finance provider statements"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)

_PROVIDER = "mpesa_daraja_b2c"
_RESOURCE = "finance_provider_payout_cost"
_POSTED = "finance.provider_payout_cost.posted"
_JOURNAL_SOURCE = "finance.provider_payout_cost"
_CLEARING = "finance.mpesa.b2c_clearing"
_EXPENSE = "finance.mpesa.b2c_provider_cost"
_PLATFORM_FEE = "finance.withdrawal.fee_income"


class ProviderPayoutCostPost(Contract):
    evidence_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class ProviderPayoutCostView(Contract):
    statement_line_id: UUID
    line_number: int
    receipt_suffix: str
    evidence_sha256: str
    amount_minor: str
    currency: Literal["KES"] = "KES"
    state: Literal["unreconciled", "pending_review", "posted"]
    can_post: bool
    journal_batch_id: UUID | None


def _sandbox(workflow: CompletionWorkflow, actor: AuthenticatedActor) -> None:
    _require_operator(workflow, actor, write=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_provider_payout_cost_unavailable", 503)


def _original_importer(session: Session, batch_id: UUID) -> UUID:
    batch = session.get(Batch, batch_id)
    if batch is None or batch.provider_key != _PROVIDER:
        raise JourneyError("finance_provider_payout_cost_unavailable", 404)
    audit = get_audit_reference(session, batch.imported_audit_id)
    if (
        audit is None
        or audit.actor_type != "user"
        or audit.actor_id is None
        or audit.action != "finance.provider_statement.imported"
        or audit.outcome != "success"
        or audit.resource_type != "finance_provider_statement"
        or audit.resource_id != batch.id
        or audit.scope_id is not None
        or audit.details.get("purpose") != "sandbox_statement"
    ):
        raise JourneyError("finance_provider_payout_cost_unavailable", 404)
    return audit.actor_id


def _costs(batch_id: UUID) -> Select[Line, UUID | None, UUID | None, UUID | None, bool]:
    matched = (
        select(Result.id)
        .join(Run, Run.id == Result.run_id)
        .join(Reference, Reference.statement_line_id == Result.statement_line_id)
        .where(
            Run.batch_id == Line.batch_id,
            Result.statement_line_id == Line.id,
            Result.payout_intent_id == Payout.id,
            Result.journal_batch_id == Payment.journal_batch_id,
            Result.outcome == "matched",
            Reference.provider_key == _PROVIDER,
            Reference.provider_reference == Line.provider_reference,
            Payout.state == "settled",
            Payment.operation == "withdrawal",
            Payment.state == "posted",
            Payment.currency == Line.currency,
            Payment.amount_minor == Line.amount_minor,
        )
        .correlate(Line, Payout, Payment)
        .exists()
    )
    statement = (
        select(Line, Payout.id, Payment.requester_id, CostPosting.journal_batch_id, matched)
        .outerjoin(
            Payout,
            (Payout.provider_key == _PROVIDER)
            & (Payout.provider_receipt_id == Line.provider_reference),
        )
        .outerjoin(Payment, Payment.id == Payout.request_id)
        .outerjoin(CostPosting, CostPosting.statement_line_id == Line.id)
        .where(Line.batch_id == batch_id, Line.provider_charge_minor.is_not(None))
    )
    # SQLAlchemy types mapped columns before the outer joins make them nullable.
    return cast(Select[Line, UUID | None, UUID | None, UUID | None, bool], statement)


def _independent(session: Session, reviewer_id: UUID, *others: UUID) -> bool:
    return all(
        session.scalar(select(func.uvse_finance_group_same_person(reviewer_id, other))) is False
        for other in others
    )


def _require_original_payout(session: Session, payout: Payout, payment: Payment) -> None:
    error = "finance_provider_payout_cost_original_journal_mismatch"
    audit_id = payout.settled_audit_id
    if (
        audit_id is None
        or payment.settled_audit_id != audit_id
        or payout.settled_at is None
        or payment.settled_at != payout.settled_at
        or payment.total_debit_minor != payment.amount_minor + payment.platform_fee_minor
    ):
        raise JourneyError(error, 409)
    audit = get_audit_reference(session, audit_id)
    if (
        audit is None
        or audit.actor_type != "system"
        or audit.action != "finance.withdrawal.settled"
        or audit.outcome != "success"
        or audit.resource_type != "finance_request"
        or audit.resource_id != payment.id
        or audit.scope_id != payment.source_organization_id
    ):
        raise JourneyError(error, 409)
    source_account = session.scalar(
        select(FinanceAccount)
        .join(FinanceWallet, FinanceWallet.ledger_account_id == FinanceAccount.id)
        .where(
            FinanceWallet.id == payment.source_wallet_id,
            FinanceAccount.currency == "KES",
            FinanceAccount.account_type == "liability",
            FinanceAccount.normal_side == "credit",
        )
    )
    clearing = session.scalar(
        select(FinanceAccount).where(
            FinanceAccount.code == _CLEARING,
            FinanceAccount.currency == "KES",
            FinanceAccount.account_type == "asset",
            FinanceAccount.normal_side == "debit",
        )
    )
    if source_account is None or clearing is None:
        raise JourneyError(error, 409)
    lines = [
        JournalLine(source_account.id, "debit", payment.total_debit_minor),
        JournalLine(clearing.id, "credit", payment.amount_minor),
    ]
    if payment.platform_fee_minor:
        fee_income = session.scalar(
            select(FinanceAccount).where(
                FinanceAccount.code == _PLATFORM_FEE,
                FinanceAccount.currency == "KES",
                FinanceAccount.account_type == "income",
                FinanceAccount.normal_side == "credit",
            )
        )
        if fee_income is None:
            raise JourneyError(error, 409)
        lines.append(JournalLine(fee_income.id, "credit", payment.platform_fee_minor))

    # Held through cost posting so entry inserts referencing the original batch
    # cannot cross from a separate transaction into a checked journal snapshot.
    session.scalar(
        select(FinanceJournalBatch.id)
        .where(FinanceJournalBatch.id == payment.journal_batch_id)
        .with_for_update()
    )
    try:
        require_exact_journal(
            session,
            batch_id=payment.journal_batch_id,
            source_type="finance.withdrawal",
            source_id=payment.id,
            audit_id=audit_id,
            lines=tuple(lines),
        )
    except ValueError:
        raise JourneyError(error, 409) from None
    ordered = session.execute(
        select(
            FinanceJournalEntry.line_number,
            FinanceJournalEntry.account_id,
            FinanceJournalEntry.direction,
            FinanceJournalEntry.amount_minor,
            FinanceJournalEntry.currency,
        )
        .where(FinanceJournalEntry.journal_batch_id == payment.journal_batch_id)
        .order_by(FinanceJournalEntry.line_number)
    ).all()
    if ordered != [
        (number, line.account_id, line.direction, line.amount_minor, "KES")
        for number, line in enumerate(sorted(lines, key=lambda line: line.account_id), start=1)
    ]:
        raise JourneyError(error, 409)


def _view(
    line: Line, journal_batch_id: UUID | None, matched: bool, independent: bool
) -> ProviderPayoutCostView:
    if line.provider_charge_minor is None:
        raise RuntimeError("finance_provider_payout_cost_evidence_missing")
    state: Literal["unreconciled", "pending_review", "posted"] = "unreconciled"
    if journal_batch_id is not None:
        state = "posted"
    elif matched:
        state = "pending_review"
    return ProviderPayoutCostView(
        statement_line_id=line.id,
        line_number=line.source_line_number,
        receipt_suffix=line.provider_reference[-4:],
        evidence_sha256=line.normalized_sha256,
        amount_minor=str(line.provider_charge_minor),
        state=state,
        can_post=matched and independent and journal_batch_id is None,
        journal_batch_id=journal_batch_id,
    )


@router.get("", response_model=list[ProviderPayoutCostView])
def read_provider_payout_costs(
    batch_id: UUID, request: Request, response: Response
) -> list[ProviderPayoutCostView] | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> list[ProviderPayoutCostView] | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_provider_payout_cost_read", str(actor.user_id), limit=30)

        def read() -> list[ProviderPayoutCostView]:
            _sandbox(workflow, actor)
            importer = _original_importer(session, batch_id)
            independent = _independent(session, actor.user_id, importer)
            rows = session.execute(_costs(batch_id).order_by(Line.source_line_number)).all()
            items = [
                _view(
                    line,
                    journal_id,
                    matched,
                    independent
                    and requester is not None
                    and _independent(session, actor.user_id, requester),
                )
                for line, _, requester, journal_id, matched in rows
            ]
            _retain_operator_authority(workflow, actor, write=True)
            return items

        return command(request, session, read)

    return execute(request, run)


@router.post("/{line_id}/post", response_model=ProviderPayoutCostView)
def post_provider_payout_cost(
    batch_id: UUID,
    line_id: UUID,
    body: ProviderPayoutCostPost,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> ProviderPayoutCostView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> ProviderPayoutCostView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_provider_payout_cost_post", str(actor.user_id))

        def post() -> ProviderPayoutCostView:
            _sandbox(workflow, actor)
            importer = _original_importer(session, batch_id)
            evidence = _costs(batch_id).where(Line.id == line_id)
            row = session.execute(evidence).one_or_none()
            if row is None:
                raise JourneyError("finance_provider_payout_cost_unavailable", 404)
            line, payout_id, requester_id, _, _ = row
            if line.normalized_sha256 != body.evidence_sha256:
                raise JourneyError("finance_provider_payout_cost_evidence_changed", 409)
            if not _independent(session, actor.user_id, importer):
                raise JourneyError("finance_provider_payout_cost_independence_required", 403)
            if payout_id is None or requester_id is None:
                raise JourneyError("finance_provider_payout_cost_unreconciled", 409)
            if not _independent(session, actor.user_id, requester_id):
                raise JourneyError("finance_provider_payout_cost_independence_required", 403)

            def persist(_current: Session) -> StoredResult:
                # Take the same intent-before-request locks as payout callbacks.
                payout = session.scalar(
                    select(Payout)
                    .where(Payout.id == payout_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if payout is None:
                    raise JourneyError("finance_provider_payout_cost_unreconciled", 409)
                payment = session.scalar(
                    select(Payment)
                    .where(Payment.id == payout.request_id)
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if payment is None:
                    raise JourneyError("finance_provider_payout_cost_unreconciled", 409)
                _retain_operator_authority(workflow, actor, write=True)
                if not _independent(session, actor.user_id, importer, payment.requester_id):
                    raise JourneyError("finance_provider_payout_cost_independence_required", 403)
                line, _, _, journal_id, matched = session.execute(evidence).one()
                if journal_id is not None:
                    return StoredResult(
                        200, _view(line, journal_id, matched, False).model_dump(mode="json")
                    )
                amount = line.provider_charge_minor
                if not matched or amount is None or line.provider_charge_source != "b2c_clearing":
                    raise JourneyError("finance_provider_payout_cost_unreconciled", 409)
                _require_original_payout(session, payout, payment)
                _retain_operator_authority(workflow, actor, write=True)
                audit = append_audit(
                    session,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.provider_payout_cost.posted",
                    resource_type=_RESOURCE,
                    resource_id=line.id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details={
                        "amount_minor": amount,
                        "terms_sha256": f"sha256:{line.normalized_sha256}",
                    },
                )
                expense = ensure_account(
                    session,
                    code=_EXPENSE,
                    name="M-Pesa B2C provider costs",
                    account_type="expense",
                    normal_side="debit",
                )
                clearing = ensure_account(
                    session,
                    code=_CLEARING,
                    name="M-Pesa B2C clearing",
                    account_type="asset",
                    normal_side="debit",
                )
                if (
                    session.scalar(
                        select(FinanceWallet.id)
                        .where(FinanceWallet.ledger_account_id.in_((expense, clearing)))
                        .limit(1)
                    )
                    is not None
                ):
                    raise JourneyError("finance_provider_payout_cost_accounts_unavailable", 503)
                journal_id = post_journal(
                    session,
                    source_type=_JOURNAL_SOURCE,
                    source_id=payout.id,
                    audit_record_id=audit.id,
                    lines=(
                        JournalLine(expense, "debit", amount),
                        JournalLine(clearing, "credit", amount),
                    ),
                )
                session.add(
                    CostPosting(
                        payout_intent_id=payout.id,
                        statement_line_id=line.id,
                        journal_batch_id=journal_id,
                        audit_record_id=audit.id,
                        reviewer_session_id=actor.session_id,
                    )
                )
                enqueue(
                    session,
                    audit=audit,
                    event_type=_POSTED,
                    resource_type=_RESOURCE,
                    resource_id=line.id,
                )
                session.flush()
                return StoredResult(
                    200, _view(line, journal_id, matched, False).model_dump(mode="json")
                )

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"{_POSTED}:{line_id}",
                    key=key,
                    payload=body.model_dump(mode="json"),
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            _retain_operator_authority(workflow, actor, write=True)
            if not _independent(session, actor.user_id, importer, requester_id):
                raise JourneyError("finance_provider_payout_cost_independence_required", 403)
            return ProviderPayoutCostView.model_validate(result.body)

        return command(request, session, post)

    return execute(request, run)
