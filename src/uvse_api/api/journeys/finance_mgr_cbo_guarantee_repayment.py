"""Private, member-initiated repayment of an exact written MGR CBO guarantee debt."""

from datetime import date, datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Path, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr, StrictBool, StrictStr, field_validator
from sqlalchemy import Select, func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionPaymentAllocation,
)
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_models import (
    MerryGoRoundCboGuaranteeCommitment,
)
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_repayment_models import (
    CBO_GUARANTEE_REPAYMENT_RESOURCE,
    CBO_GUARANTEE_REPAYMENT_SOURCE,
    MerryGoRoundCboGuaranteeRepayment,
)
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_use_models import (
    MerryGoRoundCboGuaranteeInstallment,
    MerryGoRoundCboGuaranteeUse,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_debit_limit_policy_admission,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    tags=["MGR guarantee repayment"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
_PATH = "/client/grow/merry-go-round/cbo-guarantees/{commitment_id}/repayments"
_BUSY_CODES = {"55P03", "40001", "40P01"}
_LIMIT_DENIALS = {
    "finance_debit_transaction_limit_exceeded",
    "finance_debit_daily_limit_exceeded",
    "finance_debit_monthly_limit_exceeded",
    "finance_insufficient_available_funds",
}

type IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=100)]
type RepaymentState = Literal["repayable", "repaid", "refund_pending", "voided"]


class RepaymentRequest(Contract):
    terms_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    amount_minor: Annotated[StrictStr, Field(pattern=r"^[1-9][0-9]{0,18}$")]
    confirm_repayment: StrictBool
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]

    @field_validator("amount_minor")
    @classmethod
    def check_minor_unit_range(cls, value: str) -> str:
        if int(value) > MAX_MINOR_UNITS:
            raise ValueError("money_amount_overflow")
        return value


class RepaymentReceipt(Contract):
    receipt_id: UUID
    commitment_id: UUID
    ordinal: int
    due_date: date
    amount_minor: str
    journal_batch_id: UUID
    posted_at: datetime


class RepaymentInstallment(Contract):
    ordinal: int
    due_date: date
    amount_minor: str
    receipt: RepaymentReceipt | None


class RepaymentPlan(Contract):
    commitment_id: UUID
    terms_sha256: str
    creditor_cbo_id: UUID
    currency: Literal["KES"] = "KES"
    principal_minor: str
    remaining_minor: str
    next_ordinal: int | None
    state: RepaymentState
    installments: list[RepaymentInstallment]


def _clock(session: Session) -> datetime:
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return now


def _busy() -> JourneyError:
    return JourneyError("mgr_cbo_guarantee_repayment_busy", 409, retry_after=1)


def _require_live(workflow: RequestWorkflow, actor: AuthenticatedActor) -> None:
    if workflow.actor(Audience.CLIENT, business=True) != actor:
        raise JourneyError("authentication_required", 401)


def _owner(workflow: RequestWorkflow) -> AuthenticatedActor:
    actor = workflow.actor(Audience.CLIENT, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("mgr_cbo_guarantee_repayment_sandbox_required", 503)
    workflow.budget("finance_mgr_cbo_guarantee_repayment", str(actor.user_id), limit=25)
    _require_live(workflow, actor)
    return actor


def _terms(
    session: Session, commitment_id: UUID, member_id: UUID
) -> MerryGoRoundCboGuaranteeCommitment:
    terms = session.get(MerryGoRoundCboGuaranteeCommitment, commitment_id)
    if terms is None or terms.member_id != member_id:
        raise JourneyError("mgr_cbo_guarantee_debt_not_found", 404)
    return terms


def _proven_use(
    session: Session, commitment_id: UUID, *, for_posting: bool
) -> tuple[MerryGoRoundCboGuaranteeUse, str, bool]:
    use = session.get(
        MerryGoRoundCboGuaranteeUse,
        commitment_id,
        with_for_update={"nowait": True} if for_posting else None,
        populate_existing=True,
    )
    if (
        use is None
        or use.state != "posted"
        or use.allocation_id is None
        or session.scalar(select(func.uvse_mgr_cbo_guarantee_payment_proven(use.allocation_id)))
        is not True
    ):
        raise JourneyError("mgr_cbo_guarantee_debt_not_found", 404)
    # The cancellation flow holds the same use row before changing the original cycle.
    cycle_state = session.scalar(
        select(ContributionCycle.state)
        .join(
            ContributionPaymentAllocation,
            ContributionPaymentAllocation.cycle_id == ContributionCycle.id,
        )
        .where(ContributionPaymentAllocation.id == use.allocation_id)
    )
    if cycle_state is None:
        raise JourneyError("mgr_cbo_guarantee_debt_not_found", 404)
    voided = session.scalar(select(func.uvse_mgr_cbo_guarantee_voided(commitment_id)))
    if voided is None or (
        for_posting and (voided or cycle_state in {"refund_pending", "cancelled"})
    ):
        raise JourneyError("mgr_cbo_guarantee_repayment_unavailable", 409)
    return use, cycle_state, voided is True


def _receipt(row: MerryGoRoundCboGuaranteeRepayment) -> RepaymentReceipt:
    return RepaymentReceipt(
        receipt_id=row.id,
        commitment_id=row.commitment_id,
        ordinal=row.ordinal,
        due_date=row.due_date,
        amount_minor=str(row.amount_minor),
        journal_batch_id=row.journal_batch_id,
        posted_at=row.posted_at,
    )


def _installments(
    commitment_id: UUID,
) -> Select[MerryGoRoundCboGuaranteeInstallment, MerryGoRoundCboGuaranteeRepayment]:
    due = MerryGoRoundCboGuaranteeInstallment
    paid = MerryGoRoundCboGuaranteeRepayment
    return (
        select(due, paid)
        .outerjoin(paid, (paid.commitment_id == due.commitment_id) & (paid.ordinal == due.ordinal))
        .where(due.commitment_id == commitment_id)
        .order_by(due.due_date, due.ordinal)
    )


def _locked_wallets(
    session: Session,
    *,
    member_id: UUID,
    terms: MerryGoRoundCboGuaranteeCommitment,
    use: MerryGoRoundCboGuaranteeUse,
) -> tuple[FinanceWallet, FinanceWallet, FinanceWalletBalance, FinanceWalletBalance]:
    payer_id = session.scalar(
        select(FinanceWallet.id).where(
            FinanceWallet.identity_id == member_id,
            FinanceWallet.organization_id.is_(None),
            FinanceWallet.purpose == "personal",
            FinanceWallet.currency == "KES",
            FinanceWallet.state == "active",
        )
    )
    if payer_id is None or payer_id == use.source_wallet_id:
        raise JourneyError("mgr_cbo_guarantee_wallet_unavailable", 409)
    if not lock_wallet_debit_admission(
        session, payer_id, wait=False
    ) or not lock_debit_limit_policy_admission(session, wait=False):
        raise _busy()
    wallet_ids = (payer_id, use.source_wallet_id)
    wallets = {
        row.id: row
        for row in session.scalars(
            select(FinanceWallet)
            .where(FinanceWallet.id.in_(wallet_ids))
            .order_by(FinanceWallet.id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    }
    payer, payee = wallets.get(payer_id), wallets.get(use.source_wallet_id)
    if (
        payer is None
        or not payer.is_active_personal_for(member_id)
        or payee is None
        or payee.id != terms.source_wallet_id
        or payee.organization_id != terms.cbo_id
        or payee.organization_kind != "cbo"
        or payee.identity_id is not None
        or payee.purpose != "general"
        or payee.state != "active"
        or payee.currency != "KES"
        or payee.ledger_account_id != use.source_ledger_id
        or payee.ledger_account_id != terms.source_ledger_id
        or payer.ledger_account_id == payee.ledger_account_id
    ):
        raise JourneyError("mgr_cbo_guarantee_wallet_unavailable", 409)
    expected_codes = {
        payer.ledger_account_id: f"wallet:identity:{member_id}:personal",
        payee.ledger_account_id: f"wallet:organization:{terms.cbo_id}:general",
    }
    accounts = session.scalars(
        select(FinanceAccount)
        .where(FinanceAccount.id.in_(expected_codes))
        .order_by(FinanceAccount.id)
        .with_for_update(nowait=True)
        .execution_options(populate_existing=True)
    ).all()
    if len(accounts) != 2 or any(
        account.code != expected_codes[account.id]
        or account.state != "active"
        or account.currency != "KES"
        or account.normal_side != "credit"
        or account.account_type != "liability"
        for account in accounts
    ):
        raise JourneyError("mgr_cbo_guarantee_wallet_unavailable", 409)
    positions = {
        row.wallet_id: row
        for row in session.scalars(
            select(FinanceWalletBalance)
            .where(FinanceWalletBalance.wallet_id.in_(wallet_ids))
            .order_by(FinanceWalletBalance.wallet_id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    }
    payer_balance, payee_balance = positions.get(payer_id), positions.get(payee.id)
    if payer_balance is None or payee_balance is None:
        raise JourneyError("mgr_cbo_guarantee_wallet_unavailable", 409)
    return payer, payee, payer_balance, payee_balance


def _require_step_up(workflow: RequestWorkflow, actor: AuthenticatedActor) -> None:
    _require_live(workflow, actor)
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    _require_live(workflow, actor)


def _pay_installment(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    terms: MerryGoRoundCboGuaranteeCommitment,
    ordinal: int,
    body: RepaymentRequest,
    pin_audit_id: UUID,
) -> RepaymentReceipt:
    session = workflow.session
    use, _, _ = _proven_use(session, terms.id, for_posting=True)
    next_due = session.execute(
        _installments(terms.id).where(MerryGoRoundCboGuaranteeRepayment.id.is_(None)).limit(1)
    ).one_or_none()
    if (
        next_due is None
        or next_due[0].ordinal != ordinal
        or next_due[0].amount_minor != int(body.amount_minor)
        or terms.terms_sha256 != body.terms_sha256
    ):
        raise JourneyError("mgr_cbo_guarantee_installment_changed", 409)
    installment = next_due[0]
    payer, payee, source, destination = _locked_wallets(
        session, member_id=actor.user_id, terms=terms, use=use
    )
    if source.posted_minor - source.held_minor < installment.amount_minor:
        raise JourneyError("finance_insufficient_available_funds", 409)
    if destination.posted_minor + installment.amount_minor > MAX_MINOR_UNITS:
        raise JourneyError("mgr_cbo_guarantee_wallet_unavailable", 409)
    _require_step_up(workflow, actor)
    posted_at = _clock(session)
    policy_id = authorize_wallet_debit(
        session,
        source=payer,
        total_debit_minor=installment.amount_minor,
        environment=workflow.settings.environment,
        admitted_at=posted_at,
    )
    repayment_id = uuid4()
    source_before, source_held, destination_before = (
        source.posted_minor,
        source.held_minor,
        destination.posted_minor,
    )
    details: dict[str, str | int | bool | None] = {
        "count": ordinal,
        "terms_sha256": f"sha256:{terms.terms_sha256}",
        "amount_minor": installment.amount_minor,
        "source_wallet_id": str(payer.id),
    }
    if policy_id is not None:
        details["debit_limit_policy_id"] = str(policy_id)
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="finance.contribution.mgr.cbo_guarantee_repaid",
        resource_type=CBO_GUARANTEE_REPAYMENT_RESOURCE,
        resource_id=terms.id,
        scope_id=terms.cbo_id,
        request_id=workflow.request_id,
        outcome="success",
        details=details,
    )
    journal_id = post_journal(
        session,
        source_type=CBO_GUARANTEE_REPAYMENT_SOURCE,
        source_id=repayment_id,
        audit_record_id=audit.id,
        posted_at=posted_at,
        lines=(
            JournalLine(payer.ledger_account_id, "debit", installment.amount_minor),
            JournalLine(payee.ledger_account_id, "credit", installment.amount_minor),
        ),
    )
    repayment = MerryGoRoundCboGuaranteeRepayment(
        id=repayment_id,
        commitment_id=terms.id,
        ordinal=ordinal,
        due_date=installment.due_date,
        amount_minor=installment.amount_minor,
        terms_sha256=terms.terms_sha256,
        member_id=actor.user_id,
        session_id=actor.session_id,
        session_generation=actor.credential_generation,
        source_wallet_id=payer.id,
        source_ledger_id=payer.ledger_account_id,
        destination_wallet_id=payee.id,
        destination_ledger_id=payee.ledger_account_id,
        source_posted_before_minor=source_before,
        source_held_minor=source_held,
        destination_posted_before_minor=destination_before,
        pin_audit_id=pin_audit_id,
        audit_id=audit.id,
        journal_batch_id=journal_id,
        debit_limit_policy_id=policy_id,
        posted_at=posted_at,
    )
    session.add(repayment)
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type=CBO_GUARANTEE_REPAYMENT_RESOURCE,
        resource_id=terms.id,
    )
    _require_step_up(workflow, actor)
    return _receipt(repayment)


@router.get(_PATH, response_model=RepaymentPlan)
def read_cbo_guarantee_repayment_plan(
    commitment_id: UUID, request: Request, response: Response
) -> RepaymentPlan | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> RepaymentPlan | JSONResponse:
        workflow = RequestWorkflow(session, request)

        actor = _owner(workflow)

        def read() -> RepaymentPlan:
            terms = _terms(session, commitment_id, actor.user_id)
            _, cycle_state, voided = _proven_use(session, commitment_id, for_posting=False)
            rows = session.execute(_installments(commitment_id)).all()
            unpaid = [due for due, paid in rows if paid is None]
            state: RepaymentState = (
                "voided"
                if voided
                else "refund_pending"
                if cycle_state in {"refund_pending", "cancelled"}
                else "repayable"
                if unpaid
                else "repaid"
            )
            plan = RepaymentPlan(
                commitment_id=commitment_id,
                terms_sha256=terms.terms_sha256,
                creditor_cbo_id=terms.cbo_id,
                principal_minor=str(terms.principal_minor),
                remaining_minor=str(
                    sum(due.amount_minor for due in unpaid) if state != "voided" else 0
                ),
                next_ordinal=unpaid[0].ordinal if state == "repayable" else None,
                state=state,
                installments=[
                    RepaymentInstallment(
                        ordinal=due.ordinal,
                        due_date=due.due_date,
                        amount_minor=str(due.amount_minor),
                        receipt=_receipt(paid) if paid is not None else None,
                    )
                    for due, paid in rows
                ],
            )
            _require_live(workflow, actor)
            return plan

        return command(request, session, read)

    return execute(request, run)


@router.post(_PATH + "/{ordinal}", response_model=RepaymentReceipt, status_code=201)
def repay_cbo_guarantee_installment(
    commitment_id: UUID,
    ordinal: Annotated[int, Path(gt=0, le=120)],
    body: RepaymentRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> RepaymentReceipt | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> RepaymentReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)

        actor = _owner(workflow)

        def repay() -> RepaymentReceipt | JSONResponse:
            terms = _terms(session, commitment_id, actor.user_id)
            if not body.confirm_repayment:
                raise JourneyError("mgr_cbo_guarantee_confirm_repayment_required", 422)
            try:
                if session.get(Identity, actor.user_id, with_for_update={"nowait": True}) is None:
                    raise JourneyError("authentication_required", 401)
                _require_step_up(workflow, actor)
                if not workflow.pin.verify(
                    actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
                ):
                    return error_response(request, JourneyError("wallet_pin_invalid", 422))
                pin_audit_id = session.scalar(
                    select(AuditRecord.id).where(
                        AuditRecord.request_id == workflow.request_id,
                        AuditRecord.action == "wallet_pin.verified",
                        AuditRecord.actor_id == actor.user_id,
                        AuditRecord.outcome == "success",
                    )
                )
                if pin_audit_id is None:
                    raise JourneyError("mgr_cbo_guarantee_repayment_unavailable", 503)

                def persist(current: Session) -> StoredResult:
                    receipt = _pay_installment(workflow, actor, terms, ordinal, body, pin_audit_id)
                    return StoredResult(201, {"receipt_id": str(receipt.receipt_id)})

                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.mgr.cbo_guarantee_repayment:{commitment_id}",
                    key=key,
                    payload=body.model_dump(mode="json", exclude={"wallet_pin"})
                    | {"ordinal": ordinal},
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except DBAPIError as error:
                if getattr(error.orig, "sqlstate", None) in _BUSY_CODES:
                    raise _busy() from None
                diagnostic = getattr(error.orig, "diag", None)
                if getattr(diagnostic, "constraint_name", None) in {
                    "mgr_cbo_guarantee_repayment_debt",
                    "mgr_cbo_guarantee_repayment_posting",
                    "mgr_cbo_guarantee_repayment_installment",
                    "uq_mgr_cbo_guarantee_repaid_installment",
                }:
                    raise JourneyError("mgr_cbo_guarantee_repayment_unavailable", 409) from None
                raise
            except ValueError as error:
                if str(error) in _LIMIT_DENIALS:
                    raise JourneyError(str(error), 409) from None
                if str(error) == "finance_debit_limit_policy_unavailable":
                    raise JourneyError("finance_debit_limit_policy_unavailable", 503) from None
                raise
            result = session.get(
                MerryGoRoundCboGuaranteeRepayment, UUID(str(stored.body["receipt_id"]))
            )
            if (
                result is None
                or result.member_id != actor.user_id
                or result.commitment_id != commitment_id
                or result.ordinal != ordinal
            ):
                raise JourneyError("mgr_cbo_guarantee_repayment_not_found", 404)
            _require_step_up(workflow, actor)
            return _receipt(result)

        return command(request, session, repay)

    return execute(request, run)
