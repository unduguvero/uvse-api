"""Independently approve and post the exact sandbox CBO guarantee."""

from datetime import date, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import case, func, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import ContributionEscrowAccount
from uvse_api.domains.finance.contribution_programs.service import (
    WalletCollectionPayment,
    post_contribution_payment,
)
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_use_models import (
    CBO_GUARANTEE_USE_ACTION,
    CBO_GUARANTEE_USE_RESOURCE,
    MerryGoRoundCboGuaranteeInstallment,
    MerryGoRoundCboGuaranteeUse,
)
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_debit_limit_policy_admission,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.sessions.models import IdentitySession

_PATH = "/grow/merry-go-round/cbo-guarantees/{commitment_id}/use"
router = APIRouter(
    tags=["MGR CBO guarantee payment"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)


class GuaranteeUseApproval(Contract):
    terms_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class WrittenInstallment(Contract):
    ordinal: int
    due_date: date
    amount_minor: str


class GuaranteeUseReceipt(Contract):
    commitment_id: UUID
    obligation_id: UUID
    cbo_id: UUID
    currency: Literal["KES"] = "KES"
    terms_sha256: str
    principal_minor: str
    posted_at: datetime
    allocation_id: UUID
    journal_batch_id: UUID
    installments: list[WrittenInstallment]


class _CommitmentHint(Contract):
    commitment_id: UUID
    obligation_id: UUID
    cbo_id: UUID
    source_wallet_id: UUID
    member_id: UUID
    membership_id: UUID
    terms_sha256: str


class _ExactInstallment(Contract):
    due_date: date
    amount_minor: int


class _ReadyTerms(_CommitmentHint):
    program_id: UUID
    cycle_id: UUID
    participation_id: UUID
    branch_id: UUID
    escrow_id: UUID
    membership_version: int
    group_id: UUID
    source_ledger_id: UUID
    outstanding_minor: int
    principal_minor: int
    assent_audit_id: UUID
    installments: list[_ExactInstallment]


def _clock(session: Session) -> datetime:
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return now


def _unavailable() -> JourneyError:
    return JourneyError("mgr_cbo_guarantee_use_unavailable", 404)


def _not_ready() -> JourneyError:
    return JourneyError("mgr_cbo_guarantee_terms_not_ready", 409)


def _actor(workflow: RequestWorkflow, audience: Audience) -> AuthenticatedActor:
    actor = workflow.actor(audience, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("mgr_cbo_guarantee_sandbox_unavailable", 503)
    workflow.budget("mgr_cbo_guarantee_use", str(actor.user_id), limit=25)
    return actor


def _selected(workflow: RequestWorkflow, actor: AuthenticatedActor) -> IdentitySession:
    if workflow.actor(actor.audience, business=True) != actor:
        raise JourneyError("authentication_required", 401)
    login = workflow.session.get(IdentitySession, actor.session_id, populate_existing=True)
    if login is None or login.user_id != actor.user_id:
        raise JourneyError("authentication_required", 401)
    return login


def _hint(session: Session, commitment_id: UUID) -> _CommitmentHint:
    row = (
        session.execute(
            text("""
            SELECT id AS commitment_id, obligation_id, cbo_id, source_wallet_id, member_id,
                membership_id, terms_sha256
            FROM uvse_finance_mgr_cbo_guarantee_commitment WHERE id = :commitment
        """),
            {"commitment": commitment_id},
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise _unavailable()
    return _CommitmentHint.model_validate(row)


def _ready(session: Session, commitment_id: UUID) -> _ReadyTerms:
    row = (
        session.execute(
            text("""
            SELECT commitment_id, obligation_id, program_id, cycle_id, participation_id, branch_id,
                escrow_id, member_id, membership_id, membership_version, group_id, cbo_id,
                source_wallet_id, source_ledger_id, outstanding_minor, principal_minor, terms_sha256,
                assent_audit_id, installments
            FROM uvse_mgr_cbo_guarantee_ready(:commitment)
        """),
            {"commitment": commitment_id},
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        raise _not_ready()
    return _ReadyTerms.model_validate(row)


def _admin_hint(workflow: RequestWorkflow, actor: AuthenticatedActor, cbo_id: UUID) -> UUID:
    login = _selected(workflow, actor)
    assignment_id = login.assignment_id
    if assignment_id is None or not workflow.session.scalar(
        select(
            func.uvse_mgr_cbo_guarantee_admin(
                cbo_id, actor.user_id, assignment_id, _clock(workflow.session)
            )
        )
    ):
        raise _unavailable()
    return assignment_id


def _assert_approver(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    commitment_id: UUID,
    assignment_id: UUID,
) -> None:
    if _selected(workflow, actor).assignment_id != assignment_id:
        raise _unavailable()
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    if not workflow.session.scalar(
        select(
            func.uvse_mgr_cbo_guarantee_use_actor(
                commitment_id,
                actor.user_id,
                assignment_id,
                actor.session_id,
                _clock(workflow.session),
            )
        )
    ):
        raise _unavailable()


def _sources(
    session: Session, terms: _ReadyTerms
) -> tuple[FinanceWallet, FinanceWalletBalance, UUID]:
    escrow = session.scalar(
        select(ContributionEscrowAccount)
        .where(ContributionEscrowAccount.id == terms.escrow_id)
        .with_for_update(nowait=True)
        .execution_options(populate_existing=True)
    )
    if escrow is None or (
        escrow.state,
        escrow.currency,
        escrow.branch_organization_id,
        escrow.goal_program_id,
    ) != ("active", "KES", terms.branch_id, None):
        raise _not_ready()
    accounts = {
        row.id: row
        for row in session.scalars(
            select(FinanceAccount)
            .where(FinanceAccount.id.in_((terms.source_ledger_id, escrow.ledger_account_id)))
            .order_by(FinanceAccount.id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    }
    wallet = session.scalar(
        select(FinanceWallet)
        .where(FinanceWallet.id == terms.source_wallet_id)
        .with_for_update(nowait=True)
        .execution_options(populate_existing=True)
    )
    balance = session.scalar(
        select(FinanceWalletBalance)
        .where(FinanceWalletBalance.wallet_id == terms.source_wallet_id)
        .with_for_update(nowait=True)
        .execution_options(populate_existing=True)
    )
    ledger = accounts.get(terms.source_ledger_id)
    if (
        len(accounts) != 2
        or ledger is None
        or wallet is None
        or balance is None
        or (
            wallet.organization_id,
            wallet.organization_kind,
            wallet.identity_id,
            wallet.purpose,
            wallet.state,
            wallet.currency,
            wallet.ledger_account_id,
        )
        != (terms.cbo_id, "cbo", None, "general", "active", "KES", terms.source_ledger_id)
        or (ledger.code, ledger.account_type, ledger.normal_side, ledger.currency, ledger.state)
        != (f"wallet:organization:{terms.cbo_id}:general", "liability", "credit", "KES", "active")
    ):
        raise _not_ready()
    booked = session.scalar(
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
        ).where(FinanceJournalEntry.account_id == ledger.id)
    )
    held = session.scalar(
        select(func.coalesce(func.sum(FinanceHold.amount_minor), 0)).where(
            FinanceHold.wallet_id == wallet.id, FinanceHold.state == "active"
        )
    )
    if (balance.posted_minor, balance.held_minor) != (booked, held):
        raise JourneyError("mgr_cbo_guarantee_source_reconciliation_required", 409)
    if balance.posted_minor - balance.held_minor < terms.principal_minor:
        raise JourneyError("mgr_cbo_guarantee_unencumbered_funds_required", 409)
    return wallet, balance, escrow.ledger_account_id


def _receipt(
    session: Session, use: MerryGoRoundCboGuaranteeUse, cbo_id: UUID
) -> GuaranteeUseReceipt:
    if (
        use.state != "posted"
        or use.posted_at is None
        or use.allocation_id is None
        or use.journal_batch_id is None
    ):
        raise _unavailable()
    installments = list(
        session.scalars(
            select(MerryGoRoundCboGuaranteeInstallment)
            .where(MerryGoRoundCboGuaranteeInstallment.commitment_id == use.commitment_id)
            .order_by(MerryGoRoundCboGuaranteeInstallment.ordinal)
        )
    )
    return GuaranteeUseReceipt(
        commitment_id=use.commitment_id,
        obligation_id=use.obligation_id,
        cbo_id=cbo_id,
        terms_sha256=use.terms_sha256,
        principal_minor=str(use.principal_minor),
        posted_at=use.posted_at,
        allocation_id=use.allocation_id,
        journal_batch_id=use.journal_batch_id,
        installments=[
            WrittenInstallment(
                ordinal=line.ordinal, due_date=line.due_date, amount_minor=str(line.amount_minor)
            )
            for line in installments
        ],
    )


@router.post(f"/admin{_PATH}", response_model=GuaranteeUseReceipt)
def approve_and_use_mgr_cbo_guarantee(
    commitment_id: UUID,
    body: GuaranteeUseApproval,
    request: Request,
    response: Response,
) -> GuaranteeUseReceipt | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> GuaranteeUseReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def post() -> GuaranteeUseReceipt:
            actor = _actor(workflow, Audience.ADMIN)
            hint = _hint(session, commitment_id)
            assignment_id = _admin_hint(workflow, actor, hint.cbo_id)
            existing = session.get(
                MerryGoRoundCboGuaranteeUse, commitment_id, populate_existing=True
            )
            if existing is not None:
                if existing.admin_id != actor.user_id or existing.assignment_id != assignment_id:
                    raise _unavailable()
                _assert_approver(workflow, actor, commitment_id, assignment_id)
                if body.terms_sha256 != existing.terms_sha256:
                    raise _not_ready()
                return _receipt(session, existing, hint.cbo_id)

            if not lock_wallet_debit_admission(session, hint.source_wallet_id, wait=False):
                raise JourneyError("mgr_cbo_guarantee_source_busy", 409)
            if not lock_debit_limit_policy_admission(session, wait=False):
                raise JourneyError("mgr_cbo_guarantee_policy_busy", 409)
            session.execute(
                select(func.uvse_mgr_cbo_guarantee_lock_stage(hint.obligation_id, actor.user_id))
            )
            _assert_approver(workflow, actor, commitment_id, assignment_id)
            if body.terms_sha256 != hint.terms_sha256:
                raise _not_ready()
            terms = _ready(session, commitment_id)
            wallet, balance, escrow_ledger_id = _sources(session, terms)
            admitted_at = _clock(session)
            try:
                policy_id = authorize_wallet_debit(
                    session,
                    source=wallet,
                    total_debit_minor=terms.principal_minor,
                    environment=workflow.settings.environment,
                    admitted_at=admitted_at,
                )
            except ValueError as error:
                code = str(error)
                if code.startswith("finance_debit_"):
                    raise JourneyError(code, 503 if code.endswith("unavailable") else 409) from None
                raise
            if _ready(session, commitment_id) != terms:
                raise _not_ready()
            _assert_approver(workflow, actor, commitment_id, assignment_id)
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action=CBO_GUARANTEE_USE_ACTION,
                resource_type=CBO_GUARANTEE_USE_RESOURCE,
                resource_id=commitment_id,
                scope_id=terms.cbo_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "terms_sha256": f"sha256:{terms.terms_sha256}",
                    "amount_minor": terms.principal_minor,
                    "assignment_id": str(assignment_id),
                    **({"debit_limit_policy_id": str(policy_id)} if policy_id is not None else {}),
                },
            )
            use = MerryGoRoundCboGuaranteeUse(
                commitment_id=commitment_id,
                obligation_id=terms.obligation_id,
                admin_id=actor.user_id,
                assignment_id=assignment_id,
                session_id=actor.session_id,
                source_wallet_id=wallet.id,
                source_ledger_id=wallet.ledger_account_id,
                escrow_id=terms.escrow_id,
                escrow_ledger_id=escrow_ledger_id,
                assent_audit_id=terms.assent_audit_id,
                audit_id=audit.id,
                debit_limit_policy_id=policy_id,
                terms_sha256=terms.terms_sha256,
                principal_minor=terms.principal_minor,
                source_posted_before_minor=balance.posted_minor,
                source_held_minor=balance.held_minor,
                admitted_at=admitted_at,
                state="pending",
            )
            session.add(use)
            session.flush()

            def admit(context: WalletCollectionPayment) -> tuple[int, UUID | None, datetime]:
                if (
                    (
                        context.program.id,
                        context.cycle.id,
                        context.participation.id,
                        context.snapshot.id,
                        context.escrow.id,
                        context.wallet.id,
                        context.wallet.ledger_account_id,
                    )
                    != (
                        terms.program_id,
                        terms.cycle_id,
                        terms.participation_id,
                        terms.obligation_id,
                        terms.escrow_id,
                        terms.source_wallet_id,
                        terms.source_ledger_id,
                    )
                    or context.remaining_minor < terms.principal_minor
                    or _ready(session, commitment_id) != terms
                ):
                    raise _not_ready()
                _assert_approver(workflow, actor, commitment_id, assignment_id)
                return terms.principal_minor, policy_id, admitted_at

            try:
                allocation = post_contribution_payment(
                    session,
                    payer_identity_id=terms.member_id,
                    source_wallet_id=terms.source_wallet_id,
                    source_cbo_id=terms.cbo_id,
                    participation_id=terms.participation_id,
                    cycle_id=terms.cycle_id,
                    amount_minor=None,
                    idempotency_key=terms.commitment_id,
                    request_id=workflow.request_id,
                    authority=workflow.organizations,
                    recover_from_cbo_guarantee=admit,
                )
            except ValueError as error:
                if str(error) == "finance_insufficient_available_funds":
                    raise JourneyError(
                        "mgr_cbo_guarantee_unencumbered_funds_required", 409
                    ) from None
                raise
            use.payment_command_id = allocation.payment_command_id
            use.allocation_id = allocation.id
            use.journal_batch_id = allocation.journal_batch_id
            use.posted_at = admitted_at
            use.state = "posted"
            session.flush()
            session.add_all(
                MerryGoRoundCboGuaranteeInstallment(
                    commitment_id=commitment_id,
                    ordinal=index,
                    due_date=term.due_date,
                    amount_minor=term.amount_minor,
                )
                for index, term in enumerate(terms.installments, start=1)
            )
            session.flush()
            session.execute(
                text("""
                SET CONSTRAINTS mgr_cbo_guarantee_use_proof, mgr_cbo_guarantee_command_proof,
                    mgr_cbo_guarantee_allocation_proof, mgr_cbo_guarantee_batch_proof,
                    mgr_cbo_guarantee_entry_proof IMMEDIATE
            """)
            )
            _assert_approver(workflow, actor, commitment_id, assignment_id)
            return _receipt(session, use, hint.cbo_id)

        try:
            return command(request, session, post)
        except OperationalError as error:
            if getattr(error.orig, "sqlstate", None) == "55P03":
                raise JourneyError("mgr_cbo_guarantee_source_busy", 409) from None
            raise

    return execute(request, run)


def _read(
    commitment_id: UUID, request: Request, response: Response, audience: Audience
) -> GuaranteeUseReceipt | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> GuaranteeUseReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def read() -> GuaranteeUseReceipt:
            actor = _actor(workflow, audience)
            hint = _hint(session, commitment_id)
            use = session.get(MerryGoRoundCboGuaranteeUse, commitment_id)
            if use is None:
                raise _unavailable()
            if audience == Audience.ADMIN:
                assignment = _admin_hint(workflow, actor, hint.cbo_id)
                if actor.user_id != use.admin_id or assignment != use.assignment_id:
                    raise _unavailable()
                _assert_approver(workflow, actor, commitment_id, assignment)
            elif (
                actor.user_id != hint.member_id
                or _selected(workflow, actor).membership_id != hint.membership_id
            ):
                raise _unavailable()
            return _receipt(session, use, hint.cbo_id)

        return command(request, session, read)

    return execute(request, run)


@router.get(f"/client{_PATH}", response_model=GuaranteeUseReceipt)
def read_member_mgr_cbo_guarantee_use(
    commitment_id: UUID,
    request: Request,
    response: Response,
) -> GuaranteeUseReceipt | JSONResponse:
    return _read(commitment_id, request, response, Audience.CLIENT)


@router.get(f"/admin{_PATH}", response_model=GuaranteeUseReceipt)
def read_admin_mgr_cbo_guarantee_use(
    commitment_id: UUID,
    request: Request,
    response: Response,
) -> GuaranteeUseReceipt | JSONResponse:
    return _read(commitment_id, request, response, Audience.ADMIN)
