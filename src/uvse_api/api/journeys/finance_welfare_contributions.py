"""Disclose welfare terms and accept the selected member's own-wallet contribution."""

from datetime import datetime
from hashlib import sha256
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr, StrictInt, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_restrictions import (
    admit_member_wallet_movement,
    member_eligibility_for_membership,
    revalidate_member_movement_scope,
)
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.finance_welfare_funds import (
    EvidenceDigest,
    IdempotencyKey,
    WelfarePurpose,
    _now,
)
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_debit_limit_policy_admission,
)
from uvse_api.domains.finance.welfare.custody import welfare_fund_amounts, welfare_fund_balance
from uvse_api.domains.finance.welfare.funding_models import (
    WELFARE_FUNDING_SOURCE,
    WelfareContribution,
)
from uvse_api.domains.finance.welfare.models import WelfareFund, WelfareFundProposal
from uvse_api.domains.finance.welfare.use_models import WelfareResidualTerms
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import MembershipSnapshot
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    prefix="/client/finance/welfare-funds",
    tags=["Welfare fund contributions"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)


class WelfareContributionDisclosure(Contract):
    fund_id: UUID
    purpose: WelfarePurpose
    currency: Literal["KES"] = "KES"
    target_minor: str
    recognized_funding_minor: str
    target_met: bool
    restricted_balance_minor: str
    closes_at: datetime
    state: Literal["open", "closed"]
    allow_partial_before_target: bool
    residual_handling: Literal["case_specific_hold"] = "case_specific_hold"
    residual_disposition: Literal["pay_verified_beneficiary"] | None
    approval_roles: tuple[Literal["cbo_admin"], Literal["branch_admin"]] = (
        "cbo_admin",
        "branch_admin",
    )
    disclosure_sha256: EvidenceDigest


class WelfareContributionRequest(Contract):
    amount_minor: Annotated[StrictInt, Field(gt=0, le=MAX_MINOR_UNITS)]
    disclosure_sha256: EvidenceDigest
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]

    @field_validator("wallet_pin")
    @classmethod
    def validate_pin(cls, value: SecretStr) -> SecretStr:
        pin = value.get_secret_value()
        if not pin.isascii() or not pin.isdigit():
            raise ValueError("wallet_pin_invalid")
        return value


class WelfareContributionReceipt(Contract):
    contribution_id: UUID
    fund_id: UUID
    amount_minor: str
    currency: Literal["KES"] = "KES"
    disclosure_sha256: EvidenceDigest
    journal_batch_id: UUID
    posted_at: datetime


def _client(workflow: CompletionWorkflow) -> AuthenticatedActor:
    actor = workflow.actor(Audience.CLIENT, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_welfare_contributions_unavailable", 503)
    return actor


def _scoped_fund(
    session: Session, membership: MembershipSnapshot, fund_id: UUID, *, lock: bool
) -> tuple[WelfareFundProposal, WelfareFund]:
    proposal = session.get(WelfareFundProposal, fund_id)
    if (
        proposal is None
        or membership.group_id != proposal.group_id
        or membership.cbo_id != proposal.cbo_id
        or membership.scope.ancestry[:3] != (proposal.group_id, proposal.cbo_id, proposal.branch_id)
    ):
        raise JourneyError("finance_welfare_fund_not_found", 404)
    fund = session.get(WelfareFund, fund_id, with_for_update=lock, populate_existing=True)
    if fund is None:
        raise JourneyError("finance_welfare_fund_not_found", 404)
    return proposal, fund


def _contributor_hint(
    workflow: CompletionWorkflow, actor: AuthenticatedActor
) -> MembershipSnapshot:
    membership_id = workflow.session.scalar(
        select(IdentitySession.membership_id).where(
            IdentitySession.id == actor.session_id,
            IdentitySession.user_id == actor.user_id,
            IdentitySession.audience == Audience.CLIENT,
        )
    )
    membership = (
        workflow.organizations.membership(membership_id, actor.user_id, now=_now(workflow.session))
        if membership_id is not None
        else None
    )
    if membership is None:
        raise JourneyError("finance_welfare_fund_not_found", 404)
    return membership


def _disclosure(
    session: Session, proposal: WelfareFundProposal
) -> tuple[str, Literal["pay_verified_beneficiary"] | None]:
    residual = session.get(WelfareResidualTerms, proposal.id)
    digest = sha256(
        "\0".join(
            (
                "uvse.welfare.contribution.v1",
                proposal.terms_sha256,
                residual.terms_sha256 if residual else "",
            )
        ).encode("ascii")
    ).hexdigest()
    return digest, "pay_verified_beneficiary" if residual else None


def _receipt(row: WelfareContribution) -> WelfareContributionReceipt:
    return WelfareContributionReceipt(
        contribution_id=row.id,
        fund_id=row.fund_id,
        amount_minor=str(row.amount_minor),
        disclosure_sha256=row.disclosure_sha256,
        journal_batch_id=row.journal_batch_id,
        posted_at=row.posted_at,
    )


def _lock_contribution_accounts(
    session: Session, fund: WelfareFund, wallet_account_id: UUID, payer_id: UUID
) -> int:
    # Lock both chart rows in the journal's order. If another operation owns a
    # chart row, fail before waiting with the fund and member wallet already held.
    accounts = {
        ledger.id: ledger
        for ledger in session.scalars(
            select(FinanceAccount)
            .where(FinanceAccount.id.in_((wallet_account_id, fund.ledger_account_id)))
            .order_by(FinanceAccount.id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    }
    ledger = accounts.get(wallet_account_id)
    custody = accounts.get(fund.ledger_account_id)
    if (
        ledger is None
        or ledger.code != f"wallet:identity:{payer_id}:personal"
        or ledger.account_type != "liability"
        or ledger.normal_side != "credit"
        or ledger.currency != "KES"
        or ledger.state != "active"
        or custody is None
        or custody.state != "active"
    ):
        raise JourneyError("finance_welfare_custody_reconciliation_required", 409)
    return welfare_fund_balance(session, fund)


def _require_new_contribution_scope(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    membership: MembershipSnapshot,
    proposal: WelfareFundProposal,
) -> None:
    current = revalidate_member_movement_scope(workflow, actor, membership)
    group_scope = workflow.organizations.scope(proposal.group_id, lock=True)
    eligibility = member_eligibility_for_membership(workflow, current, now=None, lock=True)
    current = revalidate_member_movement_scope(workflow, actor, membership)
    if _client(workflow) != actor:
        raise JourneyError("authentication_required", 401)
    if (
        current.scope != group_scope
        or current.scope.ancestry[:3] != (proposal.group_id, proposal.cbo_id, proposal.branch_id)
        or eligibility.branch_organization_id != proposal.branch_id
    ):
        raise JourneyError("finance_welfare_fund_not_found", 404)
    if eligibility.status.restricted:
        raise JourneyError(
            "finance_member_restricted",
            403,
            blockers=list(eligibility.status.pending_requirements),
        )


@router.get("/{fund_id}", response_model=WelfareContributionDisclosure)
def read_welfare_contribution_disclosure(
    fund_id: UUID, request: Request, response: Response
) -> WelfareContributionDisclosure | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareContributionDisclosure | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> WelfareContributionDisclosure:
            actor = _client(workflow)
            workflow.budget("finance_welfare_contribution_read", str(actor.user_id), limit=60)
            membership = _selected_member_scope(workflow, actor, _now(session))
            proposal, fund = _scoped_fund(session, membership, fund_id, lock=False)
            digest, disposition = _disclosure(session, proposal)
            try:
                amounts = welfare_fund_amounts(session, fund)
            except ValueError:
                raise JourneyError("finance_welfare_custody_reconciliation_required", 409) from None
            current = _selected_member_scope(workflow, actor, _now(session))
            if current != membership:
                raise JourneyError("finance_welfare_fund_not_found", 404)
            return WelfareContributionDisclosure(
                fund_id=fund_id,
                purpose=cast(WelfarePurpose, proposal.purpose),
                target_minor=str(proposal.target_minor),
                recognized_funding_minor=str(amounts.funded_minor),
                target_met=amounts.funded_minor >= proposal.target_minor,
                restricted_balance_minor=str(amounts.balance_minor),
                closes_at=proposal.closes_at,
                state="closed"
                if fund.closed_at is not None or _now(session) >= proposal.closes_at
                else "open",
                allow_partial_before_target=proposal.allow_partial_before_target,
                residual_disposition=disposition,
                disclosure_sha256=digest,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post("/{fund_id}/contributions", response_model=WelfareContributionReceipt, status_code=201)
def contribute_to_welfare_fund(
    fund_id: UUID,
    body: WelfareContributionRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> WelfareContributionReceipt | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareContributionReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def conduct() -> WelfareContributionReceipt | JSONResponse:
            actor = _client(workflow)
            workflow.budget("finance_welfare_contribution", str(actor.user_id), limit=10)
            membership = _contributor_hint(workflow, actor)
            proposal, fund = _scoped_fund(session, membership, fund_id, lock=True)
            revalidate_member_movement_scope(workflow, actor, membership)
            digest, _ = _disclosure(session, proposal)
            if digest != body.disclosure_sha256:
                raise JourneyError("finance_welfare_disclosure_conflict", 409)
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            if not workflow.pin.verify(
                actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
            ):
                return error_response(request, JourneyError("wallet_pin_invalid", 422))

            posted_new = False

            def persist(current: Session) -> StoredResult:
                nonlocal posted_new
                wallet, _ = admit_member_wallet_movement(workflow, actor, membership)
                lock_debit_limit_policy_admission(current)
                balance = _lock_contribution_accounts(
                    current, fund, wallet.ledger_account_id, actor.user_id
                )
                _require_new_contribution_scope(workflow, actor, membership, proposal)
                now = _now(current)
                if fund.closed_at is not None or now >= proposal.closes_at:
                    raise JourneyError("finance_welfare_fund_closed", 409)
                if balance > MAX_MINOR_UNITS - body.amount_minor:
                    raise JourneyError("finance_welfare_custody_limit_exceeded", 409)
                policy = authorize_wallet_debit(
                    current,
                    source=wallet,
                    total_debit_minor=body.amount_minor,
                    environment=workflow.settings.environment,
                    admitted_at=now,
                )
                if _now(current) >= proposal.closes_at:
                    raise JourneyError("finance_welfare_fund_closed", 409)
                if not workflow.mfa.require_recent(actor):
                    raise JourneyError("mfa_recent_proof_required", 403)
                contribution_id = uuid4()
                details: dict[str, str | int | bool | None] = {
                    "amount_minor": body.amount_minor,
                    "terms_sha256": f"sha256:{digest}",
                    "source_wallet_id": str(wallet.id),
                }
                if policy is not None:
                    details["debit_limit_policy_id"] = str(policy)
                audit = append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.welfare.fund.contributed",
                    resource_type="finance_welfare_contribution",
                    resource_id=contribution_id,
                    scope_id=proposal.group_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details=details,
                )
                journal = post_journal(
                    current,
                    source_type=WELFARE_FUNDING_SOURCE,
                    source_id=contribution_id,
                    audit_record_id=audit.id,
                    posted_at=now,
                    lines=(
                        JournalLine(wallet.ledger_account_id, "debit", body.amount_minor),
                        JournalLine(fund.ledger_account_id, "credit", body.amount_minor),
                    ),
                )
                record = WelfareContribution(
                    id=contribution_id,
                    fund_id=fund.proposal_id,
                    payer_id=actor.user_id,
                    membership_id=membership.id,
                    wallet_id=wallet.id,
                    amount_minor=body.amount_minor,
                    disclosure_sha256=digest,
                    journal_batch_id=journal,
                    audit_id=audit.id,
                    posted_at=now,
                )
                current.add(record)
                current.flush()
                posted_new = True
                return StoredResult(201, _receipt(record).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.welfare.contribution:{fund_id}",
                    key=key,
                    payload={
                        "membership_id": str(membership.id),
                        "amount_minor": body.amount_minor,
                        "disclosure_sha256": digest,
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                code = str(error)
                if code in {
                    "finance_debit_transaction_limit_exceeded",
                    "finance_debit_daily_limit_exceeded",
                    "finance_debit_monthly_limit_exceeded",
                    "finance_welfare_custody_reconciliation_required",
                    "finance_insufficient_available_funds",
                }:
                    raise JourneyError(code, 409) from None
                if code == "finance_debit_limit_policy_unavailable":
                    raise JourneyError(code, 503) from None
                raise
            if posted_new:
                _require_new_contribution_scope(workflow, actor, membership, proposal)
                if _now(session) >= proposal.closes_at:
                    raise JourneyError("finance_welfare_fund_closed", 409)
            else:
                revalidate_member_movement_scope(workflow, actor, membership)
                if _client(workflow) != actor:
                    raise JourneyError("authentication_required", 401)
            return WelfareContributionReceipt.model_validate(stored.body)

        return command(request, session, conduct)

    return execute(request, run)


@router.get("/{fund_id}/contributions/{contribution_id}", response_model=WelfareContributionReceipt)
def read_welfare_contribution(
    fund_id: UUID, contribution_id: UUID, request: Request, response: Response
) -> WelfareContributionReceipt | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> WelfareContributionReceipt | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def own_receipt() -> WelfareContributionReceipt:
            actor = _client(workflow)
            workflow.budget("finance_welfare_contribution_read", str(actor.user_id), limit=60)
            record = session.get(WelfareContribution, contribution_id)
            if record is None or record.payer_id != actor.user_id or record.fund_id != fund_id:
                raise JourneyError("finance_welfare_contribution_not_found", 404)
            receipt = _receipt(record)
            if _client(workflow) != actor:
                raise JourneyError("authentication_required", 401)
            return receipt

        return command(request, session, own_receipt)

    return execute(request, run)
