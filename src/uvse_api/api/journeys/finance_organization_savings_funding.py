"""Member wallet funding for collective Group and CBO savings in the local sandbox."""

from datetime import datetime
from hashlib import sha256
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator
from sqlalchemy import func, select, tuple_
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_organization_savings_notices import (
    MEMBER_CONTRIBUTION_RESOURCE,
    notify_savings_party,
)
from uvse_api.api.journeys.finance_personal_savings import (
    IdempotencyKey,
    PersonalSavingsMovementRequest,
)
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_restrictions import (
    admit_member_wallet_movement,
    member_eligibility_for_membership,
    revalidate_member_movement_scope,
)
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_debit_limit_policy_admission,
)
from uvse_api.domains.finance.savings.organization_funding_models import (
    ORGANIZATION_SAVINGS_MEMBER_FUNDING_SOURCE,
    OrganizationSavingsMemberContribution,
)
from uvse_api.domains.finance.savings.service import (
    ensure_organization_savings_account,
    read_organization_savings_statement,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.organizations.contracts import MembershipSnapshot
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    prefix="/client/finance/organization-savings",
    tags=["Collective savings funding"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)

type SavingsKind = Literal["group", "cbo"]


class CollectiveSavingsDisclosure(Contract):
    organization_id: UUID
    organization_kind: SavingsKind
    owner: Literal["organization"] = "organization"
    currency: Literal["KES"] = "KES"
    disclosure_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class MemberSavingsContributionRequest(PersonalSavingsMovementRequest):
    disclosure_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    accepts_organization_ownership: Literal[True]

    @field_validator("accepts_organization_ownership", mode="before")
    @classmethod
    def require_explicit_ownership_acceptance(cls, value: object) -> Literal[True]:
        if value is not True:
            raise ValueError("finance_collective_savings_explicit_ownership_required")
        return True


class MemberSavingsContributionReceipt(Contract):
    contribution_id: UUID
    organization_id: UUID
    journal_batch_id: UUID
    amount_minor: str
    currency: Literal["KES"] = "KES"
    owner: Literal["organization"] = "organization"
    disclosure_sha256: str
    posted_at: datetime


class MemberSavingsContributionPage(Contract):
    items: list[MemberSavingsContributionReceipt]
    next_before: UUID | None


def _actor(workflow: RequestWorkflow) -> AuthenticatedActor:
    actor = workflow.actor(Audience.CLIENT, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_organization_savings_funding_unavailable", 503)
    return actor


def _now(session: Session) -> datetime:
    instant: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return instant


def _scope(member: MembershipSnapshot, organization_id: UUID) -> SavingsKind:
    if member.group_id == organization_id:
        return "group"
    if member.cbo_id == organization_id:
        return "cbo"
    raise JourneyError("finance_organization_savings_not_found", 404)


def _disclosure_hash(organization_id: UUID, kind: SavingsKind) -> str:
    return sha256(
        f"uvse.organization.savings.member-funding.v1\0{organization_id}\0{kind}\0organization".encode()
    ).hexdigest()


def _receipt(record: OrganizationSavingsMemberContribution) -> MemberSavingsContributionReceipt:
    return MemberSavingsContributionReceipt(
        contribution_id=record.id,
        organization_id=record.organization_id,
        journal_batch_id=record.journal_batch_id,
        amount_minor=str(record.amount_minor),
        disclosure_sha256=record.disclosure_sha256,
        posted_at=record.posted_at,
    )


def _require_wallet_liability(session: Session, reference: UUID, payer_id: UUID) -> None:
    account = session.get(FinanceAccount, reference, populate_existing=True)
    if (
        account is None
        or account.code != f"wallet:identity:{payer_id}:personal"
        or account.account_type != "liability"
        or account.normal_side != "credit"
        or account.currency != "KES"
        or account.state != "active"
    ):
        raise JourneyError("finance_organization_savings_reconciliation_required", 409)


@router.get("/{organization_id}/member-funding", response_model=CollectiveSavingsDisclosure)
def read_collective_savings_funding_terms(
    organization_id: UUID, request: Request, response: Response
) -> CollectiveSavingsDisclosure | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> CollectiveSavingsDisclosure | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def terms() -> CollectiveSavingsDisclosure:
            actor = _actor(workflow)
            workflow.budget("finance_collective_savings_terms", str(actor.user_id), limit=60)
            member = _selected_member_scope(workflow, actor, _now(session))
            kind = _scope(member, organization_id)
            return CollectiveSavingsDisclosure(
                organization_id=organization_id,
                organization_kind=kind,
                disclosure_sha256=_disclosure_hash(organization_id, kind),
            )

        return command(request, session, terms)

    return execute(request, run)


@router.post(
    "/{organization_id}/member-contributions",
    response_model=MemberSavingsContributionReceipt,
    status_code=201,
)
def contribute_to_collective_savings(
    organization_id: UUID,
    body: MemberSavingsContributionRequest,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> MemberSavingsContributionReceipt | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MemberSavingsContributionReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def contribute() -> MemberSavingsContributionReceipt | JSONResponse:
            actor = _actor(workflow)
            workflow.budget(
                "finance_collective_savings_member_funding", str(actor.user_id), limit=10
            )
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            member = _selected_member_scope(workflow, actor, _now(session))
            kind = _scope(member, organization_id)
            digest = _disclosure_hash(organization_id, kind)
            if body.disclosure_sha256 != digest:
                raise JourneyError("finance_organization_savings_disclosure_changed", 409)
            if not workflow.pin.verify(
                actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
            ):
                return error_response(request, JourneyError("wallet_pin_invalid", 422))

            def persist(current: Session) -> StoredResult:
                wallet, eligibility = admit_member_wallet_movement(workflow, actor, member)
                principal = eligibility.membership
                if _scope(principal, organization_id) != kind:
                    raise JourneyError("finance_organization_savings_not_found", 404)
                _require_wallet_liability(current, wallet.ledger_account_id, actor.user_id)
                destination = ensure_organization_savings_account(
                    current, authority=workflow.organizations, organization_id=organization_id
                )
                scope = workflow.organizations.scope(organization_id, lock=True)
                if scope is None:
                    raise JourneyError("finance_organization_savings_not_found", 404)
                before = read_organization_savings_statement(
                    current, scope=scope, before=None, limit=1
                )
                if before.posted_minor > MAX_MINOR_UNITS - body.amount_minor:
                    raise JourneyError("finance_organization_savings_limit_exceeded", 409)
                lock_debit_limit_policy_admission(current)
                now = _now(current)
                policy = authorize_wallet_debit(
                    current,
                    source=wallet,
                    total_debit_minor=body.amount_minor,
                    environment=workflow.settings.environment,
                    admitted_at=now,
                )
                current_member = revalidate_member_movement_scope(workflow, actor, member)
                if _scope(current_member, organization_id) != kind:
                    raise JourneyError("finance_organization_savings_not_found", 404)
                contribution_id = uuid4()
                details: dict[str, str | int | bool | None] = {
                    "amount_minor": body.amount_minor,
                    "source_wallet_id": str(wallet.id),
                    "terms_sha256": f"sha256:{digest}",
                }
                if policy is not None:
                    details["debit_limit_policy_id"] = str(policy)
                audit = append_audit(
                    current,
                    actor_type="user",
                    actor_id=actor.user_id,
                    action="finance.savings.organization.member_funded",
                    resource_type=MEMBER_CONTRIBUTION_RESOURCE,
                    resource_id=contribution_id,
                    scope_id=organization_id,
                    request_id=workflow.request_id,
                    outcome="success",
                    details=details,
                )
                journal_id = post_journal(
                    current,
                    source_type=ORGANIZATION_SAVINGS_MEMBER_FUNDING_SOURCE,
                    source_id=contribution_id,
                    audit_record_id=audit.id,
                    posted_at=now,
                    lines=(
                        JournalLine(wallet.ledger_account_id, "debit", body.amount_minor),
                        JournalLine(destination.ledger_account_id, "credit", body.amount_minor),
                    ),
                )
                _require_wallet_liability(current, wallet.ledger_account_id, actor.user_id)
                read_organization_savings_statement(current, scope=scope, before=None, limit=1)
                rechecked = revalidate_member_movement_scope(workflow, actor, member)
                status = member_eligibility_for_membership(
                    workflow, rechecked, now=None, lock=True
                ).status
                if status.restricted:
                    raise JourneyError(
                        "finance_member_restricted", 403, blockers=list(status.pending_requirements)
                    )
                receipt = OrganizationSavingsMemberContribution(
                    id=contribution_id,
                    savings_account_id=destination.id,
                    organization_id=organization_id,
                    payer_id=actor.user_id,
                    membership_id=member.id,
                    source_wallet_id=wallet.id,
                    amount_minor=body.amount_minor,
                    disclosure_sha256=digest,
                    posted_at=now,
                    journal_batch_id=journal_id,
                    audit_id=audit.id,
                )
                current.add(receipt)
                current.flush()
                enqueue(
                    current,
                    audit=audit,
                    event_type=audit.action,
                    resource_type=MEMBER_CONTRIBUTION_RESOURCE,
                    resource_id=contribution_id,
                )
                notify_savings_party(
                    current,
                    audit_id=audit.id,
                    organization_id=organization_id,
                    recipient_id=actor.user_id,
                    audience=Audience.CLIENT,
                    notice_kind="finance.transfer.posted",
                    resource_type=MEMBER_CONTRIBUTION_RESOURCE,
                    resource_id=contribution_id,
                )
                return StoredResult(201, _receipt(receipt).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.collective_savings.member:{organization_id}",
                    key=key,
                    payload={
                        "membership_id": str(member.id),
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
                    "finance_savings_organization_owner_required",
                    "finance_savings_account_unavailable",
                    "finance_savings_account_ownership_conflict",
                    "finance_organization_savings_reconciliation_required",
                    "finance_insufficient_available_funds",
                    "finance_debit_transaction_limit_exceeded",
                    "finance_debit_daily_limit_exceeded",
                    "finance_debit_monthly_limit_exceeded",
                }:
                    raise JourneyError(code, 409) from None
                if code == "finance_debit_limit_policy_unavailable":
                    raise JourneyError(code, 503) from None
                raise
            revalidate_member_movement_scope(workflow, actor, member)
            return MemberSavingsContributionReceipt.model_validate(stored.body)

        return command(request, session, contribute)

    return execute(request, run)


@router.get(
    "/{organization_id}/member-contributions",
    response_model=MemberSavingsContributionPage,
)
def list_own_collective_savings_contributions(
    organization_id: UUID,
    request: Request,
    response: Response,
    before: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> MemberSavingsContributionPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MemberSavingsContributionPage | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def read() -> MemberSavingsContributionPage:
            actor = _actor(workflow)
            workflow.budget("finance_collective_savings_terms", str(actor.user_id), limit=60)
            model = OrganizationSavingsMemberContribution
            # Match the by-ID receipt policy: an individual's posted receipts do not
            # depend on still being a member of the receiving organization.
            statement = select(model).where(
                model.payer_id == actor.user_id, model.organization_id == organization_id
            )
            if before is not None:
                anchor = session.scalar(statement.where(model.id == before))
                if anchor is None:
                    raise JourneyError(
                        "finance_collective_savings_contribution_cursor_invalid", 422
                    )
                statement = statement.where(
                    tuple_(model.posted_at, model.id) < (anchor.posted_at, anchor.id)
                )
            rows = list(
                session.scalars(
                    statement.order_by(model.posted_at.desc(), model.id.desc()).limit(limit + 1)
                )
            )
            if _actor(workflow) != actor:
                raise JourneyError("finance_collective_savings_contribution_not_found", 404)
            return MemberSavingsContributionPage(
                items=[_receipt(row) for row in rows[:limit]],
                next_before=rows[limit - 1].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(
    "/{organization_id}/member-contributions/{receipt_id}",
    response_model=MemberSavingsContributionReceipt,
)
def read_own_collective_savings_contribution(
    organization_id: UUID, receipt_id: UUID, request: Request, response: Response
) -> MemberSavingsContributionReceipt | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MemberSavingsContributionReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)

        def read() -> MemberSavingsContributionReceipt:
            actor = _actor(workflow)
            workflow.budget("finance_collective_savings_terms", str(actor.user_id), limit=60)
            row = session.get(OrganizationSavingsMemberContribution, receipt_id)
            if (
                row is None
                or row.payer_id != actor.user_id
                or row.organization_id != organization_id
            ):
                raise JourneyError("finance_collective_savings_contribution_not_found", 404)
            if _actor(workflow) != actor:
                raise JourneyError("finance_collective_savings_contribution_not_found", 404)
            return _receipt(row)

        return command(request, session, read)

    return execute(request, run)
