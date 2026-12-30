"""Read assessed Group penalties and authorize personal settlement in the sandbox."""

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr, field_validator
from sqlalchemy import ColumnElement, func, select, tuple_
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_group_penalties import group_penalty_cycle_has_opened
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_restrictions import revalidate_member_movement_scope
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.contributions.group_governance_models import FinanceGroupPenaltyWaiver
from uvse_api.domains.finance.contributions.models import (
    FinanceGroupPenaltyAssessment,
    FinanceGroupPenaltyPayment,
)
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.finance.wallets.service import ensure_organization_wallet
from uvse_api.domains.iam.contracts import Audience, ResourceScope
from uvse_api.domains.organizations.contracts import (
    MembershipSnapshot,
    OrganizationKind,
    ScopedRole,
)
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Group penalty payments"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]


class GroupPenaltyPaymentRequest(Contract):
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]

    @field_validator("wallet_pin")
    @classmethod
    def validate_pin(cls, value: SecretStr) -> SecretStr:
        pin = value.get_secret_value()
        if not pin.isascii() or not pin.isdigit():
            raise ValueError("wallet_pin_invalid")
        return value


class GroupPenaltyView(Contract):
    assessment_id: UUID
    group_id: UUID
    member_id: UUID
    amount_minor: str
    outstanding_at_due_minor: str
    due_at: datetime
    assessed_at: datetime
    journal_batch_id: UUID | None
    paid_at: datetime | None
    waived_at: datetime | None = None


class GroupPenaltyPage(Contract):
    items: list[GroupPenaltyView]
    next_before: UUID | None


def _clock(session: Session) -> datetime:
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return now


def pay_group_penalty(
    session: Session,
    *,
    assessment_id: UUID,
    membership: MembershipSnapshot,
    request_id: UUID,
    environment: str,
) -> tuple[FinanceGroupPenaltyAssessment, FinanceGroupPenaltyPayment]:
    require_transaction(session)
    if environment not in {"staging", "test"}:
        raise JourneyError("finance_group_penalty_payment_unavailable", 503)
    assessment = session.scalar(
        select(FinanceGroupPenaltyAssessment)
        .where(
            FinanceGroupPenaltyAssessment.cycle_participation_id == assessment_id,
            FinanceGroupPenaltyAssessment.member_id == membership.user_id,
        )
        .with_for_update()
    )
    if assessment is None:
        raise JourneyError("finance_group_penalty_assessment_unavailable", 404)
    now = _clock(session)
    if assessment.assessed_at > now:
        raise JourneyError("finance_group_penalty_assessment_not_effective", 409)
    authority = SqlOrganizationAuthority(session)
    scope = authority.scope(assessment.group_id, lock=True)
    if (
        scope is None
        or scope.kind is not OrganizationKind.GROUP
        or scope.foundation_id != membership.scope.foundation_id
    ):
        raise JourneyError("finance_group_penalty_scope_denied", 403)
    already_paid = session.get(FinanceGroupPenaltyPayment, assessment_id)
    if already_paid is not None:
        return assessment, already_paid
    if session.get(FinanceGroupPenaltyWaiver, assessment_id) is not None:
        raise JourneyError("finance_group_penalty_already_waived", 409)

    payable_cycle = session.scalar(
        select(ContributionCycle.id)
        .join(ContributionCycleParticipation)
        .join(ContributionProgram, ContributionProgram.id == ContributionCycle.program_id)
        .where(
            ContributionCycleParticipation.id == assessment_id,
            group_penalty_cycle_has_opened(),
        )
    )
    if payable_cycle is None:
        raise JourneyError("finance_group_penalty_assessment_not_effective", 409)

    source_id = session.scalar(
        select(FinanceWallet.id).where(
            FinanceWallet.identity_id == membership.user_id,
            FinanceWallet.purpose == "personal",
            FinanceWallet.state == "active",
        )
    )
    if source_id is None:
        raise JourneyError("finance_wallet_unavailable", 409)
    lock_wallet_debit_admission(session, source_id)
    destination = ensure_organization_wallet(session, scope=scope)
    wallets = {
        wallet.id: wallet
        for wallet in session.scalars(
            select(FinanceWallet)
            .where(FinanceWallet.id.in_((source_id, destination.id)))
            .order_by(FinanceWallet.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    }
    source = wallets.get(source_id)
    if source is None or source.state != "active" or destination.state != "active":
        raise JourneyError("finance_wallet_unavailable", 409)
    limit_policy_id = authorize_wallet_debit(
        session, source=source, total_debit_minor=assessment.amount_minor, environment=environment
    )
    current_membership = authority.membership(
        membership.id, membership.user_id, now=_clock(session), lock=True
    )
    if current_membership is None or current_membership.scope.foundation_id != scope.foundation_id:
        raise JourneyError("finance_group_penalty_scope_denied", 403)
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=membership.user_id,
        action="finance.contribution.mgr.penalty_paid",
        resource_type="finance_contribution_cycle_participation",
        resource_id=assessment_id,
        scope_id=assessment.group_id,
        request_id=request_id,
        outcome="success",
        details={"amount_minor": assessment.amount_minor, "version": assessment.policy_version},
    )
    journal_id = post_journal(
        session,
        source_type="finance.contribution.mgr.penalty",
        source_id=assessment_id,
        audit_record_id=audit.id,
        lines=(
            JournalLine(source.ledger_account_id, "debit", assessment.amount_minor),
            JournalLine(destination.ledger_account_id, "credit", assessment.amount_minor),
        ),
    )
    receipt = FinanceGroupPenaltyPayment(
        assessment_id=assessment_id,
        source_wallet_id=source.id,
        destination_wallet_id=destination.id,
        debit_limit_policy_id=limit_policy_id,
        amount_minor=assessment.amount_minor,
        journal_batch_id=journal_id,
        audit_record_id=audit.id,
        posted_at=_clock(session),
    )
    session.add(receipt)
    session.flush()
    return assessment, receipt


def _view(
    assessment: FinanceGroupPenaltyAssessment,
    receipt: FinanceGroupPenaltyPayment | None,
    waiver: FinanceGroupPenaltyWaiver | None = None,
) -> GroupPenaltyView:
    return GroupPenaltyView(
        assessment_id=assessment.cycle_participation_id,
        group_id=assessment.group_id,
        member_id=assessment.member_id,
        amount_minor=str(assessment.amount_minor),
        outstanding_at_due_minor=str(assessment.outstanding_at_due_minor),
        due_at=assessment.due_at,
        assessed_at=assessment.assessed_at,
        journal_batch_id=receipt.journal_batch_id if receipt is not None else None,
        paid_at=receipt.posted_at if receipt is not None else None,
        waived_at=waiver.waived_at if waiver is not None else None,
    )


def _page(
    session: Session, scope: ColumnElement[bool], before: UUID | None, limit: int
) -> GroupPenaltyPage:
    assessment = FinanceGroupPenaltyAssessment
    receipt = FinanceGroupPenaltyPayment
    waiver = FinanceGroupPenaltyWaiver
    statement = (
        select(assessment, receipt, waiver).outerjoin(receipt).outerjoin(waiver).where(scope)
    )
    if before is not None:
        anchor = session.scalar(
            select(assessment).where(scope, assessment.cycle_participation_id == before)
        )
        if anchor is None:
            raise JourneyError("finance_group_penalty_cursor_invalid", 422)
        statement = statement.where(
            tuple_(assessment.assessed_at, assessment.cycle_participation_id)
            < (anchor.assessed_at, anchor.cycle_participation_id)
        )
    rows = session.execute(
        statement.order_by(
            assessment.assessed_at.desc(), assessment.cycle_participation_id.desc()
        ).limit(limit + 1)
    ).all()
    return GroupPenaltyPage(
        items=[_view(row, payment, forgiveness) for row, payment, forgiveness in rows[:limit]],
        next_before=rows[limit - 1][0].cycle_participation_id if len(rows) > limit else None,
    )


@router.get("/client/finance/group-penalties", response_model=GroupPenaltyPage)
def read_member_group_penalties(
    request: Request, before: UUID | None = None, limit: int = Query(default=20, ge=1, le=50)
) -> GroupPenaltyPage | JSONResponse:
    def run(session: Session) -> GroupPenaltyPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)

        def read() -> GroupPenaltyPage:
            _selected_member_scope(workflow, actor, _clock(session))
            return _page(
                session, FinanceGroupPenaltyAssessment.member_id == actor.user_id, before, limit
            )

        return command(request, session, read)

    return execute(request, run)


@router.get("/admin/finance/groups/{group_id}/penalties", response_model=GroupPenaltyPage)
def read_group_admin_penalties(
    group_id: UUID,
    request: Request,
    before: UUID | None = None,
    limit: int = Query(default=20, ge=1, le=50),
) -> GroupPenaltyPage | JSONResponse:
    def run(session: Session) -> GroupPenaltyPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> GroupPenaltyPage:
            view = workflow.session_view(actor)
            scope = workflow.organizations.scope(group_id)
            if (
                scope is None
                or scope.kind is not OrganizationKind.GROUP
                or view.organization_id != group_id
                or view.role != ScopedRole.GROUP_LEADER.value
                or not workflow.authorizer.authorize(
                    actor,
                    "finance.contribution.read",
                    ResourceScope(
                        "organization",
                        resource_id=group_id,
                        organization_id=group_id,
                        tenant_id=scope.foundation_id,
                    ),
                )
            ):
                raise JourneyError("finance_group_penalty_scope_denied", 403)
            return _page(session, FinanceGroupPenaltyAssessment.group_id == group_id, before, limit)

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/client/finance/group-penalties/{assessment_id}/pay",
    response_model=GroupPenaltyView,
    status_code=201,
)
def pay_member_group_penalty(
    assessment_id: UUID, body: GroupPenaltyPaymentRequest, key: IdempotencyKey, request: Request
) -> GroupPenaltyView | JSONResponse:
    def run(session: Session) -> GroupPenaltyView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_group_penalty_payment", str(actor.user_id), limit=5)

        def charge() -> GroupPenaltyView | JSONResponse:
            if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
                raise JourneyError("finance_group_penalty_payment_unavailable", 503)
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            if not workflow.pin.verify(
                actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
            ):
                return error_response(request, JourneyError("wallet_pin_invalid", 422))
            now = _clock(session)
            membership = _selected_member_scope(workflow, actor, now, lock=True)

            def persist(current: Session) -> StoredResult:
                assessment, receipt = pay_group_penalty(
                    current,
                    assessment_id=assessment_id,
                    membership=membership,
                    request_id=workflow.request_id,
                    environment=workflow.settings.environment,
                )
                return StoredResult(201, _view(assessment, receipt).model_dump(mode="json"))

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.contribution.mgr.penalty.pay",
                    key=key,
                    payload={"assessment_id": str(assessment_id)},
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as exc:
                code = str(exc)
                known = {
                    "finance_debit_transaction_limit_exceeded",
                    "finance_debit_daily_limit_exceeded",
                    "finance_debit_monthly_limit_exceeded",
                    "finance_insufficient_available_funds",
                    "finance_wallet_unavailable",
                }
                if code in known:
                    raise JourneyError(code, 409) from None
                raise JourneyError("finance_group_penalty_payment_unavailable", 503) from None
            receipt = GroupPenaltyView.model_validate(result.body)
            selected = revalidate_member_movement_scope(workflow, actor, membership)
            receipt_scope = workflow.organizations.scope(receipt.group_id, lock=True)
            if (
                receipt.assessment_id != assessment_id
                or receipt.member_id != actor.user_id
                or receipt_scope is None
                or receipt_scope.kind is not OrganizationKind.GROUP
                or receipt_scope.foundation_id != selected.scope.foundation_id
            ):
                raise JourneyError("finance_group_penalty_scope_denied", 403)
            return receipt

        return command(request, session, charge)

    return execute(request, run)
