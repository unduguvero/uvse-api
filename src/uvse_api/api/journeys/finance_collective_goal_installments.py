"""Scope, reserve and independently review nonspendable collective installments."""

import hashlib
from datetime import datetime
from typing import Annotated, Literal, Self
from uuid import UUID, uuid4

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, StrictInt, StringConstraints, model_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_collective_goal_evidence_storage import (
    EvidenceOwner,
    EvidenceReference,
    require_uploaded_evidence,
)
from uvse_api.api.journeys.finance_collective_goal_installment_service import (
    audit_installment,
    budget_reserved,
    duplicate_evidence,
    installment_digest,
    lock_installment_authority,
)
from uvse_api.api.journeys.finance_collective_goal_plan_service import current_plan
from uvse_api.api.journeys.finance_collective_goal_plans import Digest, _clock, _goal, _sandbox
from uvse_api.api.journeys.finance_contribution_programs import IdempotencyKey, _admin_scope
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.contribution_programs.collective_goal_models import CollectiveGoalPlan
from uvse_api.domains.finance.contribution_programs.collective_installment_models import (
    CollectiveGoalInstallment,
    CollectiveGoalInstallmentDecision,
)
from uvse_api.domains.finance.contribution_programs.collective_installment_settlement_models import (
    CollectiveGoalInstallmentSettlement,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.iam.contracts import Audience
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Collective goal installment approvals"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 503)},
)
_RELATION = "/grow/collective-goals/{goal_id}/business-plans/{plan_id}/installments"
_CLIENT = "/client" + _RELATION
_ADMIN = "/admin" + _RELATION
State = Literal["pending_financial_review", "financially_approved", "declined", "superseded"]


class InstallmentRequest(Contract):
    expected_plan_revision: Annotated[StrictInt, Field(ge=1, le=2_147_483_647)]
    plan_terms_digest: Digest
    installment_reference_id: UUID
    evidence_reference_id: UUID
    evidence_sha256: Digest
    amount_minor: Annotated[str, StringConstraints(pattern=r"^[1-9][0-9]{0,18}$")]
    purpose: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=300)]

    @model_validator(mode="after")
    def exact_evidence(self) -> Self:
        if int(self.amount_minor) > MAX_MINOR_UNITS or any(ord(char) < 32 for char in self.purpose):
            raise ValueError("Invalid collective installment amount or purpose")
        return self


class InstallmentReview(Contract):
    expected_version: Annotated[StrictInt, Field(ge=1, le=1)]
    terms_digest: Digest
    decision: Literal["approve", "decline"]


class InstallmentReceipt(Contract):
    installment_id: UUID
    goal_id: UUID
    plan_id: UUID
    plan_revision: int
    reservation_version: Literal[1, 2]
    amount_minor: str
    state: State
    terms_digest: Digest


class InstallmentDetails(InstallmentReceipt):
    requester_id: UUID
    installment_reference_id: UUID
    evidence_reference_id: UUID
    evidence_sha256: Digest
    purpose: str
    beneficiary_identity_id: UUID | None
    beneficiary_organization_id: UUID | None
    settled_at: datetime | None
    journal_batch_id: UUID | None


class InstallmentQueue(Contract):
    items: list[InstallmentDetails]
    next_after: UUID | None
    budget_plan_id: UUID
    budget_plan_revision: int
    budget_minor: str
    reserved_minor: str
    available_minor: str
    settled_minor: str


def _row(
    session: Session, goal_id: UUID, plan_id: UUID, installment_id: UUID
) -> CollectiveGoalInstallment:
    row = session.scalar(
        select(CollectiveGoalInstallment).where(
            CollectiveGoalInstallment.id == installment_id,
            CollectiveGoalInstallment.goal_id == goal_id,
            CollectiveGoalInstallment.plan_id == plan_id,
        )
    )
    if row is None:
        raise JourneyError("finance_collective_installment_unavailable", 404)
    return row


def _receipt(
    row: CollectiveGoalInstallment,
    plan: CollectiveGoalPlan,
    decision: CollectiveGoalInstallmentDecision | None = None,
    *,
    latest: bool = True,
) -> InstallmentReceipt:
    state: State = "pending_financial_review" if latest else "superseded"
    if decision is not None:
        state = "financially_approved" if decision.decision == "approve" else "declined"
    return InstallmentReceipt(
        installment_id=row.id,
        goal_id=row.goal_id,
        plan_id=row.plan_id,
        plan_revision=plan.revision,
        reservation_version=1 if decision is None else 2,
        amount_minor=str(row.amount_minor),
        state=state,
        terms_digest=row.terms_digest,
    )


def _details(
    row: CollectiveGoalInstallment,
    plan: CollectiveGoalPlan,
    decision: CollectiveGoalInstallmentDecision | None,
    settlement: CollectiveGoalInstallmentSettlement | None,
    *,
    latest: bool = True,
) -> InstallmentDetails:
    return InstallmentDetails(
        **_receipt(row, plan, decision, latest=latest).model_dump(),
        requester_id=row.requester_id,
        installment_reference_id=row.installment_reference_id,
        evidence_reference_id=row.evidence_reference_id,
        evidence_sha256=row.evidence_sha256,
        purpose=row.purpose,
        beneficiary_identity_id=plan.beneficiary_identity_id,
        beneficiary_organization_id=plan.beneficiary_organization_id,
        settled_at=settlement.posted_at if settlement is not None else None,
        journal_batch_id=settlement.journal_batch_id if settlement is not None else None,
    )


@router.post(_CLIENT, response_model=InstallmentReceipt, status_code=201)
def reserve_collective_goal_installment(
    goal_id: UUID, plan_id: UUID, body: InstallmentRequest, key: IdempotencyKey, request: Request
) -> InstallmentReceipt | JSONResponse:
    def run(session: Session) -> InstallmentReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _sandbox(workflow)
        workflow.budget("collective_installment_request", str(actor.user_id), limit=15)

        def reserve() -> InstallmentReceipt:
            authority = lock_installment_authority(workflow, actor, goal_id, plan_id)
            plan, seat = authority.plan, authority.seat
            assert seat is not None
            if (
                plan.revision != body.expected_plan_revision
                or plan.terms_digest != body.plan_terms_digest
            ):
                raise JourneyError("finance_collective_installment_terms_changed", 409)

            def persist(_session: Session) -> StoredResult:
                row = CollectiveGoalInstallment(
                    id=uuid4(),
                    goal_id=goal_id,
                    plan_id=plan_id,
                    requester_id=actor.user_id,
                    requester_membership_id=seat.membership_id,
                    requester_appointment_id=seat.id,
                    installment_reference_id=body.installment_reference_id,
                    evidence_reference_id=body.evidence_reference_id,
                    evidence_sha256=body.evidence_sha256,
                    purpose=body.purpose,
                    amount_minor=int(body.amount_minor),
                    requested_at=authority.now,
                )
                if duplicate_evidence(session, row):
                    raise JourneyError(
                        "finance_collective_installment_evidence_already_reserved", 409
                    )
                if budget_reserved(session, plan) + row.amount_minor > plan.budget_minor:
                    raise JourneyError("finance_collective_installment_budget_exceeded", 409)
                require_uploaded_evidence(
                    session,
                    goal_id=goal_id,
                    plan_id=plan_id,
                    owner=EvidenceOwner(actor.user_id, seat.membership_id, seat.id),
                    references=[
                        EvidenceReference(
                            reference_id=body.evidence_reference_id, sha256=body.evidence_sha256
                        )
                    ],
                )
                row.terms_digest = installment_digest(row, plan)
                row.audit_record_id = audit_installment(
                    workflow, row, plan, actor_id=actor.user_id, decision="requested"
                )
                session.add(row)
                session.flush()
                return StoredResult(201, _receipt(row, plan).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.collective_goal.installment.request",
                    key=key,
                    payload={
                        "goal_id": str(goal_id),
                        "plan_id": str(plan_id),
                        "appointment_id": str(seat.id),
                        "membership_id": str(seat.membership_id),
                        "submission": hashlib.sha256(body.model_dump_json().encode()).hexdigest(),
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            receipt = InstallmentReceipt.model_validate(stored.body)
            row = _row(session, goal_id, plan_id, receipt.installment_id)
            latest = lock_installment_authority(workflow, actor, goal_id, plan_id, installment=row)
            if (
                latest.seat != seat
                or row.requester_id != actor.user_id
                or row.requester_membership_id != seat.membership_id
                or row.terms_digest != receipt.terms_digest
                or budget_reserved(session, latest.plan) > latest.plan.budget_minor
            ):
                raise JourneyError("finance_collective_installment_receipt_unavailable", 403)
            return receipt

        return command(request, session, reserve)

    return execute(request, run)


@router.post(f"{_ADMIN}/{{installment_id}}/decision", response_model=InstallmentReceipt)
def decide_collective_goal_installment(
    goal_id: UUID,
    plan_id: UUID,
    installment_id: UUID,
    body: InstallmentReview,
    key: IdempotencyKey,
    request: Request,
) -> InstallmentReceipt | JSONResponse:
    def run(session: Session) -> InstallmentReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        _sandbox(workflow)
        workflow.budget("collective_installment_review", str(actor.user_id), limit=20)

        def review() -> InstallmentReceipt:
            row = _row(session, goal_id, plan_id, installment_id)
            authority = lock_installment_authority(
                workflow, actor, goal_id, plan_id, installment=row
            )
            assignment_id = authority.assignment_id
            assert assignment_id is not None
            if row.terms_digest != body.terms_digest:
                raise JourneyError("finance_collective_installment_terms_changed", 409)

            def persist(_session: Session) -> StoredResult:
                if session.get(CollectiveGoalInstallmentDecision, row.id) is not None:
                    raise JourneyError("finance_collective_installment_already_reviewed", 409)
                if budget_reserved(session, authority.plan) > authority.plan.budget_minor:
                    raise JourneyError("finance_collective_installment_budget_exceeded", 409)
                decision = CollectiveGoalInstallmentDecision(
                    installment_id=row.id,
                    reviewer_id=actor.user_id,
                    reviewer_assignment_id=assignment_id,
                    decision=body.decision,
                    decided_at=authority.now,
                    audit_record_id=audit_installment(
                        workflow,
                        row,
                        authority.plan,
                        actor_id=actor.user_id,
                        decision=body.decision,
                    ),
                )
                session.add(decision)
                session.flush()
                return StoredResult(
                    200, _receipt(row, authority.plan, decision).model_dump(mode="json")
                )

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.collective_goal.installment.review",
                    key=key,
                    payload={
                        "goal_id": str(goal_id),
                        "plan_id": str(plan_id),
                        "installment_id": str(row.id),
                        "assignment_id": str(assignment_id),
                        **body.model_dump(mode="json"),
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            receipt = InstallmentReceipt.model_validate(stored.body)
            latest = lock_installment_authority(workflow, actor, goal_id, plan_id, installment=row)
            decided = session.get(CollectiveGoalInstallmentDecision, row.id, populate_existing=True)
            if (
                latest.assignment_id != assignment_id
                or decided is None
                or decided.reviewer_id != actor.user_id
                or decided.reviewer_assignment_id != assignment_id
                or decided.decision != body.decision
                or receipt != _receipt(row, latest.plan, decided)
                or budget_reserved(session, latest.plan) > latest.plan.budget_minor
            ):
                raise JourneyError("finance_collective_installment_receipt_unavailable", 403)
            return receipt

        return command(request, session, review)

    return execute(request, run)


@router.get(_ADMIN, response_model=InstallmentQueue)
def list_collective_goal_installments(
    goal_id: UUID,
    plan_id: UUID,
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> InstallmentQueue | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> InstallmentQueue | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        _sandbox(workflow)
        workflow.budget("collective_installment_read", str(actor.user_id), limit=30)

        def read() -> InstallmentQueue:
            initial = workflow.session_view(actor)
            # All installment and plan writes take the goal FOR UPDATE.
            # Keep the selected plan, page and budget in the same serial view.
            goal, scope = _goal(workflow, goal_id, lock=True, read=True)
            _admin_scope(workflow, actor, scope.organization_id)
            plan = session.get(CollectiveGoalPlan, plan_id)
            if (
                plan is None
                or plan.goal_id != goal.id
                or plan.organization_id != scope.organization_id
            ):
                raise JourneyError("finance_collective_installment_unavailable", 404)
            latest = current_plan(session, goal.id)
            assert latest is not None
            item, decision = CollectiveGoalInstallment, CollectiveGoalInstallmentDecision
            settlement = CollectiveGoalInstallmentSettlement
            query = (
                select(item, decision, settlement)
                .outerjoin(decision, decision.installment_id == item.id)
                .outerjoin(settlement, settlement.installment_id == item.id)
                .where(item.goal_id == goal.id, item.plan_id == plan.id)
                .order_by(item.id)
                .limit(limit + 1)
            )
            if after is not None:
                query = query.where(item.id > after)
            rows = session.execute(query).all()
            reserved = budget_reserved(session, latest)
            settled = session.scalar(
                select(func.coalesce(func.sum(settlement.amount_minor), 0))
                .join(item, item.id == settlement.installment_id)
                .where(item.goal_id == goal.id)
            )
            if workflow.actor(Audience.ADMIN, business=True) != actor:
                raise JourneyError("finance_collective_installment_scope_denied", 403)
            _admin_scope(workflow, actor, scope.organization_id)
            if workflow.session_view(actor).assignment_id != initial.assignment_id:
                raise JourneyError("finance_collective_installment_scope_denied", 403)
            return InstallmentQueue(
                items=[
                    _details(row, plan, review, posted, latest=latest.id == plan.id)
                    for row, review, posted in rows[:limit]
                ],
                next_after=rows[limit - 1][0].id if len(rows) > limit else None,
                budget_plan_id=latest.id,
                budget_plan_revision=latest.revision,
                budget_minor=str(latest.budget_minor),
                reserved_minor=str(reserved),
                available_minor=str(max(0, latest.budget_minor - reserved)),
                settled_minor=str(settled),
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(f"{_CLIENT}/{{installment_id}}", response_model=InstallmentDetails)
def read_own_collective_goal_installment(
    goal_id: UUID, plan_id: UUID, installment_id: UUID, request: Request, response: Response
) -> InstallmentDetails | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> InstallmentDetails | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _sandbox(workflow)
        workflow.budget("collective_installment_read", str(actor.user_id), limit=30)

        def read() -> InstallmentDetails:
            member = _selected_member_scope(workflow, actor, _clock(session), lock=True)
            goal, scope = _goal(workflow, goal_id, lock=True, read=True)
            row = _row(session, goal_id, plan_id, installment_id)
            plan = session.get(CollectiveGoalPlan, plan_id)
            held_scope = workflow.organizations.scope(member.scope.organization_id, lock=True)
            if (
                plan is None
                or plan.goal_id != goal.id
                or plan.organization_id != scope.organization_id
                or held_scope != member.scope
                or row.requester_id != actor.user_id
                or row.requester_membership_id != member.id
                or (member.group_id if plan.organization_kind == "group" else member.cbo_id)
                != plan.organization_id
            ):
                raise JourneyError("finance_collective_installment_unavailable", 404)
            decision = session.get(CollectiveGoalInstallmentDecision, row.id)
            posted = session.get(CollectiveGoalInstallmentSettlement, row.id)
            latest = current_plan(session, goal_id)
            if (
                workflow.actor(Audience.CLIENT, business=True) != actor
                or _selected_member_scope(workflow, actor, _clock(session), lock=True) != member
            ):
                raise JourneyError("finance_collective_installment_scope_denied", 403)
            return _details(
                row, plan, decision, posted, latest=latest is not None and latest.id == plan.id
            )

        return command(request, session, read)

    return execute(request, run)
