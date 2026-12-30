"""Propose and approve a scoped assessed-unpaid Group MGR penalty waiver."""

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from itertools import combinations
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator
from sqlalchemy import exists, or_, select, tuple_
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_group_penalties import group_penalty_cycle_has_opened
from uvse_api.api.journeys.finance_group_penalty_payments import IdempotencyKey, _clock
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.contributions.group_governance_models import (
    FinanceGroupGovernanceCase,
    FinanceGroupGovernanceVote,
    FinanceGroupPenaltyResolution,
    FinanceGroupPenaltyWaiver,
)
from uvse_api.domains.finance.contributions.models import (
    FinanceGroupPenaltyAssessment,
    FinanceGroupPenaltyPayment,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import (
    ExecutiveAppointmentSnapshot,
    ExecutiveOffice,
    MembershipSnapshot,
    OrganizationKind,
)
from uvse_api.domains.organizations.models import ExecutiveAppointment, Membership
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    tags=["Group penalty waivers"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
_PATH = "/client/finance/groups/{group_id}/penalty-waivers"
_RESOURCE = "finance_group_governance_case"
_OPERATIONS = "finance.contribution.mgr.penalty_waiver"


class GroupPenaltyWaiverProposal(Contract):
    assessment_id: UUID
    expected_amount_minor: Annotated[int, Field(strict=True, gt=0, le=9_000_000_000_000_000)]
    reason: Annotated[str, Field(min_length=1, max_length=300)]

    @field_validator("reason")
    @classmethod
    def normalize_reason(cls, value: str) -> str:
        text = value.strip()
        if not text or any(not char.isprintable() for char in text):
            raise ValueError("finance_group_waiver_reason_invalid")
        return text


class GroupPenaltyWaiverVoteRequest(Contract):
    office: ExecutiveOffice
    terms_digest: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    approve: Literal[True]

    @field_validator("approve", mode="before")
    @classmethod
    def require_approval(cls, value: object) -> Literal[True]:
        if value is not True:
            raise ValueError("finance_group_waiver_approval_required")
        return True


class GroupPenaltyWaiverReceipt(Contract):
    case_id: UUID
    group_id: UUID
    assessment_id: UUID
    amount_minor: str
    terms_digest: str
    approved_offices: list[ExecutiveOffice]
    state: Literal["pending", "waived", "paid", "superseded"]
    proposed_at: datetime
    waived_at: datetime | None


class GroupPenaltyWaiverReview(GroupPenaltyWaiverReceipt):
    reason: str
    available_offices: list[ExecutiveOffice]


class GroupPenaltyWaiverListItem(GroupPenaltyWaiverReceipt):
    available_offices: list[ExecutiveOffice]


class GroupPenaltyWaiverPage(Contract):
    items: list[GroupPenaltyWaiverListItem]
    next_before: UUID | None


class GroupPenaltyWaiverAssessment(Contract):
    assessment_id: UUID
    amount_minor: str
    assessed_at: datetime


class GroupPenaltyWaiverAssessmentPage(Contract):
    items: list[GroupPenaltyWaiverAssessment]
    next_before: UUID | None


@dataclass(frozen=True, slots=True)
class GroupWaiverContext:
    actor: AuthenticatedActor
    membership: MembershipSnapshot
    seats: dict[ExecutiveOffice, ExecutiveAppointmentSnapshot]


def _terms_digest(assessment: FinanceGroupPenaltyAssessment, reason: str) -> str:
    terms = (
        "uvse-group-penalty-waiver-v1",
        str(assessment.group_id),
        str(assessment.cycle_participation_id),
        assessment.amount_minor,
        reason,
    )
    return hashlib.sha256(
        json.dumps(terms, ensure_ascii=False, separators=(",", ":")).encode()
    ).hexdigest()


def _selected_group_hint(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    group_id: UUID,
) -> MembershipSnapshot:
    record = workflow.session.get(IdentitySession, actor.session_id, populate_existing=True)
    membership = (
        workflow.organizations.membership(
            record.membership_id, actor.user_id, now=_clock(workflow.session)
        )
        if record is not None and record.membership_id is not None
        else None
    )
    if (
        membership is None
        or membership.group_id != group_id
        or membership.scope.kind is not OrganizationKind.GROUP
    ):
        raise JourneyError("finance_group_penalty_waiver_unavailable", 404)
    return membership


def _executives(session: Session, group_id: UUID, *, lock: bool) -> list[ExecutiveAppointment]:
    statement = (
        select(ExecutiveAppointment)
        .where(
            ExecutiveAppointment.organization_id == group_id,
            ExecutiveAppointment.organization_kind == OrganizationKind.GROUP.value,
            ExecutiveAppointment.state == "active",
        )
        .order_by(ExecutiveAppointment.id)
        .execution_options(populate_existing=True)
    )
    if lock:
        statement = statement.with_for_update(read=True)
    return list(session.scalars(statement))


def _current_seats(
    workflow: RequestWorkflow,
    rows: list[ExecutiveAppointment],
    group_id: UUID,
    now: datetime,
    *,
    lock: bool,
) -> dict[ExecutiveOffice, ExecutiveAppointmentSnapshot]:
    session = workflow.session
    identities = set(
        session.scalars(
            select(Identity.id).where(
                Identity.id.in_(row.member_user_id for row in rows),
                Identity.status == "active",
            )
        )
    )
    seats = {}
    for office in rows:
        member = workflow.organizations.membership(
            office.membership_id,
            office.member_user_id,
            now=now,
            lock=lock,
        )
        if (
            office.member_user_id in identities
            and member is not None
            and member.group_id == group_id
            and office.appointed_at <= now
            and office.revoked_at is None
        ):
            name = ExecutiveOffice(office.office)
            seats[name] = ExecutiveAppointmentSnapshot(
                office.id,
                office.membership_id,
                office.member_user_id,
                group_id,
                name,
            )
    return seats


def _lock_context(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    hint: MembershipSnapshot,
    *,
    interested: set[UUID],
    votes: list[FinanceGroupGovernanceVote],
) -> GroupWaiverContext:
    session = workflow.session
    group_id = hint.scope.organization_id
    earlier = _executives(session, group_id, lock=False)
    # Payment locks its own identity before the assessment. Keep waiver identity
    # locks ordered and take the assessment only after all subject memberships.
    appointment_ids = {office.id for office in earlier}
    workflow.person_links.lock_identities(
        interested
        | {actor.user_id}
        | {row.member_user_id for row in earlier}
        | {vote.voter_id for vote in votes},
    )
    scope = workflow.organizations.scope(group_id, lock=True)
    if scope is None or scope.kind is not OrganizationKind.GROUP:
        raise JourneyError("finance_group_penalty_waiver_unavailable", 404)
    membership_ids = [
        hint.id,
        *(row.membership_id for row in earlier),
        *(vote.voter_membership_id for vote in votes),
    ]
    list(
        session.scalars(
            select(Membership.id)
            .where(Membership.id.in_(membership_ids))
            .order_by(Membership.id)
            .with_for_update(read=True)
        )
    )
    rows = _executives(session, group_id, lock=True)
    if appointment_ids != {office.id for office in rows}:
        raise JourneyError("finance_group_waiver_seats_changed", 409)
    now = _clock(session)
    selected = _selected_member_scope(workflow, actor, now, lock=True)
    if (
        selected.id != hint.id
        or selected.group_id != group_id
        or selected.scope.foundation_id != scope.foundation_id
    ):
        raise JourneyError("finance_group_penalty_waiver_unavailable", 404)
    seats = _current_seats(workflow, rows, group_id, now, lock=True)
    if set(seats) != set(ExecutiveOffice):
        raise JourneyError("finance_group_waiver_executive_seats_incomplete", 409)
    return GroupWaiverContext(actor, selected, seats)


def _assessment(
    session: Session,
    group_id: UUID,
    assessment_id: UUID,
    *,
    lock: bool = False,
) -> FinanceGroupPenaltyAssessment:
    statement = select(FinanceGroupPenaltyAssessment).where(
        FinanceGroupPenaltyAssessment.cycle_participation_id == assessment_id,
        FinanceGroupPenaltyAssessment.group_id == group_id,
    )
    if lock:
        statement = statement.with_for_update().execution_options(populate_existing=True)
    row = session.scalar(statement)
    if row is None:
        raise JourneyError("finance_group_penalty_waiver_unavailable", 404)
    return row


def _decision(
    session: Session,
    group_id: UUID,
    case_id: UUID,
    *,
    lock: Literal["read", "write"] | None = None,
) -> FinanceGroupGovernanceCase:
    statement = select(FinanceGroupGovernanceCase).where(
        FinanceGroupGovernanceCase.id == case_id,
        FinanceGroupGovernanceCase.group_id == group_id,
        FinanceGroupGovernanceCase.kind == "penalty_waiver",
    )
    if lock is not None:
        statement = statement.with_for_update(read=lock == "read").execution_options(
            populate_existing=True
        )
    row = session.scalar(statement)
    if row is None:
        raise JourneyError("finance_group_penalty_waiver_unavailable", 404)
    return row


def _votes(session: Session, case_id: UUID) -> list[FinanceGroupGovernanceVote]:
    return list(
        session.scalars(
            select(FinanceGroupGovernanceVote)
            .where(FinanceGroupGovernanceVote.case_id == case_id)
            .order_by(FinanceGroupGovernanceVote.office),
        )
    )


def _conflicts(
    workflow: RequestWorkflow, decision: FinanceGroupGovernanceCase
) -> GroupDecisionConflicts:
    return GroupDecisionConflicts(
        workflow.person_links, {decision.proposer_id, decision.beneficiary_id}
    )


def _validate_proposer(
    decision: FinanceGroupGovernanceCase,
    seats: dict[ExecutiveOffice, ExecutiveAppointmentSnapshot],
) -> None:
    if all(seat.id != decision.proposer_appointment_id for seat in seats.values()):
        raise JourneyError("finance_group_waiver_proposer_unavailable", 409)


def _record_audit(
    workflow: RequestWorkflow,
    *,
    decision: FinanceGroupGovernanceCase,
    actor_id: UUID,
    action: Literal["penalty_waiver_proposed", "penalty_waiver_approved", "penalty_waived"],
) -> UUID:
    audit = append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor_id,
        action=f"finance.contribution.mgr.{action}",
        resource_type=_RESOURCE,
        resource_id=decision.id,
        scope_id=decision.group_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "amount_minor": decision.amount_minor,
            "terms_sha256": f"sha256:{decision.terms_digest}",
        },
    )
    enqueue(
        workflow.session,
        audit=audit,
        event_type=audit.action,
        resource_type=_RESOURCE,
        resource_id=decision.id,
    )
    return audit.id


def _require_unsettled(session: Session, assessment_id: UUID) -> None:
    if session.get(FinanceGroupPenaltyPayment, assessment_id) is not None:
        raise JourneyError("finance_group_penalty_already_paid", 409)
    if session.get(FinanceGroupPenaltyWaiver, assessment_id) is not None:
        raise JourneyError("finance_group_penalty_already_waived", 409)


def _receipt(
    session: Session,
    decision: FinanceGroupGovernanceCase,
    votes: list[FinanceGroupGovernanceVote],
) -> GroupPenaltyWaiverReceipt:
    settled = session.execute(
        select(
            FinanceGroupPenaltyResolution.kind,
            FinanceGroupPenaltyWaiver.case_id,
            FinanceGroupPenaltyWaiver.waived_at,
        )
        .select_from(FinanceGroupPenaltyResolution)
        .outerjoin(
            FinanceGroupPenaltyWaiver,
            FinanceGroupPenaltyWaiver.assessment_id == FinanceGroupPenaltyResolution.assessment_id,
        )
        .where(FinanceGroupPenaltyResolution.assessment_id == decision.subject_id)
    ).one_or_none()
    state: Literal["pending", "waived", "paid", "superseded"] = "pending"
    waived_at = None
    if settled is not None:
        kind, waived_case, clock = settled
        if kind == "paid":
            state = "paid"
        elif waived_case == decision.id:
            state = "waived"
            waived_at = clock
        else:
            state = "superseded"
    return GroupPenaltyWaiverReceipt(
        case_id=decision.id,
        group_id=decision.group_id,
        assessment_id=decision.subject_id,
        amount_minor=str(decision.amount_minor),
        terms_digest=decision.terms_digest,
        approved_offices=sorted(ExecutiveOffice(vote.office) for vote in votes),
        state=state,
        proposed_at=decision.proposed_at,
        waived_at=waived_at,
    )


def _require_sandbox(workflow: RequestWorkflow) -> None:
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_group_penalty_waiver_disabled", 503)


def _list_item(
    workflow: RequestWorkflow,
    decision: FinanceGroupGovernanceCase,
    context: GroupWaiverContext,
    *,
    now: datetime,
) -> GroupPenaltyWaiverListItem | None:
    votes = _votes(workflow.session, decision.id)
    receipt = _receipt(workflow.session, decision, votes)
    offices = _available_offices(workflow, decision, context, votes, receipt, now=now)
    if not offices and not _may_read_waiver_history(workflow, decision, context, votes, now=now):
        return None
    return GroupPenaltyWaiverListItem(
        **receipt.model_dump(),
        available_offices=offices,
    )


@router.get(_PATH, response_model=GroupPenaltyWaiverPage)
def read_group_penalty_waivers(
    group_id: UUID,
    request: Request,
    response: Response,
    before: UUID | None = None,
    limit: int = Query(default=20, ge=1, le=50),
) -> GroupPenaltyWaiverPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> GroupPenaltyWaiverPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _require_sandbox(workflow)
        workflow.budget("finance_group_penalty_waiver_read", str(actor.user_id), limit=30)

        def read() -> GroupPenaltyWaiverPage:
            hint = _selected_group_hint(workflow, actor, group_id)
            selected = _selected_member_scope(workflow, actor, _clock(session), lock=True)
            now = _clock(session)
            membership = _selected_member_scope(workflow, actor, now)
            if (
                selected.id != hint.id
                or membership.id != hint.id
                or membership.group_id != group_id
            ):
                raise JourneyError("finance_group_penalty_waiver_unavailable", 404)

            context = GroupWaiverContext(
                actor,
                membership,
                _current_seats(
                    workflow,
                    _executives(session, group_id, lock=False),
                    group_id,
                    now,
                    lock=False,
                ),
            )
            decision = FinanceGroupGovernanceCase
            resolution_exists = exists(
                select(FinanceGroupPenaltyResolution.assessment_id).where(
                    FinanceGroupPenaltyResolution.assessment_id == decision.subject_id
                )
            )
            actor_voted = exists(
                select(FinanceGroupGovernanceVote.case_id).where(
                    FinanceGroupGovernanceVote.case_id == decision.id,
                    FinanceGroupGovernanceVote.voter_id == actor.user_id,
                    FinanceGroupGovernanceVote.voter_membership_id == membership.id,
                )
            )
            candidates = select(decision).where(
                decision.group_id == group_id,
                decision.kind == "penalty_waiver",
                or_(
                    ~resolution_exists,
                    decision.proposer_id == actor.user_id,
                    decision.beneficiary_id == actor.user_id,
                    actor_voted,
                ),
            )

            position: tuple[datetime, UUID] | None = None
            if before is not None:
                anchor = session.scalar(
                    select(FinanceGroupGovernanceCase).where(
                        FinanceGroupGovernanceCase.id == before,
                        FinanceGroupGovernanceCase.group_id == group_id,
                        FinanceGroupGovernanceCase.kind == "penalty_waiver",
                    )
                )
                if anchor is None or _list_item(workflow, anchor, context, now=now) is None:
                    raise JourneyError("finance_group_penalty_waiver_cursor_invalid", 422)
                position = (anchor.proposed_at, anchor.id)

            items: list[GroupPenaltyWaiverListItem] = []
            scanned = 0
            while len(items) <= limit:
                statement = candidates
                if position is not None:
                    statement = statement.where(
                        tuple_(decision.proposed_at, decision.id) < position
                    )
                batch = list(
                    session.scalars(
                        statement.order_by(decision.proposed_at.desc(), decision.id.desc()).limit(
                            100
                        )
                    )
                )
                if not batch:
                    break
                for row in batch:
                    scanned += 1
                    position = (row.proposed_at, row.id)
                    item = _list_item(workflow, row, context, now=now)
                    if item is not None:
                        items.append(item)
                        if len(items) > limit:
                            break
                if len(items) > limit or len(batch) < 100:
                    break
                if scanned >= 2_000:
                    raise JourneyError("finance_group_penalty_waiver_queue_busy", 503)

            has_more = len(items) > limit
            page_items = items[:limit]
            return GroupPenaltyWaiverPage(
                items=page_items,
                next_before=page_items[-1].case_id if has_more and page_items else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(_PATH + "/assessments", response_model=GroupPenaltyWaiverAssessmentPage)
def read_group_penalty_waiver_assessments(
    group_id: UUID,
    request: Request,
    response: Response,
    before: UUID | None = None,
    limit: int = Query(default=20, ge=1, le=50),
) -> GroupPenaltyWaiverAssessmentPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> GroupPenaltyWaiverAssessmentPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _require_sandbox(workflow)
        workflow.budget(
            "finance_group_penalty_waiver_assessment_read", str(actor.user_id), limit=30
        )

        def read() -> GroupPenaltyWaiverAssessmentPage:
            hint = _selected_group_hint(workflow, actor, group_id)
            context = _lock_context(workflow, actor, hint, interested=set(), votes=[])
            if not any(
                seat.user_id == actor.user_id and seat.membership_id == context.membership.id
                for seat in context.seats.values()
            ):
                raise JourneyError("finance_group_waiver_executive_required", 403)
            now = _recheck_actor(workflow, context)

            assessment = FinanceGroupPenaltyAssessment
            resolution_exists = exists(
                select(FinanceGroupPenaltyResolution.assessment_id).where(
                    FinanceGroupPenaltyResolution.assessment_id == assessment.cycle_participation_id
                )
            )
            payment_exists = exists(
                select(FinanceGroupPenaltyPayment.assessment_id).where(
                    FinanceGroupPenaltyPayment.assessment_id == assessment.cycle_participation_id
                )
            )
            waiver_exists = exists(
                select(FinanceGroupPenaltyWaiver.assessment_id).where(
                    FinanceGroupPenaltyWaiver.assessment_id == assessment.cycle_participation_id
                )
            )
            pending_waiver_exists = exists(
                select(FinanceGroupGovernanceCase.id).where(
                    FinanceGroupGovernanceCase.group_id == group_id,
                    FinanceGroupGovernanceCase.kind == "penalty_waiver",
                    FinanceGroupGovernanceCase.subject_id == assessment.cycle_participation_id,
                    ~exists(
                        select(FinanceGroupPenaltyResolution.assessment_id).where(
                            FinanceGroupPenaltyResolution.assessment_id
                            == FinanceGroupGovernanceCase.subject_id
                        )
                    ),
                )
            )
            payable_cycle = (
                select(ContributionCycleParticipation.id)
                .join(
                    ContributionCycle,
                    ContributionCycle.id == ContributionCycleParticipation.cycle_id,
                )
                .join(
                    ContributionProgram,
                    ContributionProgram.id == ContributionCycle.program_id,
                )
                .where(
                    ContributionCycleParticipation.id == assessment.cycle_participation_id,
                    ContributionProgram.scope_organization_id == group_id,
                    group_penalty_cycle_has_opened(),
                )
                .exists()
            )

            scope = (
                assessment.group_id == group_id,
                assessment.assessed_at <= now,
                payable_cycle,
                ~resolution_exists,
                ~payment_exists,
                ~waiver_exists,
                ~pending_waiver_exists,
            )
            statement = select(assessment).where(*scope)
            if before is not None:
                anchor = session.scalar(
                    select(assessment).where(
                        assessment.cycle_participation_id == before,
                        *scope,
                    )
                )
                if anchor is None:
                    raise JourneyError(
                        "finance_group_penalty_waiver_assessment_cursor_invalid", 422
                    )
                statement = statement.where(
                    tuple_(assessment.assessed_at, assessment.cycle_participation_id)
                    < (anchor.assessed_at, anchor.cycle_participation_id)
                )

            rows = list(
                session.scalars(
                    statement.order_by(
                        assessment.assessed_at.desc(), assessment.cycle_participation_id.desc()
                    ).limit(limit + 1)
                )
            )
            page = rows[:limit]
            return GroupPenaltyWaiverAssessmentPage(
                items=[
                    GroupPenaltyWaiverAssessment(
                        assessment_id=row.cycle_participation_id,
                        amount_minor=str(row.amount_minor),
                        assessed_at=row.assessed_at,
                    )
                    for row in page
                ],
                next_before=(
                    page[-1].cycle_participation_id if len(rows) > limit and page else None
                ),
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(_PATH, status_code=201, response_model=GroupPenaltyWaiverReceipt)
def propose_group_penalty_waiver(
    group_id: UUID,
    body: GroupPenaltyWaiverProposal,
    key: IdempotencyKey,
    request: Request,
) -> GroupPenaltyWaiverReceipt | JSONResponse:
    def run(session: Session) -> GroupPenaltyWaiverReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)

        def propose() -> GroupPenaltyWaiverReceipt:
            _require_sandbox(workflow)
            hint = _selected_group_hint(workflow, actor, group_id)
            assessed = _assessment(session, group_id, body.assessment_id)
            context = _lock_context(
                workflow, actor, hint, interested={assessed.member_id}, votes=[]
            )
            office = next(
                (
                    seat
                    for seat in context.seats.values()
                    if seat.membership_id == context.membership.id and seat.user_id == actor.user_id
                ),
                None,
            )
            if office is None:
                raise JourneyError("finance_group_waiver_executive_required", 403)

            def persist(current: Session) -> StoredResult:
                row = _assessment(current, group_id, body.assessment_id, lock=True)
                now = _recheck_actor(workflow, context)
                if row.amount_minor != body.expected_amount_minor or row.assessed_at > now:
                    raise JourneyError("finance_group_penalty_assessment_changed", 409)
                _require_unsettled(current, row.cycle_participation_id)
                decision = FinanceGroupGovernanceCase(
                    id=uuid4(),
                    kind="penalty_waiver",
                    group_id=group_id,
                    subject_id=row.cycle_participation_id,
                    beneficiary_id=row.member_id,
                    proposer_id=actor.user_id,
                    proposer_membership_id=context.membership.id,
                    proposer_appointment_id=office.id,
                    reason=body.reason,
                    amount_minor=row.amount_minor,
                    terms_digest=_terms_digest(row, body.reason),
                    proposed_at=now,
                )
                decision.audit_record_id = _record_audit(
                    workflow,
                    decision=decision,
                    actor_id=actor.user_id,
                    action="penalty_waiver_proposed",
                )
                current.add(decision)
                current.flush()
                return StoredResult(201, _receipt(current, decision, []).model_dump(mode="json"))

            try:
                answer = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"{_OPERATIONS}.propose",
                    key=key,
                    payload={
                        "group_id": str(group_id),
                        "membership_id": str(context.membership.id),
                        "expected_amount_minor": body.expected_amount_minor,
                        "terms_digest": _terms_digest(assessed, body.reason),
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            _recheck_actor(workflow, context)
            receipt = GroupPenaltyWaiverReceipt.model_validate(answer.body)
            decision = _decision(session, group_id, receipt.case_id)
            if decision.proposer_appointment_id != office.id:
                raise JourneyError("finance_group_waiver_proposer_unavailable", 409)
            return receipt

        return command(request, session, propose)

    return execute(request, run)


@router.get(_PATH + "/{case_id}", response_model=GroupPenaltyWaiverReview)
def read_group_penalty_waiver(
    group_id: UUID,
    case_id: UUID,
    request: Request,
) -> GroupPenaltyWaiverReview | JSONResponse:
    def run(session: Session) -> GroupPenaltyWaiverReview | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)

        def read() -> GroupPenaltyWaiverReview:
            _require_sandbox(workflow)
            hint = _selected_group_hint(workflow, actor, group_id)
            # Match approval's lock order so the available-seat check sees one case revision.
            decision = _decision(session, group_id, case_id, lock="read")
            _selected_member_scope(workflow, actor, _clock(session), lock=True)
            now = _clock(session)
            membership = _selected_member_scope(workflow, actor, now)
            if membership.id != hint.id or membership.group_id != group_id:
                raise JourneyError("finance_group_penalty_waiver_unavailable", 404)

            votes = _votes(session, case_id)
            seats = _current_seats(
                workflow,
                _executives(session, group_id, lock=False),
                group_id,
                now,
                lock=False,
            )
            context = GroupWaiverContext(actor, membership, seats)
            receipt = _receipt(session, decision, votes)
            offices = _available_offices(workflow, decision, context, votes, receipt, now=now)
            if not offices and not _may_read_waiver_history(
                workflow, decision, context, votes, now=now
            ):
                raise JourneyError("finance_group_penalty_waiver_unavailable", 404)
            return GroupPenaltyWaiverReview(
                **receipt.model_dump(),
                reason=decision.reason,
                available_offices=offices,
            )

        return command(request, session, read)

    return execute(request, run)


def _recheck_actor(workflow: RequestWorkflow, context: GroupWaiverContext) -> datetime:
    if not workflow.mfa.require_recent(context.actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    now = _clock(workflow.session)
    membership = _selected_member_scope(workflow, context.actor, now, lock=True)
    if membership.id != context.membership.id or membership.group_id != context.membership.group_id:
        raise JourneyError("finance_group_penalty_waiver_unavailable", 404)
    for seat in context.seats.values():
        incumbent = workflow.organizations.membership(seat.membership_id, seat.user_id, now=now)
        if incumbent is None or incumbent.group_id != membership.group_id:
            raise JourneyError("finance_group_waiver_executive_seats_incomplete", 409)
    return now


def _recheck_vote(
    workflow: RequestWorkflow,
    decision: FinanceGroupGovernanceCase,
    vote: FinanceGroupGovernanceVote,
    context: GroupWaiverContext,
    *,
    now: datetime,
    lock: bool = True,
) -> bool:
    seat = context.seats.get(ExecutiveOffice(vote.office))
    if seat is None or seat.id != vote.office_appointment_id:
        return False
    member = workflow.organizations.membership(
        vote.voter_membership_id, vote.voter_id, now=now, lock=lock
    )
    identity = workflow.session.get(Identity, vote.voter_id, populate_existing=True)
    incumbent = workflow.organizations.membership(
        seat.membership_id, seat.user_id, now=now, lock=lock
    )
    return (
        member is not None
        and member.group_id == decision.group_id
        and incumbent is not None
        and incumbent.group_id == decision.group_id
        and identity is not None
        and identity.status == "active"
        and workflow.person_links.person_key(vote.voter_id) == vote.voter_person_key
        and _conflicts(workflow, decision).may_vote(
            voter_id=vote.voter_id,
            membership_id=vote.voter_membership_id,
            seat=seat,
            seats=context.seats.values(),
        )
    )


def _prior_votes_current(
    workflow: RequestWorkflow,
    decision: FinanceGroupGovernanceCase,
    context: GroupWaiverContext,
    votes: list[FinanceGroupGovernanceVote],
    *,
    now: datetime,
    lock: bool,
) -> bool:
    conflicts = _conflicts(workflow, decision)
    return all(
        _recheck_vote(workflow, decision, vote, context, now=now, lock=lock) for vote in votes
    ) and not any(
        conflicts.same_person(first.voter_id, second.voter_id)
        for first, second in combinations(votes, 2)
    )


def _available_offices(
    workflow: RequestWorkflow,
    decision: FinanceGroupGovernanceCase,
    context: GroupWaiverContext,
    votes: list[FinanceGroupGovernanceVote],
    receipt: GroupPenaltyWaiverReceipt,
    *,
    now: datetime,
) -> list[ExecutiveOffice]:
    conflicts = _conflicts(workflow, decision)
    if (
        receipt.state != "pending"
        or set(context.seats) != set(ExecutiveOffice)
        or decision.proposed_at > now
        or not any(seat.id == decision.proposer_appointment_id for seat in context.seats.values())
        or any(conflicts.same_person(vote.voter_id, context.actor.user_id) for vote in votes)
    ):
        return []
    available = sorted(
        name
        for name, seat in context.seats.items()
        if name not in receipt.approved_offices
        and conflicts.may_vote(
            voter_id=context.actor.user_id,
            membership_id=context.membership.id,
            seat=seat,
            seats=context.seats.values(),
        )
    )
    return (
        available
        if available
        and _prior_votes_current(
            workflow,
            decision,
            context,
            votes,
            now=now,
            lock=False,
        )
        else []
    )


def _may_read_waiver_history(
    workflow: RequestWorkflow,
    decision: FinanceGroupGovernanceCase,
    context: GroupWaiverContext,
    votes: list[FinanceGroupGovernanceVote],
    *,
    now: datetime,
) -> bool:
    identity_id, membership_id = context.actor.user_id, context.membership.id
    if identity_id == decision.beneficiary_id:
        return True
    if identity_id == decision.proposer_id and membership_id == decision.proposer_membership_id:
        return any(seat.id == decision.proposer_appointment_id for seat in context.seats.values())
    return any(
        vote.voter_id == identity_id
        and vote.voter_membership_id == membership_id
        and _recheck_vote(workflow, decision, vote, context, now=now, lock=False)
        for vote in votes
    )


def _approve_waiver(
    workflow: RequestWorkflow,
    decision: FinanceGroupGovernanceCase,
    body: GroupPenaltyWaiverVoteRequest,
    context: GroupWaiverContext,
    votes: list[FinanceGroupGovernanceVote],
    *,
    now: datetime,
) -> GroupPenaltyWaiverReceipt:
    session = workflow.session
    _require_unsettled(session, decision.subject_id)
    _validate_proposer(decision, context.seats)
    if decision.terms_digest != body.terms_digest:
        raise JourneyError("finance_group_waiver_terms_changed", 409)
    conflicts = _conflicts(workflow, decision)
    active_id = context.actor.user_id
    if conflicts.interested(active_id):
        raise JourneyError("finance_group_waiver_self_approval_denied", 403)
    seat = context.seats[body.office]
    if not conflicts.may_vote(
        voter_id=active_id,
        membership_id=context.membership.id,
        seat=seat,
        seats=context.seats.values(),
    ):
        raise JourneyError("finance_group_waiver_seat_denied", 403)
    if any(vote.office == body.office for vote in votes):
        raise JourneyError("finance_group_waiver_seat_already_approved", 409)
    if any(conflicts.same_person(vote.voter_id, active_id) for vote in votes):
        raise JourneyError("finance_group_waiver_duplicate_person", 409)
    if not _prior_votes_current(workflow, decision, context, votes, now=now, lock=True):
        raise JourneyError("finance_group_waiver_prior_approval_stale", 409)

    vote = FinanceGroupGovernanceVote(
        case_id=decision.id,
        office=body.office,
        office_appointment_id=seat.id,
        voter_id=active_id,
        voter_membership_id=context.membership.id,
        voter_person_key=workflow.person_links.person_key(active_id),
        approved_at=now,
        audit_record_id=_record_audit(
            workflow, decision=decision, actor_id=active_id, action="penalty_waiver_approved"
        ),
    )
    session.add(vote)
    session.flush()
    all_votes = [*votes, vote]
    if len(all_votes) == len(ExecutiveOffice):
        audit_id = _record_audit(
            workflow, decision=decision, actor_id=active_id, action="penalty_waived"
        )
        session.add(
            FinanceGroupPenaltyWaiver(
                assessment_id=decision.subject_id,
                case_id=decision.id,
                audit_record_id=audit_id,
                waived_at=_clock(session),
            )
        )
        session.flush()
    return _receipt(session, decision, all_votes)


@router.post(_PATH + "/{case_id}/approve", response_model=GroupPenaltyWaiverReceipt)
def approve_group_penalty_waiver(
    group_id: UUID,
    case_id: UUID,
    body: GroupPenaltyWaiverVoteRequest,
    key: IdempotencyKey,
    request: Request,
) -> GroupPenaltyWaiverReceipt | JSONResponse:
    def run(session: Session) -> GroupPenaltyWaiverReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)

        def approve() -> GroupPenaltyWaiverReceipt:
            _require_sandbox(workflow)
            hint = _selected_group_hint(workflow, actor, group_id)
            decision = _decision(session, group_id, case_id, lock="write")
            votes = _votes(session, case_id)
            context = _lock_context(
                workflow,
                actor,
                hint,
                interested={decision.proposer_id, decision.beneficiary_id},
                votes=votes,
            )
            if not _conflicts(workflow, decision).may_vote(
                voter_id=actor.user_id,
                membership_id=context.membership.id,
                seat=context.seats[body.office],
                seats=context.seats.values(),
            ):
                raise JourneyError("finance_group_waiver_seat_denied", 403)

            def persist(current: Session) -> StoredResult:
                assessment = _assessment(current, group_id, decision.subject_id, lock=True)
                now = _recheck_actor(workflow, context)
                if assessment.amount_minor != decision.amount_minor or assessment.assessed_at > now:
                    raise JourneyError("finance_group_penalty_assessment_changed", 409)
                receipt = _approve_waiver(workflow, decision, body, context, votes, now=now)
                return StoredResult(200, receipt.model_dump(mode="json"))

            try:
                answer = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"{_OPERATIONS}.approve",
                    key=key,
                    payload={
                        "group_id": str(group_id),
                        "case_id": str(case_id),
                        "membership_id": str(context.membership.id),
                        "office": body.office,
                        "terms_digest": body.terms_digest,
                    },
                    command=persist,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            now = _recheck_actor(workflow, context)
            voted = session.get(FinanceGroupGovernanceVote, (case_id, body.office))
            if (
                voted is None
                or voted.voter_id != actor.user_id
                or not _recheck_vote(
                    workflow,
                    decision,
                    voted,
                    context,
                    now=now,
                )
            ):
                raise JourneyError("finance_group_waiver_receipt_unavailable", 403)
            return GroupPenaltyWaiverReceipt.model_validate(answer.body)

        return command(request, session, approve)

    return execute(request, run)
