"""Discover private guarantee work available in the selected CBO capacity."""

from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import Table, and_, func, or_, select
from sqlalchemy.orm import Session, aliased

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_mgr_cbo_guarantee_use import _assert_approver
from uvse_api.api.journeys.finance_mgr_cbo_guarantees import (
    Digest,
    _actor,
    _clock,
    _fresh,
    _independent,
    _is_admin,
    _seat,
    _view,
)
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_models import (
    MerryGoRoundCboGuaranteeAssent as Assent,
)
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_models import (
    MerryGoRoundCboGuaranteeCommitment as Commitment,
)
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_models import (
    MerryGoRoundCboGuaranteeVote as Vote,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.organizations.contracts import ExecutiveOffice

router = APIRouter(
    tags=["Private MGR CBO guarantee discovery"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)


class CboGuaranteeQueueItem(Contract):
    commitment_id: UUID
    obligation_id: UUID
    principal_minor: str
    terms_sha256: Digest
    state: Literal["pending_votes", "ready_for_admin"]
    office: ExecutiveOffice | None


class CboGuaranteeQueuePage(Contract):
    items: list[CboGuaranteeQueueItem]
    next_after: UUID | None


def _queue(
    request: Request,
    response: Response,
    audience: Audience,
    after: UUID | None,
    limit: int,
) -> CboGuaranteeQueuePage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> CboGuaranteeQueuePage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, audience)

        def read() -> CboGuaranteeQueuePage:
            _fresh(workflow, actor, step_up=True)
            selected = workflow.session_view(actor)
            assignment: UUID | None = None
            appointment = None
            membership = None
            if audience is Audience.ADMIN:
                cbo_id = selected.organization_id
                if cbo_id is None:
                    raise JourneyError("mgr_cbo_guarantee_unavailable", 404)
                assignment = _is_admin(session, actor, cbo_id)
            else:
                now = _clock(session)
                membership = (
                    workflow.organizations.membership(
                        selected.membership_id, actor.user_id, now=now, lock=True
                    )
                    if selected.membership_id is not None
                    else None
                )
                if membership is None or membership.cbo_id is None:
                    raise JourneyError("mgr_cbo_guarantee_unavailable", 404)
                cbo_id = membership.cbo_id
                appointment = workflow.organizations.executive_appointment(
                    membership.id, actor.user_id, cbo_id, now=_clock(session), lock=True
                )
                if appointment is None:
                    raise JourneyError("mgr_cbo_guarantee_unavailable", 404)

            newer = aliased(Commitment)
            base = select(Commitment).where(
                Commitment.cbo_id == cbo_id,
                ~select(newer.id)
                .where(
                    newer.obligation_id == Commitment.obligation_id,
                    newer.revision > Commitment.revision,
                )
                .exists(),
            )
            if assignment is not None:
                base = base.where(
                    func.uvse_mgr_cbo_guarantee_use_actor(
                        Commitment.id,
                        actor.user_id,
                        assignment,
                        actor.session_id,
                        func.clock_timestamp(),
                    ),
                    select(func.uvse_mgr_cbo_guarantee_ready(Commitment.id))
                    .correlate(Commitment)
                    .exists(),
                )
            elif appointment is not None:
                agreement = cast(Table, Commitment.__table__).table_valued()
                base = base.where(
                    func.uvse_mgr_cbo_guarantee_current(agreement),
                    func.uvse_mgr_cbo_guarantee_written_agreement(agreement).is_not(None),
                    ~func.uvse_finance_group_same_person(actor.user_id, Commitment.member_id),
                    ~func.uvse_finance_group_same_person(actor.user_id, Commitment.proposer_id),
                    ~select(Assent.commitment_id)
                    .where(Assent.commitment_id == Commitment.id)
                    .exists(),
                    ~select(Vote.commitment_id)
                    .where(
                        Vote.commitment_id == Commitment.id,
                        or_(
                            Vote.decision == "declined",
                            Vote.office == appointment.office.value,
                            func.uvse_finance_group_same_person(actor.user_id, Vote.voter_id),
                        ),
                    )
                    .exists(),
                )

            def visible(row: Commitment) -> CboGuaranteeQueueItem | None:
                view = _view(session, row)
                state: Literal["pending_votes", "ready_for_admin"]
                if assignment is not None:
                    if view.state != "ready_for_admin":
                        return None
                    try:
                        _assert_approver(workflow, actor, row.id, assignment)
                    except JourneyError:
                        return None
                    state = "ready_for_admin"
                    office = None
                else:
                    if view.state != "pending_votes":
                        return None
                    try:
                        office, *_ = _seat(session, actor, row)
                        _independent(session, actor, row)
                    except JourneyError:
                        return None
                    if (
                        appointment is None
                        or office is not appointment.office
                        or office in view.approved_offices
                    ):
                        return None
                    state = "pending_votes"
                return CboGuaranteeQueueItem(
                    commitment_id=row.id,
                    obligation_id=row.obligation_id,
                    principal_minor=view.principal_minor,
                    terms_sha256=view.terms_sha256,
                    state=state,
                    office=office,
                )

            query = base
            if after is not None:
                anchor = session.scalar(base.where(Commitment.id == after))
                if anchor is None or visible(anchor) is None:
                    raise JourneyError("mgr_cbo_guarantee_cursor_unavailable", 404)
                query = query.where(
                    or_(
                        Commitment.proposed_at < anchor.proposed_at,
                        and_(
                            Commitment.proposed_at == anchor.proposed_at, Commitment.id < anchor.id
                        ),
                    )
                )

            items: list[CboGuaranteeQueueItem] = []
            # Never emit a cursor based on a case the caller cannot review.
            rows = session.scalars(
                query.order_by(Commitment.proposed_at.desc(), Commitment.id.desc()).limit(101)
            )
            inspected = 0
            for inspected, row in enumerate(rows, start=1):
                if (item := visible(row)) is not None:
                    items.append(item)
                    if len(items) > limit:
                        break
            if len(items) <= limit and inspected == 101:
                raise JourneyError("mgr_cbo_guarantee_queue_unavailable", 503)
            if assignment is not None and _is_admin(session, actor, cbo_id) != assignment:
                raise JourneyError("mgr_cbo_guarantee_unavailable", 404)
            if appointment is not None and membership is not None:
                now = _clock(session)
                if (
                    workflow.organizations.membership(membership.id, actor.user_id, now=now)
                    != membership
                    or workflow.organizations.executive_appointment(
                        membership.id, actor.user_id, cbo_id, now=now
                    )
                    != appointment
                ):
                    raise JourneyError("mgr_cbo_guarantee_unavailable", 404)
            if workflow.session_view(actor) != selected:
                raise JourneyError("mgr_cbo_guarantee_unavailable", 404)
            _fresh(workflow, actor, step_up=True)
            return CboGuaranteeQueuePage(
                items=items[:limit],
                next_after=items[limit - 1].commitment_id if len(items) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get("/client/grow/merry-go-round/cbo-guarantee-queue", response_model=CboGuaranteeQueuePage)
def list_executive_cbo_guarantees(
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> CboGuaranteeQueuePage | JSONResponse:
    return _queue(request, response, Audience.CLIENT, after, limit)


@router.get("/admin/grow/merry-go-round/cbo-guarantee-queue", response_model=CboGuaranteeQueuePage)
def list_admin_cbo_guarantees(
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> CboGuaranteeQueuePage | JSONResponse:
    return _queue(request, response, Audience.ADMIN, after, limit)
