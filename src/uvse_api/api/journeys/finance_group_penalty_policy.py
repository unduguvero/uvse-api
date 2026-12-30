"""Member executive governance for the next MGR rotation's late penalty."""

from collections.abc import Callable
from datetime import datetime
from hashlib import sha256
from itertools import combinations
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator
from sqlalchemy import select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _selected_member_scope
from uvse_api.api.journeys.finance_group_penalty_payments import IdempotencyKey, _clock
from uvse_api.api.journeys.finance_group_penalty_waivers import (
    GroupWaiverContext,
    _current_seats,
    _executives,
)
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.contributions.group_penalty_policy import (
    group_penalty_policy,
    try_lock_group_penalty_policy,
)
from uvse_api.domains.finance.contributions.group_penalty_policy_models import (
    FinanceGroupPenaltyPolicyProposal as Proposal,
)
from uvse_api.domains.finance.contributions.group_penalty_policy_models import (
    FinanceGroupPenaltyPolicyVersion as PublishedPolicy,
)
from uvse_api.domains.finance.contributions.group_penalty_policy_models import (
    FinanceGroupPenaltyPolicyVote as Vote,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import (
    ExecutiveOffice,
    MembershipSnapshot,
    OrganizationKind,
)
from uvse_api.domains.organizations.models import Membership
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

_PATH = "/client/finance/groups/{group_id}/penalty-policy"
_AUDIT = "finance.contribution.mgr.penalty_policy"
_RESOURCE = "finance_group_penalty_policy_proposal"
router = APIRouter(
    tags=["Group MGR penalty policy"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)


class ProposeGroupPenaltyPolicy(Contract):
    expected_version: Annotated[int, Field(strict=True, ge=1, lt=2_147_483_647)]
    # The same exact JSON integer range as the existing penalty-waiver contract.
    amount_minor: Annotated[int, Field(strict=True, gt=0, le=9_000_000_000_000_000)]


class ApproveGroupPenaltyPolicy(Contract):
    office: ExecutiveOffice
    terms_digest: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    approve: Literal[True]

    @field_validator("approve", mode="before")
    @classmethod
    def require_approval(cls, value: object) -> Literal[True]:
        if value is not True:
            raise ValueError("finance_group_penalty_policy_approval_required")
        return True


class GroupPenaltyPolicyView(Contract):
    group_id: UUID
    version: int
    currency: Literal["KES"] = "KES"
    amount_minor: str
    pending_proposals: list[UUID]


class GroupPenaltyProposalView(Contract):
    proposal_id: UUID
    group_id: UUID
    expected_version: int
    currency: Literal["KES"] = "KES"
    amount_minor: str
    terms_digest: str
    state: Literal["pending", "published", "superseded"]
    approved_offices: list[ExecutiveOffice]
    available_offices: list[ExecutiveOffice] = Field(default_factory=list)
    proposed_at: datetime
    published_at: datetime | None


def _digest(group_id: UUID, expected_version: int, amount: int) -> str:
    terms = f'["uvse-mgr-group-penalty-policy-v1","{group_id}",{expected_version},{amount},"KES"]'
    return sha256(terms.encode("ascii")).hexdigest()


def _member_hint(
    workflow: RequestWorkflow, actor: AuthenticatedActor, group_id: UUID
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
        or membership.scope.organization_id != group_id
    ):
        raise JourneyError("finance_group_penalty_policy_unavailable", 404)
    return membership


def _current_member(
    workflow: RequestWorkflow, actor: AuthenticatedActor, hint: MembershipSnapshot
) -> datetime:
    fresh_actor = workflow.actor(Audience.CLIENT, business=True)
    if fresh_actor != actor:
        raise JourneyError("authentication_required", 401)
    now = _clock(workflow.session)
    selected = _selected_member_scope(workflow, fresh_actor, now)
    if selected != hint:
        raise JourneyError("finance_group_penalty_policy_unavailable", 404)
    return now


def _lock_scope(workflow: RequestWorkflow, hint: MembershipSnapshot) -> None:
    scope = workflow.organizations.scope(hint.scope.organization_id, lock=True)
    if scope is None or scope != hint.scope or scope.kind is not OrganizationKind.GROUP:
        raise JourneyError("finance_group_penalty_policy_unavailable", 404)


def _lock_memberships(session: Session, membership_ids: set[UUID], *, nowait: bool) -> set[UUID]:
    return set(
        session.scalars(
            select(Membership.id)
            .where(Membership.id.in_(membership_ids))
            .order_by(Membership.id)
            .with_for_update(read=True, nowait=nowait)
        )
    )


def _read_authority(
    workflow: RequestWorkflow, actor: AuthenticatedActor, hint: MembershipSnapshot
) -> None:
    _lock_scope(workflow, hint)
    if _lock_memberships(workflow.session, {hint.id}, nowait=False) != {hint.id}:
        raise JourneyError("finance_group_penalty_policy_unavailable", 404)
    # Initial MGR approval may hold a membership while waiting on its identity.
    # After the membership wait, do not wait on a competing identity/session writer.
    try:
        workflow.session.scalar(
            select(Identity.id)
            .where(Identity.id == actor.user_id)
            .with_for_update(read=True, nowait=True)
        )
        workflow.session.scalar(
            select(IdentitySession.id)
            .where(IdentitySession.id == actor.session_id)
            .with_for_update(read=True, nowait=True)
        )
    except OperationalError as error:
        if getattr(error.orig, "sqlstate", None) != "55P03":
            raise
        raise JourneyError("finance_group_penalty_policy_scope_busy", 409) from None
    _current_member(workflow, actor, hint)


def _write_authority(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    hint: MembershipSnapshot,
    *,
    proposer_id: UUID,
    votes: tuple[Vote, ...] = (),
) -> GroupWaiverContext:
    session = workflow.session
    group_id = hint.scope.organization_id
    executives = _executives(session, group_id, lock=False)
    workflow.person_links.lock_identities(
        {
            actor.user_id,
            proposer_id,
            *(seat.member_user_id for seat in executives),
            *(vote.voter_id for vote in votes),
        }
    )
    _lock_scope(workflow, hint)
    # Staff approval of a new MGR may lock memberships before their identities.
    # Keep person locks ordered and reject a conflicting membership wait.
    membership_ids = {
        hint.id,
        *(seat.membership_id for seat in executives),
        *(vote.membership_id for vote in votes),
    }
    try:
        if _lock_memberships(session, membership_ids, nowait=True) != membership_ids:
            raise JourneyError("finance_group_penalty_policy_unavailable", 404)
    except OperationalError as error:
        if getattr(error.orig, "sqlstate", None) != "55P03":
            raise
        raise JourneyError("finance_group_penalty_policy_scope_busy", 409) from None
    rows = _executives(session, group_id, lock=True)
    if {seat.id for seat in executives} != {seat.id for seat in rows}:
        raise JourneyError("finance_group_penalty_policy_seats_changed", 409)
    now = _current_member(workflow, actor, hint)
    seats = _current_seats(workflow, rows, group_id, now, lock=False)
    if set(seats) != set(ExecutiveOffice):
        raise JourneyError("finance_group_penalty_policy_seats_changed", 409)
    return GroupWaiverContext(actor, hint, seats)


def _require_sandbox(workflow: RequestWorkflow) -> None:
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_group_penalty_policy_unavailable", 404)


def _require_policy_write_lock(session: Session, group_id: UUID) -> None:
    # Recurrence can hold the Group lock while acquiring people for its next program.
    if not try_lock_group_penalty_policy(session, group_id):
        raise JourneyError("finance_group_penalty_policy_scope_busy", 409)


def _read[T](
    request: Request, response: Response, group_id: UUID, effect: Callable[[Session], T]
) -> T | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> T | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _require_sandbox(workflow)
        workflow.budget("finance_group_penalty_policy_read", str(actor.user_id), limit=30)

        def read() -> T:
            _read_authority(workflow, actor, _member_hint(workflow, actor, group_id))
            return effect(session)

        return command(request, session, read)

    return execute(request, run)


def _write(
    request: Request,
    group_id: UUID,
    effect: Callable[
        [RequestWorkflow, AuthenticatedActor, MembershipSnapshot], GroupPenaltyProposalView
    ],
) -> GroupPenaltyProposalView | JSONResponse:
    def run(session: Session) -> GroupPenaltyProposalView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _require_sandbox(workflow)
        workflow.budget("finance_group_penalty_policy_write", str(actor.user_id))
        return command(
            request,
            session,
            lambda: effect(workflow, actor, _member_hint(workflow, actor, group_id)),
        )

    return execute(request, run)


def _proposal(
    session: Session, group_id: UUID, proposal_id: UUID, *, lock: bool = False
) -> Proposal:
    statement = select(Proposal).where(Proposal.group_id == group_id, Proposal.id == proposal_id)
    if lock:
        statement = statement.with_for_update()
    row = session.scalar(statement)
    if row is None:
        raise JourneyError("finance_group_penalty_policy_unavailable", 404)
    return row


def _votes(session: Session, proposal_id: UUID) -> list[Vote]:
    return list(
        session.scalars(select(Vote).where(Vote.proposal_id == proposal_id).order_by(Vote.office))
    )


def _view(session: Session, proposal: Proposal, votes: list[Vote]) -> GroupPenaltyProposalView:
    publication = session.get(PublishedPolicy, proposal.id)
    state: Literal["pending", "published", "superseded"]
    if publication is not None:
        state = "published"
    else:
        current, _ = group_penalty_policy(session, proposal.group_id)
        state = "pending" if proposal.from_version == current else "superseded"
    return GroupPenaltyProposalView(
        proposal_id=proposal.id,
        group_id=proposal.group_id,
        expected_version=proposal.from_version,
        amount_minor=str(proposal.amount_minor),
        terms_digest=proposal.terms_digest,
        state=state,
        approved_offices=[ExecutiveOffice(vote.office) for vote in votes],
        proposed_at=proposal.proposed_at,
        published_at=publication.published_at if publication is not None else None,
    )


def _recheck(workflow: RequestWorkflow, context: GroupWaiverContext) -> datetime:
    group_id = context.membership.scope.organization_id
    if not workflow.mfa.require_recent(context.actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    now = _current_member(workflow, context.actor, context.membership)
    for seat in context.seats.values():
        membership = workflow.organizations.membership(seat.membership_id, seat.user_id, now=now)
        if membership is None or membership.group_id != group_id:
            raise JourneyError("finance_group_penalty_policy_seats_changed", 409)
    return now


def _audit(
    workflow: RequestWorkflow,
    proposal: Proposal,
    actor_id: UUID,
    action: Literal["proposed", "approved", "published"],
) -> UUID:
    audit = append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor_id,
        action=f"{_AUDIT}.{action}",
        resource_type=_RESOURCE,
        resource_id=proposal.id,
        scope_id=proposal.group_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "amount_minor": proposal.amount_minor,
            "version": proposal.from_version + int(action == "published"),
            "terms_sha256": f"sha256:{proposal.terms_digest}",
        },
    )
    enqueue(
        workflow.session,
        audit=audit,
        event_type=audit.action,
        resource_type=_RESOURCE,
        resource_id=proposal.id,
    )
    return audit.id


def _once(
    workflow: RequestWorkflow,
    context: GroupWaiverContext,
    action: Literal["propose", "approve"],
    key: str,
    payload: dict[str, str | int],
    operation: Callable[[Session], StoredResult],
) -> GroupPenaltyProposalView:
    try:
        result = execute_once(
            workflow.session,
            principal_id=context.actor.user_id,
            operation=f"{_AUDIT}.{action}",
            key=key,
            payload={**payload, "membership_id": str(context.membership.id)},
            command=operation,
        )
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    _recheck(workflow, context)
    return GroupPenaltyProposalView.model_validate(result.body)


@router.get(_PATH, response_model=GroupPenaltyPolicyView)
def read_group_penalty_policy(
    group_id: UUID, request: Request, response: Response
) -> GroupPenaltyPolicyView | JSONResponse:
    def read(session: Session) -> GroupPenaltyPolicyView:
        version, amount = group_penalty_policy(session, group_id)
        pending = session.scalars(
            select(Proposal.id)
            .where(Proposal.group_id == group_id, Proposal.from_version == version)
            .order_by(Proposal.proposed_at.desc(), Proposal.id)
            .limit(30)
        )
        return GroupPenaltyPolicyView(
            group_id=group_id,
            version=version,
            amount_minor=str(amount),
            pending_proposals=list(pending),
        )

    return _read(request, response, group_id, read)


@router.get(f"{_PATH}/proposals/{{proposal_id}}", response_model=GroupPenaltyProposalView)
def read_group_penalty_proposal(
    group_id: UUID,
    proposal_id: UUID,
    request: Request,
    response: Response,
) -> GroupPenaltyProposalView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> GroupPenaltyProposalView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _require_sandbox(workflow)
        workflow.budget("finance_group_penalty_policy_read", str(actor.user_id), limit=30)

        def read() -> GroupPenaltyProposalView:
            hint = _member_hint(workflow, actor, group_id)
            _read_authority(workflow, actor, hint)
            proposal = _proposal(session, group_id, proposal_id)
            votes = _votes(session, proposal_id)
            now = _clock(session)
            context = GroupWaiverContext(
                actor,
                hint,
                _current_seats(
                    workflow,
                    _executives(session, group_id, lock=False),
                    group_id,
                    now,
                    lock=False,
                ),
            )
            view = _view(session, proposal, votes)
            return view.model_copy(
                update={
                    "available_offices": _available_policy_offices(
                        workflow, proposal, context, votes, view.state, now=now
                    )
                }
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(f"{_PATH}/proposals", status_code=201, response_model=GroupPenaltyProposalView)
def propose_group_penalty_policy(
    group_id: UUID,
    body: ProposeGroupPenaltyPolicy,
    key: IdempotencyKey,
    request: Request,
) -> GroupPenaltyProposalView | JSONResponse:
    def propose(
        workflow: RequestWorkflow, actor: AuthenticatedActor, hint: MembershipSnapshot
    ) -> GroupPenaltyProposalView:
        context = _write_authority(workflow, actor, hint, proposer_id=actor.user_id)
        seat = next(
            (
                seat
                for seat in context.seats.values()
                if seat.membership_id == context.membership.id
            ),
            None,
        )
        if seat is None or seat.user_id != actor.user_id:
            raise JourneyError("finance_group_penalty_policy_executive_required", 403)
        _recheck(workflow, context)

        def persist(session: Session) -> StoredResult:
            _require_policy_write_lock(session, group_id)
            _recheck(workflow, context)
            version, amount = group_penalty_policy(session, group_id)
            if body.expected_version != version or body.amount_minor == amount:
                raise JourneyError("finance_group_penalty_policy_version_changed", 409)
            proposal = Proposal(
                id=uuid4(),
                group_id=group_id,
                from_version=version,
                amount_minor=body.amount_minor,
                terms_digest=_digest(group_id, version, body.amount_minor),
                proposer_id=actor.user_id,
                membership_id=context.membership.id,
                appointment_id=seat.id,
            )
            proposal.audit_record_id = _audit(workflow, proposal, actor.user_id, "proposed")
            session.add(proposal)
            session.flush()
            return StoredResult(201, _view(session, proposal, []).model_dump(mode="json"))

        receipt = _once(
            workflow,
            context,
            "propose",
            key,
            {"group_id": str(group_id), **body.model_dump()},
            persist,
        )
        if _proposal(workflow.session, group_id, receipt.proposal_id).appointment_id != seat.id:
            raise JourneyError("finance_group_penalty_policy_seats_changed", 409)
        return receipt

    return _write(request, group_id, propose)


def _prior_votes_current(
    workflow: RequestWorkflow,
    context: GroupWaiverContext,
    votes: list[Vote],
    conflicts: GroupDecisionConflicts,
    now: datetime,
) -> bool:
    for vote in votes:
        member = workflow.organizations.membership(vote.membership_id, vote.voter_id, now=now)
        identity = workflow.session.get(Identity, vote.voter_id, populate_existing=True)
        seat = context.seats[ExecutiveOffice(vote.office)]
        if (
            member is None
            or member.group_id != context.membership.group_id
            or identity is None
            or identity.status != "active"
            or seat.id != vote.appointment_id
            or vote.person_key != workflow.person_links.person_key(vote.voter_id)
            or not conflicts.may_vote(
                voter_id=vote.voter_id,
                membership_id=vote.membership_id,
                seat=seat,
                seats=context.seats.values(),
            )
        ):
            return False
    return not any(conflicts.same_person(a.voter_id, b.voter_id) for a, b in combinations(votes, 2))


def _available_policy_offices(
    workflow: RequestWorkflow,
    proposal: Proposal,
    context: GroupWaiverContext,
    votes: list[Vote],
    state: Literal["pending", "published", "superseded"],
    *,
    now: datetime,
) -> list[ExecutiveOffice]:
    conflicts = GroupDecisionConflicts(workflow.person_links, {proposal.proposer_id})
    if (
        state != "pending"
        or set(context.seats) != set(ExecutiveOffice)
        or proposal.proposed_at > now
        or not any(seat.id == proposal.appointment_id for seat in context.seats.values())
        or any(conflicts.same_person(vote.voter_id, context.actor.user_id) for vote in votes)
    ):
        return []
    available = sorted(
        office
        for office, seat in context.seats.items()
        if office not in {ExecutiveOffice(vote.office) for vote in votes}
        and conflicts.may_vote(
            voter_id=context.actor.user_id,
            membership_id=context.membership.id,
            seat=seat,
            seats=context.seats.values(),
        )
    )
    return (
        available
        if available and _prior_votes_current(workflow, context, votes, conflicts, now)
        else []
    )


@router.post(f"{_PATH}/proposals/{{proposal_id}}/approve", response_model=GroupPenaltyProposalView)
def approve_group_penalty_policy(
    group_id: UUID,
    proposal_id: UUID,
    body: ApproveGroupPenaltyPolicy,
    key: IdempotencyKey,
    request: Request,
) -> GroupPenaltyProposalView | JSONResponse:
    def approve(
        workflow: RequestWorkflow, actor: AuthenticatedActor, hint: MembershipSnapshot
    ) -> GroupPenaltyProposalView:
        session = workflow.session
        proposal = _proposal(session, group_id, proposal_id, lock=True)
        votes = _votes(session, proposal.id)
        context = _write_authority(
            workflow, actor, hint, proposer_id=proposal.proposer_id, votes=tuple(votes)
        )
        _recheck(workflow, context)
        seat = context.seats[body.office]
        conflicts = GroupDecisionConflicts(workflow.person_links, {proposal.proposer_id})
        if not conflicts.may_vote(
            voter_id=actor.user_id,
            membership_id=context.membership.id,
            seat=seat,
            seats=context.seats.values(),
        ):
            raise JourneyError("finance_group_penalty_policy_seat_denied", 403)
        if proposal.terms_digest != body.terms_digest:
            raise JourneyError("finance_group_penalty_policy_terms_changed", 409)

        def persist(current: Session) -> StoredResult:
            _require_policy_write_lock(current, group_id)
            now = _recheck(workflow, context)
            version, _ = group_penalty_policy(current, group_id)
            if proposal.from_version != version:
                raise JourneyError("finance_group_penalty_policy_version_changed", 409)
            if all(existing.id != proposal.appointment_id for existing in context.seats.values()):
                raise JourneyError("finance_group_penalty_policy_proposer_unavailable", 409)
            if any(
                vote.office == body.office or conflicts.same_person(vote.voter_id, actor.user_id)
                for vote in votes
            ):
                raise JourneyError("finance_group_penalty_policy_vote_exists", 409)
            if not _prior_votes_current(workflow, context, votes, conflicts, now):
                raise JourneyError("finance_group_penalty_policy_vote_stale", 409)
            vote = Vote(
                proposal_id=proposal.id,
                office=body.office,
                voter_id=actor.user_id,
                membership_id=context.membership.id,
                person_key=workflow.person_links.person_key(actor.user_id),
                appointment_id=seat.id,
                audit_record_id=_audit(workflow, proposal, actor.user_id, "approved"),
            )
            current.add(vote)
            current.flush()
            all_votes = sorted([*votes, vote], key=lambda ballot: ballot.office)
            if len(all_votes) == len(ExecutiveOffice):
                current.add(
                    PublishedPolicy(
                        proposal_id=proposal.id,
                        group_id=group_id,
                        version=proposal.from_version + 1,
                        audit_record_id=_audit(workflow, proposal, actor.user_id, "published"),
                    )
                )
                current.flush()
            return StoredResult(200, _view(current, proposal, all_votes).model_dump(mode="json"))

        receipt = _once(
            workflow,
            context,
            "approve",
            key,
            {
                "group_id": str(group_id),
                "proposal_id": str(proposal.id),
                "office": body.office,
                "terms_digest": body.terms_digest,
            },
            persist,
        )
        ballot = session.get(Vote, (proposal.id, body.office))
        if ballot is None or ballot.voter_id != actor.user_id or ballot.appointment_id != seat.id:
            raise JourneyError("finance_group_penalty_policy_unavailable", 404)
        return receipt

    return _write(request, group_id, approve)
