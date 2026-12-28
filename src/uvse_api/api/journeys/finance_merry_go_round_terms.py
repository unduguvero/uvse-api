"""Scoped governance and actionable in-app assent for next-rotation terms."""

from collections.abc import Callable
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_contribution_programs import _business_member
from uvse_api.api.journeys.finance_merry_go_round_enrollment_service import (
    MGR_MAX_TARGET_MINOR,
    current_rotation_number,
    enrollment_terms,
    member_enrollment_eligibility,
    mgr_enrollment_sandbox_enabled,
)
from uvse_api.api.journeys.finance_merry_go_round_terms_service import (
    TERMS_ACTION,
    TermsAuthorityBusy,
    approvals_are_current,
    continuing_roster,
    database_clock,
    exact_active_members,
    lock_terms_authority,
    may_cast_terms_vote,
    notify_terms_members,
    proposal_for_rotation,
    terms_digest,
    votes_for,
    write_terms_audit,
)
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.contribution_programs.models import ContributionProgram
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.merry_go_round.discipline import (
    rotation_discipline_exclusions,
    try_lock_discipline_roster,
)
from uvse_api.domains.finance.merry_go_round.discipline_models import (
    MerryGoRoundDisciplineRosterSeal,
)
from uvse_api.domains.finance.merry_go_round.rotation_terms_models import (
    MerryGoRoundTermsNotice,
    MerryGoRoundTermsOutcome,
    MerryGoRoundTermsProposal,
    MerryGoRoundTermsVote,
)
from uvse_api.domains.iam.contracts import AuthenticatedActor
from uvse_api.domains.organizations.contracts import (
    ExecutiveOffice,
    MembershipSnapshot,
    OrganizationKind,
)
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Merry-go-round rotation terms"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
_PROGRAM_PATH = "/client/grow/merry-go-rounds/{program_id}/next-rotation-terms"
_NOTICE_PATH = "/client/notifications/{notification_id}/merry-go-round-terms"
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
TermsDigest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
type Cadence = Literal["weekly", "monthly"]


class ProposeRotationTerms(Contract):
    rotation_number: Annotated[int, Field(strict=True, ge=2, le=2_147_483_647)]
    amount_minor: Annotated[int, Field(strict=True, ge=3, le=MGR_MAX_TARGET_MINOR)]
    recurrence: Cadence


class VoteRotationTerms(Contract):
    office: ExecutiveOffice
    terms_digest: TermsDigest
    approve: Literal[True]

    @field_validator("approve", mode="before")
    @classmethod
    def require_explicit_approval(cls, value: object) -> Literal[True]:
        if value is not True:
            raise ValueError("Explicit approval is required")
        return True


class AcceptRotationTerms(Contract):
    terms_digest: TermsDigest
    accept_terms: Literal[True]

    @field_validator("accept_terms", mode="before")
    @classmethod
    def require_explicit_assent(cls, value: object) -> Literal[True]:
        if value is not True:
            raise ValueError("Explicit acceptance is required")
        return True


class RotationTermsView(Contract):
    proposal_id: UUID
    program_id: UUID
    rotation_number: int
    amount_minor: str
    currency: Literal["KES"] = "KES"
    recurrence: str
    terms_digest: str
    state: Literal["awaiting_approval", "awaiting_assent", "applied", "stale"]
    approved_offices: list[ExecutiveOffice]
    notification_id: UUID | None = None
    accepted_at: datetime | None = None
    stale_reason: str | None = None


def _run(
    request: Request,
    operation: Callable[
        [RequestWorkflow, AuthenticatedActor, MembershipSnapshot], RotationTermsView
    ],
) -> RotationTermsView | JSONResponse:
    def run(session: Session) -> RotationTermsView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor, membership = _business_member(workflow)
        if not mgr_enrollment_sandbox_enabled(workflow.settings):
            raise JourneyError("merry_go_round_terms_sandbox_unavailable", 503)
        workflow.budget("merry_go_round_terms", str(actor.user_id), limit=120)

        def invoke() -> RotationTermsView:
            _require_current_scope(workflow, actor, membership)
            try:
                result = operation(workflow, actor, membership)
            except TermsAuthorityBusy:
                raise JourneyError("merry_go_round_terms_authority_busy", 409) from None
            _require_current_scope(workflow, actor, membership)
            return result

        return command(request, session, invoke)

    return execute(request, run)


def _program(
    session: Session, program_id: UUID, membership: MembershipSnapshot, *, lock: bool = False
) -> ContributionProgram:
    scope = membership.scope
    if scope.kind is not OrganizationKind.GROUP or membership.group_id != scope.organization_id:
        raise JourneyError("merry_go_round_terms_unavailable", 404)
    statement = (
        select(ContributionProgram)
        .where(
            ContributionProgram.id == program_id,
            ContributionProgram.scope_organization_id == membership.group_id,
            ContributionProgram.program_type == "merry_go_round",
        )
        .execution_options(populate_existing=True)
    )
    if lock:
        statement = statement.with_for_update()
    program = session.scalar(statement)
    if program is None:
        raise JourneyError("merry_go_round_terms_unavailable", 404)
    return program


def _proposal(
    session: Session, program: ContributionProgram, proposal_id: UUID
) -> MerryGoRoundTermsProposal:
    proposal = session.get(MerryGoRoundTermsProposal, proposal_id)
    if (
        proposal is None
        or proposal.program_id != program.id
        or proposal.group_id != program.scope_organization_id
    ):
        raise JourneyError("merry_go_round_terms_unavailable", 404)
    return proposal


def _require_open(session: Session, program: ContributionProgram, rotation: int) -> None:
    if (
        rotation < 2
        or rotation != current_rotation_number(session, program.id) + 1
        or program.state not in {"active", "paused"}
    ):
        raise JourneyError("merry_go_round_terms_rotation_closed", 409)


def _view(
    session: Session,
    proposal: MerryGoRoundTermsProposal,
    *,
    notice: MerryGoRoundTermsNotice | None = None,
) -> RotationTermsView:
    votes = votes_for(session, proposal.id)
    outcome = session.get(MerryGoRoundTermsOutcome, proposal.id)
    state: Literal["awaiting_approval", "awaiting_assent", "applied", "stale"]
    stale_reason = None
    if outcome is not None:
        state = "applied" if outcome.state == "applied" else "stale"
        stale_reason = outcome.stale_reason
    elif len(votes) == len(ExecutiveOffice):
        state = "awaiting_assent"
    else:
        state = "awaiting_approval"
    return RotationTermsView(
        proposal_id=proposal.id,
        program_id=proposal.program_id,
        rotation_number=proposal.rotation_number,
        amount_minor=str(proposal.amount_minor),
        recurrence=proposal.recurrence,
        terms_digest=proposal.terms_digest,
        state=state,
        approved_offices=[ExecutiveOffice(vote.office) for vote in votes],
        notification_id=notice.inbox_id if notice is not None else None,
        accepted_at=notice.accepted_at if notice is not None else None,
        stale_reason=stale_reason,
    )


def _require_current_scope(
    workflow: RequestWorkflow, actor: AuthenticatedActor, membership: MembershipSnapshot
) -> None:
    current_actor, current_membership = _business_member(workflow)
    if (
        current_actor.session_id != actor.session_id
        or current_actor.user_id != actor.user_id
        or current_membership.id != membership.id
        or current_membership.group_id != membership.group_id
        or current_membership.cbo_id != membership.cbo_id
        or current_membership.scope.organization_id != membership.scope.organization_id
        or current_membership.scope.foundation_id != membership.scope.foundation_id
    ):
        raise JourneyError("merry_go_round_terms_unavailable", 404)


def _require_current_actor(
    workflow: RequestWorkflow, actor: AuthenticatedActor, membership: MembershipSnapshot
) -> None:
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    _require_current_scope(workflow, actor, membership)


def _command_once(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    membership: MembershipSnapshot,
    *,
    key: str,
    operation: str,
    reference: UUID,
    body: Contract,
    change: Callable[[], RotationTermsView],
) -> RotationTermsView:
    def persist(_session: Session) -> StoredResult:
        _require_current_actor(workflow, actor, membership)
        return StoredResult(200, change().model_dump(mode="json"))

    try:
        stored = execute_once(
            workflow.session,
            principal_id=actor.user_id,
            operation=f"{TERMS_ACTION}.{operation}",
            key=key,
            payload={
                "reference": str(reference),
                "membership_id": str(membership.id),
                **body.model_dump(mode="json"),
            },
            command=persist,
        )
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    _require_current_actor(workflow, actor, membership)
    return RotationTermsView.model_validate(stored.body)


@router.get(_PROGRAM_PATH, response_model=RotationTermsView)
def get_next_rotation_terms(program_id: UUID, request: Request) -> RotationTermsView | JSONResponse:
    def read(
        workflow: RequestWorkflow, _actor: AuthenticatedActor, membership: MembershipSnapshot
    ) -> RotationTermsView:
        session = workflow.session
        program = _program(session, program_id, membership)
        proposal = proposal_for_rotation(
            session, program.id, current_rotation_number(session, program.id) + 1
        )
        if proposal is None:
            raise JourneyError("merry_go_round_terms_unavailable", 404)
        return _view(session, proposal)

    return _run(request, read)


@router.post(_PROGRAM_PATH, status_code=201, response_model=RotationTermsView)
def propose_next_rotation_terms(
    program_id: UUID, body: ProposeRotationTerms, key: IdempotencyKey, request: Request
) -> RotationTermsView | JSONResponse:
    def apply(
        workflow: RequestWorkflow, actor: AuthenticatedActor, membership: MembershipSnapshot
    ) -> RotationTermsView:
        session = workflow.session
        program = _program(session, program_id, membership, lock=True)
        member = (membership.id, actor.user_id)
        authority = lock_terms_authority(
            session, group_id=program.scope_organization_id, members={member}
        )
        appointment = next(
            (
                seat
                for seat in authority.seats.values()
                if (seat.membership_id, seat.user_id) == member
            ),
            None,
        )
        if appointment is None:
            raise JourneyError("merry_go_round_terms_executive_required", 403)
        if set(authority.seats) != set(ExecutiveOffice):
            raise JourneyError("merry_go_round_terms_executive_seats_incomplete", 409)

        def change() -> RotationTermsView:
            _require_open(session, program, body.rotation_number)
            _lock_discipline_terms(session, program.scope_organization_id)
            if proposal_for_rotation(session, program.id, body.rotation_number) is not None:
                raise JourneyError("merry_go_round_terms_already_proposed", 409)
            try:
                old = enrollment_terms(session, program, body.rotation_number)
            except ValueError:
                raise JourneyError("merry_go_round_enrollment_terms_unavailable", 409) from None
            if (old.assigned_minor, old.recurrence) == (body.amount_minor, body.recurrence):
                raise JourneyError("merry_go_round_terms_unchanged", 409)
            roster = continuing_roster(
                session,
                program.id,
                group_id=program.scope_organization_id,
                previous_rotation=body.rotation_number - 1,
            )
            if len(roster) < 2 or len(roster) * body.amount_minor > MGR_MAX_TARGET_MINOR:
                raise JourneyError("merry_go_round_terms_roster_unavailable", 409)
            proposal_id = uuid4()
            proposal = MerryGoRoundTermsProposal(
                id=proposal_id,
                program_id=program.id,
                group_id=program.scope_organization_id,
                rotation_number=body.rotation_number,
                amount_minor=body.amount_minor,
                recurrence=body.recurrence,
                terms_digest=terms_digest(
                    proposal_id,
                    program.id,
                    program.scope_organization_id,
                    body.rotation_number,
                    body.amount_minor,
                    body.recurrence,
                ),
                proposer_id=actor.user_id,
                proposer_membership_id=membership.id,
                proposer_appointment_id=appointment.id,
                proposed_at=database_clock(session),
            )
            proposal.audit_record_id = write_terms_audit(
                session,
                proposal,
                "proposed",
                request_id=workflow.request_id,
                actor_id=actor.user_id,
            )
            session.add(proposal)
            session.flush()
            return _view(session, proposal)

        return _command_once(
            workflow,
            actor,
            membership,
            key=key,
            operation="propose",
            reference=program.id,
            body=body,
            change=change,
        )

    return _run(request, apply)


@router.post(_PROGRAM_PATH + "/{proposal_id}/approve", response_model=RotationTermsView)
def approve_next_rotation_terms(
    program_id: UUID,
    proposal_id: UUID,
    body: VoteRotationTerms,
    key: IdempotencyKey,
    request: Request,
) -> RotationTermsView | JSONResponse:
    def apply(
        workflow: RequestWorkflow, actor: AuthenticatedActor, membership: MembershipSnapshot
    ) -> RotationTermsView:
        session = workflow.session
        program = _program(session, program_id, membership, lock=True)
        proposal = _proposal(session, program, proposal_id)
        votes = votes_for(session, proposal.id)
        roster = continuing_roster(
            session,
            program.id,
            group_id=proposal.group_id,
            previous_rotation=proposal.rotation_number - 1,
        )
        members = {(membership.id, actor.user_id)} | {
            (row.membership_id, row.identity_id) for row in roster
        }
        authority = lock_terms_authority(
            session, group_id=proposal.group_id, members=members, votes=votes
        )
        conflicts = GroupDecisionConflicts(authority.people, {proposal.proposer_id})
        seat = authority.seats.get(body.office)
        if seat is None or not may_cast_terms_vote(
            authority,
            conflicts,
            voter_id=actor.user_id,
            membership_id=membership.id,
            seat=seat,
        ):
            raise JourneyError("merry_go_round_terms_approval_denied", 403)

        def change() -> RotationTermsView:
            _require_open(session, program, proposal.rotation_number)
            if body.terms_digest != proposal.terms_digest:
                raise JourneyError("merry_go_round_terms_digest_changed", 409)
            if any(vote.office == body.office for vote in votes):
                raise JourneyError("merry_go_round_terms_seat_already_approved", 409)
            if any(conflicts.same_person(vote.voter_id, actor.user_id) for vote in votes):
                raise JourneyError("merry_go_round_terms_duplicate_person", 409)
            if not approvals_are_current(session, proposal, votes, authority):
                raise JourneyError("merry_go_round_terms_prior_approval_stale", 409)
            vote = MerryGoRoundTermsVote(
                proposal_id=proposal.id,
                office=body.office,
                appointment_id=seat.id,
                voter_id=actor.user_id,
                membership_id=membership.id,
                voter_person_key=authority.people.person_key(actor.user_id),
                approved_at=database_clock(session),
                audit_record_id=write_terms_audit(
                    session,
                    proposal,
                    "approved",
                    request_id=workflow.request_id,
                    actor_id=actor.user_id,
                ),
            )
            session.add(vote)
            session.flush()
            if len(votes) + 1 == len(ExecutiveOffice):
                _lock_discipline_terms(session, proposal.group_id)
                final_roster = continuing_roster(
                    session,
                    program.id,
                    group_id=proposal.group_id,
                    previous_rotation=proposal.rotation_number - 1,
                )
                expected = {(row.membership_id, row.identity_id) for row in final_roster}
                if (
                    len(expected) < 2
                    or exact_active_members(
                        session, proposal.group_id, expected, database_clock(session)
                    )
                    != expected
                ):
                    raise JourneyError("merry_go_round_terms_roster_unavailable", 409)
                if not approvals_are_current(session, proposal, [*votes, vote], authority):
                    raise JourneyError("merry_go_round_terms_prior_approval_stale", 409)
                notify_terms_members(
                    session,
                    proposal,
                    roster=final_roster,
                    request_id=workflow.request_id,
                    actor_id=actor.user_id,
                )
                session.flush()
            return _view(session, proposal)

        result = _command_once(
            workflow,
            actor,
            membership,
            key=key,
            operation="approve",
            reference=proposal.id,
            body=body,
            change=change,
        )
        vote = session.get(MerryGoRoundTermsVote, (proposal.id, body.office))
        if (
            vote is None
            or vote.voter_id != actor.user_id
            or vote.membership_id != membership.id
            or not approvals_are_current(session, proposal, [vote], authority)
        ):
            raise JourneyError("merry_go_round_terms_approval_denied", 403)
        return result

    return _run(request, apply)


def _notice(
    session: Session, notification_id: UUID, member: MembershipSnapshot, actor: AuthenticatedActor
) -> MerryGoRoundTermsNotice:
    notice = session.scalar(
        select(MerryGoRoundTermsNotice)
        .where(
            MerryGoRoundTermsNotice.inbox_id == notification_id,
            MerryGoRoundTermsNotice.membership_id == member.id,
            MerryGoRoundTermsNotice.identity_id == actor.user_id,
        )
        .execution_options(populate_existing=True)
    )
    if notice is None:
        raise JourneyError("merry_go_round_terms_unavailable", 404)
    return notice


def _notice_proposal(
    session: Session,
    notice: MerryGoRoundTermsNotice,
    member: MembershipSnapshot,
    *,
    lock: bool = False,
) -> tuple[MerryGoRoundTermsProposal, ContributionProgram]:
    proposal = session.get(MerryGoRoundTermsProposal, notice.proposal_id)
    if proposal is None:
        raise JourneyError("merry_go_round_terms_unavailable", 404)
    return proposal, _program(session, proposal.program_id, member, lock=lock)


def _lock_discipline_terms(session: Session, group_id: UUID) -> None:
    if not try_lock_discipline_roster(session, group_id):
        raise JourneyError("mgr_discipline_roster_busy", 409)


def _require_notified_recipient(
    session: Session,
    proposal: MerryGoRoundTermsProposal,
    identity_id: UUID,
) -> None:
    seal = session.get(
        MerryGoRoundDisciplineRosterSeal, (proposal.program_id, proposal.rotation_number)
    )
    if seal is None:
        _lock_discipline_terms(session, proposal.group_id)
    if identity_id in rotation_discipline_exclusions(
        session,
        group_id=proposal.group_id,
        program_id=proposal.program_id,
        rotation_number=proposal.rotation_number,
    ):
        raise JourneyError("merry_go_round_terms_unavailable", 404)


@router.get(_NOTICE_PATH, response_model=RotationTermsView)
def get_notified_rotation_terms(
    notification_id: UUID, request: Request
) -> RotationTermsView | JSONResponse:
    def read(
        workflow: RequestWorkflow, actor: AuthenticatedActor, membership: MembershipSnapshot
    ) -> RotationTermsView:
        session = workflow.session
        notice = _notice(session, notification_id, membership, actor)
        proposal, _program_row = _notice_proposal(session, notice, membership)
        _require_notified_recipient(session, proposal, actor.user_id)
        return _view(session, proposal, notice=notice)

    return _run(request, read)


@router.post(_NOTICE_PATH + "/accept", response_model=RotationTermsView)
def accept_notified_rotation_terms(
    notification_id: UUID, body: AcceptRotationTerms, key: IdempotencyKey, request: Request
) -> RotationTermsView | JSONResponse:
    def apply(
        workflow: RequestWorkflow, actor: AuthenticatedActor, membership: MembershipSnapshot
    ) -> RotationTermsView:
        session = workflow.session
        notice = _notice(session, notification_id, membership, actor)
        proposal, program = _notice_proposal(session, notice, membership, lock=True)
        notice = _notice(session, notification_id, membership, actor)
        _require_notified_recipient(session, proposal, actor.user_id)

        def change() -> RotationTermsView:
            if body.terms_digest != proposal.terms_digest:
                raise JourneyError("merry_go_round_terms_digest_changed", 409)
            if notice.accepted_at is not None:
                return _view(session, proposal, notice=notice)
            _require_open(session, program, proposal.rotation_number)
            if (membership.id, actor.user_id) not in {
                (row.membership_id, row.identity_id)
                for row in continuing_roster(
                    session,
                    program.id,
                    group_id=proposal.group_id,
                    previous_rotation=proposal.rotation_number - 1,
                )
            }:
                raise JourneyError("merry_go_round_terms_unavailable", 404)
            # Coordinate with membership changes before accepting a new obligation.
            authority = lock_terms_authority(
                session,
                group_id=proposal.group_id,
                members={(membership.id, actor.user_id)},
            )
            eligibility = member_enrollment_eligibility(
                session,
                membership_id=membership.id,
                identity_id=actor.user_id,
                group_id=proposal.group_id,
                now=authority.now,
            )
            if eligibility is None:
                raise JourneyError("merry_go_round_terms_unavailable", 404)
            if eligibility.restricted:
                raise JourneyError(
                    "finance_member_restricted",
                    403,
                    blockers=list(eligibility.pending_requirements),
                )
            _require_current_actor(workflow, actor, membership)
            acceptance_audit = write_terms_audit(
                session,
                proposal,
                "accepted",
                request_id=workflow.request_id,
                actor_id=actor.user_id,
            )
            notice.accepted_at = database_clock(session)
            notice.acceptance_audit_id = acceptance_audit
            session.flush()
            return _view(session, proposal, notice=notice)

        return _command_once(
            workflow,
            actor,
            membership,
            key=key,
            operation="accept",
            reference=notice.inbox_id,
            body=body,
            change=change,
        )

    return _run(request, apply)
