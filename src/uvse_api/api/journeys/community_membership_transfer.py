"""Move an active member to another CBO only after both scoped reviews."""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, StrictBool
from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, aliased

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.contracts import (
    AssignmentSnapshot,
    OrganizationKind,
    OrganizationScope,
    ScopedRole,
)
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization
from uvse_api.domains.organizations.service import _clock
from uvse_api.domains.organizations.transfer_models import (
    MembershipTransfer,
    MembershipTransferVote,
)
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Community membership transfer"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
_RESOURCE = "membership_transfer"
_CLIENT = "/client/community/membership-transfers"
_ADMIN = "/admin/community/membership-transfers"
Key = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
Side = Literal["source", "destination"]
Outcome = Literal["pending", "approved", "rejected", "cancelled"]


class TransferRequest(Contract):
    destination_cbo_id: UUID
    expected_source_version: Annotated[int, Field(strict=True, gt=0)]
    confirm_existing_ownership: StrictBool


class ExactTerms(Contract):
    terms_sha256: Digest


class ReviewRequest(ExactTerms):
    decision: Literal["approved", "rejected"]


class TransferView(Contract):
    transfer_id: UUID
    member_id: UUID
    source_membership_id: UUID
    source_cbo_id: UUID
    source_group_id: UUID | None
    source_branch_id: UUID
    destination_cbo_id: UUID
    destination_branch_id: UUID
    terms_sha256: Digest
    approved_sides: list[Side]
    state: Outcome
    requested_at: datetime
    decided_at: datetime | None
    destination_membership_id: UUID | None


class TransferPage(Contract):
    items: list[TransferView]
    next_after: UUID | None


class MembershipDestination(Contract):
    cbo_id: UUID
    cbo_name: str
    branch_name: str


class MembershipActionContext(Contract):
    membership_id: UUID
    membership_version: int
    source_cbo_id: UUID
    destinations: list[MembershipDestination]
    next_destination_after: UUID | None


def _matching_destinations(
    session: Session,
    *,
    source_cbo_id: UUID,
    foundation_id: UUID,
    name: str,
    after: UUID | None,
    limit: int,
) -> tuple[list[MembershipDestination], UUID | None]:
    branch = aliased(Organization)
    query = (
        select(Organization.id, Organization.name, branch.name)
        .join(branch, branch.id == Organization.parent_id)
        .where(
            Organization.kind == "cbo",
            Organization.state == "active",
            Organization.id != source_cbo_id,
            func.lower(Organization.name) == name.lower(),
            branch.kind == "branch",
            branch.state == "active",
            branch.parent_id == foundation_id,
        )
    )
    if after is not None:
        query = query.where(Organization.id > after)
    rows = list(session.execute(query.order_by(Organization.id).limit(limit + 1)))
    return [
        MembershipDestination(cbo_id=cbo_id, cbo_name=cbo_name, branch_name=branch_name)
        for cbo_id, cbo_name, branch_name in rows[:limit]
    ], (rows[limit - 1][0] if len(rows) > limit else None)


@router.get("/client/community/membership-context", response_model=MembershipActionContext)
def read_membership_action_context(
    request: Request,
    response: Response,
    destination_name: Annotated[str | None, Query(min_length=1, max_length=160)] = None,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=25)] = 20,
) -> MembershipActionContext | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MembershipActionContext | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("membership_action_context", str(actor.user_id), limit=25)

        def read() -> MembershipActionContext:
            selected = workflow.session_view(actor)
            if selected.role != "member" or selected.membership_id is None:
                raise JourneyError("membership_action_context_unavailable", 404)
            source = workflow.organizations.membership(
                selected.membership_id, actor.user_id, now=_clock(session), lock=True
            )
            if source is None:
                raise JourneyError("membership_action_context_unavailable", 404)
            cbo_scope = workflow.organizations.scope(source.cbo_id, lock=True)
            if (
                cbo_scope is None
                or cbo_scope.kind is not OrganizationKind.CBO
                or cbo_scope.foundation_id != source.scope.foundation_id
            ):
                raise JourneyError("membership_action_context_unavailable", 404)
            version = session.scalar(
                select(Membership.version).where(
                    Membership.id == source.id,
                    Membership.user_id == actor.user_id,
                    Membership.state == "active",
                )
            )
            if version is None:
                raise JourneyError("membership_action_context_unavailable", 404)
            name = destination_name.strip() if destination_name else ""
            matches, next_after = (
                _matching_destinations(
                    session,
                    source_cbo_id=source.cbo_id,
                    foundation_id=cbo_scope.foundation_id,
                    name=name,
                    after=after,
                    limit=limit,
                )
                if name
                else ([], None)
            )
            if (
                workflow.actor(Audience.CLIENT, business=True) != actor
                or workflow.session_view(actor).membership_id != source.id
            ):
                raise JourneyError("membership_action_context_unavailable", 404)
            return MembershipActionContext(
                membership_id=source.id,
                membership_version=version,
                source_cbo_id=source.cbo_id,
                destinations=matches,
                next_destination_after=next_after,
            )

        return command(request, session, read)

    return execute(request, run)


def _votes(session: Session, row: MembershipTransfer) -> list[MembershipTransferVote]:
    return list(
        session.scalars(
            select(MembershipTransferVote)
            .where(MembershipTransferVote.transfer_id == row.id)
            .order_by(MembershipTransferVote.side)
        )
    )


def _view(session: Session, row: MembershipTransfer) -> TransferView:
    approved = {vote.side for vote in _votes(session, row) if vote.decision == "approved"}
    return TransferView.model_validate(
        {
            "transfer_id": row.id,
            "member_id": row.member_id,
            "source_membership_id": row.source_membership_id,
            "source_cbo_id": row.source_cbo_id,
            "source_group_id": row.source_group_id,
            "source_branch_id": row.source_branch_id,
            "destination_cbo_id": row.destination_cbo_id,
            "destination_branch_id": row.destination_branch_id,
            "terms_sha256": row.terms_sha256,
            "approved_sides": [side for side in ("source", "destination") if side in approved],
            "state": row.state,
            "requested_at": row.requested_at,
            "decided_at": row.decided_at,
            "destination_membership_id": row.destination_membership_id,
        }
    )


def _case(session: Session, transfer_id: UUID, *, lock: bool = False) -> MembershipTransfer:
    row = session.get(MembershipTransfer, transfer_id, with_for_update=lock, populate_existing=True)
    if row is None:
        raise JourneyError("membership_transfer_unavailable", 404)
    return row


def _scope_current(session: Session, row: MembershipTransfer) -> bool:
    return (
        session.scalar(
            text(
                "SELECT uvse_membership_transfer_scope_current(move) FROM uvse_membership_transfer move WHERE id = :id"
            ),
            {"id": row.id},
        )
        is True
    )


def _source(workflow: CompletionWorkflow, membership_id: UUID, member_id: UUID) -> Membership:
    session = workflow.session
    source = session.get(Membership, membership_id, with_for_update=True, populate_existing=True)
    if (
        source is None
        or source.user_id != member_id
        or workflow.organizations.membership(source.id, member_id, now=_clock(session)) is None
    ):
        raise JourneyError("membership_transfer_source_changed", 409)
    return source


def _scopes(
    workflow: CompletionWorkflow, source_id: UUID, destination_id: UUID
) -> tuple[OrganizationScope, OrganizationScope]:
    scopes = {
        cbo: workflow.organizations.scope(cbo, lock=True)
        for cbo in sorted((source_id, destination_id))
    }
    source, destination = scopes[source_id], scopes[destination_id]
    if (
        source is None
        or destination is None
        or source.kind is not OrganizationKind.CBO
        or destination.kind is not OrganizationKind.CBO
        or source.foundation_id != destination.foundation_id
        or source.organization_id == destination.organization_id
    ):
        raise JourneyError("membership_transfer_destination_unavailable", 404)
    return source, destination


def _authority(row: MembershipTransfer, side: Side) -> tuple[ScopedRole, UUID]:
    if row.source_branch_id != row.destination_branch_id:
        return (
            ScopedRole.BRANCH_ADMIN,
            row.source_branch_id if side == "source" else row.destination_branch_id,
        )
    return ScopedRole.CBO_ADMIN, row.source_cbo_id if side == "source" else row.destination_cbo_id


def _notice(
    workflow: CompletionWorkflow,
    row: MembershipTransfer,
    *,
    recipient: UUID,
    audience: Audience,
    stage: str,
    scope: UUID,
    audit_id: UUID,
) -> None:
    NotificationInboxService(workflow.session).enqueue(
        NotificationEvent(
            event_id=audit_id,
            recipient_id=recipient,
            audience=audience,
            notice_kind=f"community.membership_transfer.{stage}",
            resource_type=_RESOURCE,
            resource_id=row.id,
            organization_id=scope,
        ),
        audit_record_id=audit_id,
    )


def _notify_reviewers(workflow: CompletionWorkflow, row: MembershipTransfer) -> None:
    for side in ("source", "destination"):
        role, scope = _authority(row, side)
        reviewers = workflow.organizations.assignments_for_scope(
            scope, role, now=_clock(workflow.session)
        )
        if not reviewers:
            continue
        audit = append_audit(
            workflow.session,
            actor_type="user",
            actor_id=row.member_id,
            action="membership_transfer.review_requested",
            resource_type=_RESOURCE,
            resource_id=row.id,
            scope_id=scope,
            request_id=workflow.request_id,
            outcome="success",
            details={"terms_sha256": f"sha256:{row.terms_sha256}", "reason_code": side},
        )
        for assignment in reviewers:
            if assignment.user_id != row.member_id:
                _notice(
                    workflow,
                    row,
                    recipient=assignment.user_id,
                    audience=Audience.ADMIN,
                    stage="requested",
                    scope=scope,
                    audit_id=audit.id,
                )


def _open_move(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    source: Membership,
    body: TransferRequest,
) -> TransferView:
    session = workflow.session
    if not body.confirm_existing_ownership:
        raise JourneyError("membership_transfer_ownership_confirmation_required", 422)
    if source.version != body.expected_source_version:
        raise JourneyError("membership_transfer_source_changed", 409)
    if (
        session.scalar(
            select(MembershipTransfer.id).where(
                MembershipTransfer.source_membership_id == source.id,
                MembershipTransfer.state == "pending",
            )
        )
        is not None
    ):
        raise JourneyError("membership_transfer_pending", 409)
    old_scope, new_scope = _scopes(workflow, source.cbo_id, body.destination_cbo_id)
    clock = _clock(session)
    move_id = uuid4()
    digest = session.scalar(
        select(
            func.uvse_membership_transfer_digest(
                move_id,
                actor.user_id,
                source.id,
                source.version,
                old_scope.organization_id,
                source.group_id,
                old_scope.ancestry[1],
                new_scope.organization_id,
                new_scope.ancestry[1],
                old_scope.foundation_id,
            )
        )
    )
    if not isinstance(digest, str):
        raise JourneyError("membership_transfer_terms_unavailable", 503)
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="membership_transfer.requested",
        resource_type=_RESOURCE,
        resource_id=move_id,
        scope_id=old_scope.organization_id,
        request_id=workflow.request_id,
        outcome="success",
        details={"terms_sha256": f"sha256:{digest}"},
    )
    row = MembershipTransfer(
        id=move_id,
        member_id=actor.user_id,
        source_membership_id=source.id,
        source_version=source.version,
        source_cbo_id=old_scope.organization_id,
        source_group_id=source.group_id,
        source_branch_id=old_scope.ancestry[1],
        destination_cbo_id=new_scope.organization_id,
        destination_branch_id=new_scope.ancestry[1],
        foundation_id=old_scope.foundation_id,
        terms_sha256=digest,
        state="pending",
        requested_at=clock,
        request_audit_id=audit.id,
    )
    session.add(row)
    session.flush()
    _notify_reviewers(workflow, row)
    return _view(session, row)


def _reviewer(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    row: MembershipTransfer,
    *,
    mutate: bool,
) -> tuple[Side, AssignmentSnapshot]:
    session = workflow.session
    selected = workflow.session_view(actor)
    assignment = (
        workflow.organizations.assignment(
            selected.assignment_id, actor.user_id, now=_clock(session), lock=True
        )
        if selected.assignment_id is not None
        else None
    )
    if assignment is None or not _scope_current(session, row):
        raise JourneyError("membership_transfer_unavailable", 404)
    current = (assignment.role, assignment.scope.organization_id)
    side: Side = "source" if current == _authority(row, "source") else "destination"
    if (
        current != _authority(row, side)
        or assignment.scope.foundation_id != row.foundation_id
        or not workflow.authorizer.authorize(
            actor,
            "memberships.manage",
            ResourceScope(
                "organization",
                resource_id=current[1],
                organization_id=current[1],
                tenant_id=row.foundation_id,
            ),
        )
    ):
        raise JourneyError("membership_transfer_unavailable", 404)
    if mutate and not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    return side, assignment


def _check_terms(row: MembershipTransfer, body: ExactTerms) -> None:
    if body.terms_sha256 != row.terms_sha256:
        raise JourneyError("membership_transfer_terms_changed", 409)


def _event(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    row: MembershipTransfer,
    *,
    state: Outcome,
    at: datetime,
    destination: UUID | None = None,
) -> None:
    action = {
        "approved": "membership_transfer.approved",
        "rejected": "membership_transfer.rejected",
        "cancelled": "membership_transfer.cancelled",
    }[state]
    audit = append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor.user_id,
        action=action,
        resource_type=_RESOURCE,
        resource_id=row.id,
        scope_id=row.source_cbo_id,
        request_id=workflow.request_id,
        outcome="success",
        details={"terms_sha256": f"sha256:{row.terms_sha256}", "state": state},
    )
    row.state = state
    row.decided_at = at
    row.decision_audit_id = audit.id
    row.destination_membership_id = destination
    workflow.session.flush()
    _notice(
        workflow,
        row,
        recipient=row.member_id,
        audience=Audience.CLIENT,
        stage=state,
        scope=row.source_cbo_id,
        audit_id=audit.id,
    )


def _clear_to_move(workflow: CompletionWorkflow, row: MembershipTransfer) -> Membership:
    session = workflow.session
    member = session.get(Identity, row.member_id, populate_existing=True)
    if (
        member is None
        or member.status != "active"
        or member.activated_at is None
        or member.activated_at > _clock(session)
    ):
        raise JourneyError("membership_transfer_member_inactive", 409)
    source = _source(workflow, row.source_membership_id, row.member_id)
    _scopes(workflow, row.source_cbo_id, row.destination_cbo_id)
    if source.version != row.source_version or not _scope_current(session, row):
        raise JourneyError("membership_transfer_source_changed", 409)
    blocked = session.scalar(
        text(
            "SELECT uvse_membership_transfer_blocked(move) OR uvse_member_has_collective_residual(move.member_id) "
            "FROM uvse_membership_transfer move WHERE id = :id"
        ),
        {"id": row.id},
    )
    if blocked is not False:
        raise JourneyError("membership_transfer_collective_commitments_pending", 409)
    if (
        session.scalar(
            select(Membership.id)
            .where(
                Membership.user_id == row.member_id,
                Membership.cbo_id == row.destination_cbo_id,
                Membership.state.in_(("active", "pending", "suspended")),
            )
            .limit(1)
        )
        is not None
    ):
        raise JourneyError("membership_transfer_destination_membership_exists", 409)
    return source


def _decide(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    row: MembershipTransfer,
    side: Side,
    assignment: AssignmentSnapshot,
    body: ReviewRequest,
) -> TransferView:
    session = workflow.session
    votes = _votes(session, row)
    prior = next((vote for vote in votes if vote.side == side), None)
    if prior is not None and prior.reviewer_id == actor.user_id and prior.decision == body.decision:
        return _view(session, row)
    if row.state != "pending" or prior is not None:
        raise JourneyError("membership_transfer_review_closed", 409)
    people = (row.member_id, actor.user_id, *(vote.reviewer_id for vote in votes))
    workflow.person_links.lock_identities(people)
    if session.scalar(
        select(func.uvse_finance_group_same_person(actor.user_id, row.member_id))
    ) or any(
        session.scalar(select(func.uvse_finance_group_same_person(actor.user_id, vote.reviewer_id)))
        for vote in votes
    ):
        raise JourneyError("membership_transfer_independent_review_required", 403)
    source = _clear_to_move(workflow, row) if body.decision == "approved" else None
    if not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    clock = _clock(session)
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action="membership_transfer.reviewed",
        resource_type=_RESOURCE,
        resource_id=row.id,
        scope_id=assignment.scope.organization_id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "terms_sha256": f"sha256:{row.terms_sha256}",
            "reason_code": side,
            "state": body.decision,
        },
    )
    session.add(
        MembershipTransferVote(
            transfer_id=row.id,
            side=side,
            decision=body.decision,
            reviewer_id=actor.user_id,
            assignment_id=assignment.id,
            decided_at=clock,
            audit_id=audit.id,
        )
    )
    session.flush()
    if body.decision == "rejected":
        _event(workflow, actor, row, state="rejected", at=clock)
    elif votes and source is not None:
        previous = votes[0]
        grant = session.get(
            AdminAssignment,
            previous.assignment_id,
            with_for_update={"read": True},
            populate_existing=True,
        )
        expected_role, expected_scope = _authority(
            row, "source" if side == "destination" else "destination"
        )
        clock = _clock(session)
        if (
            grant is None
            or grant.state != "active"
            or grant.role != expected_role.value
            or grant.organization_id != expected_scope
            or grant.starts_at > clock
            or (grant.expires_at is not None and grant.expires_at <= clock)
        ):
            raise JourneyError("membership_transfer_prior_authority_changed", 409)
        if not workflow.mfa.require_recent(actor):
            raise JourneyError("mfa_recent_proof_required", 403)
        replacement = Membership(
            id=uuid4(),
            user_id=row.member_id,
            cbo_id=row.destination_cbo_id,
            state="active",
            starts_at=clock,
            expires_at=source.expires_at,
        )
        source.state = "revoked"
        source.revoked_at = clock
        source.version += 1
        session.add(replacement)
        session.flush()
        _event(workflow, actor, row, state="approved", at=clock, destination=replacement.id)
    return _view(session, row)


def _run_error(error: DBAPIError) -> JourneyError:
    if getattr(error.orig, "sqlstate", None) in {"55P03", "40P01", "40001"}:
        return JourneyError("membership_transfer_busy", 409, retry_after=1)
    constraint = getattr(getattr(error.orig, "diag", None), "constraint_name", None)
    if constraint == "collective_residual_member_move":
        return JourneyError("membership_transfer_collective_commitments_pending", 409)
    if constraint in {
        "membership_transfer_proof",
        "uq_membership_transfer_pending",
        "uq_membership_current",
    }:
        return JourneyError("membership_transfer_changed", 409)
    raise error


@router.post(_CLIENT, response_model=TransferView, status_code=201)
def request_membership_transfer(
    body: TransferRequest, request: Request, key: Key
) -> TransferView | JSONResponse:
    def run(session: Session) -> TransferView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("membership_transfer_request", str(actor.user_id), limit=15)

        def create() -> TransferView:
            def store(_session: Session) -> StoredResult:
                selected = workflow.session_view(actor)
                if selected.membership_id is None or selected.role != "member":
                    raise JourneyError("membership_transfer_unavailable", 404)
                if not workflow.mfa.require_recent(actor):
                    raise JourneyError("mfa_recent_proof_required", 403)
                source = _source(workflow, selected.membership_id, actor.user_id)
                return StoredResult(
                    201, _open_move(workflow, actor, source, body).model_dump(mode="json")
                )

            try:
                prior = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="community.membership_transfer.request",
                    key=key,
                    payload={"session_id": str(actor.session_id), **body.model_dump(mode="json")},
                    command=store,
                )
            except IdempotencyConflict as error:
                raise JourneyError("idempotency_payload_conflict", 409) from error
            except DBAPIError as error:
                raise _run_error(error) from error
            return _view(
                session, _case(session, TransferView.model_validate(prior.body).transfer_id)
            )

        return command(request, session, create)

    return execute(request, run)


@router.get(_CLIENT, response_model=TransferPage)
def list_own_membership_transfers(
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> TransferPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> TransferPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("membership_transfer_receipts", str(actor.user_id), limit=30)

        def read() -> TransferPage:
            query = select(MembershipTransfer).where(MembershipTransfer.member_id == actor.user_id)
            if after is not None:
                query = query.where(MembershipTransfer.id > after)
            rows = list(session.scalars(query.order_by(MembershipTransfer.id).limit(limit + 1)))
            return TransferPage(
                items=[_view(session, row) for row in rows[:limit]],
                next_after=rows[limit - 1].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(f"{_CLIENT}/{{transfer_id}}/cancel", response_model=TransferView)
def cancel_membership_transfer(
    transfer_id: UUID, body: ExactTerms, request: Request
) -> TransferView | JSONResponse:
    def run(session: Session) -> TransferView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("membership_transfer_request", str(actor.user_id), limit=15)

        def cancel() -> TransferView:
            row = _case(session, transfer_id, lock=True)
            if row.member_id != actor.user_id:
                raise JourneyError("membership_transfer_unavailable", 404)
            _check_terms(row, body)
            if row.state == "cancelled":
                return _view(session, row)
            if row.state != "pending":
                raise JourneyError("membership_transfer_review_closed", 409)
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            _event(workflow, actor, row, state="cancelled", at=_clock(session))
            return _view(session, row)

        return command(request, session, cancel)

    return execute(request, run)


@router.get(f"{_ADMIN}/{{transfer_id}}", response_model=TransferView)
def read_membership_transfer(
    transfer_id: UUID, request: Request, response: Response
) -> TransferView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> TransferView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("membership_transfer_admin", str(actor.user_id), limit=30)

        def read() -> TransferView:
            row = _case(session, transfer_id)
            _reviewer(workflow, actor, row, mutate=False)
            return _view(session, row)

        return command(request, session, read)

    return execute(request, run)


@router.get(_ADMIN, response_model=TransferPage)
def list_reviewable_membership_transfers(
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> TransferPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> TransferPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("membership_transfer_admin", str(actor.user_id), limit=30)

        def read() -> TransferPage:
            selected = workflow.session_view(actor)
            scope = selected.organization_id
            move = MembershipTransfer
            if selected.role == ScopedRole.CBO_ADMIN.value:
                matches = (move.source_branch_id == move.destination_branch_id) & or_(
                    move.source_cbo_id == scope,
                    move.destination_cbo_id == scope,
                )
            elif selected.role == ScopedRole.BRANCH_ADMIN.value:
                matches = (move.source_branch_id != move.destination_branch_id) & or_(
                    move.source_branch_id == scope,
                    move.destination_branch_id == scope,
                )
            else:
                raise JourneyError("membership_transfer_unavailable", 404)
            statement = select(move).where(
                matches,
                text("uvse_membership_transfer_scope_current(uvse_membership_transfer)"),
            )
            if after is not None:
                statement = statement.where(move.id > after)
            rows = list(session.scalars(statement.order_by(move.id).limit(limit + 1)))
            return TransferPage(
                items=[_view(session, row) for row in rows[:limit]],
                next_after=rows[limit - 1].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(f"{_ADMIN}/{{transfer_id}}/review", response_model=TransferView)
def review_membership_transfer(
    transfer_id: UUID, body: ReviewRequest, request: Request
) -> TransferView | JSONResponse:
    def run(session: Session) -> TransferView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("membership_transfer_admin", str(actor.user_id), limit=30)

        def review() -> TransferView:
            try:
                row = _case(session, transfer_id, lock=True)
                side, assignment = _reviewer(workflow, actor, row, mutate=True)
                _check_terms(row, body)
                return _decide(workflow, actor, row, side, assignment, body)
            except DBAPIError as error:
                raise _run_error(error) from error

        return command(request, session, review)

    return execute(request, run)
