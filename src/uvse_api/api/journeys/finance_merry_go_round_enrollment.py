"""Client assent and scoped Group Leader review for the next MGR rotation."""

from collections.abc import Callable
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator
from sqlalchemy import func, select, true
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_contribution_programs import _admin_scope, _business_member, _now
from uvse_api.api.journeys.finance_group_penalties import member_has_unsettled_program_penalty
from uvse_api.api.journeys.finance_merry_go_round_enrollment_service import (
    MGR_MAX_TARGET_MINOR,
    MGR_ROSTER_CAPACITY,
    EnrollmentTerms,
    audit_enrollment,
    current_rotation_number,
    enrollment_terms,
    has_other_active_rotation,
    lock_enrollment_members,
    member_enrollment_eligibility,
    mgr_enrollment_sandbox_enabled,
)
from uvse_api.api.journeys.finance_merry_go_round_terms import router as merry_go_round_terms_router
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import ContributionProgram
from uvse_api.domains.finance.contributions.group_penalty_policy import (
    try_lock_group_penalty_policy,
)
from uvse_api.domains.finance.merry_go_round.discipline import rotation_discipline_exclusions
from uvse_api.domains.finance.merry_go_round.models import (
    MerryGoRoundEnrollment,
    MerryGoRoundRecipient,
    MerryGoRoundVoluntaryExit,
)
from uvse_api.domains.finance.merry_go_round.service import rotation_is_settled_for_exit
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.organizations.contracts import MembershipSnapshot, OrganizationKind
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    tags=["Merry-go-round enrollment"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
router.include_router(merry_go_round_terms_router)

IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
TermsDigest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
_CLIENT_PATH = "/client/grow/merry-go-rounds/{program_id}/next-rotation-enrollment"
_EXIT_PATH = "/client/grow/merry-go-rounds/{program_id}/voluntary-exit"
_ADMIN_PATH = "/admin/grow/merry-go-rounds/{program_id}/next-rotation-enrollments"


class EnrollmentAssent(Contract):
    rotation_number: Annotated[int, Field(ge=2)]
    terms_digest: TermsDigest
    accept_terms: Literal[True]

    @field_validator("accept_terms", mode="before")
    @classmethod
    def require_explicit_assent(cls, value: object) -> Literal[True]:
        if value is not True:
            raise ValueError("Explicit assent to the rotation terms is required")
        return True


class EnrollmentDecision(Contract):
    decision: Literal["approve", "decline"]
    expected_revision: Annotated[int, Field(ge=1)]
    terms_digest: TermsDigest


class VoluntaryExitRequest(Contract):
    completed_rotation: Annotated[int, Field(ge=1)]


class VoluntaryExitView(Contract):
    exit_id: UUID
    program_id: UUID
    effective_rotation: int
    exited_at: datetime


class EnrollmentView(Contract):
    enrollment_id: UUID
    program_id: UUID
    membership_id: UUID
    rotation_number: int
    state: str
    revision: int
    assigned_minor: str
    recurrence: str
    terms_program_version: int
    terms_digest: str
    requested_at: datetime
    reviewed_at: datetime | None
    stale_reason: str | None


class EnrollmentPreview(Contract):
    program_id: UUID
    rotation_number: int
    assigned_minor: str
    currency: Literal["KES"] = "KES"
    recurrence: str
    terms_program_version: int
    terms_digest: str
    enrollment: EnrollmentView | None


class EnrollmentPage(Contract):
    items: list[EnrollmentView]
    next_after: UUID | None


def _view(row: MerryGoRoundEnrollment, *, latest_rotation: int = 0) -> EnrollmentView:
    missed = row.state == "requested" and row.rotation_number <= latest_rotation
    return EnrollmentView(
        enrollment_id=row.id,
        program_id=row.program_id,
        membership_id=row.membership_id,
        rotation_number=row.rotation_number,
        state="stale" if missed else row.state,
        revision=row.revision,
        assigned_minor=str(row.assigned_minor),
        recurrence=row.recurrence,
        terms_program_version=row.terms_program_version,
        terms_digest=row.terms_digest,
        requested_at=row.requested_at,
        reviewed_at=row.reviewed_at,
        stale_reason="rotation_closed" if missed else row.stale_reason,
    )


def _program(session: Session, program_id: UUID, *, write: bool = False) -> ContributionProgram:
    row = session.scalar(
        select(ContributionProgram)
        .where(
            ContributionProgram.id == program_id,
            ContributionProgram.program_type == "merry_go_round",
        )
        .with_for_update(read=not write)
        .execution_options(populate_existing=True)
    )
    if row is None:
        raise JourneyError("merry_go_round_unavailable", 404)
    return row


def _client_scope(membership: MembershipSnapshot, program: ContributionProgram) -> None:
    if (
        membership.scope.kind is not OrganizationKind.GROUP
        or membership.group_id != program.scope_organization_id
    ):
        raise JourneyError("merry_go_round_unavailable", 404)


def _require_enrollment_sandbox(workflow: CompletionWorkflow) -> None:
    if not mgr_enrollment_sandbox_enabled(workflow.settings):
        raise JourneyError("merry_go_round_enrollment_sandbox_unavailable", 503)


def _terms(session: Session, program: ContributionProgram) -> EnrollmentTerms:
    if program.state not in {"active", "paused"}:
        raise JourneyError("merry_go_round_enrollment_closed", 409)
    try:
        return enrollment_terms(session, program, current_rotation_number(session, program.id) + 1)
    except ValueError:
        raise JourneyError("merry_go_round_enrollment_terms_unavailable", 409) from None


def _enrollment_once(
    session: Session,
    *,
    actor: AuthenticatedActor,
    operation: str,
    key: str,
    program_id: UUID,
    target_id: UUID,
    body: EnrollmentAssent | EnrollmentDecision,
    persist: Callable[[], EnrollmentView],
    membership_id: UUID | None = None,
) -> EnrollmentView:
    try:
        stored = execute_once(
            session,
            principal_id=actor.user_id,
            operation=operation,
            key=key,
            payload={
                "program_id": str(program_id),
                "target_id": str(target_id),
                "membership_id": str(membership_id) if membership_id is not None else None,
                **body.model_dump(mode="json"),
            },
            command=lambda _current: StoredResult(200, persist().model_dump(mode="json")),
        )
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    return EnrollmentView.model_validate(stored.body)


def _eligible_join(
    session: Session,
    *,
    program: ContributionProgram,
    membership_id: UUID,
    identity_id: UUID,
    rotation_number: int,
) -> datetime:
    lock_enrollment_members(session, membership_ids=[membership_id], identity_ids=[identity_id])
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    member = member_enrollment_eligibility(
        session,
        membership_id=membership_id,
        identity_id=identity_id,
        group_id=program.scope_organization_id,
        now=now,
    )
    if member is None:
        raise JourneyError("merry_go_round_participant_unavailable", 404)
    if member.restricted:
        raise JourneyError(
            "finance_member_restricted", 403, blockers=list(member.pending_requirements)
        )
    if has_other_active_rotation(session, member_identity_ids=[identity_id], program_id=program.id):
        raise JourneyError("merry_go_round_active_rotation_conflict", 409)
    if (
        session.scalar(
            select(MerryGoRoundRecipient.id)
            .where(
                MerryGoRoundRecipient.program_id == program.id,
                MerryGoRoundRecipient.identity_id == identity_id,
            )
            .limit(1)
        )
        is not None
    ):
        raise JourneyError("merry_go_round_already_enrolled", 409)
    if not try_lock_group_penalty_policy(session, program.scope_organization_id):
        raise JourneyError("mgr_discipline_roster_busy", 409)
    if identity_id in rotation_discipline_exclusions(
        session,
        group_id=program.scope_organization_id,
        program_id=program.id,
        rotation_number=rotation_number,
    ):
        raise JourneyError("merry_go_round_participant_unavailable", 409)
    signed_at: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return signed_at


@router.get(_CLIENT_PATH, response_model=EnrollmentPreview)
def read_next_rotation_enrollment(
    program_id: UUID, request: Request
) -> EnrollmentPreview | JSONResponse:
    def run(session: Session) -> EnrollmentPreview | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> EnrollmentPreview:
            actor, membership = _business_member(workflow)
            _require_enrollment_sandbox(workflow)
            program = _program(session, program_id)
            _client_scope(membership, program)
            terms = _terms(session, program)
            enrollment = session.scalar(
                select(MerryGoRoundEnrollment)
                .where(
                    MerryGoRoundEnrollment.program_id == program.id,
                    MerryGoRoundEnrollment.identity_id == actor.user_id,
                    MerryGoRoundEnrollment.membership_id == membership.id,
                )
                .order_by(MerryGoRoundEnrollment.rotation_number.desc())
                .limit(1)
            )
            return EnrollmentPreview(
                program_id=program.id,
                rotation_number=terms.rotation_number,
                assigned_minor=str(terms.assigned_minor),
                recurrence=terms.recurrence,
                terms_program_version=terms.program_version,
                terms_digest=terms.digest,
                enrollment=_view(enrollment, latest_rotation=terms.rotation_number - 1)
                if enrollment is not None
                else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(_CLIENT_PATH, response_model=EnrollmentView)
def request_next_rotation_enrollment(
    program_id: UUID, body: EnrollmentAssent, request: Request, idempotency_key: IdempotencyKey
) -> EnrollmentView | JSONResponse:
    def run(session: Session) -> EnrollmentView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def request_join() -> EnrollmentView:
            actor, membership = _business_member(workflow)
            _require_enrollment_sandbox(workflow)
            program = _program(session, program_id, write=True)
            _client_scope(membership, program)

            def persist() -> EnrollmentView:
                terms = _terms(session, program)
                if (
                    terms.rotation_number != body.rotation_number
                    or terms.digest != body.terms_digest
                ):
                    raise JourneyError("merry_go_round_enrollment_terms_conflict", 409)
                now = _eligible_join(
                    session,
                    program=program,
                    membership_id=membership.id,
                    identity_id=actor.user_id,
                    rotation_number=terms.rotation_number,
                )
                existing = session.scalar(
                    select(MerryGoRoundEnrollment).where(
                        MerryGoRoundEnrollment.program_id == program.id,
                        MerryGoRoundEnrollment.identity_id == actor.user_id,
                        MerryGoRoundEnrollment.rotation_number == terms.rotation_number,
                    )
                )
                if existing is not None:
                    if (
                        existing.terms_digest != terms.digest
                        or existing.membership_id != membership.id
                    ):
                        raise JourneyError("merry_go_round_enrollment_conflict", 409)
                    return _view(existing)
                enrollment = MerryGoRoundEnrollment(
                    id=uuid4(),
                    program_id=program.id,
                    membership_id=membership.id,
                    identity_id=actor.user_id,
                    rotation_number=terms.rotation_number,
                    terms_cycle_id=terms.cycle_id,
                    terms_program_version=terms.program_version,
                    assigned_minor=terms.assigned_minor,
                    recurrence=terms.recurrence,
                    terms_digest=terms.digest,
                    requested_at=now,
                    state="requested",
                    revision=1,
                )
                enrollment.consent_audit_id = audit_enrollment(
                    session,
                    enrollment=enrollment,
                    group_id=program.scope_organization_id,
                    action="requested",
                    request_id=workflow.request_id,
                    actor_id=actor.user_id,
                )
                session.add(enrollment)
                session.flush()
                return _view(enrollment)

            return _enrollment_once(
                session,
                actor=actor,
                operation="finance.mgr.enrollment.request",
                key=idempotency_key,
                program_id=program.id,
                target_id=program.id,
                body=body,
                persist=persist,
                membership_id=membership.id,
            )

        return command(request, session, request_join)

    return execute(request, run)


@router.post(_EXIT_PATH, response_model=VoluntaryExitView)
def record_voluntary_exit(
    program_id: UUID, body: VoluntaryExitRequest, request: Request, idempotency_key: IdempotencyKey
) -> VoluntaryExitView | JSONResponse:
    def run(session: Session) -> VoluntaryExitView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def request_exit() -> VoluntaryExitView:
            actor, membership = _business_member(workflow)
            if not mgr_enrollment_sandbox_enabled(workflow.settings):
                raise JourneyError("merry_go_round_exit_sandbox_unavailable", 503)
            program = _program(session, program_id, write=True)
            _client_scope(membership, program)

            def persist() -> VoluntaryExitView:
                lock_enrollment_members(
                    session, membership_ids=[membership.id], identity_ids=[actor.user_id]
                )
                _current_actor, current_membership = _business_member(workflow)
                _client_scope(current_membership, program)
                if current_membership.id != membership.id:
                    raise JourneyError("merry_go_round_unavailable", 404)
                recipient = session.scalar(
                    select(MerryGoRoundRecipient).where(
                        MerryGoRoundRecipient.program_id == program.id,
                        MerryGoRoundRecipient.rotation_number == body.completed_rotation,
                        MerryGoRoundRecipient.membership_id == membership.id,
                        MerryGoRoundRecipient.identity_id == actor.user_id,
                    )
                )
                if recipient is None:
                    raise JourneyError("merry_go_round_recipient_unavailable", 404)
                departure = session.scalar(
                    select(MerryGoRoundVoluntaryExit).where(
                        MerryGoRoundVoluntaryExit.recipient_id == recipient.id
                    )
                )
                if departure is None:
                    now = _now(workflow)
                    if (
                        program.state not in {"active", "paused"}
                        or current_rotation_number(session, program.id) != body.completed_rotation
                        or not rotation_is_settled_for_exit(session, program_id=program.id)
                    ):
                        raise JourneyError("merry_go_round_exit_unsettled_rotation", 409)
                    if member_has_unsettled_program_penalty(
                        session, program_id=program.id, member_id=actor.user_id, now=now
                    ):
                        raise JourneyError("merry_go_round_exit_unsettled_penalty", 409)
                    exit_id = uuid4()
                    audit = append_audit(
                        session,
                        actor_type="user",
                        actor_id=actor.user_id,
                        action="finance.contribution.merry_go_round_voluntary_exit",
                        resource_type="finance_merry_go_round_exit",
                        resource_id=exit_id,
                        scope_id=program.scope_organization_id,
                        request_id=workflow.request_id,
                        outcome="success",
                        details={"rotation_number": body.completed_rotation + 1},
                    )
                    departure = MerryGoRoundVoluntaryExit(
                        id=exit_id,
                        program_id=program.id,
                        recipient_id=recipient.id,
                        audit_record_id=audit.id,
                        exited_at=now,
                    )
                    session.add(departure)
                    enqueue(
                        session,
                        audit=audit,
                        event_type=audit.action,
                        resource_type="finance_merry_go_round_exit",
                        resource_id=exit_id,
                    )
                return VoluntaryExitView(
                    exit_id=departure.id,
                    program_id=program.id,
                    effective_rotation=body.completed_rotation + 1,
                    exited_at=departure.exited_at,
                )

            try:
                result = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.mgr.voluntary_exit",
                    key=idempotency_key,
                    payload={
                        "program_id": str(program.id),
                        "membership_id": str(membership.id),
                        **body.model_dump(mode="json"),
                    },
                    command=lambda _current: StoredResult(200, persist().model_dump(mode="json")),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            _current_actor, current_membership = _business_member(workflow)
            _client_scope(current_membership, program)
            if current_membership.id != membership.id:
                raise JourneyError("merry_go_round_unavailable", 404)
            return VoluntaryExitView.model_validate(result.body)

        return command(request, session, request_exit)

    return execute(request, run)


@router.get(_ADMIN_PATH, response_model=EnrollmentPage)
def list_next_rotation_enrollments(
    program_id: UUID,
    request: Request,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> EnrollmentPage | JSONResponse:
    def run(session: Session) -> EnrollmentPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> EnrollmentPage:
            actor = workflow.actor(Audience.ADMIN, business=True)
            _require_enrollment_sandbox(workflow)
            program = _program(session, program_id)
            if (
                _admin_scope(workflow, actor, program.scope_organization_id).kind
                is not OrganizationKind.GROUP
            ):
                raise JourneyError("merry_go_round_unavailable", 404)
            statement = (
                select(MerryGoRoundEnrollment)
                .where(MerryGoRoundEnrollment.program_id == program.id)
                .order_by(MerryGoRoundEnrollment.id)
                .limit(limit + 1)
            )
            if after is not None:
                statement = statement.where(MerryGoRoundEnrollment.id > after)
            rows = session.scalars(statement).all()
            latest_rotation = current_rotation_number(session, program.id)
            return EnrollmentPage(
                items=[_view(row, latest_rotation=latest_rotation) for row in rows[:limit]],
                next_after=rows[limit - 1].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(f"{_ADMIN_PATH}/{{enrollment_id}}/decision", response_model=EnrollmentView)
def review_next_rotation_enrollment(
    program_id: UUID,
    enrollment_id: UUID,
    body: EnrollmentDecision,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> EnrollmentView | JSONResponse:
    def run(session: Session) -> EnrollmentView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def review() -> EnrollmentView:
            actor = workflow.actor(Audience.ADMIN, business=True)
            _require_enrollment_sandbox(workflow)
            program = _program(session, program_id, write=True)
            if (
                _admin_scope(workflow, actor, program.scope_organization_id).kind
                is not OrganizationKind.GROUP
            ):
                raise JourneyError("merry_go_round_unavailable", 404)
            assignment_id = workflow.session_view(actor).assignment_id
            if assignment_id is None:
                raise JourneyError("contribution_access_denied", 403)
            if (
                session.scalar(
                    select(MerryGoRoundEnrollment.id).where(
                        MerryGoRoundEnrollment.id == enrollment_id,
                        MerryGoRoundEnrollment.program_id == program.id,
                    )
                )
                is None
            ):
                raise JourneyError("merry_go_round_enrollment_unavailable", 404)

            def persist() -> EnrollmentView:
                enrollment = session.scalar(
                    select(MerryGoRoundEnrollment)
                    .where(
                        MerryGoRoundEnrollment.id == enrollment_id,
                        MerryGoRoundEnrollment.program_id == program.id,
                    )
                    .with_for_update()
                    .execution_options(populate_existing=True)
                )
                if enrollment is None:
                    raise JourneyError("merry_go_round_enrollment_unavailable", 404)
                terms = _terms(session, program)
                if (
                    enrollment.state != "requested"
                    or enrollment.revision != body.expected_revision
                    or enrollment.terms_digest != body.terms_digest
                    or enrollment.terms_digest != terms.digest
                ):
                    raise JourneyError("merry_go_round_enrollment_conflict", 409)
                if workflow.person_links.person_key(
                    actor.user_id
                ) == workflow.person_links.person_key(enrollment.identity_id):
                    raise JourneyError("merry_go_round_enrollment_self_review_denied", 403)
                if body.decision == "approve":
                    _eligible_join(
                        session,
                        program=program,
                        membership_id=enrollment.membership_id,
                        identity_id=enrollment.identity_id,
                        rotation_number=terms.rotation_number,
                    )
                    _require_roster_room(session, program.id, terms)
                _admin_scope(workflow, actor, program.scope_organization_id)
                now = _now(workflow)
                action: Literal["approved", "declined"] = (
                    "approved" if body.decision == "approve" else "declined"
                )
                enrollment.review_audit_id = audit_enrollment(
                    session,
                    enrollment=enrollment,
                    group_id=program.scope_organization_id,
                    action=action,
                    request_id=workflow.request_id,
                    actor_id=actor.user_id,
                )
                enrollment.reviewer_id = actor.user_id
                enrollment.reviewer_assignment_id = assignment_id
                enrollment.reviewed_at = now
                enrollment.state = action
                enrollment.revision += 1
                session.flush()
                return _view(enrollment)

            return _enrollment_once(
                session,
                actor=actor,
                operation="finance.mgr.enrollment.review",
                key=idempotency_key,
                program_id=program.id,
                target_id=enrollment_id,
                body=body,
                persist=persist,
            )

        return command(request, session, review)

    return execute(request, run)


def _require_roster_room(session: Session, program_id: UUID, terms: EnrollmentTerms) -> None:
    excluded = rotation_discipline_exclusions(
        session,
        group_id=terms.group_id,
        program_id=program_id,
        rotation_number=terms.rotation_number,
    )
    previous_count = session.execute(
        select(func.count())
        .select_from(MerryGoRoundRecipient)
        .where(
            MerryGoRoundRecipient.program_id == program_id,
            MerryGoRoundRecipient.rotation_number == terms.rotation_number - 1,
            MerryGoRoundRecipient.identity_id.not_in(excluded) if excluded else true(),
        )
    ).scalar_one()
    approved_count = session.execute(
        select(func.count())
        .select_from(MerryGoRoundEnrollment)
        .where(
            MerryGoRoundEnrollment.program_id == program_id,
            MerryGoRoundEnrollment.rotation_number == terms.rotation_number,
            MerryGoRoundEnrollment.state == "approved",
            MerryGoRoundEnrollment.identity_id.not_in(excluded) if excluded else true(),
        )
    ).scalar_one()
    prospective_count = previous_count + approved_count + 1
    if (
        prospective_count > MGR_ROSTER_CAPACITY
        or prospective_count * terms.assigned_minor > MGR_MAX_TARGET_MINOR
    ):
        raise JourneyError("merry_go_round_roster_capacity_reached", 409)
