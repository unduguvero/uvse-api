"""Bind voluntary exit reviews and completion to the member and the original Branch."""

from collections.abc import Callable
from datetime import datetime
from typing import Annotated, Literal, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, StrictBool, TypeAdapter
from sqlalchemy import Text, func, literal, or_, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_member_exit_checklist import ExitBlocker, current_exit_blockers
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.member_exit.models import (
    MEMBER_EXIT_RESOURCE,
    ExitOutcome,
    MemberExitCase,
    MemberExitCompletion,
    MemberExitReview,
)
from uvse_api.domains.finance.policies.debit_limits import lock_wallet_debit_admission
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.sessions.revocation import revoke_locked_sessions
from uvse_api.domains.organizations.contracts import (
    AssignmentSnapshot,
    OrganizationKind,
    ScopedRole,
)
from uvse_api.domains.organizations.models import Membership
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    tags=["Sandbox voluntary member exit"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
_CLIENT = "/client/finance/exit-requests"
_ADMIN = "/admin/finance/branches/{branch_id}/exit-requests"
_BLOCKERS = TypeAdapter(list[ExitBlocker])
type Key = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
type Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class ExitRequest(Contract):
    expected_membership_version: Annotated[int, Field(strict=True, ge=1)]
    confirm_voluntary_exit: StrictBool


class ExitReviewRequest(Contract):
    expected_review_number: Annotated[int, Field(strict=True, ge=1)]
    expected_checklist_sha256: Digest


class ExitWithdrawalRequest(Contract):
    expected_review_number: Annotated[int, Field(strict=True, ge=1)]


class ExitCompletionRequest(ExitReviewRequest):
    confirm_permanent_exit: StrictBool


class ExitReceipt(Contract):
    case_id: UUID
    membership_id: UUID
    branch_id: UUID
    requested_at: datetime


class ExitReviewReceipt(Contract):
    case_id: UUID
    review_number: int
    outcome: ExitOutcome
    checklist_sha256: Digest
    reviewed_at: datetime


class ExitCompletionReceipt(Contract):
    case_id: UUID
    review_number: int
    completed_at: datetime


class ExitStatus(ExitReceipt):
    latest_review: ExitReviewReceipt | None
    next_review_number: int | None
    current_status: Literal[
        "resolution_required", "no_known_blockers", "scope_changed", "withdrawn", "completed"
    ]
    checklist_sha256: Digest | None
    completion: ExitCompletionReceipt | None


class OwnerExitStatus(ExitStatus):
    current_blockers: list[ExitBlocker]
    latest_review_blockers: list[ExitBlocker]


class ExitPage(Contract):
    items: list[ExitReceipt]
    next_after: UUID | None


def _clock(session: Session) -> datetime:
    return cast(datetime, session.execute(select(func.clock_timestamp())).scalar_one())


def _actor(workflow: RequestWorkflow, audience: Audience) -> AuthenticatedActor:
    actor = workflow.actor(audience, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_member_exit_sandbox_unavailable", 503)
    workflow.budget("finance_member_exit", f"{audience.value}:{actor.user_id}", limit=30)
    return actor


def _unavailable() -> JourneyError:
    return JourneyError("finance_member_exit_unavailable", 404)


def _current_scope(
    session: Session, case: MemberExitCase, *, checked_at: datetime | None = None
) -> bool:
    return (
        session.scalar(
            select(
                func.uvse_member_exit_scope(
                    case.member_id,
                    case.membership_id,
                    case.membership_version,
                    case.branch_id,
                    case.foundation_id,
                    checked_at if checked_at is not None else func.clock_timestamp(),
                )
            )
        )
        is True
    )


def _case(session: Session, case_id: UUID, *, lock: bool = False) -> MemberExitCase:
    row = session.get(
        MemberExitCase,
        case_id,
        with_for_update={"nowait": True} if lock else None,
        populate_existing=True,
    )
    if row is None:
        raise _unavailable()
    return row


def _latest(session: Session, case_id: UUID) -> MemberExitReview | None:
    return session.scalar(
        select(MemberExitReview)
        .where(
            MemberExitReview.case_id == case_id,
        )
        .order_by(MemberExitReview.number.desc())
        .limit(1)
    )


def _next_number(latest: MemberExitReview | None) -> int:
    return latest.number + 1 if latest is not None else 1


def _digest(session: Session, case: MemberExitCase, number: int, blockers: list[str]) -> str:
    result = session.scalar(
        select(
            func.uvse_member_exit_checklist_digest(
                case.id,
                case.checklist_nonce,
                number,
                literal(blockers, ARRAY(Text())),
            )
        )
    )
    if not isinstance(result, str):
        raise JourneyError("finance_member_exit_checklist_unavailable", 503)
    return result


def _owner_receipt(row: MemberExitCase) -> ExitReceipt:
    return ExitReceipt(
        case_id=row.id,
        membership_id=row.membership_id,
        branch_id=row.branch_id,
        requested_at=row.requested_at,
    )


def _review_receipt(row: MemberExitReview) -> ExitReviewReceipt:
    return ExitReviewReceipt(
        case_id=row.case_id,
        review_number=row.number,
        outcome=row.outcome,
        checklist_sha256=row.checklist_sha256,
        reviewed_at=row.decided_at,
    )


def _completion_receipt(row: MemberExitCompletion) -> ExitCompletionReceipt:
    return ExitCompletionReceipt(
        case_id=row.case_id, review_number=row.review_number, completed_at=row.completed_at
    )


def _status(session: Session, case: MemberExitCase) -> tuple[ExitStatus, list[str], list[str]]:
    latest = _latest(session, case.id)
    completion = session.get(MemberExitCompletion, case.id)
    current = completion is None and _current_scope(session, case)
    withdrawn = latest is not None and latest.outcome == "withdrawn"
    blockers = current_exit_blockers(session, case) if current and not withdrawn else []
    number = _next_number(latest) if current and not withdrawn else None
    status = ExitStatus(
        **_owner_receipt(case).model_dump(),
        current_status=(
            "completed"
            if completion is not None
            else "withdrawn"
            if withdrawn
            else "scope_changed"
            if not current
            else "resolution_required"
            if blockers
            else "no_known_blockers"
        ),
        checklist_sha256=_digest(session, case, number, blockers) if number is not None else None,
        latest_review=_review_receipt(latest) if latest is not None else None,
        next_review_number=number,
        completion=_completion_receipt(completion) if completion is not None else None,
    )
    return status, blockers, latest.blockers if latest is not None else []


def _recent(workflow: RequestWorkflow, actor: AuthenticatedActor) -> None:
    if workflow.actor(actor.audience, business=True) != actor or not workflow.mfa.require_recent(
        actor
    ):
        raise JourneyError("mfa_recent_proof_required", 403)


def _reviewer(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    branch_id: UUID,
) -> AssignmentSnapshot:
    selected = workflow.session_view(actor)
    grant = (
        workflow.organizations.assignment(
            selected.assignment_id, actor.user_id, now=_clock(workflow.session), lock=True
        )
        if selected.assignment_id is not None
        else None
    )
    if (
        grant is None
        or grant.role is not ScopedRole.BRANCH_ADMIN
        or grant.scope.kind is not OrganizationKind.BRANCH
        or grant.scope.organization_id != branch_id
        or not workflow.authorizer.authorize(
            actor,
            "finance.contribution.manage",
            ResourceScope(
                "organization",
                resource_id=branch_id,
                organization_id=branch_id,
                tenant_id=grant.scope.foundation_id,
            ),
        )
    ):
        raise _unavailable()
    return grant


def _independent_reviewer(workflow: RequestWorkflow, reviewer_id: UUID, member_id: UUID) -> None:
    if (
        reviewer_id == member_id
        or workflow.person_links.shared_person(reviewer_id, member_id) is not None
        or workflow.person_links.ever_shared_person(reviewer_id, member_id)
    ):
        raise JourneyError("finance_member_exit_independent_reviewer_required", 403)


def _admin_case(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    branch_id: UUID,
    case_id: UUID,
    *,
    lock: bool,
    include_completed: bool = False,
) -> tuple[MemberExitCase, AssignmentSnapshot]:
    case = _case(workflow.session, case_id)
    if case.branch_id != branch_id:
        raise _unavailable()
    if lock:
        workflow.person_links.lock_identities((actor.user_id, case.member_id))
        case = _case(workflow.session, case_id, lock=True)
    grant = _reviewer(workflow, actor, branch_id)
    if grant.scope.foundation_id != case.foundation_id or not (
        _current_scope(workflow.session, case)
        or (include_completed and workflow.session.get(MemberExitCompletion, case.id) is not None)
    ):
        raise _unavailable()
    if lock:
        _independent_reviewer(workflow, actor.user_id, case.member_id)
        _recent(workflow, actor)
    return case, grant


def _audit(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    case_id: UUID,
    action: str,
    state: str,
    digest: str | None = None,
) -> UUID:
    details: dict[str, str | int | bool | None] = {"state": state}
    if digest is not None:
        details["terms_sha256"] = f"sha256:{digest}"
    # Exit evidence has a dedicated scope-checked surface. Keep it out of the generic Branch audit feed.
    audit = append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor.user_id,
        action=action,
        resource_type=MEMBER_EXIT_RESOURCE,
        resource_id=case_id,
        scope_id=None,
        request_id=workflow.request_id,
        outcome="success",
        details=details,
    )
    enqueue(
        workflow.session,
        audit=audit,
        event_type=action,
        resource_type=MEMBER_EXIT_RESOURCE,
        resource_id=case_id,
    )
    return audit.id


def _once[T: Contract](
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    *,
    operation: str,
    key: str,
    payload: dict[str, str | int | bool],
    result_type: type[T],
    persist: Callable[[], T],
    status: int = 200,
) -> T:
    try:
        result = execute_once(
            workflow.session,
            principal_id=actor.user_id,
            operation=operation,
            key=key,
            payload={**payload},
            command=lambda _current: StoredResult(status, persist().model_dump(mode="json")),
        )
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    except DBAPIError as error:
        diagnostic = getattr(error.orig, "diag", None)
        if getattr(diagnostic, "constraint_name", None) in {
            "member_exit_evidence_proof",
            "member_exit_completion_proof",
            "member_exit_wallet_settlement",
        }:
            raise JourneyError("finance_member_exit_evidence_changed", 409) from error
        if getattr(error.orig, "sqlstate", None) in {"55P03", "40P01", "40001"}:
            raise JourneyError("finance_member_exit_busy", 409, retry_after=1) from error
        raise
    return result_type.model_validate(result.body)


def _new_case(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    body: ExitRequest,
    membership: Membership,
    branch_id: UUID,
    foundation_id: UUID,
) -> ExitReceipt:
    session = workflow.session
    if membership.version != body.expected_membership_version:
        raise JourneyError("membership_revision_conflict", 409)
    existing = session.scalar(
        select(MemberExitCase.id).where(
            MemberExitCase.member_id == actor.user_id,
            MemberExitCase.membership_id == membership.id,
            MemberExitCase.membership_version == membership.version,
            ~select(MemberExitReview.case_id)
            .where(
                MemberExitReview.case_id == MemberExitCase.id,
                MemberExitReview.outcome == "withdrawn",
            )
            .exists(),
        )
    )
    if existing is not None:
        raise JourneyError("finance_member_exit_already_requested", 409)
    case_id = uuid4()
    at = _clock(session)
    audit_id = _audit(workflow, actor, case_id, "finance.member_exit.requested", "awaiting_review")
    row = MemberExitCase(
        id=case_id,
        member_id=actor.user_id,
        membership_id=membership.id,
        membership_version=membership.version,
        branch_id=branch_id,
        foundation_id=foundation_id,
        session_id=actor.session_id,
        audit_id=audit_id,
        checklist_nonce=uuid4(),
        requested_at=at,
    )
    session.add(row)
    session.flush()
    return _owner_receipt(row)


def _persist_review(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    case: MemberExitCase,
    number: int,
    blockers: list[str],
    outcome: ExitOutcome,
    assignment_id: UUID | None,
) -> ExitReviewReceipt:
    session = workflow.session
    _recent(workflow, actor)
    digest = _digest(session, case, number, blockers)
    action = (
        "finance.member_exit.withdrawn"
        if outcome == "withdrawn"
        else "finance.member_exit.reviewed"
    )
    at = _clock(session)
    audit_id = _audit(workflow, actor, case.id, action, outcome, digest)
    row = MemberExitReview(
        case_id=case.id,
        number=number,
        outcome=outcome,
        blockers=blockers,
        checklist_sha256=digest,
        actor_id=actor.user_id,
        assignment_id=assignment_id,
        session_id=actor.session_id,
        audit_id=audit_id,
        decided_at=at,
    )
    session.add(row)
    session.flush()
    return _review_receipt(row)


def _approved_review(
    review: MemberExitReview | None, body: ExitCompletionRequest
) -> MemberExitReview:
    if (
        review is None
        or review.outcome != "reviewed_clear"
        or review.blockers
        or review.number != body.expected_review_number
        or review.checklist_sha256 != body.expected_checklist_sha256
    ):
        raise JourneyError("finance_member_exit_checklist_changed", 409)
    return review


def _lock_original_wallet(session: Session, member_id: UUID) -> UUID | None:
    wallet_id = session.scalar(
        select(FinanceWallet.id).where(
            FinanceWallet.identity_id == member_id,
            FinanceWallet.organization_id.is_(None),
            FinanceWallet.purpose == "personal",
        )
    )
    if wallet_id is not None:
        if not lock_wallet_debit_admission(session, wallet_id, wait=False):
            raise JourneyError("finance_member_exit_busy", 409, retry_after=1)
        session.get(FinanceWallet, wallet_id, with_for_update={"nowait": True})
        session.get(FinanceWalletBalance, wallet_id, with_for_update={"nowait": True})
    return wallet_id


def _require_current_approval(
    workflow: RequestWorkflow, case: MemberExitCase, review: MemberExitReview
) -> None:
    identity = workflow.session.get(Identity, review.actor_id, populate_existing=True)
    grant = (
        workflow.organizations.assignment(
            review.assignment_id, review.actor_id, now=_clock(workflow.session), lock=True
        )
        if review.assignment_id is not None
        else None
    )
    if (
        identity is None
        or identity.status != "active"
        or grant is None
        or grant.role is not ScopedRole.BRANCH_ADMIN
        or grant.scope.organization_id != case.branch_id
        or grant.scope.foundation_id != case.foundation_id
    ):
        raise JourneyError("finance_member_exit_reviewer_authority_changed", 409)
    _independent_reviewer(workflow, review.actor_id, case.member_id)


def _persist_completion(
    workflow: RequestWorkflow, actor: AuthenticatedActor, case_id: UUID, body: ExitCompletionRequest
) -> ExitCompletionReceipt:
    session = workflow.session
    case = _case(session, case_id)
    if case.member_id != actor.user_id:
        raise _unavailable()
    if not body.confirm_permanent_exit:
        raise JourneyError("finance_member_exit_confirmation_required", 422)
    hint = _approved_review(_latest(session, case_id), body)
    workflow.person_links.lock_identities((actor.user_id, hint.actor_id), nowait=True)
    case = _case(session, case_id, lock=True)
    review = _approved_review(_latest(session, case_id), body)
    _recent(workflow, actor)
    if workflow.session_view(actor).membership_id != case.membership_id:
        raise _unavailable()
    records = list(
        session.scalars(
            select(IdentitySession)
            .where(IdentitySession.user_id == actor.user_id)
            .order_by(IdentitySession.id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    )
    membership = session.get(
        Membership, case.membership_id, with_for_update={"nowait": True}, populate_existing=True
    )
    if (
        membership is None
        or workflow.organizations.scope(membership.group_id or membership.cbo_id, lock=True) is None
    ):
        raise _unavailable()

    wallet_id = _lock_original_wallet(session, case.member_id)
    if current_exit_blockers(session, case):
        raise JourneyError("finance_member_exit_checklist_changed", 409)
    _require_current_approval(workflow, case, review)
    _recent(workflow, actor)

    at = _clock(session)
    if not _current_scope(session, case, checked_at=at):
        raise _unavailable()
    audit_id = _audit(
        workflow,
        actor,
        case.id,
        "finance.member_exit.completed",
        "completed",
        review.checklist_sha256,
    )
    identity = session.get_one(Identity, actor.user_id, populate_existing=True)
    membership.state = "revoked"
    membership.revoked_at = at
    membership.version += 1
    identity.status = "closed"
    identity.security_version += 1
    revoke_locked_sessions(session, records, clock=at, reason="security_changed")
    row = MemberExitCompletion(
        case_id=case.id,
        review_number=review.number,
        member_id=actor.user_id,
        wallet_id=wallet_id,
        audit_id=audit_id,
        completed_at=_clock(session),
    )
    session.add(row)
    session.flush()
    return _completion_receipt(row)


@router.post(_CLIENT, response_model=ExitReceipt, status_code=201)
def request_member_exit(
    body: ExitRequest,
    request: Request,
    response: Response,
    key: Key,
) -> ExitReceipt | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> ExitReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.CLIENT)

        def open_case() -> ExitReceipt:
            if not body.confirm_voluntary_exit:
                raise JourneyError("finance_member_exit_confirmation_required", 422)
            workflow.person_links.lock_identities((actor.user_id,))
            selected = workflow.session_view(actor)
            membership = (
                session.get(Membership, selected.membership_id, with_for_update={"read": True})
                if selected.membership_id
                else None
            )
            scope = (
                workflow.organizations.scope(membership.group_id or membership.cbo_id, lock=True)
                if membership
                else None
            )
            if membership is None or membership.user_id != actor.user_id or scope is None:
                raise _unavailable()
            _recent(workflow, actor)
            return _once(
                workflow,
                actor,
                operation="finance.member_exit.requested",
                key=key,
                payload={
                    "membership_id": str(membership.id),
                    "membership_version": body.expected_membership_version,
                    "confirmed": True,
                },
                result_type=ExitReceipt,
                status=201,
                persist=lambda: _new_case(
                    workflow, actor, body, membership, scope.ancestry[-2], scope.foundation_id
                ),
            )

        return command(request, session, open_case)

    return execute(request, run)


@router.get(_CLIENT, response_model=ExitPage)
def list_owner_exit_cases(
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 25,
) -> ExitPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> ExitPage:
        actor = _actor(RequestWorkflow(session, request), Audience.CLIENT)
        query = select(MemberExitCase).where(MemberExitCase.member_id == actor.user_id)
        if after is not None:
            query = query.where(MemberExitCase.id > after)
        rows = list(session.scalars(query.order_by(MemberExitCase.id).limit(limit + 1)))
        return ExitPage(
            items=[_owner_receipt(row) for row in rows[:limit]],
            next_after=rows[limit - 1].id if len(rows) > limit else None,
        )

    return execute(request, run)


@router.get(f"{_CLIENT}/{{case_id}}", response_model=OwnerExitStatus)
def read_owner_exit_case(
    case_id: UUID, request: Request, response: Response
) -> OwnerExitStatus | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> OwnerExitStatus:
        actor = _actor(RequestWorkflow(session, request), Audience.CLIENT)
        case = _case(session, case_id)
        if case.member_id != actor.user_id:
            raise _unavailable()
        status, blockers, previous = _status(session, case)
        return OwnerExitStatus(
            **status.model_dump(),
            current_blockers=_BLOCKERS.validate_python(blockers),
            latest_review_blockers=_BLOCKERS.validate_python(previous),
        )

    return execute(request, run)


@router.get(_ADMIN, response_model=ExitPage)
def list_branch_exit_cases(
    branch_id: UUID,
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 25,
) -> ExitPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> ExitPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)

        def read() -> ExitPage:
            grant = _reviewer(workflow, actor, branch_id)
            case = MemberExitCase
            query = select(case).where(
                case.branch_id == branch_id,
                case.foundation_id == grant.scope.foundation_id,
                or_(
                    func.uvse_member_exit_scope(
                        case.member_id,
                        case.membership_id,
                        case.membership_version,
                        case.branch_id,
                        case.foundation_id,
                        func.clock_timestamp(),
                    ),
                    select(MemberExitCompletion.case_id)
                    .where(MemberExitCompletion.case_id == case.id)
                    .exists(),
                ),
            )
            if after is not None:
                query = query.where(case.id > after)
            rows = list(session.scalars(query.order_by(case.id).limit(limit + 1)))
            return ExitPage(
                items=[_owner_receipt(row) for row in rows[:limit]],
                next_after=rows[limit - 1].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(f"{_ADMIN}/{{case_id}}", response_model=ExitStatus)
def read_branch_exit_case(
    branch_id: UUID,
    case_id: UUID,
    request: Request,
    response: Response,
) -> ExitStatus | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> ExitStatus | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)

        def read() -> ExitStatus:
            case, _grant = _admin_case(
                workflow, actor, branch_id, case_id, lock=False, include_completed=True
            )
            return _status(session, case)[0]

        return command(request, session, read)

    return execute(request, run)


@router.post(f"{_ADMIN}/{{case_id}}/reviews", response_model=ExitReviewReceipt)
def review_member_exit(
    branch_id: UUID,
    case_id: UUID,
    body: ExitReviewRequest,
    request: Request,
    response: Response,
    key: Key,
) -> ExitReviewReceipt | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> ExitReviewReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)

        def review() -> ExitReviewReceipt:
            case, grant = _admin_case(workflow, actor, branch_id, case_id, lock=True)

            def persist() -> ExitReviewReceipt:
                current, blockers, _previous = _status(session, case)
                if (
                    current.next_review_number != body.expected_review_number
                    or current.checklist_sha256 != body.expected_checklist_sha256
                ):
                    raise JourneyError("finance_member_exit_checklist_changed", 409)
                return _persist_review(
                    workflow,
                    actor,
                    case,
                    body.expected_review_number,
                    blockers,
                    "resolution_required" if blockers else "reviewed_clear",
                    grant.id,
                )

            return _once(
                workflow,
                actor,
                operation="finance.member_exit.reviewed",
                key=key,
                payload={
                    "case_id": str(case_id),
                    "branch_id": str(branch_id),
                    "review_number": body.expected_review_number,
                    "checklist_sha256": body.expected_checklist_sha256,
                },
                result_type=ExitReviewReceipt,
                persist=persist,
            )

        return command(request, session, review)

    return execute(request, run)


@router.post(f"{_CLIENT}/{{case_id}}/withdraw", response_model=ExitReviewReceipt)
def withdraw_member_exit(
    case_id: UUID,
    body: ExitWithdrawalRequest,
    request: Request,
    response: Response,
    key: Key,
) -> ExitReviewReceipt | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> ExitReviewReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.CLIENT)

        def withdraw() -> ExitReviewReceipt:
            workflow.person_links.lock_identities((actor.user_id,))
            case = _case(session, case_id, lock=True)
            if (
                case.member_id != actor.user_id
                or workflow.session_view(actor).membership_id != case.membership_id
                or not _current_scope(session, case)
            ):
                raise _unavailable()
            _recent(workflow, actor)

            def persist() -> ExitReviewReceipt:
                latest = _latest(session, case.id)
                if (latest is not None and latest.outcome == "withdrawn") or _next_number(
                    latest
                ) != body.expected_review_number:
                    raise JourneyError("finance_member_exit_checklist_changed", 409)
                return _persist_review(
                    workflow, actor, case, body.expected_review_number, [], "withdrawn", None
                )

            return _once(
                workflow,
                actor,
                operation="finance.member_exit.withdrawn",
                key=key,
                payload={"case_id": str(case_id), "review_number": body.expected_review_number},
                result_type=ExitReviewReceipt,
                persist=persist,
            )

        return command(request, session, withdraw)

    return execute(request, run)


@router.post(f"{_CLIENT}/{{case_id}}/complete", response_model=ExitCompletionReceipt)
def complete_member_exit(
    case_id: UUID,
    body: ExitCompletionRequest,
    request: Request,
    response: Response,
    key: Key,
) -> ExitCompletionReceipt | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> ExitCompletionReceipt | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.CLIENT)
        return command(
            request,
            session,
            lambda: _once(
                workflow,
                actor,
                operation="finance.member_exit.completed",
                key=key,
                payload={
                    "case_id": str(case_id),
                    "review_number": body.expected_review_number,
                    "checklist_sha256": body.expected_checklist_sha256,
                    "confirmed": body.confirm_permanent_exit,
                },
                result_type=ExitCompletionReceipt,
                persist=lambda: _persist_completion(workflow, actor, case_id, body),
            ),
        )

    return execute(request, run)
