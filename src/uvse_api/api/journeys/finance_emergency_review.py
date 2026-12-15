"""Private Branch decisions that only prioritize review of existing payment requests."""

from datetime import datetime
from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr, field_validator
from sqlalchemy import and_, func, select, tuple_
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.requests.emergency_review_models import (
    EMERGENCY_REVIEW_RESOURCE,
    FinanceEmergencyReview,
    FinanceEmergencyReviewScope,
)
from uvse_api.domains.finance.requests.models import FinanceRequest
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.organizations.contracts import (
    AssignmentSnapshot,
    OrganizationKind,
    ScopedRole,
)

router = APIRouter(
    tags=["Emergency payment review"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
_CLIENT_PATH = "/client/finance/requests/{request_id}/emergency-review"
_ADMIN_PATH = "/admin/finance/emergency-reviews/{request_id}"
_PERMISSION = "finance.emergency_review.manage"

type EmergencyDecision = Literal["approved", "declined"]


class EmergencyReviewOpen(Contract):
    request_revision: Annotated[int, Field(strict=True, ge=1)]
    reason: Annotated[SecretStr, Field(min_length=1, max_length=240)]

    @field_validator("reason")
    @classmethod
    def trim_reason(cls, value: SecretStr) -> SecretStr:
        reason = value.get_secret_value().strip()
        if not reason or any(not char.isprintable() for char in reason):
            raise ValueError("emergency_review_reason_invalid")
        return SecretStr(reason)


class EmergencyReviewDecision(Contract):
    request_revision: Annotated[int, Field(strict=True, ge=1)]
    decision: EmergencyDecision


class EmergencyReviewView(Contract):
    request_id: UUID
    request_revision: int
    branch_id: UUID
    reason: str
    state: Literal["pending", "approved", "declined"]
    priority_active: bool
    opened_at: datetime
    decided_at: datetime | None


class EmergencyReviewPage(Contract):
    items: list[EmergencyReviewView]
    next_cursor: UUID | None


def _now(session: Session) -> datetime:
    return cast(datetime, session.execute(select(func.clock_timestamp())).scalar_one())


def _actor(workflow: RequestWorkflow, audience: Audience) -> AuthenticatedActor:
    actor = workflow.actor(audience, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("emergency_review_sandbox_unavailable", 503)
    return actor


def _branch(workflow: RequestWorkflow, actor: AuthenticatedActor) -> AssignmentSnapshot:
    selected = workflow.session_view(actor)
    assignment = (
        workflow.organizations.assignment(
            selected.assignment_id, actor.user_id, now=_now(workflow.session)
        )
        if selected.assignment_id is not None
        else None
    )
    if assignment is None or assignment.role is not ScopedRole.BRANCH_ADMIN:
        raise JourneyError("emergency_review_access_denied", 403)
    if not workflow.authorizer.authorize(
        actor,
        _PERMISSION,
        ResourceScope(
            EMERGENCY_REVIEW_RESOURCE,
            organization_id=assignment.scope.organization_id,
            tenant_id=assignment.scope.foundation_id,
        ),
    ):
        raise JourneyError("emergency_review_access_denied", 403)
    return assignment


def _not_found() -> JourneyError:
    return JourneyError("emergency_review_not_found", 404)


def _request(
    session: Session, request_id: UUID, *, lock: bool
) -> tuple[FinanceRequest, FinanceEmergencyReviewScope]:
    stmt = (
        select(FinanceRequest, FinanceEmergencyReviewScope)
        .join(
            FinanceEmergencyReviewScope, FinanceEmergencyReviewScope.request_id == FinanceRequest.id
        )
        .where(FinanceRequest.id == request_id)
        .execution_options(populate_existing=True)
    )
    if lock:
        stmt = stmt.with_for_update(of=FinanceRequest, nowait=True)
    pair = session.execute(stmt).one_or_none()
    if pair is None:
        raise _not_found()
    return pair[0], pair[1]


def _case(session: Session, request_id: UUID) -> FinanceEmergencyReview:
    existing = session.get(FinanceEmergencyReview, request_id, populate_existing=True)
    if existing is None:
        raise _not_found()
    return existing


def _owner(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    payment: FinanceRequest,
    scope: FinanceEmergencyReviewScope,
) -> None:
    selected = workflow.session_view(actor)
    if actor.user_id != payment.requester_id or selected.membership_id != scope.membership_id:
        raise _not_found()
    if (
        workflow.organizations.membership(
            scope.membership_id, actor.user_id, now=_now(workflow.session)
        )
        is None
    ):
        raise _not_found()


def _require_eligible(session: Session, request_id: UUID, revision: int) -> None:
    if not session.scalar(
        select(func.uvse_finance_emergency_eligible(request_id, revision, _now(session)))
    ):
        raise JourneyError("emergency_review_request_ineligible", 409)


def _reason_context(request_id: UUID) -> str:
    return f"finance.emergency-review.reason:{request_id}"


def _view(
    workflow: RequestWorkflow, row: FinanceEmergencyReview, scope: FinanceEmergencyReviewScope
) -> EmergencyReviewView:
    try:
        context = _reason_context(row.request_id)
        reason = workflow.protector.open(row.reason_ciphertext, context)
        if workflow.protector.digest(reason, context) != row.reason_digest:
            raise ValueError
    except ValueError:
        raise JourneyError("emergency_review_evidence_unavailable", 503) from None
    priority_active = row.decision == "approved" and bool(
        workflow.session.scalar(
            select(func.uvse_finance_emergency_priority(row.request_id, _now(workflow.session)))
        )
    )
    return EmergencyReviewView(
        request_id=row.request_id,
        request_revision=row.request_revision,
        branch_id=scope.branch_id,
        reason=reason,
        state=cast(EmergencyDecision, row.decision) if row.decision else "pending",
        priority_active=priority_active,
        opened_at=row.opened_at,
        decided_at=row.decided_at,
    )


def _review_scope(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    assignment: AssignmentSnapshot,
    payment: FinanceRequest,
    scope: FinanceEmergencyReviewScope,
    *,
    lock: bool = True,
) -> None:
    if (
        scope.branch_id != assignment.scope.organization_id
        or scope.foundation_id != assignment.scope.foundation_id
        or payment.source_organization_id is None
    ):
        raise _not_found()
    source = workflow.organizations.scope(payment.source_organization_id, lock=lock)
    if (
        source is None
        or source.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}
        or source.kind.value != payment.source_kind
        or source.ancestry[-3:] != (scope.cbo_id, scope.branch_id, scope.foundation_id)
        or _actor(workflow, Audience.ADMIN) != actor
        or not workflow.session.scalar(
            select(
                func.uvse_finance_emergency_independent(
                    scope.request_id, actor.user_id, assignment.id, _now(workflow.session)
                )
            )
        )
    ):
        raise _not_found()


def _database_conflict(error: OperationalError | IntegrityError) -> None:
    state = getattr(error.orig, "sqlstate", None)
    if state == "55P03":
        raise JourneyError("emergency_review_busy", 409) from None
    if state in {"23505", "23514"}:
        raise JourneyError("emergency_review_state_changed", 409) from None
    raise error


@router.post(_CLIENT_PATH, response_model=EmergencyReviewView, status_code=201)
def open_emergency_review(
    request_id: UUID, body: EmergencyReviewOpen, request: Request, response: Response
) -> EmergencyReviewView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> EmergencyReviewView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        initial = _actor(workflow, Audience.CLIENT)
        workflow.budget("finance_emergency_review_open", str(initial.user_id), limit=10)

        def create() -> EmergencyReviewView:
            # Reject foreign ownership before taking a contested lock.
            payment, scope = _request(session, request_id, lock=False)
            _owner(workflow, initial, payment, scope)
            payment, scope = _request(session, request_id, lock=True)
            actor = _actor(workflow, Audience.CLIENT)
            _owner(workflow, actor, payment, scope)
            context = _reason_context(request_id)
            reason = body.reason.get_secret_value()
            digest = workflow.protector.digest(reason, context)
            existing = session.get(FinanceEmergencyReview, request_id, populate_existing=True)
            if existing is not None:
                if (
                    existing.request_revision != body.request_revision
                    or existing.reason_digest != digest
                ):
                    raise JourneyError("emergency_review_already_open", 409)
                response.status_code = 200
                return _view(workflow, existing, scope)
            _require_eligible(session, request_id, body.request_revision)
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.emergency_review.opened",
                resource_type="finance_emergency_review",
                resource_id=request_id,
                scope_id=scope.branch_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"version": body.request_revision},
            )
            row = FinanceEmergencyReview(
                request_id=request_id,
                request_revision=body.request_revision,
                opened_by=actor.user_id,
                opening_session_id=actor.session_id,
                reason_ciphertext=workflow.protector.seal(reason, context),
                reason_digest=digest,
                opened_audit_id=audit.id,
                opened_at=_now(session),
            )
            session.add(row)
            session.flush()
            session.refresh(row)
            return _view(workflow, row, scope)

        def perform() -> EmergencyReviewView:
            try:
                return create()
            except (OperationalError, IntegrityError) as error:
                _database_conflict(error)
                raise

        return command(request, session, perform)

    return execute(request, run)


@router.get(_CLIENT_PATH, response_model=EmergencyReviewView)
def read_own_emergency_review(
    request_id: UUID, request: Request, response: Response
) -> EmergencyReviewView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> EmergencyReviewView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.CLIENT)
        workflow.budget("finance_emergency_review_read", str(actor.user_id), limit=30)

        def read() -> EmergencyReviewView:
            payment, scope = _request(session, request_id, lock=False)
            _owner(workflow, _actor(workflow, Audience.CLIENT), payment, scope)
            return _view(workflow, _case(session, request_id), scope)

        return command(request, session, read)

    return execute(request, run)


@router.get("/admin/finance/emergency-reviews", response_model=EmergencyReviewPage)
def list_emergency_reviews(
    request: Request,
    response: Response,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> EmergencyReviewPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> EmergencyReviewPage | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)
        workflow.budget("finance_emergency_review_read", str(actor.user_id), limit=30)

        def read() -> EmergencyReviewPage:
            active = _actor(workflow, Audience.ADMIN)
            branch = _branch(workflow, active)
            now = _now(session)
            eligible_for_review = and_(
                FinanceEmergencyReviewScope.branch_id == branch.scope.organization_id,
                FinanceEmergencyReviewScope.foundation_id == branch.scope.foundation_id,
                FinanceEmergencyReview.decision.is_(None),
                func.uvse_finance_emergency_eligible(
                    FinanceEmergencyReview.request_id, FinanceEmergencyReview.request_revision, now
                ),
                func.uvse_finance_emergency_independent(
                    FinanceEmergencyReview.request_id, active.user_id, branch.id, now
                ),
            )
            query = (
                select(FinanceEmergencyReview, FinanceEmergencyReviewScope, FinanceRequest)
                .select_from(FinanceEmergencyReview)
                .join(
                    FinanceEmergencyReviewScope,
                    FinanceEmergencyReviewScope.request_id == FinanceEmergencyReview.request_id,
                )
                .join(FinanceRequest, FinanceRequest.id == FinanceEmergencyReview.request_id)
                .where(eligible_for_review)
            )
            if cursor is not None:
                marker = session.execute(
                    query.where(FinanceEmergencyReview.request_id == cursor)
                ).one_or_none()
                if marker is None:
                    raise _not_found()
                query = query.where(
                    tuple_(FinanceEmergencyReview.opened_at, FinanceEmergencyReview.request_id)
                    < tuple_(marker[0].opened_at, cursor)
                )
            rows = session.execute(
                query.order_by(
                    FinanceEmergencyReview.opened_at.desc(),
                    FinanceEmergencyReview.request_id.desc(),
                ).limit(limit + 1)
            ).all()
            items = []
            for row, scope, payment in rows[:limit]:
                _review_scope(workflow, active, branch, payment, scope)
                items.append(_view(workflow, row, scope))
            return EmergencyReviewPage(
                items=items,
                next_cursor=rows[limit - 1][0].request_id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(_ADMIN_PATH, response_model=EmergencyReviewView)
def read_emergency_review(
    request_id: UUID, request: Request, response: Response
) -> EmergencyReviewView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> EmergencyReviewView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, Audience.ADMIN)
        workflow.budget("finance_emergency_review_read", str(actor.user_id), limit=30)

        def read() -> EmergencyReviewView:
            active = _actor(workflow, Audience.ADMIN)
            branch = _branch(workflow, active)
            payment, scope = _request(session, request_id, lock=False)
            _review_scope(workflow, active, branch, payment, scope)
            return _view(workflow, _case(session, request_id), scope)

        return command(request, session, read)

    return execute(request, run)


@router.post(_ADMIN_PATH + "/decision", response_model=EmergencyReviewView)
def decide_emergency_review(
    request_id: UUID, body: EmergencyReviewDecision, request: Request, response: Response
) -> EmergencyReviewView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> EmergencyReviewView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        initial = _actor(workflow, Audience.ADMIN)
        workflow.budget("finance_emergency_review_decide", str(initial.user_id), limit=10)

        def decide() -> EmergencyReviewView:
            payment, scope = _request(session, request_id, lock=False)
            _review_scope(workflow, initial, _branch(workflow, initial), payment, scope, lock=False)
            payment, scope = _request(session, request_id, lock=True)
            actor = _actor(workflow, Audience.ADMIN)
            branch = _branch(workflow, actor)
            _review_scope(workflow, actor, branch, payment, scope)
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            row = _case(session, request_id)
            if row.request_revision != body.request_revision:
                raise JourneyError("emergency_review_request_revision_changed", 409)
            if row.decision is not None:
                if (
                    row.decision != body.decision
                    or row.reviewer_id != actor.user_id
                    or row.reviewer_assignment_id != branch.id
                ):
                    raise JourneyError("emergency_review_already_decided", 409)
                return _view(workflow, row, scope)
            _require_eligible(session, request_id, body.request_revision)
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.emergency_review.approved"
                if body.decision == "approved"
                else "finance.emergency_review.declined",
                resource_type="finance_emergency_review",
                resource_id=request_id,
                scope_id=scope.branch_id,
                request_id=workflow.request_id,
                outcome="success",
                details={"version": row.request_revision, "assignment_id": str(branch.id)},
            )
            row.decision = body.decision
            row.reviewer_id = actor.user_id
            row.reviewer_session_id = actor.session_id
            row.reviewer_assignment_id = branch.id
            row.decision_audit_id = audit.id
            # The database stamps decided_at in this single terminal write.
            session.flush()
            session.refresh(row)
            return _view(workflow, row, scope)

        def perform() -> EmergencyReviewView:
            try:
                return decide()
            except (OperationalError, IntegrityError) as error:
                _database_conflict(error)
                raise

        return command(request, session, perform)

    return execute(request, run)
