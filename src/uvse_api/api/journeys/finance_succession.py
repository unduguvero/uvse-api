"""File and review private synthetic succession evidence in its historic custody."""

from collections.abc import Callable
from datetime import datetime
from typing import Annotated, Literal, Self, cast
from uuid import UUID, uuid4

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, JsonValue, model_validator
from sqlalchemy import Select, func, select
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.finance_share_capital_issuer_terms import _selected_custody
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.requests.transfer_posting_models import FinanceMemberTransferPosting
from uvse_api.domains.finance.succession.models import (
    SUCCESSION_RESOURCE,
    FinanceSuccessionClaim,
    FinanceSuccessionDecision,
    SuccessionLane,
    SuccessionOutcome,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.organizations.contracts import AssignmentSnapshot, ScopedRole
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Sandbox succession evidence"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)
_PATH = "/admin/finance/succession/branches/{branch_id}/claims"

type Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
type IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=8, max_length=256)]
type BranchOutcome = Literal["verified", "unable_to_verify"]
type FoundationOutcome = Literal["evidence_reviewed", "insufficient_evidence", "needs_legal_review"]


class SuccessionIntake(Contract):
    source_membership_id: UUID
    posted_transfer_id: UUID | None = None
    confirmed_share_purchase_id: UUID | None = None
    private_evidence_id: UUID
    private_evidence_sha256: Digest

    @model_validator(mode="after")
    def require_exactly_one_source(self) -> Self:
        if (self.posted_transfer_id is None) == (self.confirmed_share_purchase_id is None):
            raise ValueError("succession_exactly_one_historical_source_required")
        return self


class BranchEvidenceReview(Contract):
    terms_sha256: Digest
    outcome: BranchOutcome


class FoundationEvidenceReview(Contract):
    terms_sha256: Digest
    outcome: FoundationOutcome


class SuccessionClaimView(Contract):
    claim_id: UUID
    branch_id: UUID
    private_evidence_id: UUID
    private_evidence_sha256: Digest
    terms_sha256: Digest
    state: Literal["awaiting_branch_verification", "awaiting_foundation_review", "review_recorded"]
    branch_outcome: SuccessionOutcome | None
    foundation_outcome: SuccessionOutcome | None
    opened_at: datetime
    reviewed_at: datetime | None


class SuccessionHistory(Contract):
    items: list[SuccessionClaimView]
    next_after: UUID | None


def _actor(workflow: RequestWorkflow, response: Response) -> AuthenticatedActor:
    response.headers["Cache-Control"] = "no-store"
    actor = workflow.actor(Audience.ADMIN, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("succession_sandbox_unavailable", 503)
    workflow.budget("finance_succession", str(actor.user_id), limit=40)
    return actor


def _clock(session: Session) -> datetime:
    return cast(datetime, session.execute(select(func.clock_timestamp())).scalar_one())


def _not_found() -> JourneyError:
    return JourneyError("succession_case_unavailable", 404)


def _scoped_claims(branch_id: UUID, foundation_id: UUID) -> Select[FinanceSuccessionClaim]:
    return select(FinanceSuccessionClaim).where(
        FinanceSuccessionClaim.branch_id == branch_id,
        FinanceSuccessionClaim.foundation_id == foundation_id,
    )


def _claim(
    session: Session, branch_id: UUID, foundation_id: UUID, claim_id: UUID, *, lock: bool = False
) -> FinanceSuccessionClaim:
    statement = _scoped_claims(branch_id, foundation_id).where(
        FinanceSuccessionClaim.id == claim_id
    )
    if lock:
        statement = statement.with_for_update(nowait=True)
    row = session.scalar(statement)
    if row is None:
        raise _not_found()
    return row


def _view(session: Session, claim: FinanceSuccessionClaim) -> SuccessionClaimView:
    branch = session.get(FinanceSuccessionDecision, (claim.id, "branch"))
    foundation = session.get(FinanceSuccessionDecision, (claim.id, "foundation"))
    return SuccessionClaimView(
        claim_id=claim.id,
        branch_id=claim.branch_id,
        private_evidence_id=claim.evidence_id,
        private_evidence_sha256=claim.evidence_sha256,
        terms_sha256=claim.terms_sha256,
        state=(
            "review_recorded"
            if foundation
            else "awaiting_foundation_review"
            if branch
            else "awaiting_branch_verification"
        ),
        branch_outcome=branch.outcome if branch else None,
        foundation_outcome=foundation.outcome if foundation else None,
        opened_at=claim.opened_at,
        reviewed_at=foundation.decided_at if foundation else None,
    )


def _subject(
    session: Session, body: SuccessionIntake, branch_id: UUID, foundation_id: UUID
) -> tuple[UUID | None, UUID]:
    now = _clock(session)
    posting_id = None
    if body.posted_transfer_id is not None:
        posting = FinanceMemberTransferPosting
        proven_subject = func.uvse_succession_subject(
            posting.allocation_id, None, body.source_membership_id, branch_id, foundation_id, now
        )
        row = session.execute(
            select(posting.allocation_id, proven_subject)
            .where(posting.transfer_id == body.posted_transfer_id, proven_subject.is_not(None))
            .order_by(posting.allocation_id)
            .limit(1)
        ).one_or_none()
        if row is None:
            raise _not_found()
        posting_id, subject_id = row
    else:
        subject_id = session.scalar(
            select(
                func.uvse_succession_subject(
                    None,
                    body.confirmed_share_purchase_id,
                    body.source_membership_id,
                    branch_id,
                    foundation_id,
                    now,
                )
            )
        )
    if not isinstance(subject_id, UUID):
        raise _not_found()
    return posting_id, subject_id


def _audit(
    workflow: RequestWorkflow,
    actor: AuthenticatedActor,
    claim: FinanceSuccessionClaim,
    grant: AssignmentSnapshot,
    *,
    action: str,
    outcome: str,
) -> UUID:
    return append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor.user_id,
        action=action,
        request_id=workflow.request_id,
        scope_id=claim.branch_id,
        resource_id=claim.id,
        resource_type=SUCCESSION_RESOURCE,
        outcome="success",
        details={
            "assignment_id": str(grant.id),
            "terms_sha256": f"sha256:{claim.terms_sha256}",
            "state": outcome,
        },
    ).id


def _once(
    session: Session,
    actor: AuthenticatedActor,
    *,
    operation: str,
    key: str,
    payload: dict[str, JsonValue],
    save: Callable[[Session], StoredResult],
) -> UUID:
    try:
        result = execute_once(
            session,
            principal_id=actor.user_id,
            operation=operation,
            key=key,
            payload=payload,
            command=save,
        )
        return UUID(str(result.body["claim_id"]))
    except IdempotencyConflict:
        raise JourneyError("idempotency_payload_conflict", 409) from None
    except DBAPIError as error:
        diagnostic = getattr(error.orig, "diag", None)
        if getattr(error.orig, "sqlstate", None) == "55P03":
            raise JourneyError("succession_case_busy", 409) from None
        if getattr(diagnostic, "constraint_name", None) in {
            "succession_evidence_proof",
            "uq_succession_membership_evidence",
        }:
            raise JourneyError("succession_evidence_conflict", 409) from None
        raise


def _require_independent(session: Session, actor_id: UUID, *other_ids: UUID) -> None:
    if any(
        session.scalar(select(func.uvse_finance_group_same_person(actor_id, other))) is not False
        for other in other_ids
    ):
        raise JourneyError("succession_independent_reviewer_required", 403)


@router.post(_PATH, response_model=SuccessionClaimView, status_code=201)
def file_succession_claim(
    branch_id: UUID,
    body: SuccessionIntake,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> SuccessionClaimView | JSONResponse:
    def run(session: Session) -> SuccessionClaimView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def file() -> SuccessionClaimView:
            foundation_id, grant = _selected_custody(
                workflow,
                actor,
                branch_id=branch_id,
                role=ScopedRole.BRANCH_ADMIN,
                lock_for_change=True,
            )
            posting_id, subject_id = _subject(session, body, branch_id, foundation_id)
            workflow.person_links.lock_identities((actor.user_id, subject_id))
            _require_independent(session, actor.user_id, subject_id)

            def save(current: Session) -> StoredResult:
                claim = FinanceSuccessionClaim(
                    id=uuid4(),
                    posting_id=posting_id,
                    confirmed_purchase_id=body.confirmed_share_purchase_id,
                    membership_id=body.source_membership_id,
                    subject_id=subject_id,
                    branch_id=branch_id,
                    foundation_id=foundation_id,
                    evidence_id=body.private_evidence_id,
                    evidence_sha256=body.private_evidence_sha256,
                    opened_by=actor.user_id,
                    assignment_id=grant.id,
                    session_id=actor.session_id,
                    opened_at=_clock(current),
                )
                claim.terms_sha256 = current.execute(
                    select(
                        func.uvse_succession_digest(
                            claim.id,
                            posting_id,
                            claim.confirmed_purchase_id,
                            claim.membership_id,
                            subject_id,
                            branch_id,
                            foundation_id,
                            claim.evidence_id,
                            claim.evidence_sha256,
                        )
                    )
                ).scalar_one()
                claim.audit_id = _audit(
                    workflow,
                    actor,
                    claim,
                    grant,
                    action="finance.succession.claim_opened",
                    outcome="opened",
                )
                current.add(claim)
                current.flush()
                return StoredResult(201, {"claim_id": str(claim.id)})

            claim_id = _once(
                session,
                actor,
                operation="finance.succession.file",
                key=key,
                payload={
                    "branch_id": str(branch_id),
                    "foundation_id": str(foundation_id),
                    **body.model_dump(mode="json"),
                },
                save=save,
            )
            return _view(session, _claim(session, branch_id, foundation_id, claim_id))

        return command(request, session, file)

    return execute(request, run)


@router.get(_PATH, response_model=SuccessionHistory)
def list_succession_claims(
    branch_id: UUID,
    request: Request,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=50)] = 25,
    after: UUID | None = None,
) -> SuccessionHistory | JSONResponse:
    def run(session: Session) -> SuccessionHistory | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def read() -> SuccessionHistory:
            foundation_id, _ = _selected_custody(
                workflow, actor, branch_id=branch_id, role=None, lock_for_change=False
            )
            query = _scoped_claims(branch_id, foundation_id)
            if after is not None:
                query = query.where(FinanceSuccessionClaim.id > after)
            rows = session.scalars(query.order_by(FinanceSuccessionClaim.id).limit(limit + 1)).all()
            return SuccessionHistory(
                items=[_view(session, row) for row in rows[:limit]],
                next_after=rows[limit - 1].id if len(rows) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(_PATH + "/{claim_id}", response_model=SuccessionClaimView)
def read_succession_claim(
    branch_id: UUID, claim_id: UUID, request: Request, response: Response
) -> SuccessionClaimView | JSONResponse:
    def run(session: Session) -> SuccessionClaimView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def read() -> SuccessionClaimView:
            foundation_id, _ = _selected_custody(
                workflow, actor, branch_id=branch_id, role=None, lock_for_change=False
            )
            return _view(session, _claim(session, branch_id, foundation_id, claim_id))

        return command(request, session, read)

    return execute(request, run)


def _review(
    branch_id: UUID,
    claim_id: UUID,
    lane: SuccessionLane,
    body: BranchEvidenceReview | FoundationEvidenceReview,
    key: str,
    request: Request,
    response: Response,
) -> SuccessionClaimView | JSONResponse:
    def run(session: Session) -> SuccessionClaimView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, response)

        def review() -> SuccessionClaimView:
            role = ScopedRole.BRANCH_ADMIN if lane == "branch" else ScopedRole.FOUNDATION_ADMIN
            foundation_id, grant = _selected_custody(
                workflow, actor, branch_id=branch_id, role=role, lock_for_change=True
            )
            claim = _claim(session, branch_id, foundation_id, claim_id)
            if body.terms_sha256 != claim.terms_sha256:
                raise JourneyError("succession_exact_terms_required", 409)

            def save(current: Session) -> StoredResult:
                _claim(current, branch_id, foundation_id, claim_id, lock=True)
                if current.get(FinanceSuccessionDecision, (claim_id, lane)) is not None:
                    raise JourneyError("succession_evidence_already_reviewed", 409)
                prior = current.get(FinanceSuccessionDecision, (claim_id, "branch"))
                if lane == "foundation" and (
                    prior is None
                    or (body.outcome == "evidence_reviewed" and prior.outcome != "verified")
                ):
                    raise JourneyError("succession_branch_verification_required", 409)
                conflicts = [claim.subject_id]
                if lane == "foundation" and prior is not None:
                    conflicts.extend((claim.opened_by, prior.reviewer_id))
                workflow.person_links.lock_identities((actor.user_id, *conflicts))
                _require_independent(current, actor.user_id, *conflicts)
                if (
                    lane == "foundation"
                    and body.outcome == "evidence_reviewed"
                    and current.scalar(
                        select(
                            func.uvse_succession_branch_verification_current(
                                claim.id, _clock(current)
                            )
                        )
                    )
                    is not True
                ):
                    raise JourneyError("succession_branch_verification_stale", 409)
                audit_id = _audit(
                    workflow,
                    actor,
                    claim,
                    grant,
                    outcome=body.outcome,
                    action=(
                        "finance.succession.branch_evidence_recorded"
                        if lane == "branch"
                        else "finance.succession.foundation_evidence_reviewed"
                    ),
                )
                current.add(
                    FinanceSuccessionDecision(
                        claim_id=claim_id,
                        lane=lane,
                        outcome=body.outcome,
                        terms_sha256=claim.terms_sha256,
                        reviewer_id=actor.user_id,
                        assignment_id=grant.id,
                        session_id=actor.session_id,
                        audit_id=audit_id,
                        decided_at=_clock(current),
                    )
                )
                current.flush()
                return StoredResult(200, {"claim_id": str(claim_id)})

            _once(
                session,
                actor,
                operation=f"finance.succession.review.{lane}",
                key=key,
                payload={
                    "claim_id": str(claim_id),
                    "branch_id": str(branch_id),
                    "foundation_id": str(foundation_id),
                    **body.model_dump(mode="json"),
                },
                save=save,
            )
            return _view(session, claim)

        return command(request, session, review)

    return execute(request, run)


@router.post(_PATH + "/{claim_id}/branch-verification", response_model=SuccessionClaimView)
def verify_succession_evidence(
    branch_id: UUID,
    claim_id: UUID,
    body: BranchEvidenceReview,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> SuccessionClaimView | JSONResponse:
    return _review(branch_id, claim_id, "branch", body, key, request, response)


@router.post(_PATH + "/{claim_id}/foundation-review", response_model=SuccessionClaimView)
def review_succession_evidence(
    branch_id: UUID,
    claim_id: UUID,
    body: FoundationEvidenceReview,
    key: IdempotencyKey,
    request: Request,
    response: Response,
) -> SuccessionClaimView | JSONResponse:
    return _review(branch_id, claim_id, "foundation", body, key, request, response)
