"""Private original-scope review and voluntary recipient assent for posted transfers."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime, Field, SecretStr, field_validator
from sqlalchemy import Row, Select, and_, func, or_, select, text, tuple_
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _FINANCE_POLICY_LOCK
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.requests.dispute_models import (
    FinanceTransferDispute,
    FinanceTransferDisputeConsent,
    FinanceTransferDisputeReview,
    FinanceTransferDisputeRevocation,
)
from uvse_api.domains.finance.requests.transfer_posting_models import FinanceMemberTransferPosting
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import AdminAssignment

router = APIRouter(
    tags=["Member transfer disputes"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)
_CLIENT_COLLECTION = "/client/finance/transfer-disputes"
_ADMIN_COLLECTION = "/admin/finance/transfer-disputes"
_CLIENT_PATH = f"{_CLIENT_COLLECTION}/{{dispute_id}}"
_ADMIN_PATH = f"{_ADMIN_COLLECTION}/{{dispute_id}}"

type Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
type Amount = Annotated[str, Field(pattern=r"^[1-9][0-9]{0,18}$")]
type ReviewState = Literal[
    "pending_unrouted",
    "pending_review",
    "review_declined",
    "awaiting_recipient",
    "recipient_declined",
    "authorized",
    "revoked",
    "expired",
    "held_for_review",
    "settled",
]
type ScopeKind = Literal["branch", "foundation"]
type DisputeReason = Literal[
    "incorrect_recipient", "incorrect_amount", "duplicate_transfer", "other"
]


class TransferDisputeReviewView(Contract):
    dispute_id: UUID
    transfer_id: UUID
    original_batch_id: UUID
    opened_at: AwareDatetime
    reason: DisputeReason
    source_wallet_id: UUID
    destination_wallet_id: UUID
    amount_minor: str
    currency: Literal["KES"] = "KES"
    state: ReviewState
    provenance_sha256: Digest | None = None
    review_scope_id: UUID | None = None
    review_scope_kind: ScopeKind | None = None
    terms_sha256: Digest | None = None
    expires_at: AwareDatetime | None = None


class TransferDisputeSummary(Contract):
    dispute_id: UUID
    transfer_id: UUID
    opened_at: AwareDatetime
    amount_minor: str
    currency: Literal["KES"]


class ParticipantTransferDisputeSummary(TransferDisputeSummary):
    participant_role: Literal["sender", "recipient"]


class TransferDisputePage(Contract):
    items: list[TransferDisputeSummary]
    next_cursor: UUID | None


class ParticipantTransferDisputePage(Contract):
    items: list[ParticipantTransferDisputeSummary]
    next_cursor: UUID | None


class TransferDisputeReviewDecision(Contract):
    decision: Literal["approved", "declined"]
    provenance_sha256: Digest
    amount_minor: Amount


class RecipientAuthorizationTerms(Contract):
    terms_sha256: Digest
    amount_minor: Amount
    expires_at: AwareDatetime
    wallet_pin: SecretStr

    @field_validator("wallet_pin")
    @classmethod
    def require_pin_format(cls, value: SecretStr) -> SecretStr:
        pin = value.get_secret_value()
        if len(pin) != 6 or not pin.isascii() or not pin.isdigit():
            raise ValueError("wallet_pin_format_invalid")
        return value


class RecipientConsentDecision(RecipientAuthorizationTerms):
    decision: Literal["authorized", "declined"]


@dataclass(frozen=True)
class Provenance:
    scope_id: UUID
    scope_kind: ScopeKind
    provenance_sha256: str
    recipient_membership_id: UUID


@dataclass(frozen=True)
class DisputeCase:
    row: FinanceTransferDispute
    recipient_id: UUID
    source_wallet_id: UUID


def _actor(
    workflow: RequestWorkflow,
    audience: Audience,
    *,
    operation: str = "finance_transfer_dispute_review",
) -> AuthenticatedActor:
    actor = workflow.actor(audience, business=True)
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_transfer_disputes_sandbox_unavailable", 503)
    workflow.budget(operation, str(actor.user_id), limit=40)
    return actor


def _clock(session: Session) -> datetime:
    return cast(datetime, session.execute(select(func.clock_timestamp())).scalar_one())


def _not_found() -> JourneyError:
    return JourneyError("finance_transfer_dispute_not_found", 404)


def _case(
    workflow: RequestWorkflow, dispute_id: UUID, actor: AuthenticatedActor, *, write: bool = False
) -> DisputeCase:
    session = workflow.session
    statement = select(FinanceTransferDispute).where(FinanceTransferDispute.id == dispute_id)
    row = session.scalar(statement)
    if row is None:
        raise _not_found()
    leg = session.execute(
        text("""
            SELECT transfer.source_wallet_id, leg.recipient_id
            FROM uvse_finance_request transfer
            CROSS JOIN LATERAL uvse_finance_member_transfer_leg(
                transfer.id, :destination, :sender
            ) leg
            WHERE transfer.id = :transfer AND leg.batch_id = :batch AND leg.amount_minor = :amount
        """),
        {
            "transfer": row.transfer_id,
            "destination": row.destination_wallet_id,
            "sender": row.opened_by,
            "batch": row.original_batch_id,
            "amount": row.amount_minor,
        },
    ).one_or_none()
    if leg is None or (
        actor.audience is Audience.CLIENT and actor.user_id not in {row.opened_by, leg.recipient_id}
    ):
        raise _not_found()
    if actor.audience is Audience.ADMIN:
        assignment_id = session.scalar(
            select(IdentitySession.assignment_id).where(IdentitySession.id == actor.session_id)
        )
        if assignment_id is None or not _reviewer_current(
            session, dispute_id, actor.user_id, assignment_id
        ):
            raise _not_found()
    session.execute(statement.with_for_update(read=not write, nowait=True)).one()
    return DisputeCase(row, leg.recipient_id, leg.source_wallet_id)


def _lock_identities(
    session: Session, case: DisputeCase, actor: AuthenticatedActor, *other_ids: UUID
) -> None:
    # Recent MFA takes an exclusive identity lock. Order first and never wait under the case lock.
    identities = {case.row.opened_by, case.recipient_id, actor.user_id, *other_ids}
    session.execute(
        select(Identity.id)
        .where(Identity.id.in_(identities))
        .order_by(Identity.id)
        .with_for_update(nowait=True)
    ).all()


def _provenance(session: Session, dispute_id: UUID, *, lock: bool = False) -> Provenance | None:
    if lock:
        session.execute(
            text("SELECT uvse_finance_transfer_dispute_lock_provenance(:id)"), {"id": dispute_id}
        )
    facts = session.execute(
        text("""
            SELECT scope_id, scope_kind, provenance_sha256, recipient_membership_id
            FROM uvse_finance_transfer_dispute_provenance(:id)
        """),
        {"id": dispute_id},
    ).one_or_none()
    if facts is None:
        return None
    return Provenance(
        facts.scope_id, facts.scope_kind, facts.provenance_sha256, facts.recipient_membership_id
    )


def _fresh(workflow: RequestWorkflow, actor: AuthenticatedActor, *, mfa: bool = False) -> None:
    if workflow.actor(actor.audience, business=True) != actor:
        raise JourneyError("authentication_required", 401)
    if mfa and not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)


def _reviewer_current(
    session: Session, dispute_id: UUID, reviewer_id: UUID, assignment_id: UUID
) -> bool:
    return bool(
        session.scalar(
            text("""
            SELECT uvse_finance_transfer_dispute_reviewer(:id, :reviewer, :assignment, clock_timestamp())
        """),
            {"id": dispute_id, "reviewer": reviewer_id, "assignment": assignment_id},
        )
    )


def _admin_context(
    workflow: RequestWorkflow, actor: AuthenticatedActor, case: DisputeCase, *, write: bool
) -> tuple[Provenance, UUID]:
    _lock_identities(workflow.session, case, actor)
    assignment_id = workflow.session_view(actor).assignment_id
    if assignment_id is None:
        raise _not_found()
    workflow.session.execute(
        select(AdminAssignment.id)
        .where(AdminAssignment.id == assignment_id)
        .with_for_update(read=True, nowait=True)
    ).all()
    facts = _provenance(workflow.session, case.row.id, lock=write)
    if facts is None or not _reviewer_current(
        workflow.session, case.row.id, actor.user_id, assignment_id
    ):
        raise _not_found()
    _fresh(workflow, actor, mfa=True)
    if not _reviewer_current(workflow.session, case.row.id, actor.user_id, assignment_id):
        raise _not_found()
    return facts, assignment_id


def _review_active(
    session: Session, review: FinanceTransferDisputeReview, *, now: datetime
) -> bool:
    return (
        review.decision == "approved"
        and review.expires_at > now
        and _reviewer_current(
            session, review.dispute_id, review.reviewer_id, review.reviewer_assignment_id
        )
    )


def _has_settlement(session: Session, dispute_id: UUID) -> bool:
    return bool(
        session.scalar(
            text("SELECT uvse_finance_transfer_dispute_has_settlement(:id)"), {"id": dispute_id}
        )
    )


def _state(
    session: Session,
    dispute_id: UUID,
    facts: Provenance | None,
    review: FinanceTransferDisputeReview | None,
) -> ReviewState:
    if _has_settlement(session, dispute_id):
        return "settled"
    if review is None:
        return "pending_unrouted" if facts is None else "pending_review"
    if review.decision == "declined":
        return "review_declined"
    if session.get(FinanceTransferDisputeRevocation, dispute_id) is not None:
        return "revoked"
    consent = session.get(FinanceTransferDisputeConsent, dispute_id)
    if consent is not None and consent.decision == "declined":
        return "recipient_declined"
    now = _clock(session)
    if review.expires_at <= now:
        return "expired"
    if facts is None or not _review_active(session, review, now=now):
        return "held_for_review"
    if consent is None:
        return "awaiting_recipient"
    authorized = session.scalar(
        text("SELECT EXISTS (SELECT 1 FROM uvse_finance_transfer_dispute_authorized(:id))"),
        {"id": dispute_id},
    )
    return "authorized" if authorized else "held_for_review"


def _view(session: Session, case: DisputeCase) -> TransferDisputeReviewView:
    dispute_id = case.row.id
    facts = _provenance(session, dispute_id)
    review = session.get(FinanceTransferDisputeReview, dispute_id)
    return TransferDisputeReviewView(
        dispute_id=dispute_id,
        transfer_id=case.row.transfer_id,
        original_batch_id=case.row.original_batch_id,
        opened_at=case.row.opened_at,
        reason=cast(DisputeReason, case.row.reason),
        source_wallet_id=case.source_wallet_id,
        destination_wallet_id=case.row.destination_wallet_id,
        amount_minor=str(case.row.amount_minor),
        state=_state(session, dispute_id, facts, review),
        provenance_sha256=facts.provenance_sha256 if facts else None,
        review_scope_id=facts.scope_id if facts else None,
        review_scope_kind=facts.scope_kind if facts else None,
        terms_sha256=review.terms_sha256 if review else None,
        expires_at=review.expires_at if review and review.decision == "approved" else None,
    )


def _run[T: Contract](
    request: Request,
    response: Response,
    action: Callable[[RequestWorkflow], T | JSONResponse],
) -> T | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> T | JSONResponse:
        def invoke() -> T | JSONResponse:
            try:
                return action(RequestWorkflow(session, request))
            except DBAPIError as error:
                if getattr(error.orig, "sqlstate", None) == "55P03":
                    raise JourneyError("finance_transfer_dispute_busy", 409) from None
                raise

        return command(request, session, invoke)

    return execute(request, run)


def _run_discovery[T: Contract](
    request: Request,
    response: Response,
    audience: Audience,
    action: Callable[[RequestWorkflow, AuthenticatedActor], T],
) -> T | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> T | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = _actor(workflow, audience, operation="finance_transfer_dispute_discovery")

        def read() -> T:
            try:
                session.execute(text("SET LOCAL statement_timeout = '5s'"))
                return action(workflow, actor)
            except DBAPIError as error:
                match getattr(error.orig, "sqlstate", None):
                    case "57014":
                        raise JourneyError(
                            "finance_transfer_dispute_discovery_unavailable", 503
                        ) from None
                    case "55P03":
                        raise JourneyError("finance_transfer_dispute_busy", 409) from None
                raise

        return command(request, session, read)

    return execute(request, run)


def _summary_query(*, include_legacy: bool = False) -> Select[UUID, UUID, datetime, int, UUID]:
    dispute, posting = FinanceTransferDispute, FinanceMemberTransferPosting
    return select(
        dispute.id, dispute.transfer_id, dispute.opened_at, dispute.amount_minor, dispute.opened_by
    ).join(
        posting,
        and_(
            posting.transfer_id == dispute.transfer_id,
            posting.destination_wallet_id == dispute.destination_wallet_id,
        ),
        isouter=include_legacy,
    )


def _summary_rows(
    session: Session,
    query: Select[UUID, UUID, datetime, int, UUID],
    cursor: UUID | None,
    limit: int,
) -> Sequence[Row[UUID, UUID, datetime, int, UUID]]:
    dispute = FinanceTransferDispute
    if cursor is not None:
        marker = session.execute(query.where(dispute.id == cursor)).one_or_none()
        if marker is None:
            raise _not_found()
        _, _, opened_at, _, _ = marker
        query = query.where(tuple_(dispute.opened_at, dispute.id) < tuple_(opened_at, cursor))
    return session.execute(
        query.order_by(dispute.opened_at.desc(), dispute.id.desc()).limit(limit + 1)
    ).all()


@router.get(_CLIENT_COLLECTION, response_model=ParticipantTransferDisputePage)
def list_participant_transfer_disputes(
    request: Request,
    response: Response,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> ParticipantTransferDisputePage | JSONResponse:
    def read(
        workflow: RequestWorkflow, actor: AuthenticatedActor
    ) -> ParticipantTransferDisputePage:
        dispute, posting = FinanceTransferDispute, FinanceMemberTransferPosting
        leg = (
            func.uvse_finance_member_transfer_leg(
                dispute.transfer_id, dispute.destination_wallet_id, dispute.opened_by
            )
            .table_valued("batch_id", "recipient_id", "amount_minor")
            .lateral("leg")
        )
        own_wallets = select(FinanceWallet.id).where(FinanceWallet.identity_id == actor.user_id)
        # Wallet ownership narrows legacy candidates. Only the retained or verified posted leg
        # establishes who may discover a dispute.
        query = (
            _summary_query(include_legacy=True)
            .join(
                leg,
                and_(
                    leg.c.batch_id == dispute.original_batch_id,
                    leg.c.amount_minor == dispute.amount_minor,
                ),
            )
            .where(
                or_(
                    dispute.opened_by == actor.user_id,
                    posting.recipient_id == actor.user_id,
                    and_(
                        posting.allocation_id.is_(None),
                        dispute.destination_wallet_id.in_(own_wallets),
                    ),
                ),
                or_(dispute.opened_by == actor.user_id, leg.c.recipient_id == actor.user_id),
            )
        )
        rows = _summary_rows(workflow.session, query, cursor, limit)
        _fresh(workflow, actor)
        return ParticipantTransferDisputePage(
            items=[
                ParticipantTransferDisputeSummary(
                    dispute_id=dispute_id,
                    transfer_id=transfer_id,
                    opened_at=opened_at,
                    amount_minor=str(amount_minor),
                    currency="KES",
                    participant_role="sender" if opened_by == actor.user_id else "recipient",
                )
                for dispute_id, transfer_id, opened_at, amount_minor, opened_by in rows[:limit]
            ],
            next_cursor=rows[limit - 1][0] if len(rows) > limit else None,
        )

    return _run_discovery(request, response, Audience.CLIENT, read)


@router.get(_ADMIN_COLLECTION, response_model=TransferDisputePage)
def list_admin_transfer_disputes(
    request: Request,
    response: Response,
    cursor: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> TransferDisputePage | JSONResponse:
    def read(workflow: RequestWorkflow, actor: AuthenticatedActor) -> TransferDisputePage:
        _fresh(workflow, actor, mfa=True)
        current = workflow.session_view(actor)
        assignment_id, organization_id = current.assignment_id, current.organization_id
        if assignment_id is None or organization_id is None:
            raise _not_found()
        dispute, posting = FinanceTransferDispute, FinanceMemberTransferPosting
        if current.role == "branch_admin":
            scope = and_(
                posting.sender_branch_id == organization_id,
                posting.recipient_branch_id == organization_id,
            )
        elif current.role == "foundation_admin":
            scope = and_(
                posting.foundation_id == organization_id,
                posting.sender_branch_id != posting.recipient_branch_id,
            )
        else:
            raise _not_found()
        # Filter by retained posting scope before evaluating the same reviewer authority as detail.
        query = _summary_query().where(
            scope,
            func.uvse_finance_transfer_dispute_reviewer(
                dispute.id, actor.user_id, assignment_id, func.clock_timestamp()
            ),
        )
        rows = _summary_rows(workflow.session, query, cursor, limit)
        _fresh(workflow, actor, mfa=True)
        if rows:
            current_rows = workflow.session.execute(
                query.where(dispute.id.in_([row[0] for row in rows]))
            ).all()
            if len(current_rows) != len(rows):
                raise _not_found()
        return TransferDisputePage(
            items=[
                TransferDisputeSummary(
                    dispute_id=dispute_id,
                    transfer_id=transfer_id,
                    opened_at=opened_at,
                    amount_minor=str(amount_minor),
                    currency="KES",
                )
                for dispute_id, transfer_id, opened_at, amount_minor, _ in rows[:limit]
            ],
            next_cursor=rows[limit - 1][0] if len(rows) > limit else None,
        )

    return _run_discovery(request, response, Audience.ADMIN, read)


@router.get(f"{_CLIENT_PATH}/review", response_model=TransferDisputeReviewView)
def read_participant_review(
    dispute_id: UUID, request: Request, response: Response
) -> TransferDisputeReviewView | JSONResponse:
    def read(workflow: RequestWorkflow) -> TransferDisputeReviewView:
        actor = _actor(workflow, Audience.CLIENT)
        view = _view(workflow.session, _case(workflow, dispute_id, actor))
        _fresh(workflow, actor)
        return view

    return _run(request, response, read)


@router.get(f"{_ADMIN_PATH}/review", response_model=TransferDisputeReviewView)
def read_admin_review(
    dispute_id: UUID, request: Request, response: Response
) -> TransferDisputeReviewView | JSONResponse:
    def read(workflow: RequestWorkflow) -> TransferDisputeReviewView:
        actor = _actor(workflow, Audience.ADMIN)
        case = _case(workflow, dispute_id, actor)
        _, assignment_id = _admin_context(workflow, actor, case, write=False)
        view = _view(workflow.session, case)
        _fresh(workflow, actor, mfa=True)
        if not _reviewer_current(workflow.session, dispute_id, actor.user_id, assignment_id):
            raise _not_found()
        return view

    return _run(request, response, read)


@router.post(f"{_ADMIN_PATH}/review", response_model=TransferDisputeReviewView)
def decide_transfer_dispute_review(
    dispute_id: UUID, body: TransferDisputeReviewDecision, request: Request, response: Response
) -> TransferDisputeReviewView | JSONResponse:
    def decide(workflow: RequestWorkflow) -> TransferDisputeReviewView:
        actor = _actor(workflow, Audience.ADMIN)
        session = workflow.session
        case = _case(workflow, dispute_id, actor, write=True)
        facts, assignment_id = _admin_context(workflow, actor, case, write=True)
        if (
            body.amount_minor != str(case.row.amount_minor)
            or body.provenance_sha256 != facts.provenance_sha256
        ):
            raise JourneyError("finance_transfer_dispute_terms_changed", 409)
        previous = session.get(FinanceTransferDisputeReview, dispute_id)
        if previous is not None:
            if (
                previous.reviewer_id != actor.user_id
                or previous.reviewer_assignment_id != assignment_id
                or previous.decision != body.decision
            ):
                raise JourneyError("finance_transfer_dispute_already_reviewed", 409)
        else:
            session.execute(
                text("SELECT pg_advisory_xact_lock_shared(:key)"), {"key": _FINANCE_POLICY_LOCK}
            )
            _fresh(workflow, actor, mfa=True)
            if not _reviewer_current(session, dispute_id, actor.user_id, assignment_id):
                raise _not_found()
            now = _clock(session)
            policy = session.execute(
                text("SELECT * FROM uvse_finance_transfer_dispute_policy(:at_time)"),
                {"at_time": now},
            ).one_or_none()
            if policy is None:
                raise JourneyError("finance_policy_unavailable", 503)
            expiry = now + timedelta(seconds=policy.ttl_seconds)
            digest = session.execute(
                text("""
                    SELECT uvse_finance_transfer_dispute_terms(
                        :facts, :reviewer, :assignment, :policy, :decision, :expiry
                    )
                """),
                {
                    "facts": facts.provenance_sha256,
                    "reviewer": actor.user_id,
                    "assignment": assignment_id,
                    "policy": policy.policy_id,
                    "decision": body.decision,
                    "expiry": expiry,
                },
            ).scalar_one()
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.transfer.dispute_reviewed",
                resource_type="finance_transfer_dispute",
                resource_id=dispute_id,
                scope_id=facts.scope_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "state": body.decision,
                    "assignment_id": str(assignment_id),
                    "terms_sha256": f"sha256:{digest}",
                    "amount_minor": case.row.amount_minor,
                },
            )
            _fresh(workflow, actor, mfa=True)
            if not _reviewer_current(session, dispute_id, actor.user_id, assignment_id):
                raise _not_found()
            session.add(
                FinanceTransferDisputeReview(
                    dispute_id=dispute_id,
                    reviewer_id=actor.user_id,
                    reviewer_assignment_id=assignment_id,
                    scope_id=facts.scope_id,
                    decision=body.decision,
                    approval_policy_id=policy.policy_id,
                    terms_sha256=digest,
                    actor_session_id=actor.session_id,
                    reviewed_at=now,
                    expires_at=expiry,
                    audit_id=audit.id,
                )
            )
            session.flush()
        view = _view(session, case)
        _fresh(workflow, actor, mfa=True)
        if not _reviewer_current(session, dispute_id, actor.user_id, assignment_id):
            raise _not_found()
        return view

    return _run(request, response, decide)


def _recipient_terms(
    case: DisputeCase,
    actor: AuthenticatedActor,
    body: RecipientAuthorizationTerms,
    review: FinanceTransferDisputeReview | None,
) -> FinanceTransferDisputeReview:
    if case.recipient_id != actor.user_id:
        raise _not_found()
    if review is None or review.decision != "approved":
        raise JourneyError("finance_transfer_dispute_no_offer", 409)
    if (
        body.terms_sha256 != review.terms_sha256
        or body.expires_at != review.expires_at
        or body.amount_minor != str(case.row.amount_minor)
    ):
        raise JourneyError("finance_transfer_dispute_terms_changed", 409)
    return review


def _require_live_offer(
    workflow: RequestWorkflow, actor: AuthenticatedActor, review: FinanceTransferDisputeReview
) -> None:
    _fresh(workflow, actor, mfa=True)
    if not _review_active(workflow.session, review, now=_clock(workflow.session)):
        raise JourneyError("finance_transfer_dispute_offer_unavailable", 409)
    facts = _provenance(workflow.session, review.dispute_id)
    current = workflow.session.scalar(
        text("SELECT uvse_finance_transfer_dispute_recipient_current(:id, clock_timestamp())"),
        {"id": review.dispute_id},
    )
    if (
        facts is None
        or not current
        or workflow.session_view(actor).membership_id != facts.recipient_membership_id
    ):
        raise JourneyError("finance_transfer_dispute_membership_unavailable", 409)


def _check_pin(
    workflow: RequestWorkflow, actor: AuthenticatedActor, body: RecipientAuthorizationTerms
) -> JSONResponse | None:
    _fresh(workflow, actor, mfa=True)
    if not workflow.pin.verify(
        actor, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
    ):
        return error_response(workflow.request, JourneyError("wallet_pin_invalid", 422))
    return None


@router.post(f"{_CLIENT_PATH}/recipient-consent", response_model=TransferDisputeReviewView)
def decide_transfer_dispute_consent(
    dispute_id: UUID, body: RecipientConsentDecision, request: Request, response: Response
) -> TransferDisputeReviewView | JSONResponse:
    def decide(workflow: RequestWorkflow) -> TransferDisputeReviewView | JSONResponse:
        actor = _actor(workflow, Audience.CLIENT)
        session = workflow.session
        case = _case(workflow, dispute_id, actor, write=True)
        review = _recipient_terms(
            case, actor, body, session.get(FinanceTransferDisputeReview, dispute_id)
        )
        _lock_identities(session, case, actor, review.reviewer_id)
        session.execute(
            select(AdminAssignment.id)
            .where(AdminAssignment.id == review.reviewer_assignment_id)
            .with_for_update(read=True, nowait=True)
        ).all()
        _provenance(session, dispute_id, lock=True)
        failure = _check_pin(workflow, actor, body)
        if failure is not None:
            return failure
        previous = session.get(FinanceTransferDisputeConsent, dispute_id)
        if previous is not None:
            if previous.decision != body.decision:
                raise JourneyError("finance_transfer_dispute_recipient_already_decided", 409)
            view = _view(session, case)
            _fresh(workflow, actor, mfa=True)
            return view
        _require_live_offer(workflow, actor, review)
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=actor.user_id,
            action="finance.transfer.dispute_recipient_decided",
            resource_type="finance_transfer_dispute",
            resource_id=dispute_id,
            request_id=workflow.request_id,
            outcome="success",
            details={
                "state": body.decision,
                "terms_sha256": f"sha256:{body.terms_sha256}",
                "amount_minor": case.row.amount_minor,
            },
        )
        _require_live_offer(workflow, actor, review)
        session.add(
            FinanceTransferDisputeConsent(
                dispute_id=dispute_id,
                recipient_id=actor.user_id,
                source_wallet_id=case.source_wallet_id,
                destination_wallet_id=case.row.destination_wallet_id,
                decision=body.decision,
                amount_minor=case.row.amount_minor,
                terms_sha256=body.terms_sha256,
                actor_session_id=actor.session_id,
                authorized_at=_clock(session),
                expires_at=review.expires_at,
                audit_id=audit.id,
            )
        )
        session.flush()
        view = _view(session, case)
        _require_live_offer(workflow, actor, review)
        return view

    return _run(request, response, decide)


@router.post(f"{_CLIENT_PATH}/recipient-consent/revoke", response_model=TransferDisputeReviewView)
def revoke_transfer_dispute_consent(
    dispute_id: UUID, body: RecipientAuthorizationTerms, request: Request, response: Response
) -> TransferDisputeReviewView | JSONResponse:
    def revoke(workflow: RequestWorkflow) -> TransferDisputeReviewView | JSONResponse:
        actor = _actor(workflow, Audience.CLIENT)
        session = workflow.session
        case = _case(workflow, dispute_id, actor, write=True)
        _recipient_terms(case, actor, body, session.get(FinanceTransferDisputeReview, dispute_id))
        _lock_identities(session, case, actor)
        failure = _check_pin(workflow, actor, body)
        if failure is not None:
            return failure
        consent = session.get(FinanceTransferDisputeConsent, dispute_id)
        if consent is None or consent.decision != "authorized":
            raise JourneyError("finance_transfer_dispute_consent_unavailable", 409)
        if session.get(FinanceTransferDisputeRevocation, dispute_id) is None:
            if _has_settlement(session, dispute_id):
                raise JourneyError("finance_transfer_dispute_already_settled", 409)
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.transfer.dispute_recipient_revoked",
                resource_type="finance_transfer_dispute",
                resource_id=dispute_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "state": "revoked",
                    "terms_sha256": f"sha256:{body.terms_sha256}",
                    "amount_minor": case.row.amount_minor,
                },
            )
            _fresh(workflow, actor, mfa=True)
            session.add(
                FinanceTransferDisputeRevocation(
                    dispute_id=dispute_id,
                    recipient_id=actor.user_id,
                    terms_sha256=body.terms_sha256,
                    actor_session_id=actor.session_id,
                    revoked_at=_clock(session),
                    audit_id=audit.id,
                )
            )
            session.flush()
        view = _view(session, case)
        _fresh(workflow, actor, mfa=True)
        return view

    return _run(request, response, revoke)
