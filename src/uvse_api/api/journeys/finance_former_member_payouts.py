"""Govern one approved late credit without admitting a general withdrawal."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from secrets import token_urlsafe
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, SecretStr, field_validator
from sqlalchemy import Select, exists, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, aliased

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance import _FINANCE_POLICY_LOCK, _active_policies
from uvse_api.api.journeys.finance_former_member_receipts import (
    _authorization,
    _sandbox_error,
    _unexpired_clock,
)
from uvse_api.api.journeys.finance_member_exit import _clock, _recent, _reviewer
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.transport import JourneyError, command, error_response, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.member_exit.late_payout_models import (
    LATE_PAYOUT_RESOURCE,
    FormerMemberLatePayout,
    FormerMemberLatePayoutReview,
    LatePayoutDecision,
)
from uvse_api.domains.finance.member_exit.models import MemberExitCase, MemberExitCompletion
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_debit_limit_policy_admission,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.policies.models import FinanceFeePolicy
from uvse_api.domains.finance.policies.service import FeeBreakdown, calculate_withdrawal_quote
from uvse_api.domains.finance.requests.models import FinancePayoutIntent
from uvse_api.domains.finance.wallets.destinations import active_withdrawal_destination
from uvse_api.domains.finance.wallets.models import (
    FinanceWallet,
    FinanceWalletBalance,
    FinanceWithdrawalDestination,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.persons.models import IdentityPersonBinding
from uvse_api.domains.iam.sessions.former_member import (
    require_recent_former_member_totp,
    resolve_former_member_session,
)
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    tags=["Sandbox former-member late-credit payout reviews"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)

_CLIENT = "/client/former-member/receipts/{entry_id}/late-payout"
_ADMIN = "/admin/finance/branches/{branch_id}/former-member-late-payouts"
type LateExitPayoutDigest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
type LateExitPayoutState = Literal[
    "pending_review",
    "approved_awaiting_settlement",
    "declined",
    "superseded",
    "settled",
    "needs_reconciliation",
    "failed_hold_released",
]


class LatePayoutQuoteRequest(Contract):
    previously_verified_phone: Annotated[SecretStr, Field(min_length=13, max_length=13)]

    @field_validator("previously_verified_phone")
    @classmethod
    def _phone(cls, value: SecretStr) -> SecretStr:
        if re.fullmatch(r"\+254[17][0-9]{8}", value.get_secret_value()) is None:
            raise ValueError("Invalid Kenyan mobile number")
        return value


class LatePayoutSubmission(LatePayoutQuoteRequest):
    terms_sha256: LateExitPayoutDigest
    wallet_pin: Annotated[SecretStr, Field(min_length=6, max_length=6)]


class LatePayoutReviewRequest(Contract):
    decision: LatePayoutDecision
    terms_sha256: LateExitPayoutDigest


class LatePayoutTerms(Contract):
    credit_entry_id: UUID
    gross_minor: str
    principal_minor: str
    fee_minor: str
    currency: Literal["KES"] = "KES"
    destination_last_four: str
    terms_sha256: LateExitPayoutDigest


class LatePayoutView(LatePayoutTerms):
    case_id: UUID
    replaces_case_id: UUID | None = None
    requested_at: datetime
    state: LateExitPayoutState
    decided_at: datetime | None = None


class LatePayoutPage(Contract):
    items: list[LatePayoutView]
    next_after: UUID | None = None


@dataclass(frozen=True)
class CreditContext:
    completion: MemberExitCompletion
    wallet: FinanceWallet
    gross_minor: int


@dataclass(frozen=True)
class PayoutTerms:
    credit: CreditContext
    destination: FinanceWithdrawalDestination
    fee_policy_id: UUID
    fee: FeeBreakdown
    digest: str


def _unavailable() -> JourneyError:
    return JourneyError("finance_exit_payout_unavailable", 404)


def _busy() -> JourneyError:
    return JourneyError("finance_exit_payout_busy", 409, retry_after=1)


def _fee_split(gross: int, policy: FinanceFeePolicy) -> FeeBreakdown:
    # Search the supported whole-KES principal space. Each configured fee version
    # makes the total debit strictly increasing, including at the free threshold.
    low, high = 1, gross // 100
    while low <= high:
        middle = (low + high) // 2
        try:
            quote = calculate_withdrawal_quote(
                middle * 100,
                threshold_minor=policy.threshold_minor,
                rate_basis_points=policy.rate_basis_points,
            )
        except ValueError:
            high = middle - 1
            continue
        if quote.total_debit_minor == gross:
            return quote
        if quote.total_debit_minor < gross:
            low = middle + 1
        else:
            high = middle - 1
    raise JourneyError("finance_exit_payout_no_exact_fee_split", 409)


def _owner(
    workflow: RequestWorkflow, *, write: bool
) -> tuple[IdentitySession, MemberExitCompletion]:
    record = resolve_former_member_session(
        workflow.session, _authorization(workflow.request), lock_identity=write
    )
    if record is None:
        raise JourneyError("authentication_required", 401)
    workflow.budget("finance_exit_payout", str(record.user_id), limit=25)
    completion = workflow.session.scalar(
        select(MemberExitCompletion).where(MemberExitCompletion.member_id == record.user_id)
    )
    if completion is None or completion.wallet_id is None:
        raise _unavailable()
    return record, completion


def _credit(
    workflow: RequestWorkflow, completion: MemberExitCompletion, entry_id: UUID
) -> CreditContext:
    session = workflow.session
    wallet_id = completion.wallet_id
    if wallet_id is None:
        raise _unavailable()
    if not lock_debit_limit_policy_admission(
        session, wait=False
    ) or not lock_wallet_debit_admission(session, wallet_id, wait=False):
        raise _busy()
    wallet = session.get(
        FinanceWallet, wallet_id, with_for_update={"nowait": True}, populate_existing=True
    )
    gross = session.scalar(select(func.uvse_exit_payout_credit(completion.case_id, entry_id)))
    if wallet is None or not isinstance(gross, int) or gross <= 0:
        raise _unavailable()
    balance = session.get(
        FinanceWalletBalance, wallet_id, with_for_update={"nowait": True}, populate_existing=True
    )
    unattributed_debit = session.scalar(
        select(func.uvse_exit_payout_has_unattributed_debit(completion.case_id, entry_id))
    )
    previously_failed = session.scalar(
        select(
            exists().where(
                FormerMemberLatePayout.credit_entry_id == entry_id,
                FormerMemberLatePayout.completion_id == completion.case_id,
                FinancePayoutIntent.exit_payout_case_id == FormerMemberLatePayout.id,
                FinancePayoutIntent.state == "failed",
            )
        )
    )
    if (
        balance is None
        or balance.held_minor
        or balance.posted_minor < gross
        or unattributed_debit
        or previously_failed
    ):
        raise JourneyError("finance_exit_payout_credit_unavailable", 409)
    try:
        authorize_wallet_debit(
            session,
            source=wallet,
            total_debit_minor=gross,
            environment=workflow.settings.environment,
        )
    except ValueError as error:
        code = str(error)
        raise JourneyError(code, 503 if code.endswith("_unavailable") else 409) from None
    return CreditContext(completion, wallet, gross)


def _terms(
    workflow: RequestWorkflow,
    credit: CreditContext,
    entry_id: UUID,
    phone: str,
    destination_id: UUID | None = None,
) -> PayoutTerms:
    session = workflow.session
    destination = active_withdrawal_destination(
        session,
        workflow.protector,
        wallet_id=credit.wallet.id,
        phone=phone,
        destination_id=destination_id,
    )
    if destination is None or destination.verified_at > credit.completion.completed_at:
        raise _unavailable()
    if not session.scalar(
        text("SELECT pg_try_advisory_xact_lock_shared(:key)"), {"key": _FINANCE_POLICY_LOCK}
    ):
        raise _busy()
    policy, _ = _active_policies(session, now=_clock(session))
    fee = _fee_split(credit.gross_minor, policy)
    digest = session.scalar(
        select(
            func.uvse_exit_payout_terms(
                credit.completion.case_id,
                entry_id,
                credit.wallet.id,
                destination.id,
                policy.id,
                credit.gross_minor,
                fee.payout_minor,
                fee.platform_fee_minor,
            )
        )
    )
    if not isinstance(digest, str):
        raise JourneyError("finance_exit_payout_terms_unavailable", 503)
    return PayoutTerms(credit, destination, policy.id, fee, digest)


def _private_view(session: Session, row: FormerMemberLatePayout) -> LatePayoutView:
    review = session.get(FormerMemberLatePayoutReview, row.id)
    if _has_successor(session, row.id):
        state: LateExitPayoutState = "superseded"
    elif review is None:
        state = "pending_review"
    elif review.decision == "declined":
        state = "declined"
    else:
        intent_state = session.scalar(
            select(FinancePayoutIntent.state).where(
                FinancePayoutIntent.exit_payout_case_id == row.id
            )
        )
        if intent_state == "settled":
            state = "settled"
        elif intent_state == "needs_reconciliation":
            state = "needs_reconciliation"
        elif intent_state == "failed":
            state = "failed_hold_released"
        else:
            state = "approved_awaiting_settlement"
    return LatePayoutView(
        case_id=row.id,
        replaces_case_id=row.replaces_case_id,
        credit_entry_id=row.credit_entry_id,
        gross_minor=str(row.gross_minor),
        principal_minor=str(row.principal_minor),
        fee_minor=str(row.fee_minor),
        destination_last_four=row.destination_last_four,
        terms_sha256=row.terms_sha256,
        requested_at=row.requested_at,
        state=state,
        decided_at=review.decided_at if review else None,
    )


def _owner_case(
    session: Session, completion: MemberExitCompletion, entry_id: UUID
) -> FormerMemberLatePayout | None:
    successor = aliased(FormerMemberLatePayout)
    return session.scalar(
        select(FormerMemberLatePayout).where(
            FormerMemberLatePayout.credit_entry_id == entry_id,
            FormerMemberLatePayout.completion_id == completion.case_id,
            ~exists().where(successor.replaces_case_id == FormerMemberLatePayout.id),
        )
    )


def _has_successor(session: Session, case_id: UUID) -> bool:
    return (
        session.scalar(select(exists().where(FormerMemberLatePayout.replaces_case_id == case_id)))
        is True
    )


def _replace_stale_payout(
    session: Session, current: FormerMemberLatePayout, terms: PayoutTerms
) -> UUID:
    review = session.get(FormerMemberLatePayoutReview, current.id)
    destination = session.get(
        FinanceWithdrawalDestination,
        current.destination_id,
        populate_existing=True,
        with_for_update={"read": True, "nowait": True},
    )
    if (
        (review is not None and review.decision == "approved")
        or destination is None
        or current.terms_sha256 == terms.digest
        or (destination.revoked_at is None and current.fee_policy_id == terms.fee_policy_id)
    ):
        raise JourneyError("finance_exit_payout_case_already_exists", 409)
    return current.id


def _audit(
    workflow: RequestWorkflow, actor_id: UUID, case_id: UUID, digest: str, state: str, action: str
) -> UUID:
    audit = append_audit(
        workflow.session,
        actor_type="user",
        actor_id=actor_id,
        action=action,
        resource_type=LATE_PAYOUT_RESOURCE,
        resource_id=case_id,
        scope_id=None,
        request_id=workflow.request_id,
        outcome="success",
        details={"state": state, "terms_sha256": f"sha256:{digest}"},
    )
    enqueue(
        workflow.session,
        audit=audit,
        event_type=action,
        resource_type=LATE_PAYOUT_RESOURCE,
        resource_id=case_id,
    )
    return audit.id


def _prepare_approved_payout(
    workflow: RequestWorkflow,
    row: FormerMemberLatePayout,
    review: FormerMemberLatePayoutReview,
    *,
    new_approval: bool,
) -> None:
    """Stage exactly one intent while the independently reviewed case is locked."""
    session = workflow.session
    if (
        review.decision != "approved"
        or session.scalar(
            select(FinancePayoutIntent.id).where(FinancePayoutIntent.exit_payout_case_id == row.id)
        )
        is not None
    ):
        return
    reservation = session.scalar(
        select(FinanceHold).where(
            FinanceHold.source_type == LATE_PAYOUT_RESOURCE, FinanceHold.source_id == row.id
        )
    )
    if reservation is None and not new_approval:
        return  # Historical review without the 0183 reservation is read-only.
    if reservation is None:
        raise JourneyError("finance_exit_payout_credit_unavailable", 409)
    wallet = session.get(
        FinanceWallet,
        row.source_wallet_id,
        with_for_update={"nowait": True},
        populate_existing=True,
    )
    if wallet is None or wallet.state != "active":
        raise JourneyError("finance_exit_payout_credit_unavailable", 409)
    recipient_context = f"finance.exit.payout.destination:{row.id}"
    phone = workflow.protector.open(row.destination_ciphertext, recipient_context)
    if (
        active_withdrawal_destination(
            session,
            workflow.protector,
            wallet_id=wallet.id,
            phone=phone,
            destination_id=row.destination_id,
        )
        is None
        or phone[-4:] != row.destination_last_four
    ):
        if new_approval:
            raise JourneyError("finance_exit_payout_terms_changed", 409)
        return  # A past review stays readable after its destination is revoked.
    token = token_urlsafe(32)
    session.add(
        FinancePayoutIntent(
            exit_payout_case_id=row.id,
            exit_payout_hold_id=reservation.id,
            provider_key="mpesa_daraja_b2c",
            state="prepared",
            recipient_ciphertext=row.destination_ciphertext,
            recipient_digest=workflow.protector.digest(phone, recipient_context),
            callback_token_ciphertext=workflow.protector.seal(
                token, f"finance.exit.payout.callback:{row.id}"
            ),
            callback_token_digest=workflow.protector.digest(token, "finance.payout.callback"),
            created_audit_id=review.review_audit_id,
            created_at=_clock(session),
        )
    )
    session.flush()


def _run[T, A](
    request: Request,
    authenticate: Callable[[RequestWorkflow], A],
    operation: Callable[[RequestWorkflow, A], T],
) -> T | JSONResponse:
    def invoke(session: Session) -> T | JSONResponse:
        # Keep the peer budget on invalid references and other rolled-back actions.
        peer = request.client.host if request.client is not None else "unknown"
        workflow = RequestWorkflow(session, request)
        workflow.budget("finance_exit_payout_requests", peer, limit=100)
        try:
            # Authenticate and charge the subject budget before the operation savepoint.
            actor = authenticate(workflow)
            return command(request, session, lambda: operation(workflow, actor))
        except DBAPIError as error:
            if getattr(error.orig, "sqlstate", None) == "55P03":
                raise _busy() from None
            constraint = getattr(getattr(error.orig, "diag", None), "constraint_name", None)
            if constraint in {
                "exit_payout_review_current_financial_terms",
                "exit_payout_preparation_evidence",
            }:
                raise JourneyError("finance_exit_payout_terms_changed", 409) from None
            if constraint == "exit_payout_reservation_current_reviewer":
                raise JourneyError("finance_exit_payout_review_authority_stale", 403) from None
            raise

    return execute(request, invoke)


def _client_owner(workflow: RequestWorkflow) -> tuple[IdentitySession, MemberExitCompletion]:
    return _owner(workflow, write=False)


def _client_requester(workflow: RequestWorkflow) -> tuple[IdentitySession, MemberExitCompletion]:
    return _owner(workflow, write=True)


def _admin_actor(workflow: RequestWorkflow) -> AuthenticatedActor:
    actor = workflow.actor(Audience.ADMIN, business=True)
    workflow.budget("finance_exit_payout_review", str(actor.user_id), limit=30)
    return actor


@router.post(f"{_CLIENT}/quote", response_model=LatePayoutTerms)
def quote_late_payout(
    entry_id: UUID, body: LatePayoutQuoteRequest, request: Request, response: Response
) -> LatePayoutTerms | JSONResponse:
    if (unavailable := _sandbox_error(request, response)) is not None:
        return unavailable

    def run(
        workflow: RequestWorkflow, owner: tuple[IdentitySession, MemberExitCompletion]
    ) -> LatePayoutTerms:
        record, completion = owner
        terms = _terms(
            workflow,
            _credit(workflow, completion, entry_id),
            entry_id,
            body.previously_verified_phone.get_secret_value(),
        )
        _unexpired_clock(workflow.session, record)
        return LatePayoutTerms(
            credit_entry_id=entry_id,
            gross_minor=str(terms.credit.gross_minor),
            principal_minor=str(terms.fee.payout_minor),
            fee_minor=str(terms.fee.platform_fee_minor),
            destination_last_four=body.previously_verified_phone.get_secret_value()[-4:],
            terms_sha256=terms.digest,
        )

    return _run(request, _client_owner, run)


@router.post(
    _CLIENT,
    status_code=201,
    response_model=LatePayoutView,
    responses={200: {"model": LatePayoutView}},
)
def request_late_payout(
    entry_id: UUID, body: LatePayoutSubmission, request: Request, response: Response
) -> LatePayoutView | JSONResponse:
    if (unavailable := _sandbox_error(request, response)) is not None:
        return unavailable

    def run(
        workflow: RequestWorkflow, owner: tuple[IdentitySession, MemberExitCompletion]
    ) -> LatePayoutView | JSONResponse:
        session = workflow.session
        record, completion = owner
        old_case = _owner_case(session, completion, entry_id)
        phone = body.previously_verified_phone.get_secret_value()
        if old_case is not None and old_case.terms_sha256 == body.terms_sha256:
            if (
                workflow.protector.open(
                    old_case.destination_ciphertext,
                    f"finance.exit.payout.destination:{old_case.id}",
                )
                != phone
            ):
                raise JourneyError("finance_exit_payout_terms_changed", 409)
            _unexpired_clock(session, record)
            response.status_code = 200
            return _private_view(session, old_case)

        terms = _terms(workflow, _credit(workflow, completion, entry_id), entry_id, phone)
        if terms.digest != body.terms_sha256:
            raise JourneyError("finance_exit_payout_terms_changed", 409)
        replaces = _replace_stale_payout(session, old_case, terms) if old_case is not None else None
        if not workflow.pin.verify_former_member_late_payout(
            record, pin=body.wallet_pin.get_secret_value(), request_id=workflow.request_id
        ):
            # Commit failed PIN counters and their audit without creating a case.
            return error_response(request, JourneyError("wallet_pin_invalid", 422))
        require_recent_former_member_totp(session, session_id=record.id, user_id=record.user_id)
        case_id = uuid4()
        audit = _audit(
            workflow,
            record.user_id,
            case_id,
            terms.digest,
            "pending_review",
            "finance.member_exit.payout_requested",
        )
        row = FormerMemberLatePayout(
            id=case_id,
            completion_id=completion.case_id,
            credit_entry_id=entry_id,
            replaces_case_id=replaces,
            source_wallet_id=terms.credit.wallet.id,
            destination_id=terms.destination.id,
            destination_ciphertext=workflow.protector.seal(
                phone, f"finance.exit.payout.destination:{case_id}"
            ),
            destination_last_four=phone[-4:],
            fee_policy_id=terms.fee_policy_id,
            request_session_id=record.id,
            request_audit_id=audit,
            gross_minor=terms.credit.gross_minor,
            principal_minor=terms.fee.payout_minor,
            fee_minor=terms.fee.platform_fee_minor,
            terms_sha256=terms.digest,
            requested_at=_unexpired_clock(session, record),
        )
        session.add(row)
        session.flush()
        return _private_view(session, row)

    return _run(request, _client_requester, run)


@router.get(_CLIENT, response_model=LatePayoutView)
def read_late_payout(
    entry_id: UUID, request: Request, response: Response
) -> LatePayoutView | JSONResponse:
    if (unavailable := _sandbox_error(request, response)) is not None:
        return unavailable

    def run(
        workflow: RequestWorkflow, owner: tuple[IdentitySession, MemberExitCompletion]
    ) -> LatePayoutView:
        session = workflow.session
        record, completion = owner
        row = _owner_case(session, completion, entry_id)
        if row is None:
            raise _unavailable()
        _unexpired_clock(session, record)
        return _private_view(session, row)

    return _run(request, _client_owner, run)


def _branch_cases(
    branch_id: UUID, foundation_id: UUID
) -> Select[FormerMemberLatePayout, MemberExitCompletion]:
    return (
        select(FormerMemberLatePayout, MemberExitCompletion)
        .join(
            MemberExitCompletion,
            MemberExitCompletion.case_id == FormerMemberLatePayout.completion_id,
        )
        .join(MemberExitCase, MemberExitCase.id == MemberExitCompletion.case_id)
        .where(MemberExitCase.branch_id == branch_id, MemberExitCase.foundation_id == foundation_id)
    )


@router.get(_ADMIN, response_model=LatePayoutPage)
def list_branch_payouts(
    branch_id: UUID,
    request: Request,
    response: Response,
    limit: Annotated[int, Query(ge=1, le=100)] = 30,
    after: UUID | None = None,
) -> LatePayoutPage | JSONResponse:
    if (unavailable := _sandbox_error(request, response)) is not None:
        return unavailable

    def run(workflow: RequestWorkflow, actor: AuthenticatedActor) -> LatePayoutPage:
        session = workflow.session
        assignment = _reviewer(workflow, actor, branch_id)
        _recent(workflow, actor)
        # A valid assignment can expire while the recent-proof check waits on its MFA lock.
        current_assignment = workflow.organizations.assignment(
            assignment.id, actor.user_id, now=_clock(session)
        )
        if current_assignment != assignment:
            raise _unavailable()
        query = _branch_cases(branch_id, assignment.scope.foundation_id)
        if after is not None:
            query = query.where(FormerMemberLatePayout.id > after)
        rows = session.execute(query.order_by(FormerMemberLatePayout.id).limit(limit + 1)).all()
        return LatePayoutPage(
            items=[_private_view(session, row[0]) for row in rows[:limit]],
            next_after=rows[limit - 1][0].id if len(rows) > limit else None,
        )

    return _run(request, _admin_actor, run)


@router.post(f"{_ADMIN}/{{case_id}}/review", response_model=LatePayoutView)
def review_branch_payout(
    branch_id: UUID,
    case_id: UUID,
    body: LatePayoutReviewRequest,
    request: Request,
    response: Response,
) -> LatePayoutView | JSONResponse:
    if (unavailable := _sandbox_error(request, response)) is not None:
        return unavailable

    def run(workflow: RequestWorkflow, actor: AuthenticatedActor) -> LatePayoutView:
        session = workflow.session
        # Resolve the selected grant before reading any case and lock both identities
        # in canonical order before taking the actual review authority locks.
        selected = workflow.session_view(actor)
        grant = (
            workflow.organizations.assignment(
                selected.assignment_id, actor.user_id, now=_clock(session)
            )
            if selected.assignment_id is not None
            else None
        )
        if grant is None or grant.scope.organization_id != branch_id:
            raise _unavailable()
        query = _branch_cases(branch_id, grant.scope.foundation_id).where(
            FormerMemberLatePayout.id == case_id
        )
        found = session.execute(query).one_or_none()
        if found is None:
            raise _unavailable()
        _, context = found
        workflow.person_links.lock_identities((actor.user_id, context.member_id), nowait=True)
        assignment = _reviewer(workflow, actor, branch_id)
        if assignment != grant:
            raise _unavailable()
        row, completion = session.execute(
            query.with_for_update(of=FormerMemberLatePayout, nowait=True)
        ).one()
        if _has_successor(session, row.id):
            raise JourneyError("finance_exit_payout_case_superseded", 409)
        bindings = {
            identity_id: person_id
            for identity_id, person_id in session.execute(
                select(IdentityPersonBinding.identity_id, IdentityPersonBinding.person_id).where(
                    IdentityPersonBinding.identity_id.in_((actor.user_id, completion.member_id))
                )
            )
        }
        reviewer_person, member_person = (
            bindings.get(actor.user_id),
            bindings.get(completion.member_id),
        )
        if (
            reviewer_person is None
            or member_person is None
            or reviewer_person == member_person
            or (workflow.person_links.ever_shared_person(actor.user_id, completion.member_id))
        ):
            raise JourneyError("finance_exit_payout_independent_reviewer_required", 403)
        _recent(workflow, actor)
        if row.terms_sha256 != body.terms_sha256:
            raise JourneyError("finance_exit_payout_terms_changed", 409)
        existing = session.get(FormerMemberLatePayoutReview, case_id)
        if existing is not None:
            if existing.reviewer_id != actor.user_id or existing.decision != body.decision:
                raise JourneyError("finance_exit_payout_already_reviewed", 409)
            _prepare_approved_payout(workflow, row, existing, new_approval=False)
            return _private_view(session, row)
        if body.decision == "approved":
            phone = workflow.protector.open(
                row.destination_ciphertext, f"finance.exit.payout.destination:{row.id}"
            )
            terms = _terms(
                workflow,
                _credit(workflow, completion, row.credit_entry_id),
                row.credit_entry_id,
                phone,
                row.destination_id,
            )
            if terms.digest != body.terms_sha256 or row.destination_last_four != phone[-4:]:
                raise JourneyError("finance_exit_payout_terms_changed", 409)
        _recent(workflow, actor)
        audit = _audit(
            workflow,
            actor.user_id,
            row.id,
            row.terms_sha256,
            body.decision,
            "finance.member_exit.payout_reviewed",
        )
        review = FormerMemberLatePayoutReview(
            case_id=row.id,
            reviewer_id=actor.user_id,
            reviewer_person_id=reviewer_person,
            member_person_id=member_person,
            assignment_id=assignment.id,
            review_session_id=actor.session_id,
            review_audit_id=audit,
            decision=body.decision,
            decided_at=_clock(session),
        )
        session.add(review)
        session.flush()
        _prepare_approved_payout(workflow, row, review, new_approval=True)
        return _private_view(session, row)

    return _run(request, _admin_actor, run)
