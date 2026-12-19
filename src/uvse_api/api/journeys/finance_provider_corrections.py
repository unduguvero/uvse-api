"""Platform Admin decisions over verified sandbox provider correction terms."""

from datetime import datetime
from typing import Annotated, Literal, cast
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, StrictInt
from sqlalchemy import func, or_, select, text, tuple_
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from uvse_api.api.journeys import finance_provider_correction_evidence as evidence
from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_payouts import _failure_transition
from uvse_api.api.journeys.finance_provider_correction_evidence import (
    RESOURCE,
    CorrectionJournalLine,
    CorrectionKind,
    CorrectionTerms,
)
from uvse_api.api.journeys.finance_provider_statements import (
    IdempotencyKey,
    _require_operator,
    _retain_operator_authority,
)
from uvse_api.api.journeys.finance_reversals import post_verified_reversal
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit, get_audit_reference
from uvse_api.domains.finance.ledger.service import post_journal
from uvse_api.domains.finance.reconciliation.models import FinanceProviderCorrection as Correction
from uvse_api.domains.finance.requests.models import (
    FinanceApprovalDecision,
    FinancePayoutIntent,
    FinancePayoutReversalEvent,
    FinancePayoutReversalIntent,
    FinanceProviderEvent,
    FinanceRequest,
    FinanceStatusQuery,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.grants.models import PlatformGrant
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    prefix="/admin/finance/provider-corrections",
    tags=["Finance provider corrections"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)

type CorrectionState = Literal["ready", "proposed", "applied", "rejected"]
type CorrectionSource = FinancePayoutReversalIntent | FinanceStatusQuery | None


class ProviderCorrectionCommand(Contract):
    action: Literal["propose", "approve", "reject"]
    expected_version: Annotated[StrictInt, Field(ge=1, le=3)]
    terms_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class ProviderCorrectionView(Contract):
    correction_id: UUID
    kind: CorrectionKind
    state: CorrectionState
    version: int
    request_id: UUID
    evidence_id: UUID
    evidence_sha256: str
    terms_sha256: str
    amount_minor: str
    platform_fee_minor: str
    currency: Literal["KES"] = "KES"
    journal_lines: tuple[CorrectionJournalLine, ...]
    hold_id: UUID | None
    wallet_account_id: UUID
    proposed_by_id: UUID | None
    decided_by_id: UUID | None
    journal_batch_id: UUID | None
    created_at: datetime


class ProviderCorrectionEvidenceUnavailable(Contract):
    kind: Literal["duplicate_internal_posting", "provider_charge_correction"]
    reason: Literal[
        "duplicate_posting_proof_unavailable", "provider_charge_reversal_proof_unavailable"
    ]


class ProviderCorrectionPage(Contract):
    items: list[ProviderCorrectionView]
    next_before: UUID | None
    evidence_unavailable: tuple[ProviderCorrectionEvidenceUnavailable, ...] = (
        ProviderCorrectionEvidenceUnavailable(
            kind="duplicate_internal_posting", reason="duplicate_posting_proof_unavailable"
        ),
        ProviderCorrectionEvidenceUnavailable(
            kind="provider_charge_correction", reason="provider_charge_reversal_proof_unavailable"
        ),
    )


def _audit_actor(session: Session, audit_id: UUID | None) -> UUID | None:
    audit = get_audit_reference(session, audit_id) if audit_id is not None else None
    return audit.actor_id if audit is not None else None


def _view(session: Session, correction: Correction) -> ProviderCorrectionView:
    terms = CorrectionTerms.model_validate(correction.terms)
    return ProviderCorrectionView(
        correction_id=correction.id,
        kind=terms.kind,
        state=cast(CorrectionState, correction.state),
        version=correction.version,
        request_id=terms.request_id,
        evidence_id=terms.evidence_id,
        evidence_sha256=terms.evidence_sha256,
        terms_sha256=correction.terms_sha256,
        amount_minor=terms.amount_minor,
        platform_fee_minor=terms.platform_fee_minor,
        journal_lines=terms.journal_lines,
        hold_id=terms.hold_id,
        wallet_account_id=terms.wallet_account_id,
        proposed_by_id=_audit_actor(session, correction.proposal_audit_id),
        decided_by_id=_audit_actor(session, correction.decision_audit_id),
        journal_batch_id=correction.journal_batch_id,
        created_at=correction.created_at,
    )


def _authorize(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, *, write: bool = False
) -> None:
    _require_operator(workflow, actor, write=write)
    if not evidence.enabled(workflow.settings):
        raise JourneyError("finance_provider_correction_sandbox_unavailable", 503)


@router.get("", response_model=ProviderCorrectionPage)
def read_provider_corrections(
    request: Request,
    response: Response,
    state: CorrectionState | None = None,
    before: UUID | None = None,
    limit: int = Query(default=20, ge=1, le=50),
) -> ProviderCorrectionPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> ProviderCorrectionPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> ProviderCorrectionPage:
            _authorize(workflow, actor)
            statement = select(Correction)
            if state is not None:
                statement = statement.where(Correction.state == state)
            if before is not None:
                cursor = session.get(Correction, before)
                if cursor is None:
                    raise JourneyError("finance_provider_correction_cursor_invalid", 422)
                statement = statement.where(
                    tuple_(Correction.created_at, Correction.id)
                    < tuple_(cursor.created_at, cursor.id)
                )
            candidates = session.scalars(
                statement.order_by(Correction.created_at.desc(), Correction.id.desc()).limit(
                    limit + 1
                )
            ).all()
            items = [_view(session, correction) for correction in candidates[:limit]]
            _retain_operator_authority(workflow, actor)
            page = ProviderCorrectionPage(
                items=items,
                next_before=items[-1].correction_id if len(candidates) > limit else None,
            )
            known_duplicate = session.scalar(
                select(
                    select(Correction.id)
                    .where(Correction.kind == "duplicate_internal_posting")
                    .exists()
                )
            )
            if known_duplicate:
                page.evidence_unavailable = tuple(
                    entry
                    for entry in page.evidence_unavailable
                    if entry.kind != "duplicate_internal_posting"
                )
            return page

        return command(request, session, read)

    return execute(request, run)


def _unavailable() -> JourneyError:
    return JourneyError("finance_provider_correction_evidence_changed", 409)


@router.post("/duplicate-withdrawals/{payment_id}/evidence", response_model=ProviderCorrectionView)
def derive_duplicate_withdrawal_evidence(
    payment_id: UUID,
    request: Request,
    response: Response,
    idempotency_key: IdempotencyKey,
) -> ProviderCorrectionView | JSONResponse:
    """Derive one candidate from persisted evidence without accepting operator-supplied terms."""
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> ProviderCorrectionView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_provider_correction_evidence", str(actor.user_id))

        def derive() -> ProviderCorrectionView:
            _authorize(workflow, actor, write=True)
            _retain_operator_authority(workflow, actor, write=True)

            def mutate(current: Session) -> StoredResult:
                payout = current.scalar(
                    select(FinancePayoutIntent)
                    .where(FinancePayoutIntent.request_id == payment_id)
                    .with_for_update(nowait=True)
                    .execution_options(populate_existing=True)
                )
                payment = current.get(
                    FinanceRequest,
                    payment_id,
                    with_for_update={"nowait": True},
                    populate_existing=True,
                )
                if payout is None or payment is None or payment.journal_batch_id is None:
                    raise _unavailable()
                known = current.scalar(
                    select(Correction).where(
                        Correction.duplicate_original_journal_id == payment.journal_batch_id,
                        Correction.payout_intent_id == payout.id,
                    )
                )
                if known is None:
                    wallet = current.get(
                        FinanceWallet,
                        payment.source_wallet_id,
                        with_for_update={"nowait": True},
                        populate_existing=True,
                    )
                    if wallet is None:
                        raise _unavailable()
                    terms = evidence.duplicate_withdrawal_terms(current, payout, payment, wallet)
                    if terms is None:
                        raise _unavailable()
                    _retain_operator_authority(workflow, actor, write=True)
                    known = evidence.record_evidence(
                        current, payout, terms, source_id=None, request_id=workflow.request_id
                    )
                    current.flush()
                return StoredResult(200, _view(current, known).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.provider_correction.duplicate_evidence:{payment_id}",
                    key=idempotency_key,
                    payload={"request_id": str(payment_id)},
                    command=mutate,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except OperationalError as error:
                if getattr(error.orig, "sqlstate", None) == "55P03":
                    raise JourneyError("finance_provider_correction_busy", 409) from None
                raise
            _retain_operator_authority(workflow, actor, write=True)
            return ProviderCorrectionView.model_validate(stored.body)

        return command(request, session, derive)

    return execute(request, run)


def _lock_authority_identities(workflow: CompletionWorkflow, *identities: UUID) -> None:
    # Link changes lock these same identity rows. Take them in canonical order
    # without waiting beneath financial locks and retain them through commit.
    try:
        workflow.person_links.lock_identities(identities, nowait=True)
    except OperationalError as error:
        if getattr(error.orig, "sqlstate", None) == "55P03":
            raise JourneyError("finance_provider_correction_authority_busy", 409) from None
        raise


def _require_independent(
    workflow: CompletionWorkflow,
    reviewer_id: UUID,
    correction: Correction,
    payment: FinanceRequest,
    source: CorrectionSource,
) -> None:
    session = workflow.session
    proposer = _audit_actor(session, correction.proposal_audit_id)
    if proposer is None:
        raise _unavailable()
    original_approvers = session.scalars(
        select(FinanceApprovalDecision.approver_id).where(
            FinanceApprovalDecision.request_id == payment.id
        )
    )
    excluded = {proposer, payment.requester_id, *original_approvers}
    if isinstance(source, FinancePayoutReversalIntent):
        excluded.add(source.member_id)
    elif isinstance(source, FinanceStatusQuery):
        excluded.add(source.initiated_by)
    _lock_authority_identities(workflow, *excluded, reviewer_id)
    if any(
        session.scalar(select(func.uvse_finance_group_same_person(reviewer_id, actor_id)))
        is not False
        for actor_id in sorted(excluded)
    ):
        raise JourneyError("finance_provider_correction_independence_required", 403)


def _require_live_proposer(session: Session, correction: Correction) -> None:
    # Independence already locks the proposer identity against concurrent links
    # and identity changes. Hold the originally selected grant through posting.
    proposer_id = _audit_actor(session, correction.proposal_audit_id)
    clock = func.clock_timestamp()
    valid_grant = session.scalar(
        select(PlatformGrant.id)
        .join(Identity, Identity.id == PlatformGrant.user_id)
        .where(
            PlatformGrant.id == correction.proposal_grant_id,
            PlatformGrant.user_id == proposer_id,
            PlatformGrant.status == "active",
            PlatformGrant.revoked_at.is_(None),
            PlatformGrant.starts_at <= clock,
            or_(PlatformGrant.expires_at.is_(None), PlatformGrant.expires_at > clock),
            Identity.status == "active",
            Identity.activated_at <= clock,
        )
        .with_for_update(of=PlatformGrant, read=True, nowait=True)
    )
    if valid_grant is None:
        raise JourneyError("finance_provider_correction_proposer_authority_required", 403)


def _apply(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    correction: Correction,
    terms: CorrectionTerms,
    payout: FinancePayoutIntent,
    payment: FinanceRequest,
    source: CorrectionSource,
    decision_audit_id: UUID,
) -> UUID | None:
    session = workflow.session
    if source is None:
        if terms.original_journal_id is None:
            raise _unavailable()
        return post_journal(
            session,
            source_type=evidence.DUPLICATE_POSTING_SOURCE,
            source_id=terms.original_journal_id,
            audit_record_id=decision_audit_id,
            lines=tuple(line.posting_line() for line in terms.journal_lines),
        )
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    if isinstance(source, FinanceStatusQuery):
        _failure_transition(
            session,
            workflow.protector,
            intent=payout,
            row=payment,
            now=now,
            outcome="provider_terminal_failure",
            ambiguous=False,
        )
        return None

    event = session.get(FinancePayoutReversalEvent, correction.reversal_event_id)
    if event is None or event.provider_receipt_id is None:
        raise _unavailable()
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
        {"key": f"mpesa-reversal-receipt:{event.provider_receipt_id}"},
    )
    _retain_operator_authority(workflow, actor, write=True)
    _require_live_proposer(session, correction)
    if (
        session.scalar(
            select(FinancePayoutReversalIntent.id).where(
                FinancePayoutReversalIntent.provider_key == source.provider_key,
                FinancePayoutReversalIntent.provider_receipt_id == event.provider_receipt_id,
            )
        )
        is not None
    ):
        raise _unavailable()
    settled = append_audit(
        session,
        actor_type="system",
        action="finance.withdrawal.reversal.settled",
        resource_type="finance_payout_reversal",
        resource_id=source.id,
        request_id=workflow.request_id,
        outcome="success",
        details={
            "purpose": "mpesa_withdrawal_reversal",
            "state": "settled",
            "terms_sha256": f"sha256:{correction.terms_sha256}",
        },
    )
    return post_verified_reversal(
        session,
        workflow.protector,
        intent=source,
        provider_receipt_id=event.provider_receipt_id,
        now=now,
        audit_id=settled.id,
        lines=tuple(line.posting_line() for line in terms.journal_lines),
    )


def _rederive(
    session: Session,
    correction: Correction,
    payout: FinancePayoutIntent,
    payment: FinanceRequest,
    source: CorrectionSource,
) -> CorrectionTerms | None:
    wallet = session.get(
        FinanceWallet, payment.source_wallet_id, with_for_update=True, populate_existing=True
    )
    if wallet is None:
        return None
    if source is None:
        terms = evidence.duplicate_withdrawal_terms(
            session, payout, payment, wallet, correction_id=correction.id
        )
        if (
            terms is None
            or terms.original_journal_id != correction.duplicate_original_journal_id
            or terms.evidence_id != correction.duplicate_success_event_id
        ):
            return None
        return terms
    if isinstance(source, FinancePayoutReversalIntent):
        event = session.get(FinancePayoutReversalEvent, correction.reversal_event_id)
        return (
            evidence.reversal_terms(session, payout, payment, wallet, source, event)
            if event
            else None
        )
    status = session.get(FinanceProviderEvent, correction.status_event_id)
    return (
        evidence.terminal_failure_terms(session, payout, payment, wallet, source, status)
        if status
        else None
    )


def _change(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    correction_id: UUID,
    body: ProviderCorrectionCommand,
) -> ProviderCorrectionView:
    session = workflow.session
    # Callbacks lock their reversal intent or query, then the payout, request and wallet.
    # Case updates serialize separately. Ordinary status-query commands take
    # request before payout, so a correction must yield if either row is busy.
    correction = session.get(
        Correction, correction_id, with_for_update=True, populate_existing=True
    )
    if correction is None:
        raise JourneyError("finance_provider_correction_unavailable", 404)
    if correction.version != body.expected_version or correction.terms_sha256 != body.terms_sha256:
        raise JourneyError("finance_provider_correction_revision_conflict", 409)
    expected_state = "ready" if body.action == "propose" else "proposed"
    if correction.state != expected_state:
        raise JourneyError("finance_provider_correction_transition_invalid", 409)

    source: CorrectionSource = None
    if correction.reversal_intent_id is not None:
        source = session.get(
            FinancePayoutReversalIntent,
            correction.reversal_intent_id,
            with_for_update={"nowait": True},
            populate_existing=True,
        )
    elif correction.status_query_id is not None:
        source = session.get(
            FinanceStatusQuery,
            correction.status_query_id,
            with_for_update={"nowait": True},
            populate_existing=True,
        )
    payout = session.get(
        FinancePayoutIntent,
        correction.payout_intent_id,
        with_for_update={"nowait": True},
        populate_existing=True,
    )
    if (
        payout is None
        or payout.request_id is None
        or ((source is None) != (correction.kind == "duplicate_internal_posting"))
    ):
        raise _unavailable()
    payment = session.get(
        FinanceRequest, payout.request_id, with_for_update={"nowait": True}, populate_existing=True
    )
    if payment is None:
        raise _unavailable()
    if body.action == "propose":
        _lock_authority_identities(workflow, actor.user_id)
    else:
        _require_independent(workflow, actor.user_id, correction, payment, source)
    terms = CorrectionTerms.model_validate(correction.terms)
    if terms.digest() != body.terms_sha256:
        raise _unavailable()
    if body.action != "reject":
        current = _rederive(session, correction, payout, payment, source)
        if current != terms:
            raise _unavailable()
    _retain_operator_authority(workflow, actor, write=True)

    audit_action = {
        "propose": "finance.provider_correction.proposed",
        "approve": "finance.provider_correction.applied",
        "reject": "finance.provider_correction.rejected",
    }[body.action]
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor.user_id,
        action=audit_action,
        resource_type=RESOURCE,
        resource_id=correction.id,
        request_id=workflow.request_id,
        outcome="success",
        details={"purpose": terms.kind, "terms_sha256": f"sha256:{body.terms_sha256}"},
    )
    if body.action == "propose":
        grant_id = session.scalar(
            select(IdentitySession.platform_grant_id).where(
                IdentitySession.id == actor.session_id, IdentitySession.user_id == actor.user_id
            )
        )
        if grant_id is None:
            raise JourneyError("finance_provider_correction_proposer_authority_required", 403)
        correction.proposal_grant_id = grant_id
        correction.proposal_audit_id = audit.id
        correction.state = "proposed"
    else:
        if body.action == "approve":
            _require_live_proposer(session, correction)
            journal_id = _apply(
                workflow, actor, correction, terms, payout, payment, source, audit.id
            )
            _require_live_proposer(session, correction)
            correction.journal_batch_id = journal_id
        correction.decision_audit_id = audit.id
        correction.state = "applied" if body.action == "approve" else "rejected"
    correction.version += 1
    enqueue(
        session,
        audit=audit,
        event_type=audit_action,
        resource_type=RESOURCE,
        resource_id=correction.id,
    )
    session.flush()
    return _view(session, correction)


@router.post("/{correction_id}/actions", response_model=ProviderCorrectionView)
def change_provider_correction(
    correction_id: UUID,
    body: ProviderCorrectionCommand,
    request: Request,
    response: Response,
    idempotency_key: IdempotencyKey,
) -> ProviderCorrectionView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> ProviderCorrectionView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)
        workflow.budget("finance_provider_correction_change", str(actor.user_id))

        def change() -> ProviderCorrectionView:
            _authorize(workflow, actor)

            def mutate(_current: Session) -> StoredResult:
                view = _change(workflow, actor, correction_id, body)
                return StoredResult(200, view.model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.provider_correction:{correction_id}",
                    key=idempotency_key,
                    payload=body.model_dump(mode="json"),
                    command=mutate,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except OperationalError as error:
                if getattr(error.orig, "sqlstate", None) == "55P03":
                    raise JourneyError("finance_provider_correction_busy", 409) from None
                raise
            _retain_operator_authority(workflow, actor, write=True)
            return ProviderCorrectionView.model_validate(stored.body)

        return command(request, session, change)

    return execute(request, run)
