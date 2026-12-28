"""Independently authorize and pay verified Grow matching grants from funded custody."""

from datetime import datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime
from sqlalchemy import case, func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_grow_matching import (
    Digest,
    PositiveMoney,
    _actor,
    _claim,
    _digest,
    _lock_matching_identities,
    _program,
)
from uvse_api.api.journeys.finance_grow_matching_budgets import (
    _admission_clock,
    _approval_policy,
    _budget,
    _capacity_ledger_code,
    _require_sponsor,
    _totals,
)
from uvse_api.api.journeys.finance_grow_matching_files import (
    open_claim_file,
    require_verified_claim_file,
)
from uvse_api.api.journeys.finance_grow_program_catalogue import (
    _active_grow_membership_by_id,
    _catalogue_now,
)
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contributions.group_governance import GroupDecisionConflicts
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.programs.matching_budget_models import GrowMatchingBudget
from uvse_api.domains.finance.programs.matching_grant_models import (
    GROW_MATCHING_GRANT_SETTLEMENT_SOURCE,
    GrowMatchingGrantApproval,
    GrowMatchingGrantSettlement,
)
from uvse_api.domains.finance.programs.matching_models import (
    GrowMatchingClaim,
    GrowMatchingMilestone,
    GrowMatchingVerification,
)
from uvse_api.domains.finance.programs.models import (
    FinanceGrowProgram,
    FinanceGrowProgramEnrollment,
    FinanceGrowProgramTermsAcceptance,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.contracts import AssignmentSnapshot, ScopedRole
from uvse_api.infrastructure.outbox.service import enqueue

router = APIRouter(
    tags=["Grow matching grant payments"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)


class MatchingGrantOfferView(Contract):
    claim_id: UUID
    claim_sha256: Digest
    verification_audit_id: UUID
    eligible_minor: str
    maximum_match_minor: str
    available_budget_minor: str
    renewable_approval_sha256: Digest | None
    currency: Literal["KES"] = "KES"


class MatchingGrantApprovalRequest(Contract):
    claim_sha256: Digest
    verification_audit_id: UUID
    amount_minor: PositiveMoney
    renew_expired_approval_sha256: Digest | None = None


class MatchingGrantSettlementRequest(Contract):
    approval_sha256: Digest


class MatchingGrantView(Contract):
    claim_id: UUID
    approval_id: UUID
    approval_sha256: Digest
    amount_minor: str
    currency: Literal["KES"] = "KES"
    state: Literal["approved", "expired", "posted"]
    expires_at: AwareDatetime
    journal_batch_id: UUID | None
    posted_at: AwareDatetime | None


def _view(
    approval: GrowMatchingGrantApproval, posting: GrowMatchingGrantSettlement | None, now: datetime
) -> MatchingGrantView:
    return MatchingGrantView(
        claim_id=approval.claim_id,
        approval_id=approval.id,
        approval_sha256=approval.approval_sha256,
        amount_minor=str(approval.amount_minor),
        state="posted" if posting else ("expired" if now >= approval.expires_at else "approved"),
        expires_at=approval.expires_at,
        journal_batch_id=posting.journal_batch_id if posting else None,
        posted_at=posting.posted_at if posting else None,
    )


def _latest_approval(session: Session, claim_id: UUID) -> GrowMatchingGrantApproval | None:
    return session.scalar(
        select(GrowMatchingGrantApproval)
        .where(GrowMatchingGrantApproval.claim_id == claim_id)
        .order_by(GrowMatchingGrantApproval.approved_at.desc(), GrowMatchingGrantApproval.id.desc())
        .limit(1)
    )


def _matching_authority(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    program: FinanceGrowProgram,
    claim: GrowMatchingClaim,
    verification: GrowMatchingVerification,
) -> AssignmentSnapshot:
    interested = {claim.subject_id, verification.verified_by}
    _lock_matching_identities(workflow.session, *interested, actor.user_id)
    sponsor = _require_sponsor(workflow, actor, program)
    if GroupDecisionConflicts(workflow.person_links, interested).interested(actor.user_id):
        raise JourneyError("grow_matching_grant_sponsor_independence_required", 403)
    member = _active_grow_membership_by_id(
        workflow, claim.membership_id, program.publisher_organization_id
    )
    verifier = workflow.organizations.assignment(
        verification.verified_assignment_id,
        verification.verified_by,
        now=_catalogue_now(workflow),
        lock=True,
    )
    enrollment = workflow.session.get(
        FinanceGrowProgramEnrollment,
        claim.enrollment_id,
        with_for_update={"read": True},
        populate_existing=True,
    )
    accepted = workflow.session.scalar(
        select(FinanceGrowProgramTermsAcceptance.id).where(
            FinanceGrowProgramTermsAcceptance.enrollment_id == claim.enrollment_id
        )
    )
    if (
        verification.decision != "verified"
        or verification.claim_sha256 != claim.claim_sha256
        or not 0 < verification.eligible_minor <= claim.expense_minor
        or member.user_id != claim.subject_id
        or member.cbo_id != claim.review_cbo_id
        or enrollment is None
        or enrollment.state != "enrolled"
        or enrollment.version_id != claim.version_id
        or enrollment.membership_id != member.id
        or enrollment.identity_id != member.user_id
        or accepted is None
        or verifier is None
        or verifier.role is not ScopedRole.CBO_ADMIN
        or verifier.scope.organization_id != member.cbo_id
        or GroupDecisionConflicts(workflow.person_links, {claim.subject_id}).interested(
            verification.verified_by
        )
    ):
        raise JourneyError("grow_matching_verified_claim_required", 409)
    if _require_sponsor(workflow, actor, program) != sponsor:
        raise JourneyError("grow_matching_sponsor_authority_denied", 403)
    active_identities = workflow.session.scalar(
        select(func.count())
        .select_from(Identity)
        .where(
            Identity.id.in_(interested),
            Identity.status == "active",
            Identity.activated_at <= _catalogue_now(workflow),
        )
    )
    if active_identities != len(interested):
        raise JourneyError("grow_matching_verified_claim_required", 409)
    return sponsor


def _read_funded_balance(session: Session, budget: GrowMatchingBudget) -> int:
    ledger = session.get(FinanceAccount, budget.ledger_account_id, populate_existing=True)
    if (
        ledger is None
        or ledger.code != _capacity_ledger_code(budget.id)
        or ledger.state != "active"
        or ledger.account_type != "liability"
        or ledger.normal_side != "credit"
        or ledger.currency != "KES"
        or session.scalar(
            select(FinanceWallet.id).where(FinanceWallet.ledger_account_id == ledger.id)
        )
        is not None
    ):
        raise JourneyError("grow_matching_budget_reconciliation_required", 409)
    total_credit, total_debit = session.execute(
        select(
            func.coalesce(
                func.sum(
                    case(
                        (
                            FinanceJournalEntry.direction == "credit",
                            FinanceJournalEntry.amount_minor,
                        ),
                        else_=0,
                    )
                ),
                0,
            ),
            func.coalesce(
                func.sum(
                    case(
                        (
                            FinanceJournalEntry.direction == "debit",
                            FinanceJournalEntry.amount_minor,
                        ),
                        else_=0,
                    )
                ),
                0,
            ),
        ).where(FinanceJournalEntry.account_id == ledger.id)
    ).one()
    funded, _ = _totals(session, budget.id)
    paid = session.scalar(
        select(func.coalesce(func.sum(GrowMatchingGrantSettlement.amount_minor), 0)).where(
            GrowMatchingGrantSettlement.budget_id == budget.id
        )
    )
    if (
        not 0 <= total_debit <= total_credit <= budget.ceiling_minor
        or total_credit != funded
        or total_debit != paid
    ):
        raise JourneyError("grow_matching_budget_reconciliation_required", 409)
    return int(total_credit - total_debit)


def _available(
    session: Session,
    budget: GrowMatchingBudget,
    now: datetime,
    *,
    for_approval_id: UUID | None = None,
) -> int:
    reserve = select(func.coalesce(func.sum(GrowMatchingGrantApproval.amount_minor), 0)).where(
        GrowMatchingGrantApproval.budget_id == budget.id,
        GrowMatchingGrantApproval.expires_at > now,
        ~select(GrowMatchingGrantSettlement.claim_id)
        .where(GrowMatchingGrantSettlement.claim_id == GrowMatchingGrantApproval.claim_id)
        .exists(),
    )
    if for_approval_id is not None:
        reserve = reserve.where(GrowMatchingGrantApproval.id != for_approval_id)
    raw = _read_funded_balance(session, budget) - session.execute(reserve).scalar_one()
    if raw < 0:
        raise JourneyError("grow_matching_budget_reconciliation_required", 409)
    return int(raw)


def _context(
    workflow: CompletionWorkflow, actor: AuthenticatedActor, program_id: UUID, claim_id: UUID
) -> tuple[
    FinanceGrowProgram,
    GrowMatchingClaim,
    GrowMatchingMilestone,
    GrowMatchingBudget,
    GrowMatchingVerification,
    AssignmentSnapshot,
]:
    session = workflow.session
    program = _program(session, program_id)
    assignment_id = session.scalar(
        select(IdentitySession.assignment_id).where(
            IdentitySession.id == actor.session_id,
            IdentitySession.user_id == actor.user_id,
            IdentitySession.audience == Audience.ADMIN,
        )
    )
    selected = (
        workflow.organizations.assignment(
            assignment_id, actor.user_id, now=_catalogue_now(workflow)
        )
        if assignment_id is not None
        else None
    )
    if (
        selected is None
        or selected.scope.organization_id != program.publisher_organization_id
        or selected.role.value != f"{program.publisher_organization_kind}_admin"
    ):
        raise JourneyError("grow_matching_sponsor_authority_denied", 403)
    row, milestone = _claim(session, program_id, claim_id, lock=True)
    budget = _budget(workflow, program_id, row.version_id)
    if budget is None:
        raise JourneyError("grow_matching_budget_not_found", 404)
    verification = session.get(GrowMatchingVerification, row.id)
    if verification is None:
        raise JourneyError("grow_matching_verified_claim_required", 409)
    grant = _matching_authority(workflow, actor, program, row, verification)
    return program, row, milestone, budget, verification, grant


@router.get(
    "/admin/grow/programs/{program_id}/matching-claims/{claim_id}/grant-offer",
    response_model=MatchingGrantOfferView,
)
def read_matching_grant_offer(
    program_id: UUID, claim_id: UUID, request: Request, response: Response
) -> MatchingGrantOfferView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingGrantOfferView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> MatchingGrantOfferView:
            actor = _actor(workflow, Audience.ADMIN)
            program, claim, milestone, budget, verification, grant = _context(
                workflow, actor, program_id, claim_id
            )
            latest = _latest_approval(session, claim.id)
            paid = session.get(GrowMatchingGrantSettlement, claim.id)
            available = _available(session, budget, _catalogue_now(workflow))
            if _matching_authority(workflow, actor, program, claim, verification) != grant:
                raise JourneyError("grow_matching_sponsor_authority_denied", 403)
            maximum = min(
                milestone.maximum_award_minor,
                verification.eligible_minor * milestone.cap_bps // 10_000,
            )
            return MatchingGrantOfferView(
                claim_id=claim.id,
                claim_sha256=claim.claim_sha256,
                verification_audit_id=verification.audit_id,
                eligible_minor=str(verification.eligible_minor),
                maximum_match_minor=str(maximum),
                available_budget_minor=str(available),
                renewable_approval_sha256=(
                    latest.approval_sha256
                    if latest is not None
                    and paid is None
                    and verification.evidence_read_audit_id is not None
                    and latest.expires_at <= _catalogue_now(workflow)
                    else None
                ),
            )

        return command(request, session, read)

    return execute(request, run)


@router.put(
    "/admin/grow/programs/{program_id}/matching-claims/{claim_id}/grant-approval",
    response_model=MatchingGrantView,
)
def approve_matching_grant(
    program_id: UUID,
    claim_id: UUID,
    body: MatchingGrantApprovalRequest,
    request: Request,
    response: Response,
) -> MatchingGrantView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingGrantView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def approve() -> MatchingGrantView:
            actor = _actor(workflow, Audience.ADMIN)
            program, claim, milestone, budget, verification, grant = _context(
                workflow, actor, program_id, claim_id
            )
            if (
                body.claim_sha256 != claim.claim_sha256
                or body.verification_audit_id != verification.audit_id
            ):
                raise JourneyError("grow_matching_claim_revision_conflict", 409)
            maximum = min(
                milestone.maximum_award_minor,
                verification.eligible_minor * milestone.cap_bps // 10_000,
            )
            if body.amount_minor > maximum:
                raise JourneyError("grow_matching_grant_exceeds_verified_amount", 422)
            policy_time = _admission_clock(workflow)
            policy, _ = _approval_policy(session, at=policy_time, amount=body.amount_minor)
            predecessor_sha256 = body.renew_expired_approval_sha256
            replay = session.scalar(
                select(GrowMatchingGrantApproval).where(
                    GrowMatchingGrantApproval.claim_id == claim.id,
                    GrowMatchingGrantApproval.renewed_from_sha256 == predecessor_sha256,
                )
            )
            posting = session.get(GrowMatchingGrantSettlement, claim.id)
            if replay is not None:
                if (
                    replay.approved_by != actor.user_id
                    or replay.approved_assignment_id != grant.id
                    or replay.amount_minor != body.amount_minor
                    or replay.verification_audit_id != verification.audit_id
                ):
                    raise JourneyError("grow_matching_grant_already_approved", 409)
                if _matching_authority(workflow, actor, program, claim, verification) != grant:
                    raise JourneyError("grow_matching_sponsor_authority_denied", 403)
                now = _catalogue_now(workflow)
                receipt = posting if posting and posting.approval_id == replay.id else None
                if (
                    receipt is None
                    and replay.expires_at > now
                    and replay.approval_policy_id != policy.id
                ):
                    raise JourneyError("grow_matching_grant_approval_stale", 409)
                return _view(replay, receipt, now)
            require_verified_claim_file(session, claim, verification)
            if predecessor_sha256 is not None:
                latest = _latest_approval(session, claim.id)
                if (
                    latest is None
                    or latest.approval_sha256 != predecessor_sha256
                    or latest.expires_at > policy_time
                    or posting is not None
                ):
                    raise JourneyError("grow_matching_expired_grant_approval_required", 409)
            if _available(session, budget, policy_time) < body.amount_minor:
                raise JourneyError("grow_matching_budget_unencumbered_funds_required", 409)
            if _matching_authority(workflow, actor, program, claim, verification) != grant:
                raise JourneyError("grow_matching_sponsor_authority_denied", 403)
            approval_id = uuid4()
            digest = _digest(
                "uvse.grow.matching.grant.approval.v1",
                str(approval_id),
                claim.claim_sha256,
                str(verification.audit_id),
                budget.terms_sha256,
                str(policy.id),
                str(actor.user_id),
                str(grant.id),
                str(body.amount_minor),
                predecessor_sha256 or "",
            )
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.grow.matching.grant_approved",
                resource_type="finance_grow_matching_claim",
                resource_id=claim.id,
                scope_id=budget.sponsor_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "amount_minor": body.amount_minor,
                    "terms_sha256": f"sha256:{digest}",
                    "assignment_id": str(grant.id),
                },
            )
            approval = GrowMatchingGrantApproval(
                id=approval_id,
                claim_id=claim.id,
                budget_id=budget.id,
                verification_audit_id=verification.audit_id,
                approval_policy_id=policy.id,
                amount_minor=body.amount_minor,
                approval_sha256=digest,
                renewed_from_sha256=predecessor_sha256,
                approved_by=actor.user_id,
                approved_assignment_id=grant.id,
                approved_at=policy_time,
                expires_at=policy_time + timedelta(seconds=policy.approval_ttl_seconds),
                audit_id=audit.id,
            )
            session.add(approval)
            session.flush()
            return _view(approval, None, _catalogue_now(workflow))

        return command(request, session, approve)

    return execute(request, run)


def _locked_beneficiary_wallet(
    session: Session, budget: GrowMatchingBudget, beneficiary_id: UUID
) -> FinanceWallet:
    keys = (
        FinanceWallet.identity_id == beneficiary_id,
        FinanceWallet.organization_id.is_(None),
        FinanceWallet.state == "active",
        FinanceWallet.purpose == "personal",
        FinanceWallet.currency == "KES",
    )
    hint = session.scalar(select(FinanceWallet).where(*keys))
    if hint is None:
        raise JourneyError("grow_matching_beneficiary_wallet_unavailable", 409)
    codes = {
        budget.ledger_account_id: _capacity_ledger_code(budget.id),
        hint.ledger_account_id: f"wallet:identity:{beneficiary_id}:personal",
    }
    try:
        ledgers = list(
            session.scalars(
                select(FinanceAccount)
                .where(FinanceAccount.id.in_(codes))
                .order_by(FinanceAccount.id)
                .with_for_update(nowait=True)
                .execution_options(populate_existing=True)
            )
        )
        wallet = session.scalar(
            select(FinanceWallet)
            .where(FinanceWallet.id == hint.id, *keys)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    except OperationalError as error:
        if getattr(error.orig, "sqlstate", None) == "55P03":
            raise JourneyError("grow_matching_grant_custody_busy", 409) from None
        raise
    if (
        len(ledgers) != 2
        or wallet is None
        or wallet.ledger_account_id not in codes
        or wallet.ledger_account_id == budget.ledger_account_id
        or any(
            ledger.code != codes[ledger.id]
            or ledger.state != "active"
            or ledger.account_type != "liability"
            or ledger.currency != "KES"
            or ledger.normal_side != "credit"
            for ledger in ledgers
        )
    ):
        raise JourneyError("grow_matching_beneficiary_wallet_unavailable", 409)
    return wallet


@router.post(
    "/admin/grow/programs/{program_id}/matching-claims/{claim_id}/grant-settlement",
    response_model=MatchingGrantView,
)
def settle_matching_grant(
    program_id: UUID,
    claim_id: UUID,
    body: MatchingGrantSettlementRequest,
    request: Request,
    response: Response,
) -> MatchingGrantView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingGrantView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def settle() -> MatchingGrantView:
            actor = _actor(workflow, Audience.ADMIN)
            program, claim, milestone, budget, verification, grant = _context(
                workflow, actor, program_id, claim_id
            )
            approval = _latest_approval(session, claim.id)
            if (
                approval is None
                or approval.approval_sha256 != body.approval_sha256
                or approval.verification_audit_id != verification.audit_id
                or approval.approved_by != actor.user_id
                or approval.approved_assignment_id != grant.id
            ):
                raise JourneyError("grow_matching_grant_approval_required", 409)
            existing = session.get(GrowMatchingGrantSettlement, claim.id)
            if existing is not None:
                if existing.approval_id != approval.id:
                    raise JourneyError("grow_matching_budget_reconciliation_required", 409)
                if _matching_authority(workflow, actor, program, claim, verification) != grant:
                    raise JourneyError("grow_matching_sponsor_authority_denied", 403)
                return _view(approval, existing, _catalogue_now(workflow))
            require_verified_claim_file(session, claim, verification)
            open_claim_file(workflow, claim)
            wallet = _locked_beneficiary_wallet(session, budget, claim.subject_id)
            now = _admission_clock(workflow)
            policy, _ = _approval_policy(session, at=now, amount=approval.amount_minor)
            if (
                policy.id != approval.approval_policy_id
                or now >= approval.expires_at
                or approval.amount_minor
                > min(
                    milestone.maximum_award_minor,
                    verification.eligible_minor * milestone.cap_bps // 10_000,
                )
            ):
                raise JourneyError("grow_matching_grant_approval_stale", 409)
            if (
                _available(session, budget, now, for_approval_id=approval.id)
                < approval.amount_minor
            ):
                raise JourneyError("grow_matching_budget_unencumbered_funds_required", 409)
            if (
                _matching_authority(workflow, actor, program, claim, verification) != grant
                or _catalogue_now(workflow) >= approval.expires_at
            ):
                raise JourneyError("grow_matching_grant_approval_stale", 409)
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=actor.user_id,
                action="finance.grow.matching.grant_paid",
                resource_type="finance_grow_matching_claim",
                resource_id=claim.id,
                scope_id=budget.sponsor_id,
                request_id=workflow.request_id,
                outcome="success",
                details={
                    "terms_sha256": f"sha256:{approval.approval_sha256}",
                    "assignment_id": str(grant.id),
                    "amount_minor": approval.amount_minor,
                },
            )
            try:
                batch_id = post_journal(
                    session,
                    source_type=GROW_MATCHING_GRANT_SETTLEMENT_SOURCE,
                    source_id=claim.id,
                    audit_record_id=audit.id,
                    posted_at=now,
                    lines=(
                        JournalLine(budget.ledger_account_id, "debit", approval.amount_minor),
                        JournalLine(wallet.ledger_account_id, "credit", approval.amount_minor),
                    ),
                )
            except ValueError as error:
                if str(error) == "finance_insufficient_available_funds":
                    raise JourneyError(
                        "grow_matching_beneficiary_wallet_credit_unavailable", 409
                    ) from None
                raise
            posting = GrowMatchingGrantSettlement(
                claim_id=claim.id,
                approval_id=approval.id,
                budget_id=budget.id,
                beneficiary_wallet_id=wallet.id,
                amount_minor=approval.amount_minor,
                journal_batch_id=batch_id,
                posted_at=now,
                audit_id=audit.id,
            )
            session.add(posting)
            session.flush()
            _read_funded_balance(session, budget)
            enqueue(
                session,
                audit=audit,
                event_type=audit.action,
                resource_type="finance_grow_matching_claim",
                resource_id=claim.id,
            )
            if _matching_authority(workflow, actor, program, claim, verification) != grant:
                raise JourneyError("grow_matching_sponsor_authority_denied", 403)
            return _view(approval, posting, _catalogue_now(workflow))

        return command(request, session, settle)

    return execute(request, run)


@router.get(
    "/client/grow/programs/{program_id}/matching-claims/{claim_id}/grant",
    response_model=MatchingGrantView,
)
def read_own_matching_grant(
    program_id: UUID, claim_id: UUID, request: Request, response: Response
) -> MatchingGrantView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> MatchingGrantView | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> MatchingGrantView:
            actor = _actor(workflow, Audience.CLIENT)
            claim, _ = _claim(session, program_id, claim_id, lock=False)
            if claim.subject_id != actor.user_id:
                raise JourneyError("grow_matching_claim_not_found", 404)
            posting = session.get(GrowMatchingGrantSettlement, claim.id)
            approval = (
                session.get(GrowMatchingGrantApproval, posting.approval_id)
                if posting
                else _latest_approval(session, claim.id)
            )
            if approval is None or workflow.actor(Audience.CLIENT, business=True) != actor:
                raise JourneyError("grow_matching_grant_not_found", 404)
            return _view(approval, posting, _catalogue_now(workflow))

        return command(request, session, read)

    return execute(request, run)
