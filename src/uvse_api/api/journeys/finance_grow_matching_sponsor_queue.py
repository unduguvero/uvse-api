"""Sponsor-scoped discovery for verified Grow matching grant work."""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import AwareDatetime
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_grow_matching import (
    Digest,
    _actor,
    _program,
    _selected_assignment,
)
from uvse_api.api.journeys.finance_grow_matching_budgets import (
    _admission_clock,
    _approval_policy,
    _budget,
    _totals,
)
from uvse_api.api.journeys.finance_grow_matching_files import require_verified_claim_file
from uvse_api.api.journeys.finance_grow_matching_grants import (
    _available,
    _latest_approval,
    _matching_authority,
)
from uvse_api.api.journeys.finance_grow_program_catalogue import (
    _catalogue_now,
    _require_catalogue_admin_scope,
)
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.programs.matching_budget_models import GrowMatchingBudget
from uvse_api.domains.finance.programs.matching_grant_models import (
    GrowMatchingGrantSettlement,
)
from uvse_api.domains.finance.programs.matching_models import (
    GrowMatchingClaim,
    GrowMatchingMilestone,
    GrowMatchingVerification,
)
from uvse_api.domains.finance.programs.models import (
    FinanceGrowProgram,
    FinanceGrowProgramVersion,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor
from uvse_api.domains.organizations.contracts import AssignmentSnapshot, ScopedRole

router = APIRouter(
    tags=["Grow matching grant discovery"],
    responses={status: {"model": ErrorResponse} for status in (401, 403, 404, 409, 422, 429, 503)},
)


class SponsorMatchingProgramItem(Contract):
    program_id: UUID
    title: str
    published_version_id: UUID
    published_version: int
    currency: Literal["KES"] = "KES"
    budget_state: Literal["not_configured", "unfunded", "funded"]
    available_budget_minor: str | None


class SponsorMatchingProgramPage(Contract):
    items: list[SponsorMatchingProgramItem]
    next_after: UUID | None


class SponsorMatchingClaimItem(Contract):
    program_id: UUID
    claim_id: UUID
    claim_sha256: Digest
    version_id: UUID
    milestone_id: UUID
    verification_audit_id: UUID
    eligible_minor: str
    maximum_match_minor: str
    budget_state: Literal["not_configured", "unfunded", "funded"]
    available_budget_minor: str | None
    grant_state: Literal["ready", "approved", "expired"]
    approved_amount_minor: str | None
    approval_expires_at: AwareDatetime | None
    can_settle_with_selected_assignment: bool
    settlement_ready: bool
    approval_sha256: Digest | None


class SponsorMatchingClaimPage(Contract):
    items: list[SponsorMatchingClaimItem]
    next_after: UUID | None


def _selected_sponsor(
    workflow: CompletionWorkflow, actor: AuthenticatedActor
) -> AssignmentSnapshot:
    """Require the active, recent-MFA selected Foundation/Branch Admin assignment."""
    assignment = _selected_assignment(workflow, actor)
    if assignment.role not in {ScopedRole.FOUNDATION_ADMIN, ScopedRole.BRANCH_ADMIN}:
        raise JourneyError("grow_matching_sponsor_authority_denied", 403)
    return assignment


def _recheck_sponsor(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    expected: AssignmentSnapshot,
) -> None:
    current = _selected_sponsor(workflow, actor)
    scope = _require_catalogue_admin_scope(workflow, actor, expected.scope.organization_id)
    if current != expected or scope != expected.scope:
        raise JourneyError("grow_matching_sponsor_authority_denied", 403)


def _budget_readiness(
    workflow: CompletionWorkflow, program_id: UUID, version_id: UUID
) -> tuple[Literal["not_configured", "unfunded", "funded"], str | None, GrowMatchingBudget | None]:
    budget = _budget(workflow, program_id, version_id)
    if budget is None:
        return "not_configured", None, None
    # Reuse the grant path's full ledger, funding and reservation reconciliation.
    available = _available(workflow.session, budget, _catalogue_now(workflow))
    funded, _reserved = _totals(workflow.session, budget.id)
    return ("funded" if funded > 0 else "unfunded"), str(available), budget


@router.get("/admin/grow/matching-grant-programs", response_model=SponsorMatchingProgramPage)
def list_sponsor_matching_programs(
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> SponsorMatchingProgramPage | JSONResponse:
    """List only the selected sponsor's published programmes for mobile rediscovery."""
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> SponsorMatchingProgramPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> SponsorMatchingProgramPage:
            actor = _actor(workflow, Audience.ADMIN)
            sponsor = _selected_sponsor(workflow, actor)
            selected_scope = _require_catalogue_admin_scope(
                workflow, actor, sponsor.scope.organization_id
            )
            if selected_scope != sponsor.scope:
                raise JourneyError("grow_matching_sponsor_authority_denied", 403)
            organization_id = sponsor.scope.organization_id
            kind = sponsor.scope.kind.value

            versions = FinanceGrowProgramVersion
            latest_published = (
                select(func.max(versions.version))
                .where(
                    versions.program_id == FinanceGrowProgram.id,
                    versions.state == "published",
                )
                .correlate(FinanceGrowProgram)
                .scalar_subquery()
            )
            statement = (
                select(FinanceGrowProgram, versions)
                .join(versions, versions.program_id == FinanceGrowProgram.id)
                .where(
                    FinanceGrowProgram.publisher_organization_id == organization_id,
                    FinanceGrowProgram.publisher_organization_kind == kind,
                    versions.state == "published",
                    versions.version == latest_published,
                )
                .order_by(FinanceGrowProgram.id)
            )
            if after is not None:
                cursor_exists = session.scalar(
                    select(FinanceGrowProgram.id)
                    .join(versions, versions.program_id == FinanceGrowProgram.id)
                    .where(
                        FinanceGrowProgram.id == after,
                        FinanceGrowProgram.publisher_organization_id == organization_id,
                        FinanceGrowProgram.publisher_organization_kind == kind,
                        versions.state == "published",
                        versions.version == latest_published,
                    )
                    .limit(1)
                )
                if cursor_exists is None:
                    raise JourneyError("grow_matching_program_cursor_invalid", 422)
                statement = statement.where(FinanceGrowProgram.id > after)
            rows = session.execute(statement.limit(limit + 1)).all()
            page_rows = rows[:limit]
            items: list[SponsorMatchingProgramItem] = []
            for program, version in page_rows:
                budget_state, available, _budget_row = _budget_readiness(
                    workflow, program.id, version.id
                )
                items.append(
                    SponsorMatchingProgramItem(
                        program_id=program.id,
                        title=version.title,
                        published_version_id=version.id,
                        published_version=version.version,
                        budget_state=budget_state,
                        available_budget_minor=available,
                    )
                )
            _recheck_sponsor(workflow, actor, sponsor)
            return SponsorMatchingProgramPage(
                items=items,
                next_after=page_rows[-1][0].id if len(rows) > limit and page_rows else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(
    "/admin/grow/programs/{program_id}/matching-grant-claims",
    response_model=SponsorMatchingClaimPage,
)
def list_sponsor_verified_matching_claims(
    program_id: UUID,
    request: Request,
    response: Response,
    after: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> SponsorMatchingClaimPage | JSONResponse:
    """Find independently verified, custodied claims in the exact sponsor programme."""
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> SponsorMatchingClaimPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)

        def read() -> SponsorMatchingClaimPage:
            actor = _actor(workflow, Audience.ADMIN)
            program = _program(session, program_id)
            sponsor = _selected_sponsor(workflow, actor)
            if (
                sponsor.scope.organization_id != program.publisher_organization_id
                or sponsor.scope.kind.value != program.publisher_organization_kind
            ):
                # Make an out-of-scope program indistinguishable from a missing one.
                raise JourneyError("grow_matching_program_not_found", 404)

            statement = (
                select(GrowMatchingClaim, GrowMatchingMilestone, GrowMatchingVerification)
                .join(
                    GrowMatchingMilestone,
                    GrowMatchingMilestone.id == GrowMatchingClaim.milestone_id,
                )
                .join(
                    GrowMatchingVerification,
                    GrowMatchingVerification.claim_id == GrowMatchingClaim.id,
                )
                .where(
                    GrowMatchingClaim.program_id == program_id,
                    GrowMatchingVerification.decision == "verified",
                    GrowMatchingVerification.claim_sha256 == GrowMatchingClaim.claim_sha256,
                    GrowMatchingVerification.eligible_minor > 0,
                    GrowMatchingVerification.eligible_minor <= GrowMatchingClaim.expense_minor,
                    ~select(GrowMatchingGrantSettlement.claim_id)
                    .where(GrowMatchingGrantSettlement.claim_id == GrowMatchingClaim.id)
                    .exists(),
                )
                .order_by(GrowMatchingClaim.id)
            )
            if after is not None:
                cursor_exists = session.scalar(
                    select(GrowMatchingClaim.id).where(
                        GrowMatchingClaim.id == after,
                        GrowMatchingClaim.program_id == program_id,
                        GrowMatchingClaim.id.in_(
                            select(GrowMatchingVerification.claim_id).where(
                                GrowMatchingVerification.decision == "verified"
                            )
                        ),
                    )
                )
                if cursor_exists is None:
                    raise JourneyError("grow_matching_claim_cursor_invalid", 422)
                statement = statement.where(GrowMatchingClaim.id > after)

            rows = session.execute(statement.limit(limit + 1)).all()
            visible: list[SponsorMatchingClaimItem] = []
            now = _catalogue_now(workflow)
            budgets: dict[
                UUID,
                tuple[
                    Literal["not_configured", "unfunded", "funded"],
                    str | None,
                    GrowMatchingBudget | None,
                ],
            ] = {}
            for claim, milestone, verification in rows[:limit]:
                try:
                    if (
                        _matching_authority(workflow, actor, program, claim, verification)
                        != sponsor
                    ):
                        raise JourneyError("grow_matching_sponsor_authority_denied", 403)
                    require_verified_claim_file(session, claim, verification)
                except JourneyError as error:
                    # Invalid, conflicted, inactive or legacy non-custodied claims are not
                    # exposed as ready-to-process items. Operational/reconciliation errors
                    # still fail closed for the entire response.
                    if error.code in {
                        "grow_matching_verifier_denied",
                        "grow_matching_grant_sponsor_independence_required",
                        "grow_program_enrollment_scope_unavailable",
                        "grow_matching_verified_claim_required",
                        "grow_matching_custodied_verification_required",
                        "grow_matching_evidence_unavailable",
                    }:
                        continue
                    raise

                if claim.version_id not in budgets:
                    budgets[claim.version_id] = _budget_readiness(
                        workflow, program_id, claim.version_id
                    )
                budget_state, available_text, budget = budgets[claim.version_id]
                latest = _latest_approval(session, claim.id)
                settlement = session.get(GrowMatchingGrantSettlement, claim.id)
                if settlement is not None:
                    continue
                approval_state: Literal["ready", "approved", "expired"] = "ready"
                approval_amount = None
                approval_expires = None
                approval_hash = None
                can_settle = False
                settlement_ready = False
                if latest is not None:
                    approval_amount = str(latest.amount_minor)
                    approval_expires = latest.expires_at
                    if latest.expires_at <= now:
                        approval_state = "expired"
                    else:
                        approval_state = "approved"
                        can_settle = (
                            latest.approved_by == actor.user_id
                            and latest.approved_assignment_id == sponsor.id
                            and latest.verification_audit_id == verification.audit_id
                        )
                        if can_settle:
                            approval_hash = latest.approval_sha256
                        if (
                            can_settle
                            and budget is not None
                            and latest.budget_id == budget.id
                            and budget_state == "funded"
                            and available_text is not None
                            and latest.amount_minor
                            <= min(
                                milestone.maximum_award_minor,
                                verification.eligible_minor * milestone.cap_bps // 10_000,
                            )
                        ):
                            policy_time = _admission_clock(workflow)
                            policy, _ = _approval_policy(
                                session, at=policy_time, amount=latest.amount_minor
                            )
                            if (
                                policy.id == latest.approval_policy_id
                                and policy_time < latest.expires_at
                            ):
                                available_for_approval = _available(
                                    session, budget, policy_time, for_approval_id=latest.id
                                )
                                settlement_ready = available_for_approval >= latest.amount_minor
                maximum = min(
                    milestone.maximum_award_minor,
                    verification.eligible_minor * milestone.cap_bps // 10_000,
                )
                visible.append(
                    SponsorMatchingClaimItem(
                        program_id=program.id,
                        claim_id=claim.id,
                        claim_sha256=claim.claim_sha256,
                        version_id=claim.version_id,
                        milestone_id=milestone.id,
                        verification_audit_id=verification.audit_id,
                        eligible_minor=str(verification.eligible_minor),
                        maximum_match_minor=str(maximum),
                        budget_state=budget_state,
                        available_budget_minor=available_text,
                        grant_state=approval_state,
                        approved_amount_minor=approval_amount,
                        approval_expires_at=approval_expires,
                        can_settle_with_selected_assignment=can_settle,
                        settlement_ready=settlement_ready,
                        approval_sha256=approval_hash,
                    )
                )
            _recheck_sponsor(workflow, actor, sponsor)
            has_more = len(rows) > limit
            return SponsorMatchingClaimPage(
                items=visible,
                next_after=(visible[-1].claim_id if has_more and visible else None),
            )

        return command(request, session, read)

    result = execute(request, run)
    if isinstance(result, JSONResponse):
        result.headers["Cache-Control"] = "no-store"
    return result
