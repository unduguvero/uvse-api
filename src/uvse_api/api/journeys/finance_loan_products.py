"""CBO Admin drafts of disabled-by-default member loan product terms."""

from datetime import datetime
from typing import Annotated, Literal, NoReturn, cast
from uuid import UUID

from fastapi import APIRouter, Header, Query, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field, StrictBool, StrictInt, StringConstraints
from sqlalchemy import func, select, tuple_
from sqlalchemy.orm import Session

from uvse_api.api.journeys.completion import CompletionWorkflow
from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_restrictions import member_eligibility_for_membership
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.lending.guarantees import (
    GUARANTEE_DISCLOSURE,
    GUARANTEE_DISCLOSURE_VERSION,
    decide_loan_guarantee_offer,
    offer_loan_guarantee,
    withdraw_loan_guarantee_consent,
)
from uvse_api.domains.finance.lending.models import (
    FinanceLoanApplication,
    FinanceLoanGuaranteeDecision,
    FinanceLoanGuaranteeOffer,
    FinanceLoanGuaranteeWithdrawal,
    FinanceLoanProductPolicy,
)
from uvse_api.domains.finance.lending.policy import (
    LoanProductTerms,
    loan_product_readiness_gaps,
)
from uvse_api.domains.finance.lending.service import (
    create_loan_application_draft,
    create_loan_product_policy_draft,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.savings.personal import read_personal_savings_position
from uvse_api.domains.finance.share_capital.models import SHARE_UNIT_PRICE_MINOR
from uvse_api.domains.finance.share_capital.service import (
    ShareCapitalPosition,
    read_member_share_capital_history,
)
from uvse_api.domains.iam.contracts import Audience, AuthenticatedActor, ResourceScope
from uvse_api.domains.organizations.contracts import (
    MembershipSnapshot,
    OrganizationKind,
    OrganizationScope,
    ScopedRole,
)
from uvse_api.infrastructure.idempotency.service import (
    IdempotencyConflict,
    StoredResult,
    execute_once,
)

router = APIRouter(
    tags=["Loan product policies"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 404, 409, 422, 429, 503)},
)
IdempotencyKey = Annotated[str, Header(alias="Idempotency-Key", min_length=16, max_length=128)]
ProductCode = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
PolicyReference = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=240)
]


class LoanProductPolicyDraftRequest(Contract):
    expected_version: Annotated[StrictInt, Field(ge=0)]
    product_code: ProductCode
    rationale: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)
    ]
    collateral_multiple: Literal[3, 4] = 3
    same_branch_guarantor_allowed: StrictBool = False
    interest_enabled: StrictBool | None = None
    interest_rate_basis_points: Annotated[StrictInt | None, Field(ge=0)] = None
    tenor_days: Annotated[StrictInt | None, Field(gt=0)] = None
    repayment_frequency: Annotated[
        str | None, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)
    ] = None
    product_limit_minor: Annotated[StrictInt | None, Field(ge=1, le=MAX_MINOR_UNITS)] = None
    affordability_policy_reference: PolicyReference | None = None
    collateral_policy_reference: PolicyReference | None = None
    penalty_policy_reference: PolicyReference | None = None
    grace_period_days: Annotated[StrictInt | None, Field(ge=0)] = None
    approval_policy_reference: PolicyReference | None = None
    provider_custody_approval_reference: PolicyReference | None = None
    compliance_approval_reference: PolicyReference | None = None
    operational_readiness_reference: PolicyReference | None = None
    governance_approval_reference: PolicyReference | None = None

    def loan_terms(self) -> LoanProductTerms:
        return LoanProductTerms(
            interest_enabled=self.interest_enabled,
            interest_rate_basis_points=self.interest_rate_basis_points,
            collateral_multiple=self.collateral_multiple,
            four_x_approved=False,
            tenor_days=self.tenor_days,
            repayment_frequency=self.repayment_frequency,
            product_limit_minor=self.product_limit_minor,
            affordability_policy_reference=self.affordability_policy_reference,
            collateral_policy_reference=self.collateral_policy_reference,
            penalty_policy_reference=self.penalty_policy_reference,
            grace_period_days=self.grace_period_days,
            approval_policy_reference=self.approval_policy_reference,
            provider_custody_approval_reference=self.provider_custody_approval_reference,
            compliance_approval_reference=self.compliance_approval_reference,
            operational_readiness_reference=self.operational_readiness_reference,
            governance_approval_reference=self.governance_approval_reference,
        )


class LoanApplicationDraftRequest(Contract):
    product_code: ProductCode
    requested_principal_minor: Annotated[StrictInt, Field(ge=1, le=MAX_MINOR_UNITS)]


class LoanGuaranteeOfferRequest(Contract):
    guarantor_identity_id: UUID
    guarantor_membership_id: UUID
    maximum_liability_minor: Annotated[StrictInt, Field(ge=1, le=MAX_MINOR_UNITS)]


class LoanGuaranteeOfferView(Contract):
    offer_id: UUID
    application_id: UUID
    status: Literal["offered", "expired", "unavailable"]
    maximum_liability_minor: str
    currency: Literal["KES"]
    terms_digest: str
    disclosure_version: int
    disclosure_digest: str
    risk_disclosure: str
    expires_at: datetime


class LoanGuaranteeOfferPage(Contract):
    items: list[LoanGuaranteeOfferView]
    next_before: UUID | None


class LoanGuaranteeDecisionRequest(Contract):
    decision: Literal["accepted", "declined"]
    disclosure_digest: Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]


class LoanGuaranteeDecisionView(Contract):
    offer_id: UUID
    decision: Literal["accepted", "declined"]
    disclosure_digest: str
    decided_at: datetime


class LoanGuaranteeDisclosureTerms(Contract):
    terms_digest: str
    loan_principal_minor: str
    interest_enabled: bool
    interest_rate_basis_points: int | None
    tenor_days: int
    repayment_frequency: str


class LoanGuaranteeDecisionResponse(Contract):
    decision: LoanGuaranteeDecisionView | None
    terms: LoanGuaranteeDisclosureTerms


class LoanGuaranteeWithdrawalView(Contract):
    offer_id: UUID
    withdrawn_at: datetime


class LoanGuaranteeWithdrawalResponse(Contract):
    can_withdraw: bool
    withdrawal: LoanGuaranteeWithdrawalView | None


class LoanProductPolicyView(Contract):
    policy_id: UUID
    cbo_organization_id: UUID
    branch_organization_id: UUID
    foundation_organization_id: UUID
    product_code: str
    rationale: str
    version: int
    state: Literal["draft", "published"]
    borrower_scope: Literal["member"]
    currency: Literal["KES"]
    collateral_multiple: Literal[3, 4]
    four_x_approved: bool
    same_branch_guarantor_allowed: bool
    interest_enabled: bool | None
    interest_rate_basis_points: int | None
    tenor_days: int | None
    repayment_frequency: str | None
    product_limit_minor: str | None
    affordability_policy_reference: str | None
    collateral_policy_reference: str | None
    penalty_policy_reference: str | None
    grace_period_days: int | None
    approval_policy_reference: str | None
    provider_custody_approval_reference: str | None
    compliance_approval_reference: str | None
    operational_readiness_reference: str | None
    governance_approval_reference: str | None
    terms_digest: str
    is_enabled: bool
    readiness_gaps: list[str]
    created_at: datetime
    published_at: datetime | None


class LoanProductPolicyHistoryResponse(Contract):
    cbo_organization_id: UUID
    items: list[LoanProductPolicyView]


class AvailableLoanProductCatalogueResponse(Contract):
    cbo_organization_id: UUID
    items: list[LoanProductPolicyView]


class LoanApplicationView(Contract):
    application_id: UUID
    cbo_organization_id: UUID
    product_code: str
    product_policy_version: int
    requested_principal_minor: str
    state: Literal[
        "draft",
        "security_pending",
        "review_pending",
        "approved",
        "rejected",
        "cancelled",
        "expired",
    ]
    terms_digest: str
    created_at: datetime


class LoanCollateralPreview(Contract):
    application_id: UUID
    currency: Literal["KES"]
    share_capital_minor: str
    whole_share_units: int
    residual_minor: str
    share_factor_basis_points: int
    share_collateral_estimate_minor: str
    savings_principal_estimate_minor: str


class LoanApplicationHistoryResponse(Contract):
    items: list[LoanApplicationView]


class LoanProductPolicyMutationResponse(LoanProductPolicyView):
    pass


def _terms(row: FinanceLoanProductPolicy) -> LoanProductTerms:
    return LoanProductTerms(
        interest_enabled=row.interest_enabled,
        interest_rate_basis_points=row.interest_rate_basis_points,
        collateral_multiple=row.collateral_multiple,
        four_x_approved=row.four_x_approved,
        tenor_days=row.tenor_days,
        repayment_frequency=row.repayment_frequency,
        product_limit_minor=row.product_limit_minor,
        affordability_policy_reference=row.affordability_policy_reference,
        collateral_policy_reference=row.collateral_policy_reference,
        penalty_policy_reference=row.penalty_policy_reference,
        grace_period_days=row.grace_period_days,
        approval_policy_reference=row.approval_policy_reference,
        provider_custody_approval_reference=row.provider_custody_approval_reference,
        compliance_approval_reference=row.compliance_approval_reference,
        operational_readiness_reference=row.operational_readiness_reference,
        governance_approval_reference=row.governance_approval_reference,
    )


def _policy_view(row: FinanceLoanProductPolicy) -> LoanProductPolicyView:
    return LoanProductPolicyView(
        policy_id=row.id,
        cbo_organization_id=row.cbo_organization_id,
        branch_organization_id=row.branch_organization_id,
        foundation_organization_id=row.foundation_organization_id,
        product_code=row.product_code,
        rationale=row.rationale,
        version=row.version,
        state=cast(Literal["draft", "published"], row.state),
        borrower_scope=cast(Literal["member"], row.borrower_scope),
        currency=cast(Literal["KES"], row.currency),
        collateral_multiple=cast(Literal[3, 4], row.collateral_multiple),
        four_x_approved=row.four_x_approved,
        same_branch_guarantor_allowed=row.same_branch_guarantor_allowed,
        interest_enabled=row.interest_enabled,
        interest_rate_basis_points=row.interest_rate_basis_points,
        tenor_days=row.tenor_days,
        repayment_frequency=row.repayment_frequency,
        product_limit_minor=(
            str(row.product_limit_minor) if row.product_limit_minor is not None else None
        ),
        affordability_policy_reference=row.affordability_policy_reference,
        collateral_policy_reference=row.collateral_policy_reference,
        penalty_policy_reference=row.penalty_policy_reference,
        grace_period_days=row.grace_period_days,
        approval_policy_reference=row.approval_policy_reference,
        provider_custody_approval_reference=row.provider_custody_approval_reference,
        compliance_approval_reference=row.compliance_approval_reference,
        operational_readiness_reference=row.operational_readiness_reference,
        governance_approval_reference=row.governance_approval_reference,
        terms_digest=row.terms_digest or "",
        is_enabled=row.is_enabled,
        readiness_gaps=list(loan_product_readiness_gaps(_terms(row))),
        created_at=row.created_at,
        published_at=row.published_at,
    )


def _loan_application_view(row: FinanceLoanApplication) -> LoanApplicationView:
    return LoanApplicationView(
        application_id=row.id,
        cbo_organization_id=row.cbo_organization_id,
        product_code=row.product_code,
        product_policy_version=row.product_policy_version,
        requested_principal_minor=str(row.requested_principal_minor),
        state=cast(
            Literal[
                "draft",
                "security_pending",
                "review_pending",
                "approved",
                "rejected",
                "cancelled",
                "expired",
            ],
            row.state,
        ),
        terms_digest=row.terms_digest,
        created_at=row.created_at,
    )


def _selected_loan_member_scope(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    *,
    now: datetime,
    lock: bool = False,
) -> MembershipSnapshot:
    view = workflow.session_view(actor)
    if view.membership_id is None:
        raise JourneyError("finance_loan_member_scope_denied", 403)
    membership = workflow.organizations.membership(
        view.membership_id,
        actor.user_id,
        now=now,
        lock=lock,
    )
    if (
        membership is None
        or membership.scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}
        or membership.cbo_id not in membership.scope.ancestry
        or len(membership.scope.ancestry) < 3
    ):
        raise JourneyError("finance_loan_member_scope_denied", 403)
    return membership


def _require_cbo_product_scope(
    workflow: CompletionWorkflow,
    actor: AuthenticatedActor,
    cbo_organization_id: UUID,
    *,
    require_recent_mfa: bool = False,
) -> OrganizationScope:
    view = workflow.session_view(actor)
    scope = workflow.organizations.scope(cbo_organization_id, lock=True)
    resource = ResourceScope(
        "organization",
        resource_id=cbo_organization_id,
        organization_id=cbo_organization_id,
        tenant_id=scope.foundation_id if scope is not None else None,
    )
    if (
        actor.audience != Audience.ADMIN
        or view.role != ScopedRole.CBO_ADMIN.value
        or view.organization_id != cbo_organization_id
        or scope is None
        or scope.kind is not OrganizationKind.CBO
        or not workflow.authorizer.authorize(actor, "finance.loan.product.manage", resource)
    ):
        raise JourneyError("finance_loan_product_access_denied", 403)
    if require_recent_mfa and not workflow.mfa.require_recent(actor):
        raise JourneyError("mfa_recent_proof_required", 403)
    return scope


def _raise_policy_error(error: ValueError) -> NoReturn:
    status_by_code = {
        "finance_loan_application_unavailable": 404,
        "finance_loan_guarantee_offer_exists": 409,
        "finance_loan_guarantee_amount_invalid": 422,
        "finance_loan_guarantor_unavailable": 404,
        "finance_loan_guarantee_offer_unavailable": 404,
        "finance_loan_guarantee_offer_expired": 409,
        "finance_loan_guarantee_disclosure_changed": 409,
        "finance_loan_guarantee_offer_decided": 409,
        "finance_loan_guarantee_decision_invalid": 422,
        "finance_loan_guarantee_consent_unavailable": 404,
        "finance_loan_guarantee_consent_withdrawn": 409,
        "finance_loan_guarantee_consent_committed": 409,
        "finance_loan_policy_scope_changed": 409,
        "finance_loan_policy_revision_conflict": 409,
        "finance_loan_membership_changed": 409,
        "finance_loan_active_loan_exists": 409,
        "finance_loan_product_code_invalid": 422,
        "finance_loan_policy_invalid": 422,
        "finance_loan_application_invalid": 422,
        "finance_loan_product_limit_exceeded": 422,
        "finance_loan_member_restricted": 403,
        "finance_loan_product_unavailable": 404,
    }
    code = str(error)
    if code in {
        "finance_loan_guarantor_scope_denied",
        "finance_loan_guarantor_membership_inactive",
    }:
        code = "finance_loan_guarantor_unavailable"
    raise JourneyError(
        code if code in status_by_code else "finance_loan_product_unavailable",
        status_by_code.get(code, 503),
    ) from None


@router.get(
    "/admin/finance/cbos/{cbo_organization_id}/loan-product-policies",
    response_model=LoanProductPolicyHistoryResponse,
)
def read_cbo_loan_product_policies(
    cbo_organization_id: UUID,
    request: Request,
    product_code: str | None = Query(default=None, min_length=1, max_length=80),
) -> LoanProductPolicyHistoryResponse | JSONResponse:
    def run(session: Session) -> LoanProductPolicyHistoryResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def read() -> LoanProductPolicyHistoryResponse:
            _require_cbo_product_scope(workflow, actor, cbo_organization_id)
            statement = select(FinanceLoanProductPolicy).where(
                FinanceLoanProductPolicy.cbo_organization_id == cbo_organization_id
            )
            if product_code is not None:
                statement = statement.where(FinanceLoanProductPolicy.product_code == product_code)
            rows = list(
                session.scalars(
                    statement.order_by(
                        FinanceLoanProductPolicy.product_code,
                        FinanceLoanProductPolicy.version.desc(),
                    ).limit(100)
                )
            )
            return LoanProductPolicyHistoryResponse(
                cbo_organization_id=cbo_organization_id,
                items=[_policy_view(row) for row in rows],
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(
    "/client/finance/loan-products",
    response_model=AvailableLoanProductCatalogueResponse,
)
def read_available_loan_products(
    request: Request,
) -> AvailableLoanProductCatalogueResponse | JSONResponse:
    def run(session: Session) -> AvailableLoanProductCatalogueResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)

        def read() -> AvailableLoanProductCatalogueResponse:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership = _selected_loan_member_scope(workflow, actor, now=now)
            rows = list(
                session.scalars(
                    select(FinanceLoanProductPolicy)
                    .where(
                        FinanceLoanProductPolicy.cbo_organization_id == membership.cbo_id,
                        FinanceLoanProductPolicy.state == "published",
                        FinanceLoanProductPolicy.is_enabled.is_(True),
                    )
                    .order_by(FinanceLoanProductPolicy.product_code)
                    .limit(100)
                )
            )
            ready_rows = [row for row in rows if not loan_product_readiness_gaps(_terms(row))]
            return AvailableLoanProductCatalogueResponse(
                cbo_organization_id=membership.cbo_id,
                items=[_policy_view(row) for row in ready_rows],
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(
    "/client/finance/loan-applications",
    response_model=LoanApplicationHistoryResponse,
)
def read_own_loan_applications(request: Request) -> LoanApplicationHistoryResponse | JSONResponse:
    def run(session: Session) -> LoanApplicationHistoryResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)

        def read() -> LoanApplicationHistoryResponse:
            rows = list(
                session.scalars(
                    select(FinanceLoanApplication)
                    .where(FinanceLoanApplication.borrower_identity_id == actor.user_id)
                    .order_by(FinanceLoanApplication.created_at.desc())
                    .limit(100)
                )
            )
            return LoanApplicationHistoryResponse(
                items=[_loan_application_view(row) for row in rows]
            )

        return command(request, session, read)

    return execute(request, run)


@router.get(
    "/client/finance/loan-applications/{application_id}/collateral-preview",
    response_model=LoanCollateralPreview,
)
def read_own_loan_collateral_preview(
    application_id: UUID, request: Request, response: Response
) -> LoanCollateralPreview | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> LoanCollateralPreview | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
            raise JourneyError("finance_loan_collateral_sandbox_unavailable", 503)

        def read() -> LoanCollateralPreview:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership = _selected_loan_member_scope(workflow, actor, now=now)
            branch_id = membership.scope.ancestry[1]
            owned_application_id = session.scalar(
                select(FinanceLoanApplication.id)
                .join(
                    FinanceLoanProductPolicy,
                    FinanceLoanProductPolicy.id == FinanceLoanApplication.loan_product_policy_id,
                )
                .where(
                    FinanceLoanApplication.id == application_id,
                    FinanceLoanApplication.borrower_identity_id == actor.user_id,
                    FinanceLoanApplication.membership_id == membership.id,
                    FinanceLoanApplication.cbo_organization_id == membership.cbo_id,
                    FinanceLoanApplication.branch_organization_id == branch_id,
                    FinanceLoanApplication.foundation_organization_id
                    == membership.scope.foundation_id,
                    FinanceLoanApplication.state.in_(
                        ("draft", "security_pending", "review_pending")
                    ),
                    FinanceLoanProductPolicy.version
                    == FinanceLoanApplication.product_policy_version,
                    FinanceLoanProductPolicy.terms_digest == FinanceLoanApplication.terms_digest,
                    FinanceLoanProductPolicy.state == "published",
                    FinanceLoanProductPolicy.is_enabled.is_(True),
                )
            )
            if owned_application_id is None:
                raise JourneyError("finance_loan_application_unavailable", 404)

            try:
                positions = read_member_share_capital_history(
                    session, member_identity_id=actor.user_id, branch_organization_id=branch_id
                )
                savings = read_personal_savings_position(session, owner_identity_id=actor.user_id)
            except ValueError as error:
                code = str(error)
                if code not in {
                    "finance_share_capital_reconciliation_required",
                    "finance_personal_savings_reconciliation_required",
                }:
                    raise
                raise JourneyError(code, 409) from None

            position = positions[0].position if positions else ShareCapitalPosition(0, 0, 0)
            # The sandbox values whole shares at 50%. Residual capital has no preview value.
            share_factor_basis_points = 5_000
            share_value = (
                position.owned_share_units * SHARE_UNIT_PRICE_MINOR * share_factor_basis_points
            ) // 10_000
            return LoanCollateralPreview(
                application_id=owned_application_id,
                currency="KES",
                share_capital_minor=str(position.total_capital_minor),
                whole_share_units=position.owned_share_units,
                residual_minor=str(position.residual_minor),
                share_factor_basis_points=share_factor_basis_points,
                share_collateral_estimate_minor=str(share_value),
                savings_principal_estimate_minor=str(
                    savings.principal_minor if savings.state == "active" else 0
                ),
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/client/finance/loan-applications/drafts",
    response_model=LoanApplicationView,
    status_code=201,
)
def create_own_loan_application_draft(
    body: LoanApplicationDraftRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> LoanApplicationView | JSONResponse:
    def run(session: Session) -> LoanApplicationView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        workflow.budget("finance_loan_application_draft_create", str(actor.user_id), limit=10)

        def create() -> LoanApplicationView:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership = _selected_loan_member_scope(
                workflow,
                actor,
                now=now,
                lock=True,
            )
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            eligibility = member_eligibility_for_membership(
                workflow,
                membership,
                now=now,
                lock=True,
            )
            if eligibility.status.restricted:
                raise JourneyError(
                    "finance_loan_member_restricted",
                    403,
                    blockers=list(eligibility.status.pending_requirements),
                )
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.loan.application.draft.create",
                    key=idempotency_key,
                    payload=body.model_dump(mode="json"),
                    command=lambda current: StoredResult(
                        201,
                        _loan_application_view(
                            create_loan_application_draft(
                                session,
                                authority=workflow.organizations,
                                membership=membership,
                                product_code=body.product_code,
                                requested_principal_minor=body.requested_principal_minor,
                                borrower_restricted=eligibility.status.restricted,
                                now=now,
                                actor_id=actor.user_id,
                                request_id=workflow.request_id,
                            )
                        ).model_dump(mode="json"),
                    ),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_policy_error(error)
            return LoanApplicationView.model_validate(stored.body)

        return command(request, session, create)

    return execute(request, run)


@router.post(
    "/admin/finance/cbos/{cbo_organization_id}/loan-product-policies/drafts",
    response_model=LoanProductPolicyMutationResponse,
    status_code=201,
)
def create_cbo_loan_product_policy_draft(
    cbo_organization_id: UUID,
    body: LoanProductPolicyDraftRequest,
    request: Request,
    idempotency_key: IdempotencyKey,
) -> LoanProductPolicyMutationResponse | JSONResponse:
    def run(session: Session) -> LoanProductPolicyMutationResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.ADMIN, business=True)

        def create() -> LoanProductPolicyMutationResponse:
            cbo_scope = _require_cbo_product_scope(
                workflow,
                actor,
                cbo_organization_id,
                require_recent_mfa=True,
            )
            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation="finance.loan.product_policy.draft.create",
                    key=idempotency_key,
                    payload={
                        "cbo_organization_id": str(cbo_organization_id),
                        **body.model_dump(mode="json"),
                    },
                    command=lambda current: StoredResult(
                        201,
                        _policy_view(
                            create_loan_product_policy_draft(
                                session,
                                authority=workflow.organizations,
                                cbo_scope=cbo_scope,
                                expected_version=body.expected_version,
                                product_code=body.product_code,
                                rationale=body.rationale,
                                same_branch_guarantor_allowed=body.same_branch_guarantor_allowed,
                                terms=body.loan_terms(),
                                actor_id=actor.user_id,
                                request_id=workflow.request_id,
                            )
                        ).model_dump(mode="json"),
                    ),
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_policy_error(error)
            return LoanProductPolicyMutationResponse.model_validate(stored.body)

        return command(request, session, create)

    return execute(request, run)


def _check_guarantee_sandbox(workflow: CompletionWorkflow) -> None:
    if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
        raise JourneyError("finance_loan_guarantee_sandbox_unavailable", 503)


def _guarantee_offer_view(
    row: FinanceLoanGuaranteeOffer, *, now: datetime, available: bool
) -> LoanGuaranteeOfferView:
    if row.disclosure_version != GUARANTEE_DISCLOSURE_VERSION:
        raise JourneyError("finance_loan_guarantee_disclosure_unavailable", 503)
    status: Literal["offered", "expired", "unavailable"]
    if now >= row.expires_at:
        status = "expired"
    else:
        status = "offered" if available else "unavailable"
    return LoanGuaranteeOfferView(
        offer_id=row.id,
        application_id=row.application_id,
        status=status,
        maximum_liability_minor=str(row.maximum_liability_minor),
        currency="KES",
        terms_digest=row.terms_digest,
        disclosure_version=row.disclosure_version,
        disclosure_digest=row.disclosure_digest,
        risk_disclosure=GUARANTEE_DISCLOSURE,
        expires_at=row.expires_at,
    )


@router.post(
    "/client/finance/loan-applications/{application_id}/guarantee-offers",
    response_model=LoanGuaranteeOfferView,
    status_code=201,
)
def create_loan_guarantee_offer(
    application_id: UUID,
    body: LoanGuaranteeOfferRequest,
    request: Request,
    response: Response,
    idempotency_key: IdempotencyKey,
) -> LoanGuaranteeOfferView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> LoanGuaranteeOfferView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _check_guarantee_sandbox(workflow)
        workflow.budget("finance_loan_guarantee_offer", str(actor.user_id), limit=10)

        def create() -> LoanGuaranteeOfferView:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership = _selected_loan_member_scope(workflow, actor, now=now, lock=True)
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            eligibility = member_eligibility_for_membership(
                workflow, membership, now=now, lock=True
            )
            if eligibility.status.restricted:
                raise JourneyError(
                    "finance_loan_member_restricted",
                    403,
                    blockers=list(eligibility.status.pending_requirements),
                )

            def mutate(current: Session) -> StoredResult:
                row = offer_loan_guarantee(
                    current,
                    authority=workflow.organizations,
                    application_id=application_id,
                    borrower=membership,
                    guarantor_id=body.guarantor_identity_id,
                    guarantor_membership_id=body.guarantor_membership_id,
                    maximum_liability_minor=body.maximum_liability_minor,
                    now=now,
                    request_id=workflow.request_id,
                )
                return StoredResult(
                    201, _guarantee_offer_view(row, now=now, available=True).model_dump(mode="json")
                )

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.loan.guarantee.offer:{application_id}",
                    key=idempotency_key,
                    payload={
                        **body.model_dump(mode="json"),
                        "borrower_membership_id": str(membership.id),
                    },
                    command=mutate,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_policy_error(error)
            return LoanGuaranteeOfferView.model_validate(stored.body)

        return command(request, session, create)

    return execute(request, run)


@router.get("/client/finance/loan-guarantee-offers", response_model=LoanGuaranteeOfferPage)
def read_received_loan_guarantee_offers(
    request: Request,
    response: Response,
    before: UUID | None = None,
    limit: int = Query(default=20, ge=1, le=50),
) -> LoanGuaranteeOfferPage | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> LoanGuaranteeOfferPage | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _check_guarantee_sandbox(workflow)

        def read() -> LoanGuaranteeOfferPage:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership = _selected_loan_member_scope(workflow, actor, now=now)
            offer = FinanceLoanGuaranteeOffer
            application = FinanceLoanApplication
            policy = FinanceLoanProductPolicy
            owned = (
                offer.guarantor_identity_id == actor.user_id,
                offer.guarantor_membership_id == membership.id,
            )
            statement = (
                select(offer, application.state, policy.state, policy.is_enabled)
                .join(application, application.id == offer.application_id)
                .join(policy, policy.id == application.loan_product_policy_id)
                .where(*owned)
            )
            if before is not None:
                cursor = session.scalar(select(offer).where(*owned, offer.id == before))
                if cursor is None:
                    raise JourneyError("finance_loan_guarantee_cursor_invalid", 422)
                statement = statement.where(
                    tuple_(offer.offered_at, offer.id) < tuple_(cursor.offered_at, cursor.id)
                )
            result = session.execute(
                statement.order_by(offer.offered_at.desc(), offer.id.desc()).limit(limit + 1)
            ).all()
            items = [
                _guarantee_offer_view(
                    row,
                    now=now,
                    available=(
                        application_state in {"draft", "security_pending"}
                        and policy_state == "published"
                        and enabled
                    ),
                )
                for row, application_state, policy_state, enabled in result[:limit]
            ]
            return LoanGuaranteeOfferPage(
                items=items,
                next_before=items[-1].offer_id if len(result) > limit else None,
            )

        return command(request, session, read)

    return execute(request, run)


def _guarantee_decision_view(row: FinanceLoanGuaranteeDecision) -> LoanGuaranteeDecisionView:
    return LoanGuaranteeDecisionView(
        offer_id=row.offer_id,
        decision=cast(Literal["accepted", "declined"], row.state),
        disclosure_digest=row.disclosure_digest,
        decided_at=row.decided_at,
    )


@router.get(
    "/client/finance/loan-guarantee-offers/{offer_id}/decision",
    response_model=LoanGuaranteeDecisionResponse,
)
def read_own_loan_guarantee_decision(
    offer_id: UUID, request: Request, response: Response
) -> LoanGuaranteeDecisionResponse | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> LoanGuaranteeDecisionResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _check_guarantee_sandbox(workflow)

        def read() -> LoanGuaranteeDecisionResponse:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership = _selected_loan_member_scope(workflow, actor, now=now)
            offer = FinanceLoanGuaranteeOffer
            application = FinanceLoanApplication
            policy = FinanceLoanProductPolicy
            owned = session.execute(
                select(offer.terms_digest, application.requested_principal_minor, policy)
                .join(application, application.id == offer.application_id)
                .join(policy, policy.id == application.loan_product_policy_id)
                .where(
                    offer.id == offer_id,
                    offer.guarantor_identity_id == actor.user_id,
                    offer.guarantor_membership_id == membership.id,
                )
            ).one_or_none()
            if owned is None:
                raise JourneyError("finance_loan_guarantee_offer_unavailable", 404)
            digest, principal, terms_policy = owned
            if (
                digest != terms_policy.terms_digest
                or terms_policy.interest_enabled is None
                or (
                    terms_policy.interest_enabled
                    and terms_policy.interest_rate_basis_points is None
                )
                or terms_policy.tenor_days is None
                or terms_policy.repayment_frequency is None
            ):
                raise JourneyError("finance_loan_guarantee_disclosure_unavailable", 503)
            row = session.get(FinanceLoanGuaranteeDecision, offer_id)
            return LoanGuaranteeDecisionResponse(
                decision=_guarantee_decision_view(row) if row is not None else None,
                terms=LoanGuaranteeDisclosureTerms(
                    terms_digest=digest,
                    loan_principal_minor=str(principal),
                    interest_enabled=terms_policy.interest_enabled,
                    interest_rate_basis_points=terms_policy.interest_rate_basis_points,
                    tenor_days=terms_policy.tenor_days,
                    repayment_frequency=terms_policy.repayment_frequency,
                ),
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/client/finance/loan-guarantee-offers/{offer_id}/decision",
    response_model=LoanGuaranteeDecisionView,
    status_code=201,
)
def submit_loan_guarantee_decision(
    offer_id: UUID,
    body: LoanGuaranteeDecisionRequest,
    request: Request,
    response: Response,
    idempotency_key: IdempotencyKey,
) -> LoanGuaranteeDecisionView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> LoanGuaranteeDecisionView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _check_guarantee_sandbox(workflow)
        workflow.budget("finance_loan_guarantee_decision", str(actor.user_id), limit=10)

        def submit() -> LoanGuaranteeDecisionView:
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)
            membership = _selected_loan_member_scope(workflow, actor, now=now, lock=True)
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)

            def mutate(current: Session) -> StoredResult:
                if body.decision == "accepted":
                    eligibility = member_eligibility_for_membership(
                        workflow, membership, now=now, lock=True
                    )
                    if eligibility.status.restricted:
                        raise JourneyError(
                            "finance_loan_member_restricted",
                            403,
                            blockers=list(eligibility.status.pending_requirements),
                        )
                row = decide_loan_guarantee_offer(
                    current,
                    authority=workflow.organizations,
                    offer_id=offer_id,
                    guarantor=membership,
                    decision=body.decision,
                    disclosure_digest=body.disclosure_digest,
                    now=now,
                    request_id=workflow.request_id,
                )
                return StoredResult(201, _guarantee_decision_view(row).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.loan.guarantee.decision:{offer_id}",
                    key=idempotency_key,
                    payload={**body.model_dump(mode="json"), "membership_id": str(membership.id)},
                    command=mutate,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_policy_error(error)
            return LoanGuaranteeDecisionView.model_validate(stored.body)

        return command(request, session, submit)

    return execute(request, run)


def _guarantee_withdrawal_view(row: FinanceLoanGuaranteeWithdrawal) -> LoanGuaranteeWithdrawalView:
    return LoanGuaranteeWithdrawalView(offer_id=row.offer_id, withdrawn_at=row.withdrawn_at)


@router.get(
    "/client/finance/loan-guarantee-offers/{offer_id}/withdrawal",
    response_model=LoanGuaranteeWithdrawalResponse,
)
def read_own_loan_guarantee_withdrawal(
    offer_id: UUID, request: Request, response: Response
) -> LoanGuaranteeWithdrawalResponse | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> LoanGuaranteeWithdrawalResponse | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _check_guarantee_sandbox(workflow)

        def read() -> LoanGuaranteeWithdrawalResponse:
            offer = FinanceLoanGuaranteeOffer
            decision = FinanceLoanGuaranteeDecision
            application = FinanceLoanApplication
            row = session.execute(
                select(application.state, decision.state)
                .select_from(offer)
                .join(application, application.id == offer.application_id)
                .outerjoin(decision, decision.offer_id == offer.id)
                .where(offer.id == offer_id, offer.guarantor_identity_id == actor.user_id)
            ).one_or_none()
            if row is None:
                raise JourneyError("finance_loan_guarantee_consent_unavailable", 404)
            application_state, decision_state = row
            withdrawal = session.get(FinanceLoanGuaranteeWithdrawal, offer_id)
            return LoanGuaranteeWithdrawalResponse(
                can_withdraw=(
                    decision_state == "accepted"
                    and withdrawal is None
                    and application_state in {"draft", "security_pending", "review_pending"}
                ),
                withdrawal=_guarantee_withdrawal_view(withdrawal)
                if withdrawal is not None
                else None,
            )

        return command(request, session, read)

    return execute(request, run)


@router.post(
    "/client/finance/loan-guarantee-offers/{offer_id}/withdrawal",
    response_model=LoanGuaranteeWithdrawalView,
    status_code=201,
)
def withdraw_own_loan_guarantee_consent(
    offer_id: UUID,
    request: Request,
    response: Response,
    idempotency_key: IdempotencyKey,
) -> LoanGuaranteeWithdrawalView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"

    def run(session: Session) -> LoanGuaranteeWithdrawalView | JSONResponse:
        workflow = CompletionWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        _check_guarantee_sandbox(workflow)
        workflow.budget("finance_loan_guarantee_withdrawal", str(actor.user_id), limit=10)

        def submit() -> LoanGuaranteeWithdrawalView:
            if not workflow.mfa.require_recent(actor):
                raise JourneyError("mfa_recent_proof_required", 403)
            now = session.scalar(select(func.clock_timestamp()))
            if now is None:
                raise JourneyError("finance_clock_unavailable", 503)

            def mutate(current: Session) -> StoredResult:
                row = withdraw_loan_guarantee_consent(
                    current,
                    offer_id=offer_id,
                    guarantor_identity_id=actor.user_id,
                    now=now,
                    request_id=workflow.request_id,
                )
                return StoredResult(201, _guarantee_withdrawal_view(row).model_dump(mode="json"))

            try:
                stored = execute_once(
                    session,
                    principal_id=actor.user_id,
                    operation=f"finance.loan.guarantee.withdrawal:{offer_id}",
                    key=idempotency_key,
                    payload={"offer_id": str(offer_id)},
                    command=mutate,
                )
            except IdempotencyConflict:
                raise JourneyError("idempotency_payload_conflict", 409) from None
            except ValueError as error:
                _raise_policy_error(error)
            return LoanGuaranteeWithdrawalView.model_validate(stored.body)

        return command(request, session, submit)

    return execute(request, run)
