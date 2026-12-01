"""Caller-transaction creation of disabled lending product-term drafts."""

import json
from dataclasses import asdict
from datetime import datetime
from hashlib import sha256
from uuid import UUID, uuid4

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.lending.models import (
    FinanceLoan,
    FinanceLoanApplication,
    FinanceLoanProductPolicy,
)
from uvse_api.domains.finance.lending.policy import (
    LoanProductTerms,
    evaluate_loan_application,
    loan_product_readiness_gaps,
)
from uvse_api.domains.organizations.contracts import (
    MembershipSnapshot,
    OrganizationAuthority,
    OrganizationKind,
    OrganizationScope,
)
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue
from uvse_api.infrastructure.safe_data import identifier

_ACTIVE_LOAN_STATES = (
    "approved",
    "disbursing",
    "active",
    "arrears",
    "defaulted",
    "restructured",
    "written_off",
)


def create_loan_product_policy_draft(
    session: Session,
    *,
    authority: OrganizationAuthority,
    cbo_scope: OrganizationScope,
    expected_version: int,
    product_code: str,
    rationale: str,
    same_branch_guarantor_allowed: bool,
    terms: LoanProductTerms,
    actor_id: UUID,
    request_id: UUID,
) -> FinanceLoanProductPolicy:
    """Persist a proposed CBO product version without publishing or enabling it."""
    require_transaction(session)
    try:
        code = identifier(product_code, limit=80)
    except ValueError:
        raise ValueError("finance_loan_product_code_invalid") from None
    if (
        cbo_scope.kind is not OrganizationKind.CBO
        or type(expected_version) is not int
        or expected_version < 0
        or not rationale.strip()
        or len(rationale) > 500
        or type(same_branch_guarantor_allowed) is not bool
        or terms.collateral_multiple not in (3, 4)
    ):
        raise ValueError("finance_loan_policy_invalid")
    current_scope = authority.scope(cbo_scope.organization_id, lock=True)
    if (
        current_scope is None
        or current_scope.kind is not OrganizationKind.CBO
        or current_scope != cbo_scope
        or len(current_scope.ancestry) < 3
    ):
        raise ValueError("finance_loan_policy_scope_changed")

    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, :seed))"),
        {
            "key": f"finance:loan-product-policy:{cbo_scope.organization_id}:{code}",
            "seed": 0,
        },
    )
    latest_version = (
        session.scalar(
            select(func.max(FinanceLoanProductPolicy.version)).where(
                FinanceLoanProductPolicy.cbo_organization_id == cbo_scope.organization_id,
                FinanceLoanProductPolicy.product_code == code,
            )
        )
        or 0
    )
    if expected_version != latest_version:
        raise ValueError("finance_loan_policy_revision_conflict")

    policy_id = uuid4()
    content = {
        "cbo_organization_id": str(cbo_scope.organization_id),
        "branch_organization_id": str(current_scope.ancestry[1]),
        "foundation_organization_id": str(current_scope.foundation_id),
        "product_code": code,
        "version": latest_version + 1,
        "same_branch_guarantor_allowed": same_branch_guarantor_allowed,
        **asdict(terms),
    }
    digest = sha256(
        json.dumps(content, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action="finance.loan.product_policy.draft.created",
        resource_type="finance_loan_product_policy",
        resource_id=policy_id,
        scope_id=cbo_scope.organization_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "loan_product_policy", "version": latest_version + 1},
    )
    row = FinanceLoanProductPolicy(
        id=policy_id,
        cbo_organization_id=cbo_scope.organization_id,
        cbo_organization_kind=OrganizationKind.CBO.value,
        branch_organization_id=current_scope.ancestry[1],
        branch_organization_kind=OrganizationKind.BRANCH.value,
        foundation_organization_id=current_scope.foundation_id,
        foundation_organization_kind=OrganizationKind.FOUNDATION.value,
        product_code=code,
        rationale=rationale,
        version=latest_version + 1,
        state="draft",
        borrower_scope="member",
        currency="KES",
        collateral_multiple=terms.collateral_multiple,
        four_x_approved=False,
        same_branch_guarantor_allowed=same_branch_guarantor_allowed,
        interest_enabled=terms.interest_enabled,
        interest_rate_basis_points=terms.interest_rate_basis_points,
        tenor_days=terms.tenor_days,
        repayment_frequency=terms.repayment_frequency,
        product_limit_minor=terms.product_limit_minor,
        affordability_policy_reference=terms.affordability_policy_reference,
        collateral_policy_reference=terms.collateral_policy_reference,
        penalty_policy_reference=terms.penalty_policy_reference,
        grace_period_days=terms.grace_period_days,
        approval_policy_reference=terms.approval_policy_reference,
        provider_custody_approval_reference=terms.provider_custody_approval_reference,
        compliance_approval_reference=terms.compliance_approval_reference,
        operational_readiness_reference=terms.operational_readiness_reference,
        governance_approval_reference=terms.governance_approval_reference,
        terms_digest=digest,
        is_enabled=False,
        created_audit_record_id=audit.id,
    )
    session.add(row)
    session.flush()
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="finance_loan_product_policy",
        resource_id=row.id,
    )
    return row


def create_loan_application_draft(
    session: Session,
    *,
    authority: OrganizationAuthority,
    membership: MembershipSnapshot,
    product_code: str,
    requested_principal_minor: int,
    borrower_restricted: bool,
    now: datetime,
    actor_id: UUID,
    request_id: UUID,
) -> FinanceLoanApplication:
    """Persist a nonbinding member draft against the exact enabled policy version."""
    require_transaction(session)
    try:
        code = identifier(product_code, limit=80)
    except ValueError:
        raise ValueError("finance_loan_product_unavailable") from None
    if (
        type(requested_principal_minor) is not int
        or requested_principal_minor <= 0
        or membership.scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}
        or membership.cbo_id not in membership.scope.ancestry
        or len(membership.scope.ancestry) < 3
        or now.tzinfo is None
        or now.utcoffset() is None
        or type(borrower_restricted) is not bool
    ):
        raise ValueError("finance_loan_application_invalid")

    current_membership = authority.membership(
        membership.id,
        membership.user_id,
        now=now,
        lock=True,
    )
    if current_membership != membership:
        raise ValueError("finance_loan_membership_changed")
    cbo_scope = authority.scope(membership.cbo_id, lock=True)
    if (
        cbo_scope is None
        or cbo_scope.kind is not OrganizationKind.CBO
        or len(cbo_scope.ancestry) < 3
        or cbo_scope.organization_id != membership.cbo_id
    ):
        raise ValueError("finance_loan_membership_changed")
    session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, :seed))"),
        {"key": f"finance:loan-application:{membership.user_id}", "seed": 0},
    )

    policy = session.scalar(
        select(FinanceLoanProductPolicy)
        .where(
            FinanceLoanProductPolicy.cbo_organization_id == membership.cbo_id,
            FinanceLoanProductPolicy.product_code == code,
            FinanceLoanProductPolicy.state == "published",
            FinanceLoanProductPolicy.is_enabled.is_(True),
        )
        .with_for_update(read=True)
        .execution_options(populate_existing=True)
    )
    if (
        policy is None
        or policy.product_limit_minor is None
        or policy.terms_digest is None
        or policy.branch_organization_id != cbo_scope.ancestry[1]
        or policy.foundation_organization_id != cbo_scope.foundation_id
    ):
        raise ValueError("finance_loan_product_unavailable")
    terms = LoanProductTerms(
        interest_enabled=policy.interest_enabled,
        interest_rate_basis_points=policy.interest_rate_basis_points,
        collateral_multiple=policy.collateral_multiple,
        four_x_approved=policy.four_x_approved,
        tenor_days=policy.tenor_days,
        repayment_frequency=policy.repayment_frequency,
        product_limit_minor=policy.product_limit_minor,
        affordability_policy_reference=policy.affordability_policy_reference,
        collateral_policy_reference=policy.collateral_policy_reference,
        penalty_policy_reference=policy.penalty_policy_reference,
        grace_period_days=policy.grace_period_days,
        approval_policy_reference=policy.approval_policy_reference,
        provider_custody_approval_reference=policy.provider_custody_approval_reference,
        compliance_approval_reference=policy.compliance_approval_reference,
        operational_readiness_reference=policy.operational_readiness_reference,
        governance_approval_reference=policy.governance_approval_reference,
    )
    if requested_principal_minor > policy.product_limit_minor:
        raise ValueError("finance_loan_product_limit_exceeded")
    if loan_product_readiness_gaps(terms):
        raise ValueError("finance_loan_product_unavailable")

    active_loan_exists = (
        session.scalar(
            select(FinanceLoan.id)
            .where(
                FinanceLoan.borrower_identity_id == membership.user_id,
                FinanceLoan.state.in_(_ACTIVE_LOAN_STATES),
            )
            .limit(1)
        )
        is not None
    )
    blocker = evaluate_loan_application(
        borrower_is_member=True,
        borrower_membership_active=True,
        borrower_restricted=borrower_restricted,
        active_loan_exists=active_loan_exists,
        product_enabled=True,
        terms=terms,
    )
    if blocker is not None:
        raise ValueError(blocker)

    application_id = uuid4()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_id,
        action="finance.loan.application.draft.created",
        resource_type="finance_loan_application",
        resource_id=application_id,
        scope_id=membership.cbo_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "loan_application", "version": policy.version, "state": "draft"},
    )
    row = FinanceLoanApplication(
        id=application_id,
        borrower_identity_id=membership.user_id,
        membership_id=membership.id,
        cbo_organization_id=membership.cbo_id,
        cbo_organization_kind=OrganizationKind.CBO.value,
        branch_organization_id=policy.branch_organization_id,
        branch_organization_kind=OrganizationKind.BRANCH.value,
        foundation_organization_id=policy.foundation_organization_id,
        foundation_organization_kind=OrganizationKind.FOUNDATION.value,
        loan_product_policy_id=policy.id,
        product_code=policy.product_code,
        product_policy_version=policy.version,
        requested_principal_minor=requested_principal_minor,
        product_limit_minor=policy.product_limit_minor,
        collateral_multiple=policy.collateral_multiple,
        four_x_approved=policy.four_x_approved,
        same_branch_guarantor_allowed=policy.same_branch_guarantor_allowed,
        currency=policy.currency,
        terms_digest=policy.terms_digest,
        state="draft",
        created_audit_record_id=audit.id,
    )
    session.add(row)
    session.flush()
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="finance_loan_application",
        resource_id=row.id,
    )
    return row
