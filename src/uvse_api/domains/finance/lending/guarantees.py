"""Record a nonbinding, scope-checked sandbox guarantee offer."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.lending.models import (
    FinanceLoanApplication,
    FinanceLoanGuaranteeDecision,
    FinanceLoanGuaranteeOffer,
    FinanceLoanGuaranteeWithdrawal,
    FinanceLoanProductPolicy,
)
from uvse_api.domains.finance.lending.policy import evaluate_guarantor_scope
from uvse_api.domains.organizations.contracts import MembershipSnapshot, OrganizationAuthority
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue

GUARANTEE_DISCLOSURE_VERSION = 1
GUARANTEE_DISCLOSURE = (
    "This sandbox invitation is for a future guarantee up to the stated KES amount. "
    "If an approved loan defaults, eligible borrower assets are used before any approved "
    "guarantor recovery. The invitation expires after seven days and reserves no assets. "
    "A later review must confirm the current terms, scope and available assets."
)
_GUARANTEE_OFFER_TTL = timedelta(days=7)


def offer_loan_guarantee(
    session: Session,
    *,
    authority: OrganizationAuthority,
    application_id: UUID,
    borrower: MembershipSnapshot,
    guarantor_id: UUID,
    guarantor_membership_id: UUID,
    maximum_liability_minor: int,
    now: datetime,
    request_id: UUID,
) -> FinanceLoanGuaranteeOffer:
    """Bind the offer to the exact application, recipient membership, amount and disclosure."""
    require_transaction(session)
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("finance_loan_guarantee_time_invalid")
    clock = now.astimezone(UTC)
    if authority.membership(borrower.id, borrower.user_id, now=clock, lock=True) != borrower:
        raise ValueError("finance_loan_membership_changed")

    application = session.scalar(
        select(FinanceLoanApplication)
        .where(
            FinanceLoanApplication.id == application_id,
            FinanceLoanApplication.borrower_identity_id == borrower.user_id,
            FinanceLoanApplication.membership_id == borrower.id,
            FinanceLoanApplication.cbo_organization_id == borrower.cbo_id,
            FinanceLoanApplication.state.in_(("draft", "security_pending")),
        )
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if application is None:
        raise ValueError("finance_loan_application_unavailable")
    if borrower.user_id == guarantor_id:
        raise ValueError("finance_loan_guarantor_scope_denied")
    if type(maximum_liability_minor) is not int or not (
        1 <= maximum_liability_minor <= application.requested_principal_minor
    ):
        raise ValueError("finance_loan_guarantee_amount_invalid")
    policy_id = session.scalar(
        select(FinanceLoanProductPolicy.id)
        .where(
            FinanceLoanProductPolicy.id == application.loan_product_policy_id,
            FinanceLoanProductPolicy.version == application.product_policy_version,
            FinanceLoanProductPolicy.terms_digest == application.terms_digest,
            FinanceLoanProductPolicy.state == "published",
            FinanceLoanProductPolicy.is_enabled.is_(True),
        )
        .with_for_update(read=True)
    )
    if policy_id is None:
        raise ValueError("finance_loan_product_unavailable")

    guarantor = authority.membership(guarantor_membership_id, guarantor_id, now=clock, lock=True)
    if guarantor is None:
        raise ValueError("finance_loan_guarantor_membership_inactive")
    scope = authority.scope(guarantor.cbo_id, lock=True)
    if (
        scope is None
        or len(scope.ancestry) < 3
        or scope.foundation_id != application.foundation_organization_id
    ):
        raise ValueError("finance_loan_guarantor_scope_denied")
    permitted, reason = evaluate_guarantor_scope(
        borrower_cbo_id=application.cbo_organization_id,
        borrower_branch_id=application.branch_organization_id,
        guarantor_cbo_id=guarantor.cbo_id,
        guarantor_branch_id=scope.ancestry[1],
        guarantor_membership_active=True,
        active_guarantee_exists=False,
        same_branch_exception_allowed=application.same_branch_guarantor_allowed,
    )
    if not permitted:
        raise ValueError(reason or "finance_loan_guarantor_scope_denied")

    if (
        session.scalar(
            select(FinanceLoanGuaranteeOffer.id)
            .where(
                FinanceLoanGuaranteeOffer.application_id == application.id,
                FinanceLoanGuaranteeOffer.guarantor_identity_id == guarantor_id,
                FinanceLoanGuaranteeOffer.expires_at > clock,
            )
            .limit(1)
        )
        is not None
    ):
        raise ValueError("finance_loan_guarantee_offer_exists")

    expires_at = clock + _GUARANTEE_OFFER_TTL
    disclosure = {
        "version": GUARANTEE_DISCLOSURE_VERSION,
        "text": GUARANTEE_DISCLOSURE,
        "application_id": str(application.id),
        "guarantor_membership_id": str(guarantor.id),
        "terms_digest": application.terms_digest,
        "maximum_liability_minor": maximum_liability_minor,
        "currency": application.currency,
        "expires_at": expires_at.isoformat(),
    }
    digest = hashlib.sha256(
        json.dumps(disclosure, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    offer_id = uuid4()
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=borrower.user_id,
        action="finance.loan.guarantee.offered",
        resource_type="finance_loan_guarantee_offer",
        resource_id=offer_id,
        scope_id=borrower.cbo_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "sandbox_guarantee_offer", "version": GUARANTEE_DISCLOSURE_VERSION},
    )
    row = FinanceLoanGuaranteeOffer(
        id=offer_id,
        application_id=application.id,
        guarantor_identity_id=guarantor.user_id,
        guarantor_membership_id=guarantor.id,
        guarantor_cbo_id=guarantor.cbo_id,
        guarantor_branch_id=scope.ancestry[1],
        maximum_liability_minor=maximum_liability_minor,
        terms_digest=application.terms_digest,
        disclosure_version=GUARANTEE_DISCLOSURE_VERSION,
        disclosure_digest=digest,
        offered_at=clock,
        expires_at=expires_at,
        offer_audit_record_id=audit.id,
    )
    session.add(row)
    session.flush()
    enqueue(
        session,
        audit=audit,
        event_type="finance.loan.guarantee.offered",
        resource_type="finance_loan_guarantee_offer",
        resource_id=row.id,
    )
    return row


def decide_loan_guarantee_offer(
    session: Session,
    *,
    authority: OrganizationAuthority,
    offer_id: UUID,
    guarantor: MembershipSnapshot,
    decision: Literal["accepted", "declined"],
    disclosure_digest: str,
    now: datetime,
    request_id: UUID,
) -> FinanceLoanGuaranteeDecision:
    """Record a scoped response without creating a loan, hold or binding guarantee."""
    require_transaction(session)
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("finance_loan_guarantee_time_invalid")
    if decision not in {"accepted", "declined"}:
        raise ValueError("finance_loan_guarantee_decision_invalid")
    clock = now.astimezone(UTC)
    if authority.membership(guarantor.id, guarantor.user_id, now=clock, lock=True) != guarantor:
        raise ValueError("finance_loan_guarantee_offer_unavailable")
    result = session.execute(
        select(FinanceLoanGuaranteeOffer, FinanceLoanApplication)
        .join(
            FinanceLoanApplication,
            FinanceLoanApplication.id == FinanceLoanGuaranteeOffer.application_id,
        )
        .where(
            FinanceLoanGuaranteeOffer.id == offer_id,
            FinanceLoanGuaranteeOffer.guarantor_identity_id == guarantor.user_id,
            FinanceLoanGuaranteeOffer.guarantor_membership_id == guarantor.id,
            FinanceLoanGuaranteeOffer.guarantor_cbo_id == guarantor.cbo_id,
            FinanceLoanApplication.state.in_(("draft", "security_pending")),
        )
        .with_for_update(of=(FinanceLoanApplication, FinanceLoanGuaranteeOffer))
    ).one_or_none()
    if result is None:
        raise ValueError("finance_loan_guarantee_offer_unavailable")
    offer, application = result
    if not offer.offered_at <= clock < offer.expires_at:
        raise ValueError("finance_loan_guarantee_offer_expired")
    if disclosure_digest != offer.disclosure_digest:
        raise ValueError("finance_loan_guarantee_disclosure_changed")
    if session.get(FinanceLoanGuaranteeDecision, offer.id) is not None:
        raise ValueError("finance_loan_guarantee_offer_decided")

    policy = session.scalar(
        select(FinanceLoanProductPolicy.id)
        .where(
            FinanceLoanProductPolicy.id == application.loan_product_policy_id,
            FinanceLoanProductPolicy.version == application.product_policy_version,
            FinanceLoanProductPolicy.terms_digest == offer.terms_digest,
            FinanceLoanProductPolicy.state == "published",
            FinanceLoanProductPolicy.is_enabled.is_(True),
        )
        .with_for_update(read=True)
    )
    if (
        policy is None
        or authority.membership(
            application.membership_id,
            application.borrower_identity_id,
            now=clock,
            lock=True,
        )
        is None
    ):
        raise ValueError("finance_loan_guarantee_offer_unavailable")

    audit = append_audit(
        session,
        actor_type="user",
        actor_id=guarantor.user_id,
        action="finance.loan.guarantee.decided",
        resource_type="finance_loan_guarantee_offer",
        resource_id=offer.id,
        scope_id=guarantor.cbo_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "sandbox_guarantee_disclosure", "state": decision},
    )
    result_row = FinanceLoanGuaranteeDecision(
        offer_id=offer.id,
        guarantor_identity_id=guarantor.user_id,
        disclosure_digest=disclosure_digest,
        state=decision,
        decided_at=clock,
        decision_audit_record_id=audit.id,
    )
    session.add(result_row)
    session.flush()
    enqueue(
        session,
        audit=audit,
        event_type="finance.loan.guarantee.decided",
        resource_type="finance_loan_guarantee_offer",
        resource_id=offer.id,
    )
    return result_row


def withdraw_loan_guarantee_consent(
    session: Session,
    *,
    offer_id: UUID,
    guarantor_identity_id: UUID,
    now: datetime,
    request_id: UUID,
) -> FinanceLoanGuaranteeWithdrawal:
    """Withdraw one's own consent before any application commitment."""
    require_transaction(session)
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("finance_loan_guarantee_time_invalid")
    clock = now.astimezone(UTC)
    result = session.execute(
        select(FinanceLoanGuaranteeDecision, FinanceLoanApplication)
        .join(
            FinanceLoanGuaranteeOffer,
            FinanceLoanGuaranteeOffer.id == FinanceLoanGuaranteeDecision.offer_id,
        )
        .join(
            FinanceLoanApplication,
            FinanceLoanApplication.id == FinanceLoanGuaranteeOffer.application_id,
        )
        .where(
            FinanceLoanGuaranteeDecision.offer_id == offer_id,
            FinanceLoanGuaranteeDecision.guarantor_identity_id == guarantor_identity_id,
            FinanceLoanGuaranteeDecision.state == "accepted",
        )
        .with_for_update(of=(FinanceLoanApplication, FinanceLoanGuaranteeDecision))
    ).one_or_none()
    if result is None:
        raise ValueError("finance_loan_guarantee_consent_unavailable")
    decision, application = result
    if session.get(FinanceLoanGuaranteeWithdrawal, offer_id) is not None:
        raise ValueError("finance_loan_guarantee_consent_withdrawn")
    if application.state not in {"draft", "security_pending", "review_pending"}:
        raise ValueError("finance_loan_guarantee_consent_committed")
    if clock < decision.decided_at:
        raise ValueError("finance_loan_guarantee_time_invalid")
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=guarantor_identity_id,
        action="finance.loan.guarantee.withdrawn",
        resource_type="finance_loan_guarantee_offer",
        resource_id=offer_id,
        scope_id=application.cbo_organization_id,
        request_id=request_id,
        outcome="success",
        details={"purpose": "sandbox_guarantee_consent_withdrawal"},
    )
    receipt = FinanceLoanGuaranteeWithdrawal(
        offer_id=offer_id,
        guarantor_identity_id=guarantor_identity_id,
        withdrawn_at=clock,
        withdrawal_audit_record_id=audit.id,
    )
    session.add(receipt)
    session.flush()
    enqueue(
        session,
        audit=audit,
        event_type="finance.loan.guarantee.withdrawn",
        resource_type="finance_loan_guarantee_offer",
        resource_id=offer_id,
    )
    return receipt
