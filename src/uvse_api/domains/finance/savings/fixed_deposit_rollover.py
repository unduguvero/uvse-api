"""Authorize, revoke and evaluate one member-approved sandbox renewal."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.compliance.kyc.contracts import KycStatus
from uvse_api.domains.compliance.kyc.service import read_kyc_snapshot
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.policies.eligibility import evaluate_member_eligibility
from uvse_api.domains.finance.savings.fixed_deposit_models import (
    FinanceFixedDeposit,
    FinanceFixedDepositRollover,
)
from uvse_api.domains.finance.savings.fixed_deposit_policy import (
    FixedDepositQuote,
    FixedDepositRolloverOffer,
    quote_sandbox_fixed_deposit,
)
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.contracts import MembershipSnapshot, OrganizationKind
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue

RolloverReason = Literal[
    "terms_changed", "scope_changed", "eligibility_restricted", "eligibility_unavailable"
]
RolloverOutcome = Literal["revoked", "wallet", "rolled_over"]


def current_rollover_offer(deposit: FinanceFixedDeposit) -> FixedDepositRolloverOffer:
    quote = quote_sandbox_fixed_deposit(deposit.principal_minor + deposit.interest_minor)
    return FixedDepositRolloverOffer(deposit.id, deposit.matures_at, quote)


def authorized_rollover_offer(
    deposit: FinanceFixedDeposit, rollover: FinanceFixedDepositRollover
) -> FixedDepositRolloverOffer:
    return FixedDepositRolloverOffer(
        deposit.id,
        deposit.matures_at,
        FixedDepositQuote(
            policy_version=rollover.policy_version,
            principal_minor=rollover.principal_minor,
            currency=deposit.currency,
            term_days=rollover.term_days,
            annual_rate_basis_points=rollover.annual_rate_basis_points,
            interest_minor=rollover.interest_minor,
            maturity_amount_minor=rollover.principal_minor + rollover.interest_minor,
            early_withdrawal_allowed=False,
            maturity_destination="source_wallet",
        ),
    )


def fixed_deposit_funding_scope(session: Session, deposit: FinanceFixedDeposit) -> UUID | None:
    return session.scalar(
        select(AuditRecord.scope_id)
        .join(FinanceJournalBatch, FinanceJournalBatch.audit_record_id == AuditRecord.id)
        .where(FinanceJournalBatch.id == deposit.funding_journal_id)
    )


def authorize_rollover(
    session: Session,
    *,
    deposit: FinanceFixedDeposit,
    membership: MembershipSnapshot,
    branch_organization_id: UUID,
    offer_digest: str,
    request_id: UUID,
) -> FinanceFixedDepositRollover:
    """Record verified consent while holding the source term and its admission locks."""
    require_transaction(session)
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    if deposit.matured_at is not None or now >= deposit.matures_at:
        raise ValueError("finance_fixed_deposit_rollover_closed")
    if (
        membership.id != deposit.membership_id
        or membership.user_id != deposit.owner_identity_id
        or membership.scope.organization_id != fixed_deposit_funding_scope(session, deposit)
    ):
        raise ValueError("finance_fixed_deposit_unavailable")
    if session.get(FinanceFixedDepositRollover, deposit.id) is not None:
        raise ValueError("finance_fixed_deposit_rollover_already_recorded")
    offer = current_rollover_offer(deposit)
    if offer_digest != offer.digest:
        raise ValueError("finance_fixed_deposit_terms_changed")
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=membership.user_id,
        action="finance.savings.fixed_deposit_rollover_authorized",
        resource_type="finance_fixed_deposit",
        resource_id=deposit.id,
        scope_id=membership.scope.organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "amount_minor": offer.quote.principal_minor,
            "version": offer.quote.policy_version,
            "terms_sha256": f"sha256:{offer.digest}",
        },
    )
    rollover = FinanceFixedDepositRollover(
        deposit_id=deposit.id,
        organization_id=membership.scope.organization_id,
        branch_organization_id=branch_organization_id,
        authorized_at=now,
        authorization_audit_id=audit.id,
        offer_digest=offer.digest,
        terms_digest=offer.quote.terms_digest,
        principal_minor=offer.quote.principal_minor,
        interest_minor=offer.quote.interest_minor,
        policy_version=offer.quote.policy_version,
        term_days=offer.quote.term_days,
        annual_rate_basis_points=offer.quote.annual_rate_basis_points,
    )
    session.add(rollover)
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="finance_fixed_deposit",
        resource_id=deposit.id,
    )
    return rollover


def revoke_rollover(
    session: Session,
    *,
    deposit: FinanceFixedDeposit,
    offer_digest: str,
    request_id: UUID,
) -> FinanceFixedDepositRollover:
    """Withdraw the recorded instruction while the source term is still unsettled."""
    require_transaction(session)
    rollover = session.get(FinanceFixedDepositRollover, deposit.id, populate_existing=True)
    if rollover is None or rollover.offer_digest != offer_digest:
        raise ValueError("finance_fixed_deposit_rollover_unavailable")
    if deposit.matured_at is not None or rollover.outcome is not None:
        raise ValueError("finance_fixed_deposit_rollover_closed")
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    resolve_rollover(
        session,
        rollover=rollover,
        now=now,
        outcome="revoked",
        request_id=request_id,
        actor_id=deposit.owner_identity_id,
    )
    return rollover


def evaluate_rollover(
    session: Session,
    *,
    deposit: FinanceFixedDeposit,
    rollover: FinanceFixedDepositRollover,
    identity: Identity,
    now: datetime,
) -> tuple[FixedDepositQuote | None, RolloverReason | None]:
    """Return current exact terms or a reason to send the proceeds to the original wallet."""
    try:
        offer = current_rollover_offer(deposit)
    except ValueError:
        return None, "terms_changed"
    if (
        offer.digest != rollover.offer_digest
        or offer.quote != authorized_rollover_offer(deposit, rollover).quote
        or offer.quote.terms_digest != rollover.terms_digest
    ):
        return None, "terms_changed"
    if identity.status != "active" or identity.activated_at is None:
        return None, "scope_changed"
    authority = SqlOrganizationAuthority(session)
    membership = authority.membership(
        deposit.membership_id, deposit.owner_identity_id, now=now, lock=True
    )
    if membership is None or membership.scope.organization_id != rollover.organization_id:
        return None, "scope_changed"
    scope = authority.scope(rollover.organization_id, lock=True)
    cbo = authority.scope(membership.cbo_id, lock=True)
    branch = authority.scope(rollover.branch_organization_id, lock=True)
    if (
        scope is None
        or scope != membership.scope
        or cbo is None
        or cbo.kind is not OrganizationKind.CBO
        or branch is None
        or branch.kind is not OrganizationKind.BRANCH
        or cbo.ancestry[1:] != branch.ancestry
        or scope.ancestry[-len(cbo.ancestry) :] != cbo.ancestry
        or fixed_deposit_funding_scope(session, deposit) != scope.organization_id
    ):
        return None, "scope_changed"
    kyc = read_kyc_snapshot(session, deposit.owner_identity_id, lock=True)
    clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    now = max(now, clock)
    current = authority.membership(deposit.membership_id, deposit.owner_identity_id, now=now)
    if current != membership or identity.activated_at > now:
        return None, "scope_changed"
    try:
        eligibility = evaluate_member_eligibility(
            session,
            membership=membership,
            branch_organization_id=branch.organization_id,
            kyc_verified_for_scope=(
                kyc.status is KycStatus.VERIFIED and kyc.organization_id == scope.organization_id
            ),
            now=now,
        )
    except ValueError:
        return None, "eligibility_unavailable"
    if eligibility.restricted:
        return None, "eligibility_restricted"
    return offer.quote, None


def resolve_rollover(
    session: Session,
    *,
    rollover: FinanceFixedDepositRollover,
    now: datetime,
    outcome: RolloverOutcome,
    request_id: UUID,
    actor_id: UUID | None = None,
    renewed_deposit_id: UUID | None = None,
    reason: RolloverReason | None = None,
) -> None:
    action = {
        "revoked": "finance.savings.fixed_deposit_rollover_revoked",
        "wallet": "finance.savings.fixed_deposit_rollover_wallet",
        "rolled_over": "finance.savings.fixed_deposit_rollover_applied",
    }[outcome]
    audit = append_audit(
        session,
        actor_type="user" if actor_id is not None else "system",
        actor_id=actor_id,
        action=action,
        resource_type="finance_fixed_deposit",
        resource_id=rollover.deposit_id,
        scope_id=rollover.organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "amount_minor": rollover.principal_minor,
            "version": rollover.policy_version,
            "terms_sha256": f"sha256:{rollover.offer_digest}",
            **({"reason_code": reason} if reason is not None else {}),
        },
    )
    rollover.outcome = outcome
    rollover.resolved_at = now
    rollover.resolution_audit_id = audit.id
    rollover.renewed_deposit_id = renewed_deposit_id
    rollover.reason = reason
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="finance_fixed_deposit",
        resource_id=rollover.deposit_id,
    )
