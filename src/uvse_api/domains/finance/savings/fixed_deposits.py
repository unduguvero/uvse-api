"""Fund and mature sandbox fixed-deposit terms with immutable journal evidence."""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.savings.fixed_deposit_models import (
    FIXED_DEPOSIT_FUNDING_SOURCE,
    FIXED_DEPOSIT_MATURITY_SOURCE,
    FinanceFixedDeposit,
    FinanceFixedDepositRollover,
)
from uvse_api.domains.finance.savings.fixed_deposit_policy import (
    FixedDepositQuote,
    quote_sandbox_fixed_deposit,
)
from uvse_api.domains.finance.savings.fixed_deposit_rollover import (
    RolloverReason,
    evaluate_rollover,
    resolve_rollover,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.organizations.contracts import (
    MemberIdentityEligibility,
    MembershipSnapshot,
    OrganizationAuthority,
)
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.jobs.service import enqueue_job

FIXED_DEPOSIT_MATURITY_JOB = "finance.savings.fixed_deposit.maturity"


def _new_deposit_liability(session: Session, deposit_id: UUID) -> UUID:
    return ensure_account(
        session,
        code=f"finance:fixed_deposit:{deposit_id}",
        name="Member fixed-deposit principal",
        account_type="liability",
        normal_side="credit",
    )


def _record_funded_term(
    session: Session,
    deposit: FinanceFixedDeposit,
    *,
    scope_id: UUID,
    request_id: UUID,
) -> None:
    session.add(deposit)
    session.flush()
    enqueue_job(
        session,
        job_type=FIXED_DEPOSIT_MATURITY_JOB,
        dedupe_key=f"fixed-deposit-maturity:{deposit.id}",
        subject_type="finance_fixed_deposit",
        subject_id=deposit.id,
        scope_id=scope_id,
        correlation_id=request_id,
        scheduled_at=deposit.matures_at,
    )


def fund_fixed_deposit(
    session: Session,
    *,
    membership: MembershipSnapshot,
    wallet: FinanceWallet,
    principal_minor: int,
    reviewed_terms_digest: str,
    environment: str,
    request_id: UUID,
) -> FinanceFixedDeposit:
    """Pin reviewed terms and debit the wallet locked by the caller."""
    require_transaction(session)
    if environment not in {"staging", "test"}:
        raise ValueError("finance_fixed_deposit_sandbox_unavailable")
    quote = quote_sandbox_fixed_deposit(principal_minor)
    if reviewed_terms_digest != quote.terms_digest:
        raise ValueError("finance_fixed_deposit_terms_changed")

    if not wallet.is_active_personal_for(membership.user_id):
        raise ValueError("finance_wallet_unavailable")

    deposit_id = uuid4()
    liability = _new_deposit_liability(session, deposit_id)
    funded_at: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    funded_at = funded_at.astimezone(UTC)
    limit_policy_id = authorize_wallet_debit(
        session,
        source=wallet,
        total_debit_minor=principal_minor,
        environment=environment,
        admitted_at=funded_at,
    )
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=membership.user_id,
        action="finance.savings.fixed_deposit_funded",
        resource_type="finance_fixed_deposit",
        resource_id=deposit_id,
        scope_id=membership.scope.organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "amount_minor": principal_minor,
            "version": quote.policy_version,
            "source_wallet_id": str(wallet.id),
            **(
                {"debit_limit_policy_id": str(limit_policy_id)}
                if limit_policy_id is not None
                else {}
            ),
        },
    )
    journal_id = post_journal(
        session,
        source_type=FIXED_DEPOSIT_FUNDING_SOURCE,
        source_id=deposit_id,
        audit_record_id=audit.id,
        posted_at=funded_at,
        lines=(
            JournalLine(wallet.ledger_account_id, "debit", principal_minor),
            JournalLine(liability, "credit", principal_minor),
        ),
    )
    deposit = FinanceFixedDeposit(
        id=deposit_id,
        owner_identity_id=membership.user_id,
        membership_id=membership.id,
        source_wallet_id=wallet.id,
        liability_account_id=liability,
        funding_journal_id=journal_id,
        currency=quote.currency,
        principal_minor=principal_minor,
        interest_minor=quote.interest_minor,
        policy_version=quote.policy_version,
        term_days=quote.term_days,
        annual_rate_basis_points=quote.annual_rate_basis_points,
        terms_digest=quote.terms_digest,
        funded_at=funded_at,
        matures_at=funded_at + timedelta(days=quote.term_days),
    )
    _record_funded_term(
        session, deposit, scope_id=membership.scope.organization_id, request_id=request_id
    )
    return deposit


def settle_fixed_deposit_maturity(
    session: Session,
    *,
    identity_eligibility: MemberIdentityEligibility,
    organizations: OrganizationAuthority,
    deposit_id: UUID,
    now: datetime,
    environment: str,
    request_id: UUID,
    allow_renewal: bool = True,
) -> FinanceFixedDeposit | None:
    """Empty, premature and replayed jobs leave the term and ledger untouched."""
    require_transaction(session)
    if environment not in {"staging", "test"}:
        raise ValueError("finance_fixed_deposit_sandbox_unavailable")
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("finance_fixed_deposit_clock_invalid")

    due = select(FinanceFixedDeposit).where(
        FinanceFixedDeposit.id == deposit_id,
        FinanceFixedDeposit.matures_at <= now,
        FinanceFixedDeposit.matured_at.is_(None),
    )
    owner_id = session.scalar(due.with_only_columns(FinanceFixedDeposit.owner_identity_id))
    if owner_id is None:
        return None
    # Authorize/revoke take identity before term. Use the same order before wallet admission.
    active_member = identity_eligibility.is_active_client_member(owner_id, now=now)
    deposit = session.scalar(
        due.with_for_update(skip_locked=True).execution_options(populate_existing=True)
    )
    if deposit is None:
        return None

    lock_wallet_debit_admission(session, deposit.source_wallet_id)
    wallet = session.scalar(
        select(FinanceWallet)
        .where(FinanceWallet.id == deposit.source_wallet_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )
    if (
        wallet is None
        or wallet.identity_id != deposit.owner_identity_id
        or wallet.purpose != "personal"
        or wallet.state != "active"
        or wallet.currency != deposit.currency
    ):
        raise ValueError("finance_fixed_deposit_original_wallet_unavailable")

    interest_expense = None
    account_ids = [deposit.liability_account_id, wallet.ledger_account_id]
    if deposit.interest_minor > 0:
        interest_expense = ensure_account(
            session,
            code="finance:fixed_deposit:sandbox_interest",
            name="Sandbox fixed-deposit interest",
            account_type="expense",
            normal_side="debit",
        )
        account_ids.append(interest_expense)
    # Use the ledger's lock order before checking the term's funding and renewal eligibility.
    accounts = {
        account.id: account
        for account in session.scalars(
            select(FinanceAccount)
            .where(FinanceAccount.id.in_(account_ids))
            .order_by(FinanceAccount.id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    }
    account = accounts.get(deposit.liability_account_id)
    if (
        account is None
        or account.code != f"finance:fixed_deposit:{deposit.id}"
        or account.account_type != "liability"
        or account.normal_side != "credit"
        or account.currency != deposit.currency
        or account.state != "active"
    ):
        raise ValueError("finance_fixed_deposit_reconciliation_required")
    entries = session.execute(
        select(
            FinanceJournalEntry.journal_batch_id,
            FinanceJournalEntry.direction,
            FinanceJournalEntry.amount_minor,
        ).where(FinanceJournalEntry.account_id == account.id)
    ).all()
    if entries != [(deposit.funding_journal_id, "credit", deposit.principal_minor)]:
        raise ValueError("finance_fixed_deposit_reconciliation_required")

    rollover = session.get(FinanceFixedDepositRollover, deposit.id, populate_existing=True)
    pending_rollover = rollover if rollover is not None and rollover.outcome is None else None
    renewal_quote: FixedDepositQuote | None = None
    fallback_reason: RolloverReason | None = None
    if pending_rollover is not None:
        if not allow_renewal:
            fallback_reason = "terms_changed"
        elif not active_member:
            fallback_reason = "scope_changed"
        else:
            renewal_quote, fallback_reason = evaluate_rollover(
                session,
                deposit=deposit,
                rollover=pending_rollover,
                authority=organizations,
                now=now,
            )
    target_account_id = wallet.ledger_account_id
    renewed_id: UUID | None = None
    if renewal_quote is not None:
        renewed_id = uuid4()
        target_account_id = _new_deposit_liability(session, renewed_id)

    clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    now = max(clock, now)
    amount = deposit.principal_minor + deposit.interest_minor
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.savings.fixed_deposit_matured",
        resource_type="finance_fixed_deposit",
        resource_id=deposit.id,
        scope_id=(
            pending_rollover.organization_id
            if pending_rollover is not None and renewed_id is not None
            else None
        ),
        request_id=request_id,
        outcome="success",
        details={"amount_minor": amount, "version": deposit.policy_version},
    )
    lines = [
        JournalLine(account.id, "debit", deposit.principal_minor),
        JournalLine(target_account_id, "credit", amount),
    ]
    if interest_expense is not None:
        lines.append(JournalLine(interest_expense, "debit", deposit.interest_minor))
    maturity_journal_id = post_journal(
        session,
        source_type=FIXED_DEPOSIT_MATURITY_SOURCE,
        source_id=deposit.id,
        audit_record_id=audit.id,
        posted_at=now,
        lines=tuple(lines),
    )
    deposit.maturity_journal_id = maturity_journal_id
    deposit.matured_at = now
    session.flush()
    if pending_rollover is None:
        return deposit
    if renewed_id is None or renewal_quote is None:
        if fallback_reason is None:
            raise RuntimeError("finance_fixed_deposit_rollover_resolution_missing")
        resolve_rollover(
            session,
            rollover=pending_rollover,
            now=now,
            outcome="wallet",
            reason=fallback_reason,
            request_id=request_id,
        )
        return deposit

    renewed = FinanceFixedDeposit(
        id=renewed_id,
        owner_identity_id=deposit.owner_identity_id,
        membership_id=deposit.membership_id,
        source_wallet_id=deposit.source_wallet_id,
        liability_account_id=target_account_id,
        funding_journal_id=maturity_journal_id,
        currency=renewal_quote.currency,
        principal_minor=renewal_quote.principal_minor,
        interest_minor=renewal_quote.interest_minor,
        policy_version=renewal_quote.policy_version,
        term_days=renewal_quote.term_days,
        annual_rate_basis_points=renewal_quote.annual_rate_basis_points,
        terms_digest=renewal_quote.terms_digest,
        funded_at=now,
        matures_at=now + timedelta(days=renewal_quote.term_days),
    )
    _record_funded_term(
        session, renewed, scope_id=pending_rollover.organization_id, request_id=request_id
    )
    resolve_rollover(
        session,
        rollover=pending_rollover,
        now=now,
        outcome="rolled_over",
        renewed_deposit_id=renewed.id,
        request_id=request_id,
    )
    return deposit
