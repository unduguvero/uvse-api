"""Perform one authorized, isolated MGR contribution-principal recovery."""

from collections.abc import Callable
from datetime import datetime
from uuid import UUID

from sqlalchemy import ColumnElement, and_, func, or_, select
from sqlalchemy.orm import InstrumentedAttribute, Session, aliased

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionEscrowAccount,
    ContributionPaymentAllocation,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import (
    WalletCollectionPayment,
    post_contribution_payment,
)
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient, MerryGoRoundRound
from uvse_api.domains.finance.merry_go_round.recovery import (
    RecoveryAttemptEligibility,
    current_recovery_member,
    read_recovery_obligation,
    recovery_attempt_eligibility,
    recovery_clock,
    recovery_notice_intact,
)
from uvse_api.domains.finance.merry_go_round.recovery_attempt_models import (
    MerryGoRoundRecoveryAttempt,
)
from uvse_api.domains.finance.merry_go_round.recovery_models import (
    MerryGoRoundRecoveryMandate,
    MerryGoRoundRecoveryNotice,
)
from uvse_api.domains.finance.merry_go_round.service import merry_go_round_cycle_applies_to_member
from uvse_api.domains.finance.policies.debit_limits import wallet_debit_capacity
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.organizations.contracts import MembershipSnapshot, OrganizationAuthority
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.jobs.models import DurableJob
from uvse_api.infrastructure.jobs.service import JobLease

RECOVERY_JOB = "finance.mgr.wallet_recovery"
MANDATE_JOB_RESOURCE = "mgr_recovery_mandate"
ATTEMPT_RESOURCE = "mgr_recovery_attempt"


class InvalidRecovery(ValueError):
    """Current evidence cannot authorize a qualifying recovery attempt."""


class RetryRecovery(RuntimeError):
    """A timely mandate could not acquire all prerequisite evidence safely."""


class RecoverySuspended(RuntimeError):
    """A program paused before this mandate could be used."""


def current_rotation_strikes(session: Session, *, program_id: UUID, member_id: UUID) -> int:
    """Count strikes in the latest opened rotation and retain all earlier evidence."""
    now = recovery_clock(session)
    opened_proof = func.uvse_mgr_turn_activation_verified(
        ContributionCycle.id, MerryGoRoundRound.id, now
    ).is_(True)
    posted_installment = (
        select(ContributionPaymentAllocation.id)
        .where(ContributionPaymentAllocation.cycle_id == ContributionCycle.id)
        .correlate(ContributionCycle)
        .exists()
    )
    opened_rotation = (
        select(func.max(MerryGoRoundRecipient.rotation_number))
        .join(
            MerryGoRoundRound,
            (MerryGoRoundRound.program_id == MerryGoRoundRecipient.program_id)
            & (MerryGoRoundRound.recipient_id == MerryGoRoundRecipient.id),
        )
        .join(ContributionCycle, ContributionCycle.id == MerryGoRoundRound.cycle_id)
        .where(
            MerryGoRoundRound.program_id == program_id,
            ContributionCycle.starts_at <= now,
            or_(
                MerryGoRoundRound.state.in_(("collecting", "release_pending", "completed")),
                and_(MerryGoRoundRound.state == "cancelled", or_(opened_proof, posted_installment)),
            ),
        )
        .scalar_subquery()
    )
    return int(
        session.scalar(
            select(func.count())
            .select_from(MerryGoRoundRecoveryAttempt)
            .where(
                MerryGoRoundRecoveryAttempt.program_id == program_id,
                MerryGoRoundRecoveryAttempt.member_id == member_id,
                MerryGoRoundRecoveryAttempt.rotation_number == opened_rotation,
            )
        )
        or 0
    )


def earlier_wallet_recovery_exists(
    mandate_id: UUID | InstrumentedAttribute[UUID], *, now: datetime
) -> ColumnElement[bool]:
    """A timely earlier obligation retains priority across retry on the same wallet."""
    current = aliased(MerryGoRoundRecoveryMandate)
    current_notice = aliased(MerryGoRoundRecoveryNotice)
    earlier = aliased(MerryGoRoundRecoveryMandate)
    previous = aliased(MerryGoRoundRecoveryNotice)
    earlier_job = aliased(DurableJob)
    attempted = (
        select(MerryGoRoundRecoveryAttempt.obligation_id)
        .where(MerryGoRoundRecoveryAttempt.obligation_id == previous.obligation_id)
        .correlate(previous)
        .exists()
    )
    return (
        select(earlier.id)
        .select_from(current)
        .join(current_notice, current_notice.obligation_id == current.obligation_id)
        .join(earlier, earlier.wallet_id == current.wallet_id)
        .join(previous, previous.obligation_id == earlier.obligation_id)
        .join(ContributionCycle, ContributionCycle.id == previous.cycle_id)
        .join(ContributionProgram, ContributionProgram.id == previous.program_id)
        .outerjoin(
            earlier_job,
            (earlier_job.job_type == RECOVERY_JOB) & (earlier_job.subject_id == earlier.id),
        )
        .where(
            current.id == mandate_id,
            earlier.revoked_at.is_(None),
            earlier.eligible_at <= now,
            earlier.expires_at > now,
            ContributionCycle.state == "active",
            ContributionCycle.collected_minor < ContributionCycle.target_minor,
            ContributionProgram.state == "active",
            ~attempted,
            or_(earlier_job.id.is_(None), earlier_job.status.in_(("pending", "leased"))),
            or_(
                previous.due_at < current_notice.due_at,
                and_(
                    previous.due_at == current_notice.due_at,
                    previous.obligation_id < current_notice.obligation_id,
                ),
            ),
        )
        .correlate(DurableJob)
        .exists()
    )


def _current_window(
    session: Session,
    *,
    mandate: MerryGoRoundRecoveryMandate,
    notice: MerryGoRoundRecoveryNotice,
    authority: OrganizationAuthority,
    membership: MembershipSnapshot,
) -> None:
    hierarchy = authority.scope(notice.group_id, lock=True)
    now = recovery_clock(session)
    if (
        hierarchy != membership.scope
        or mandate.revoked_at is not None
        or not notice.due_at < now
        or not mandate.eligible_at <= now < mandate.expires_at
        or not current_recovery_member(session, notice, now=now)
        or not merry_go_round_cycle_applies_to_member(
            session,
            cycle_id=notice.cycle_id,
            membership_id=notice.membership_id,
            identity_id=notice.member_id,
        )
        or not recovery_notice_intact(session, notice)
    ):
        raise InvalidRecovery("mgr_recovery_authority_changed")


def _lock_posting_accounts(
    session: Session, wallet: FinanceWallet, escrow: ContributionEscrowAccount
) -> None:
    account_ids = (wallet.ledger_account_id, escrow.ledger_account_id)
    available = list(
        session.scalars(
            select(FinanceAccount.id)
            .where(FinanceAccount.id.in_(account_ids))
            .order_by(FinanceAccount.id)
            .with_for_update(nowait=True)
        )
    )
    if len(available) != len(account_ids):
        raise InvalidRecovery("mgr_recovery_accounts_unavailable")


def _post_recovery(
    session: Session,
    *,
    eligibility: RecoveryAttemptEligibility,
    amount: int,
    request_id: UUID,
    authority: OrganizationAuthority,
) -> ContributionPaymentAllocation:
    def authorize(payment: WalletCollectionPayment) -> int:
        if (
            payment.program.id != eligibility.program_id
            or payment.cycle.id != eligibility.cycle_id
            or payment.participation.id != eligibility.participation_id
            or payment.snapshot.id != eligibility.obligation_id
            or payment.escrow.id != eligibility.escrow_id
            or payment.wallet.id != eligibility.source_wallet_id
            or payment.remaining_minor != eligibility.outstanding_minor
        ):
            raise InvalidRecovery("mgr_recovery_terms_changed")
        return amount

    return post_contribution_payment(
        session,
        payer_identity_id=eligibility.member_id,
        source_wallet_id=eligibility.source_wallet_id,
        participation_id=eligibility.participation_id,
        cycle_id=eligibility.cycle_id,
        amount_minor=None,
        idempotency_key=eligibility.mandate_id,
        request_id=request_id,
        authority=authority,
        recover_from_mandate=authorize,
    )


def execute_recovery_attempt(
    session: Session,
    lease: JobLease,
    *,
    environment: str,
    authority: OrganizationAuthority,
    lock_owner: Callable[[UUID], bool],
    require_admission: Callable[[UUID, UUID, MembershipSnapshot], None],
    receipt: Callable[[MerryGoRoundRecoveryNotice, ContributionPaymentAllocation], None],
) -> tuple[str, UUID] | None:
    require_transaction(session)
    if (
        environment not in {"staging", "test"}
        or lease.job_type != RECOVERY_JOB
        or lease.subject_type != MANDATE_JOB_RESOURCE
        or lease.generation != 1
    ):
        raise InvalidRecovery("mgr_recovery_job_invalid")
    mandate = session.get(MerryGoRoundRecoveryMandate, lease.subject_id, populate_existing=True)
    if mandate is None:
        raise InvalidRecovery("mgr_recovery_job_invalid")
    notice = session.get(MerryGoRoundRecoveryNotice, mandate.obligation_id)
    if notice is None or notice.group_id != lease.scope_id:
        raise InvalidRecovery("mgr_recovery_job_invalid")
    if not lock_owner(mandate.member_id):
        return None
    existing = session.get(MerryGoRoundRecoveryAttempt, notice.obligation_id)
    if existing is not None:
        return ATTEMPT_RESOURCE, existing.obligation_id

    now = recovery_clock(session)
    membership = authority.membership(notice.membership_id, notice.member_id, now=now)
    if membership is None or mandate.revoked_at is not None or now >= mandate.expires_at:
        return None
    program = session.get(
        ContributionProgram, notice.program_id, with_for_update=True, populate_existing=True
    )
    if program is not None and program.state == "paused":
        raise RecoverySuspended("mgr_recovery_program_paused")
    eligibility = recovery_attempt_eligibility(
        session,
        authority=authority,
        membership=membership,
        mandate_id=mandate.id,
        environment=environment,
    )
    if eligibility is None:
        if read_recovery_obligation(session, notice.obligation_id) is None:
            return None
        raise RetryRecovery("mgr_recovery_evidence_unavailable")
    if session.scalar(
        select(earlier_wallet_recovery_exists(mandate.id, now=recovery_clock(session)))
    ):
        raise RetryRecovery("mgr_recovery_earlier_wallet_mandate")

    cycle = session.get(ContributionCycle, notice.cycle_id, populate_existing=True)
    wallet = session.get(FinanceWallet, mandate.wallet_id, populate_existing=True)
    escrow = session.get(ContributionEscrowAccount, notice.escrow_id, populate_existing=True)
    rotation = session.scalar(
        select(MerryGoRoundRecipient.rotation_number)
        .join(MerryGoRoundRound, MerryGoRoundRound.recipient_id == MerryGoRoundRecipient.id)
        .where(
            MerryGoRoundRound.id == notice.round_id,
            MerryGoRoundRound.cycle_id == notice.cycle_id,
            MerryGoRoundRound.state == "collecting",
        )
    )
    if (
        program is None
        or program.state != "active"
        or cycle is None
        or cycle.state != "active"
        or wallet is None
        or escrow is None
        or rotation is None
    ):
        return None
    if cycle.target_minor - cycle.collected_minor < eligibility.outstanding_minor:
        raise InvalidRecovery("mgr_recovery_cycle_balance_mismatch")

    require_admission(notice.obligation_id, notice.cycle_id, membership)
    policy_id, eligible = wallet_debit_capacity(
        session,
        source=wallet,
        maximum_minor=eligibility.eligible_minor,
        environment=environment,
    )
    require_admission(notice.obligation_id, notice.cycle_id, membership)
    _current_window(
        session, mandate=mandate, notice=notice, authority=authority, membership=membership
    )
    evaluated_at = recovery_clock(session)
    allocation = None
    if eligible > 0:
        _lock_posting_accounts(session, wallet, escrow)
        allocation = _post_recovery(
            session,
            eligibility=eligibility,
            amount=eligible,
            request_id=lease.job_id,
            authority=authority,
        )
        receipt(notice, allocation)
    _current_window(
        session, mandate=mandate, notice=notice, authority=authority, membership=membership
    )
    require_admission(notice.obligation_id, notice.cycle_id, membership)
    _current_window(
        session, mandate=mandate, notice=notice, authority=authority, membership=membership
    )
    attempted_at = recovery_clock(session)
    reason = (
        "collected"
        if allocation is not None
        else (eligibility.zero_funds_reason or "debit_limit_exhausted")
    )
    details: dict[str, str | int | bool | None] = {
        "reason_code": reason,
        "source_wallet_id": str(wallet.id),
        "rotation_number": rotation,
    }
    if policy_id is not None:
        details["debit_limit_policy_id"] = str(policy_id)
    if eligible:
        details["amount_minor"] = eligible
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.contribution.mgr.recovery_attempted",
        resource_type=ATTEMPT_RESOURCE,
        resource_id=notice.obligation_id,
        scope_id=notice.group_id,
        request_id=lease.job_id,
        outcome="success",
        details=details,
    )
    session.add(
        MerryGoRoundRecoveryAttempt(
            obligation_id=notice.obligation_id,
            mandate_id=mandate.id,
            program_id=notice.program_id,
            cycle_id=notice.cycle_id,
            member_id=notice.member_id,
            wallet_id=mandate.wallet_id,
            rotation_number=rotation,
            submitted_minor=mandate.maximum_minor,
            outstanding_before_minor=eligibility.outstanding_minor,
            eligible_minor=eligible,
            applied_minor=eligible,
            remaining_minor=eligibility.outstanding_minor - eligible,
            reason=reason,
            evaluated_at=evaluated_at,
            attempted_at=attempted_at,
            audit_record_id=audit.id,
            allocation_id=allocation.id if allocation is not None else None,
            debit_limit_policy_id=policy_id,
        )
    )
    session.flush()
    _current_window(
        session, mandate=mandate, notice=notice, authority=authority, membership=membership
    )
    return ATTEMPT_RESOURCE, notice.obligation_id
