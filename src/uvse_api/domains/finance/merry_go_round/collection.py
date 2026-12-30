"""One revocable KES wallet mandate for an existing MGR installment."""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from hmac import compare_digest
from typing import Final
from uuid import UUID

from sqlalchemy import ColumnElement, and_, func, or_, select
from sqlalchemy.orm import InstrumentedAttribute, Session, aliased

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionEscrowAccount,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import (
    WalletCollectionPayment,
    post_contribution_payment,
)
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.merry_go_round.collection_models import MerryGoRoundWalletMandate
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRound
from uvse_api.domains.finance.merry_go_round.recovery_priority import (
    has_eligible_overdue_wallet_recovery,
)
from uvse_api.domains.finance.merry_go_round.service import merry_go_round_cycle_applies_to_member
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    lock_wallet_debit_admission,
    wallet_debit_capacity,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.organizations.contracts import (
    MembershipSnapshot,
    OrganizationAuthority,
    OrganizationKind,
)
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.jobs.models import DurableJob
from uvse_api.infrastructure.jobs.service import JobLease, enqueue_job

CONSENT_VERSION: Final = 1
COLLECTION_JOB = "finance.mgr.wallet_collection"
MANDATE_RESOURCE = "merry_go_round_wallet_mandate"
AUTHORIZED = "finance.contribution.mgr.wallet_mandate_authorized"
REVOKED = "finance.contribution.mgr.wallet_mandate_revoked"
RESOLVED = "finance.contribution.mgr.wallet_collection_resolved"


class CollectionUnavailable(ValueError):
    """An exact scoped mandate or collection capability is currently unavailable."""


class CollectionSkipped(ValueError):
    """A non-posting terminal outcome with a bounded machine reason."""


def database_clock(session: Session) -> datetime:
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return now


def window_opens(starts_at: datetime, due_at: datetime) -> datetime:
    return max(starts_at, due_at - timedelta(hours=6))


@dataclass(frozen=True, slots=True)
class MandateQuote:
    obligation_id: UUID
    group_id: UUID
    identity_id: UUID
    membership_id: UUID
    program_id: UUID
    cycle_id: UUID
    participation_id: UUID
    wallet_id: UUID
    program_version: int
    security_version: int
    assigned_minor: int
    maximum_minor: int
    starts_at: datetime
    due_at: datetime

    @property
    def digest(self) -> str:
        values = (
            str(CONSENT_VERSION),
            "KES",
            "personal_wallet",
            "one_installment",
            str(self.obligation_id),
            str(self.group_id),
            str(self.identity_id),
            str(self.membership_id),
            str(self.program_id),
            str(self.cycle_id),
            str(self.participation_id),
            str(self.wallet_id),
            str(self.program_version),
            str(self.security_version),
            str(self.assigned_minor),
            str(self.maximum_minor),
            self.starts_at.astimezone(UTC).isoformat(),
            window_opens(self.starts_at, self.due_at).astimezone(UTC).isoformat(),
            self.due_at.astimezone(UTC).isoformat(),
        )
        return sha256("\0".join(values).encode()).hexdigest()


def _matches_owner(row: MerryGoRoundWalletMandate, membership: MembershipSnapshot) -> bool:
    return (
        membership.scope.kind is OrganizationKind.GROUP
        and row.identity_id == membership.user_id
        and row.membership_id == membership.id
        and row.group_id == membership.group_id == membership.scope.organization_id
    )


def mandate_for_owner(
    session: Session, *, cycle_id: UUID, membership: MembershipSnapshot, lock: bool = False
) -> MerryGoRoundWalletMandate | None:
    statement = select(MerryGoRoundWalletMandate).where(
        MerryGoRoundWalletMandate.cycle_id == cycle_id,
        MerryGoRoundWalletMandate.identity_id == membership.user_id,
        MerryGoRoundWalletMandate.membership_id == membership.id,
        MerryGoRoundWalletMandate.group_id == membership.group_id,
    )
    if lock:
        statement = statement.with_for_update()
    row = session.scalar(statement.execution_options(populate_existing=True))
    return row if row is not None and _matches_owner(row, membership) else None


def mandate_quote(
    session: Session,
    *,
    cycle_id: UUID,
    membership: MembershipSnapshot,
    maximum_minor: int,
    security_version: int,
    lock: bool = False,
) -> MandateQuote:
    if (
        membership.scope.kind is not OrganizationKind.GROUP
        or len(membership.scope.ancestry) != 4
        or type(maximum_minor) is not int
        or not 1 <= maximum_minor <= MAX_MINOR_UNITS
    ):
        raise CollectionUnavailable("mgr_wallet_mandate_unavailable")
    cycle = session.get(ContributionCycle, cycle_id, populate_existing=True)
    if cycle is None:
        raise CollectionUnavailable("mgr_wallet_mandate_unavailable")
    statement = (
        select(
            ContributionProgram,
            ContributionCycle,
            ContributionParticipation,
            ContributionCycleParticipation,
            FinanceWallet,
        )
        .join(ContributionCycle, ContributionCycle.program_id == ContributionProgram.id)
        .join(
            ContributionEscrowAccount,
            ContributionEscrowAccount.id == ContributionCycle.escrow_account_id,
        )
        .join(
            ContributionParticipation,
            ContributionParticipation.program_id == ContributionProgram.id,
        )
        .join(
            ContributionCycleParticipation,
            (ContributionCycleParticipation.cycle_id == ContributionCycle.id)
            & (ContributionCycleParticipation.participation_id == ContributionParticipation.id),
        )
        .join(FinanceWallet, FinanceWallet.identity_id == ContributionParticipation.identity_id)
        .join(MerryGoRoundRound, MerryGoRoundRound.cycle_id == ContributionCycle.id)
        .where(
            ContributionProgram.id == cycle.program_id,
            ContributionProgram.scope_organization_id == membership.group_id,
            ContributionProgram.program_type == "merry_go_round",
            ContributionProgram.state == "active",
            ContributionCycle.id == cycle_id,
            ContributionCycle.state == "active",
            ContributionEscrowAccount.branch_organization_id == membership.scope.ancestry[2],
            ContributionEscrowAccount.state == "active",
            ContributionEscrowAccount.currency == "KES",
            ContributionCycle.program_version == ContributionProgram.version,
            ContributionParticipation.identity_id == membership.user_id,
            ContributionParticipation.target_type == "member",
            ContributionParticipation.state == "approved",
            ContributionCycleParticipation.state == "enrolled",
            FinanceWallet.organization_id.is_(None),
            FinanceWallet.purpose == "personal",
            FinanceWallet.state == "active",
            FinanceWallet.currency == "KES",
            MerryGoRoundRound.state == "collecting",
        )
        .execution_options(populate_existing=True)
    )
    if lock:
        # Acquire program before the shared payment operation's cycle/participation locks.
        session.get(
            ContributionProgram, cycle.program_id, with_for_update=True, populate_existing=True
        )
        statement = statement.with_for_update(
            read=True,
            of=(
                ContributionCycle,
                ContributionEscrowAccount,
                ContributionParticipation,
                ContributionCycleParticipation,
                FinanceWallet,
            ),
        )
    rows = session.execute(statement).one_or_none()
    if rows is None or not merry_go_round_cycle_applies_to_member(
        session, cycle_id=cycle_id, membership_id=membership.id, identity_id=membership.user_id
    ):
        raise CollectionUnavailable("mgr_wallet_mandate_unavailable")
    program, cycle, participation, snapshot, wallet = rows
    now = database_clock(session)
    if cycle.starts_at is None or not cycle.starts_at <= now < cycle.due_at:
        raise CollectionUnavailable("mgr_wallet_mandate_window_closed")
    if maximum_minor > snapshot.assigned_minor:
        raise CollectionUnavailable("mgr_wallet_mandate_limit_exceeds_assignment")
    return MandateQuote(
        snapshot.id,
        program.scope_organization_id,
        membership.user_id,
        membership.id,
        program.id,
        cycle.id,
        participation.id,
        wallet.id,
        cycle.program_version,
        security_version,
        snapshot.assigned_minor,
        maximum_minor,
        cycle.starts_at,
        cycle.due_at,
    )


def authorize_mandate(
    session: Session,
    *,
    quote: MandateQuote,
    consent_digest: str,
    reauthorize: Callable[[], MembershipSnapshot],
    request_id: UUID,
) -> MerryGoRoundWalletMandate:
    require_transaction(session)
    membership = reauthorize()
    if not compare_digest(quote.digest, consent_digest):
        raise CollectionUnavailable("mgr_wallet_mandate_quote_changed")
    mandate = mandate_for_owner(session, cycle_id=quote.cycle_id, membership=membership, lock=True)
    if mandate is not None:
        if not _matches_owner(mandate, reauthorize()):
            raise CollectionUnavailable("mgr_wallet_mandate_unavailable")
        if mandate.consent_digest != consent_digest:
            raise CollectionUnavailable("mgr_wallet_mandate_already_recorded")
        return mandate
    if (membership.user_id, membership.id, membership.group_id) != (
        quote.identity_id,
        quote.membership_id,
        quote.group_id,
    ):
        raise CollectionUnavailable("mgr_wallet_mandate_unavailable")
    now = database_clock(session)
    if now >= quote.due_at:
        raise CollectionUnavailable("mgr_wallet_mandate_window_closed")
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=quote.identity_id,
        action=AUTHORIZED,
        resource_type=MANDATE_RESOURCE,
        resource_id=quote.obligation_id,
        scope_id=quote.group_id,
        request_id=request_id,
        outcome="success",
        details={
            "terms_sha256": f"sha256:{quote.digest}",
            "amount_minor": quote.maximum_minor,
            "source_wallet_id": str(quote.wallet_id),
            "version": CONSENT_VERSION,
        },
    )
    mandate = MerryGoRoundWalletMandate(
        id=quote.obligation_id,
        group_id=quote.group_id,
        program_id=quote.program_id,
        cycle_id=quote.cycle_id,
        participation_id=quote.participation_id,
        identity_id=quote.identity_id,
        membership_id=quote.membership_id,
        wallet_id=quote.wallet_id,
        consent_version=CONSENT_VERSION,
        program_version=quote.program_version,
        security_version=quote.security_version,
        consent_digest=quote.digest,
        assigned_minor=quote.assigned_minor,
        maximum_minor=quote.maximum_minor,
        starts_at=quote.starts_at,
        due_at=quote.due_at,
        authorized_at=now,
        authorization_audit_id=audit.id,
        state="authorized",
    )
    session.add(mandate)
    session.flush()
    enqueue_job(
        session,
        job_type=COLLECTION_JOB,
        dedupe_key=f"mgr-wallet:{mandate.id}",
        subject_type=MANDATE_RESOURCE,
        subject_id=mandate.id,
        scope_id=mandate.group_id,
        generation=CONSENT_VERSION,
        correlation_id=request_id,
        scheduled_at=window_opens(quote.starts_at, quote.due_at),
    )
    if reauthorize() != membership:
        raise CollectionUnavailable("mgr_wallet_mandate_unavailable")
    if database_clock(session) >= quote.due_at:
        raise CollectionUnavailable("mgr_wallet_mandate_window_closed")
    return mandate


def revoke_mandate(
    session: Session,
    *,
    cycle_id: UUID,
    reauthorize: Callable[[], MembershipSnapshot],
    request_id: UUID,
) -> MerryGoRoundWalletMandate:
    require_transaction(session)
    row = mandate_for_owner(session, cycle_id=cycle_id, membership=reauthorize(), lock=True)
    if row is None or not _matches_owner(row, reauthorize()):
        raise CollectionUnavailable("mgr_wallet_mandate_unavailable")
    if row.state == "revoked":
        return row
    if row.state != "authorized":
        raise CollectionUnavailable("mgr_wallet_mandate_already_resolved")
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=row.identity_id,
        action=REVOKED,
        resource_type=MANDATE_RESOURCE,
        resource_id=row.id,
        scope_id=row.group_id,
        request_id=request_id,
        outcome="success",
        details={"terms_sha256": f"sha256:{row.consent_digest}"},
    )
    row.resolved_at = database_clock(session)
    row.state = "revoked"
    row.resolution_audit_id = audit.id
    session.flush()
    return row


_RESOLVED_ERRORS = {
    "contribution_cycle_deadline_elapsed": "window_closed",
    "contribution_cycle_unavailable": "terms_changed",
    "contribution_participation_unavailable": "scope_changed",
    "contribution_cycle_participation_unavailable": "scope_changed",
    "contribution_payment_account_unavailable": "wallet_unavailable",
}


def has_earlier_wallet_collection(
    obligation_id: UUID | InstrumentedAttribute[UUID], *, now: datetime
) -> ColumnElement[bool]:
    """An earlier due mandate on the same wallet keeps priority while its job retries."""
    candidate = aliased(MerryGoRoundWalletMandate)
    earlier = aliased(MerryGoRoundWalletMandate)
    retry = aliased(DurableJob)
    return (
        select(earlier.id)
        .select_from(candidate)
        .join(earlier, earlier.wallet_id == candidate.wallet_id)
        .join(retry, retry.subject_id == earlier.id)
        .where(
            candidate.id == obligation_id,
            candidate.state == "authorized",
            earlier.state == "authorized",
            earlier.due_at > now,
            earlier.starts_at <= now,
            earlier.due_at <= now + timedelta(hours=6),
            or_(
                earlier.due_at < candidate.due_at,
                and_(earlier.due_at == candidate.due_at, earlier.id < candidate.id),
            ),
            retry.job_type == COLLECTION_JOB,
            retry.subject_type == MANDATE_RESOURCE,
            retry.scope_id == earlier.group_id,
            retry.generation == CONSENT_VERSION,
            retry.status.in_(("pending", "leased")),
        )
        .correlate(DurableJob)
        .exists()
    )


def _collection_clock(
    session: Session,
    mandate: MerryGoRoundWalletMandate,
    authority: OrganizationAuthority,
    *,
    escrow_branch_id: UUID | None = None,
    require_admission: Callable[[UUID, UUID, MembershipSnapshot], None] | None = None,
) -> datetime:
    hierarchy = authority.scope(mandate.group_id, lock=True)
    if (
        hierarchy is None
        or len(hierarchy.ancestry) != 4
        or (escrow_branch_id is not None and hierarchy.ancestry[2] != escrow_branch_id)
        or not merry_go_round_cycle_applies_to_member(
            session,
            cycle_id=mandate.cycle_id,
            membership_id=mandate.membership_id,
            identity_id=mandate.identity_id,
        )
    ):
        raise CollectionSkipped("scope_changed")
    now = database_clock(session)
    member = authority.membership(mandate.membership_id, mandate.identity_id, now=now)
    if member is None or member.scope != hierarchy or not _matches_owner(mandate, member):
        raise CollectionSkipped("scope_changed")
    if require_admission is not None:
        require_admission(mandate.id, mandate.cycle_id, member)
        now = database_clock(session)
        active = authority.membership(mandate.membership_id, mandate.identity_id, now=now)
        if active != member:
            raise CollectionSkipped("scope_changed")
    if now >= mandate.due_at:
        raise CollectionSkipped("window_closed")
    if now < window_opens(mandate.starts_at, mandate.due_at):
        raise RuntimeError("mgr_wallet_collection_not_due")
    return now


def _collectible_amount(
    session: Session,
    mandate: MerryGoRoundWalletMandate,
    payment: WalletCollectionPayment,
    environment: str,
    authority: OrganizationAuthority,
    require_admission: Callable[[UUID, UUID, MembershipSnapshot], None],
) -> tuple[UUID | None, int]:
    if (
        payment.program.id != mandate.program_id
        or payment.program.scope_organization_id != mandate.group_id
        or payment.cycle.id != mandate.cycle_id
        or payment.cycle.program_version != mandate.program_version
        or payment.cycle.starts_at != mandate.starts_at
        or payment.cycle.due_at != mandate.due_at
        or payment.participation.id != mandate.participation_id
        or payment.snapshot.id != mandate.id
        or payment.snapshot.assigned_minor != mandate.assigned_minor
        or session.scalar(
            select(MerryGoRoundRound.state).where(MerryGoRoundRound.cycle_id == payment.cycle.id)
        )
        != "collecting"
    ):
        raise CollectionSkipped("terms_changed")
    if payment.wallet.organization_id is not None or payment.wallet.id != mandate.wallet_id:
        raise CollectionSkipped("wallet_unavailable")
    account_ids = (payment.wallet.ledger_account_id, payment.escrow.ledger_account_id)
    # Funding can already hold the journal account while it waits for the wallet.
    # Let the fenced job retry that contention without inverting either lock order.
    accounts = list(
        session.scalars(
            select(FinanceAccount)
            .where(FinanceAccount.id.in_(account_ids), FinanceAccount.state == "active")
            .order_by(FinanceAccount.id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    )
    balance = session.get(
        FinanceWalletBalance, payment.wallet.id, with_for_update=True, populate_existing=True
    )
    if len(accounts) != len(account_ids) or balance is None:
        raise CollectionSkipped("wallet_unavailable")
    proposed = min(
        balance.posted_minor - balance.held_minor, payment.remaining_minor, mandate.maximum_minor
    )
    try:
        policy_id, allowed = wallet_debit_capacity(
            session, source=payment.wallet, maximum_minor=max(0, proposed), environment=environment
        )
    except ValueError as error:
        if str(error) == "finance_debit_limit_policy_unavailable":
            raise CollectionSkipped("debit_limit_unavailable") from error
        raise
    _collection_clock(
        session,
        mandate,
        authority,
        escrow_branch_id=payment.escrow.branch_organization_id,
        require_admission=require_admission,
    )
    if payment.remaining_minor <= 0:
        raise CollectionSkipped("already_funded")
    if proposed <= 0:
        raise CollectionSkipped("no_available_funds")
    if allowed <= 0:
        raise CollectionSkipped("debit_limit_unavailable")
    if session.scalar(
        select(
            has_eligible_overdue_wallet_recovery(
                mandate.wallet_id,
                now=database_clock(session),
                require_debit_policy=environment == "staging",
            )
        )
    ):
        raise RuntimeError("mgr_wallet_collection_overdue_recovery_pending")
    return policy_id, allowed


def _resolve_collection(
    session: Session,
    mandate: MerryGoRoundWalletMandate,
    *,
    request_id: UUID,
    authority: OrganizationAuthority,
    allocation: ContributionPaymentAllocation | None,
    policy_id: UUID | None = None,
    reason: str | None = None,
) -> None:
    now = (
        _collection_clock(session, mandate, authority)
        if allocation is not None
        else database_clock(session)
    )
    state = "collected" if allocation is not None else "skipped"
    details: dict[str, str | int | bool | None] = {"state": state, "reason_code": reason}
    if allocation is not None:
        details["amount_minor"] = allocation.amount_minor
        if policy_id is not None:
            details["debit_limit_policy_id"] = str(policy_id)
    audit = append_audit(
        session,
        actor_type="system",
        action=RESOLVED,
        resource_type=MANDATE_RESOURCE,
        resource_id=mandate.id,
        scope_id=mandate.group_id,
        request_id=request_id,
        outcome="success",
        details=details,
    )
    mandate.state = state
    mandate.resolved_at = now
    mandate.resolution_audit_id = audit.id
    mandate.reason_code = reason
    if allocation is not None:
        mandate.allocation_id = allocation.id
        mandate.debit_limit_policy_id = policy_id
    session.flush()


def execute_collection(
    session: Session,
    lease: JobLease,
    *,
    environment: str,
    authority: OrganizationAuthority,
    lock_owner: Callable[[MerryGoRoundWalletMandate], bool],
    require_admission: Callable[[UUID, UUID, MembershipSnapshot], None],
    receipt: Callable[[MerryGoRoundWalletMandate, ContributionPaymentAllocation], None],
) -> tuple[str, UUID]:
    require_transaction(session)
    if (
        environment not in {"staging", "test"}
        or lease.job_type != COLLECTION_JOB
        or lease.subject_type != MANDATE_RESOURCE
        or lease.generation != CONSENT_VERSION
    ):
        raise ValueError("mgr_wallet_collection_job_invalid")
    initial = session.get(MerryGoRoundWalletMandate, lease.subject_id)
    if initial is None or lease.scope_id != initial.group_id:
        raise ValueError("mgr_wallet_collection_job_invalid")
    owner_active = lock_owner(initial)
    mandate = session.get(
        MerryGoRoundWalletMandate, lease.subject_id, with_for_update=True, populate_existing=True
    )
    if mandate is None:
        raise ValueError("mgr_wallet_collection_job_invalid")
    if mandate.state != "authorized":
        return MANDATE_RESOURCE, mandate.id

    policy_id: UUID | None = None

    def resolve_amount(payment: WalletCollectionPayment) -> int:
        nonlocal policy_id
        policy_id, amount = _collectible_amount(
            session, mandate, payment, environment, authority, require_admission
        )
        return amount

    try:
        with session.begin_nested():
            membership = authority.membership(
                mandate.membership_id, mandate.identity_id, now=database_clock(session), lock=True
            )
            if not owner_active or membership is None or not _matches_owner(mandate, membership):
                raise CollectionSkipped("scope_changed")
            lock_wallet_debit_admission(session, mandate.wallet_id)
            clock = database_clock(session)
            if clock < mandate.due_at and session.scalar(
                select(has_earlier_wallet_collection(mandate.id, now=clock))
            ):
                raise RuntimeError("mgr_wallet_collection_earlier_mandate_pending")
            allocation = post_contribution_payment(
                session,
                payer_identity_id=mandate.identity_id,
                source_wallet_id=mandate.wallet_id,
                participation_id=mandate.participation_id,
                cycle_id=mandate.cycle_id,
                amount_minor=None,
                idempotency_key=mandate.id,
                request_id=lease.job_id,
                authority=authority,
                collect_from_mandate=resolve_amount,
            )
            _resolve_collection(
                session,
                mandate,
                request_id=lease.job_id,
                authority=authority,
                allocation=allocation,
                policy_id=policy_id,
            )
            receipt(mandate, allocation)
            session.flush()
            _collection_clock(session, mandate, authority, require_admission=require_admission)
    except (ValueError, PermissionError) as error:
        reason = (
            str(error) if isinstance(error, CollectionSkipped) else _RESOLVED_ERRORS.get(str(error))
        )
        if reason is None:
            raise
        _resolve_collection(
            session,
            mandate,
            request_id=lease.job_id,
            authority=authority,
            allocation=None,
            reason=reason,
        )
    return MANDATE_RESOURCE, mandate.id
