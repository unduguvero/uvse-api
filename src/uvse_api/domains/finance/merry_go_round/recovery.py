"""Verify a disclosed own-wallet recovery mandate without posting financial effects."""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionEscrowAccount,
    ContributionParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRound
from uvse_api.domains.finance.merry_go_round.recovery_models import (
    MerryGoRoundRecoveryMandate,
    MerryGoRoundRecoveryNotice,
    MerryGoRoundRecoveryVisibility,
)
from uvse_api.domains.finance.policies.debit_limits import lock_wallet_debit_admission
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.organizations.contracts import MembershipSnapshot, OrganizationAuthority
from uvse_api.infrastructure.database.transactions import require_transaction

RECOVERY_WAIT = timedelta(hours=24)


@dataclass(frozen=True, slots=True)
class RecoveryObligation:
    program_id: UUID
    cycle_id: UUID
    participation_id: UUID
    round_id: UUID
    branch_id: UUID
    escrow_id: UUID
    membership_id: UUID
    member_id: UUID
    group_id: UUID
    membership_version: int
    due_at: datetime
    assigned_minor: int
    outstanding_minor: int


@dataclass(frozen=True, slots=True)
class RecoveryTerms:
    obligation_id: UUID
    group_id: UUID
    membership_id: UUID
    member_id: UUID
    wallet_id: UUID
    inbox_id: UUID
    program_id: UUID
    cycle_id: UUID
    participation_id: UUID
    round_id: UUID
    branch_id: UUID
    escrow_id: UUID
    membership_version: int
    due_at: datetime
    assigned_minor: int
    outstanding_minor: int
    maximum_minor: int
    eligible_at: datetime
    expires_at: datetime

    @property
    def digest(self) -> str:
        terms = (
            "uvse-mgr-own-wallet-recovery-v1",
            str(self.obligation_id),
            str(self.group_id),
            str(self.membership_id),
            str(self.member_id),
            str(self.wallet_id),
            str(self.inbox_id),
            str(self.program_id),
            str(self.cycle_id),
            str(self.participation_id),
            str(self.round_id),
            str(self.branch_id),
            str(self.escrow_id),
            self.membership_version,
            self.due_at.astimezone(UTC).isoformat(timespec="microseconds"),
            self.assigned_minor,
            self.outstanding_minor,
            self.maximum_minor,
            "KES",
            self.eligible_at.astimezone(UTC).isoformat(timespec="microseconds"),
            self.expires_at.astimezone(UTC).isoformat(timespec="microseconds"),
        )
        return hashlib.sha256(json.dumps(terms, separators=(",", ":")).encode("ascii")).hexdigest()


@dataclass(frozen=True, slots=True)
class RecoveryAttemptEligibility:
    mandate_id: UUID
    obligation_id: UUID
    inbox_id: UUID
    member_id: UUID
    membership_id: UUID
    membership_version: int
    group_id: UUID
    program_id: UUID
    participation_id: UUID
    cycle_id: UUID
    round_id: UUID
    branch_id: UUID
    escrow_id: UUID
    source_wallet_id: UUID
    outstanding_minor: int
    eligible_minor: int
    zero_funds_reason: Literal["wallet_frozen", "no_available_funds"] | None
    observed_at: datetime
    eligible_at: datetime
    evaluated_at: datetime


def recovery_clock(session: Session) -> datetime:
    clock: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return clock


def lock_recovery_obligation(session: Session, obligation_id: UUID) -> bool:
    """Use the payment aggregate's program, cycle, participation, assignment order."""
    require_transaction(session)
    target = session.execute(
        select(
            ContributionCycle.program_id,
            ContributionCycleParticipation.cycle_id,
            ContributionCycleParticipation.participation_id,
        )
        .join(ContributionCycle, ContributionCycle.id == ContributionCycleParticipation.cycle_id)
        .where(ContributionCycleParticipation.id == obligation_id)
    ).one_or_none()
    if target is None:
        return False
    return all(
        session.scalar(statement.with_for_update()) is not None
        for statement in (
            select(ContributionProgram.id).where(ContributionProgram.id == target.program_id),
            select(ContributionCycle.id).where(
                ContributionCycle.id == target.cycle_id,
                ContributionCycle.program_id == target.program_id,
            ),
            select(ContributionParticipation.id).where(
                ContributionParticipation.id == target.participation_id,
                ContributionParticipation.program_id == target.program_id,
            ),
            select(ContributionCycleParticipation.id).where(
                ContributionCycleParticipation.id == obligation_id,
                ContributionCycleParticipation.cycle_id == target.cycle_id,
                ContributionCycleParticipation.participation_id == target.participation_id,
            ),
        )
    )


def read_recovery_obligation(session: Session, obligation_id: UUID) -> RecoveryObligation | None:
    row = session.execute(
        text("SELECT * FROM uvse_mgr_recovery_obligation(:id)"), {"id": obligation_id}
    ).one_or_none()
    return (
        RecoveryObligation(
            program_id=row.program_id,
            cycle_id=row.cycle_id,
            participation_id=row.participation_id,
            round_id=row.round_id,
            branch_id=row.branch_id,
            escrow_id=row.escrow_id,
            membership_id=row.membership_id,
            member_id=row.member_id,
            group_id=row.group_id,
            membership_version=row.membership_version,
            due_at=row.due_at,
            assigned_minor=row.assigned_minor,
            outstanding_minor=row.outstanding_minor,
        )
        if row is not None
        else None
    )


def recovery_turn_active(
    session: Session, obligation: RecoveryObligation | MerryGoRoundRecoveryNotice
) -> bool:
    """Only a genuine active collecting turn can admit a fresh recovery effect."""
    return bool(
        session.scalar(
            select(
                select(ContributionCycle.id)
                .join(ContributionProgram, ContributionProgram.id == ContributionCycle.program_id)
                .join(MerryGoRoundRound, MerryGoRoundRound.cycle_id == ContributionCycle.id)
                .where(
                    ContributionCycle.id == obligation.cycle_id,
                    ContributionCycle.state == "active",
                    ContributionCycle.escrow_account_id == obligation.escrow_id,
                    ContributionCycle.due_at == obligation.due_at,
                    ContributionProgram.id == obligation.program_id,
                    ContributionProgram.scope_organization_id == obligation.group_id,
                    ContributionProgram.state == "active",
                    ContributionProgram.program_type == "merry_go_round",
                    MerryGoRoundRound.id == obligation.round_id,
                    MerryGoRoundRound.program_id == obligation.program_id,
                    MerryGoRoundRound.state == "collecting",
                )
                .exists()
            )
        )
    )


def current_recovery_member(
    session: Session,
    notice: MerryGoRoundRecoveryNotice,
    *,
    now: datetime,
) -> bool:
    return (
        session.scalar(
            text("SELECT uvse_finance_group_member_current(:membership, :member, :org, :now)"),
            {
                "membership": notice.membership_id,
                "member": notice.member_id,
                "org": notice.group_id,
                "now": now,
            },
        )
        is True
    )


def lock_recovery_wallet_account(session: Session, wallet: FinanceWallet) -> bool:
    """An unavailable ledger account is invalid authority, even for a frozen wallet."""
    return (
        session.scalar(
            select(FinanceAccount.id)
            .where(
                FinanceAccount.id == wallet.ledger_account_id,
                FinanceAccount.code == f"wallet:identity:{wallet.identity_id}:personal",
                FinanceAccount.state == "active",
                FinanceAccount.currency == "KES",
                FinanceAccount.account_type == "liability",
                FinanceAccount.normal_side == "credit",
            )
            # Journal posters can lock this account before their wallet projection.
            .with_for_update(read=True, skip_locked=True)
        )
        is not None
    )


def recovery_notice_intact(session: Session, notice: MerryGoRoundRecoveryNotice) -> bool:
    return (
        session.scalar(
            text("SELECT uvse_mgr_recovery_inbox_intact(:id)"), {"id": notice.obligation_id}
        )
        is True
    )


def lock_recovery_escrow(session: Session, notice: MerryGoRoundRecoveryNotice) -> bool:
    """Validate and retain the active liability of the Branch authorized for this cycle."""
    return (
        session.scalar(
            select(ContributionEscrowAccount.id)
            .join(FinanceAccount, FinanceAccount.id == ContributionEscrowAccount.ledger_account_id)
            .where(
                ContributionEscrowAccount.id == notice.escrow_id,
                ContributionEscrowAccount.branch_organization_id == notice.branch_id,
                ContributionEscrowAccount.branch_organization_kind == "branch",
                ContributionEscrowAccount.state == "active",
                ContributionEscrowAccount.currency == "KES",
                FinanceAccount.code == f"finance:contribution:escrow:branch:{notice.branch_id}",
                FinanceAccount.account_type == "liability",
                FinanceAccount.normal_side == "credit",
                FinanceAccount.state == "active",
                FinanceAccount.currency == "KES",
            )
            .with_for_update(
                read=True, skip_locked=True, of=(ContributionEscrowAccount, FinanceAccount)
            )
        )
        is not None
    )


def recovery_obligation_matches(
    notice: MerryGoRoundRecoveryNotice, obligation: RecoveryObligation
) -> bool:
    return (
        notice.due_at,
        notice.member_id,
        notice.membership_id,
        notice.group_id,
        notice.program_id,
        notice.cycle_id,
        notice.participation_id,
        notice.round_id,
        notice.branch_id,
        notice.escrow_id,
    ) == (
        obligation.due_at,
        obligation.member_id,
        obligation.membership_id,
        obligation.group_id,
        obligation.program_id,
        obligation.cycle_id,
        obligation.participation_id,
        obligation.round_id,
        obligation.branch_id,
        obligation.escrow_id,
    )


def recovery_terms(
    notice: MerryGoRoundRecoveryNotice,
    visibility: MerryGoRoundRecoveryVisibility,
    obligation: RecoveryObligation,
    *,
    wallet_id: UUID,
    maximum_minor: int,
    expires_at: datetime,
) -> RecoveryTerms:
    if not recovery_obligation_matches(notice, obligation):
        raise ValueError("mgr_recovery_terms_changed")
    eligible_at = visibility.observed_at + RECOVERY_WAIT
    if type(maximum_minor) is not int or not 1 <= maximum_minor <= obligation.outstanding_minor:
        raise ValueError("mgr_recovery_amount_invalid")
    if expires_at.tzinfo is None or expires_at.utcoffset() is None or expires_at <= eligible_at:
        raise ValueError("mgr_recovery_window_invalid")
    return RecoveryTerms(
        notice.obligation_id,
        notice.group_id,
        notice.membership_id,
        notice.member_id,
        wallet_id,
        notice.inbox_id,
        notice.program_id,
        notice.cycle_id,
        notice.participation_id,
        notice.round_id,
        notice.branch_id,
        notice.escrow_id,
        obligation.membership_version,
        notice.due_at,
        obligation.assigned_minor,
        obligation.outstanding_minor,
        maximum_minor,
        eligible_at,
        expires_at,
    )


def recovery_attempt_eligibility(
    session: Session,
    *,
    authority: OrganizationAuthority,
    membership: MembershipSnapshot,
    mandate_id: UUID,
    environment: str,
    now: datetime | None = None,
) -> RecoveryAttemptEligibility | None:
    """Return a locked, exact candidate. None means invalid authority or obligation."""
    require_transaction(session)
    if environment not in {"test", "staging"} or (
        now is not None and (environment != "test" or now.tzinfo is None or now.utcoffset() is None)
    ):
        raise ValueError("mgr_recovery_sandbox_required")
    hinted = session.get(MerryGoRoundRecoveryMandate, mandate_id)
    if (
        hinted is None
        or hinted.member_id != membership.user_id
        or not lock_recovery_obligation(session, hinted.obligation_id)
    ):
        return None
    mandate = session.get(
        MerryGoRoundRecoveryMandate, mandate_id, with_for_update=True, populate_existing=True
    )
    if mandate is None or mandate.revoked_at is not None:
        return None
    notice = session.get(MerryGoRoundRecoveryNotice, mandate.obligation_id)
    visibility = session.get(MerryGoRoundRecoveryVisibility, mandate.obligation_id)
    if (
        notice is None
        or visibility is None
        or notice.membership_id != membership.id
        or notice.group_id != membership.scope.organization_id
        or notice.member_id != membership.user_id
        or authority.scope(notice.group_id, lock=True) != membership.scope
        or not recovery_notice_intact(session, notice)
        or not lock_recovery_escrow(session, notice)
    ):
        return None
    # Don't wait on identity writers that may be holding authority for a different aggregate.
    locked_identity = session.scalar(
        text("SELECT id FROM uvse_identity WHERE id = :owner FOR SHARE SKIP LOCKED"),
        {"owner": membership.user_id},
    )
    if (
        locked_identity is None
        or authority.membership(
            membership.id, membership.user_id, now=recovery_clock(session), lock=True
        )
        != membership
    ):
        return None

    lock_wallet_debit_admission(session, mandate.wallet_id)
    wallet = session.get(
        FinanceWallet, mandate.wallet_id, with_for_update=True, populate_existing=True
    )
    balance = session.get(
        FinanceWalletBalance, mandate.wallet_id, with_for_update=True, populate_existing=True
    )
    if (
        wallet is None
        or balance is None
        or wallet.identity_id != notice.member_id
        or wallet.purpose != "personal"
        or wallet.currency != "KES"
        or wallet.state not in {"active", "frozen"}
    ):
        return None
    if not lock_recovery_wallet_account(session, wallet):
        return None
    clock = recovery_clock(session)
    if now is not None:
        clock = max(clock, now)
    if (
        not current_recovery_member(session, notice, now=clock)
        or not mandate.eligible_at <= clock < mandate.expires_at
    ):
        return None
    obligation = read_recovery_obligation(session, notice.obligation_id)
    if (
        obligation is None
        or obligation.outstanding_minor != mandate.outstanding_minor
        or obligation.assigned_minor != mandate.assigned_minor
        or obligation.membership_version != mandate.membership_version
    ):
        return None
    try:
        terms = recovery_terms(
            notice,
            visibility,
            obligation,
            wallet_id=wallet.id,
            maximum_minor=mandate.maximum_minor,
            expires_at=mandate.expires_at,
        )
    except ValueError:
        return None
    if terms.digest != mandate.terms_digest or terms.eligible_at != mandate.eligible_at:
        return None
    reason: Literal["wallet_frozen", "no_available_funds"] | None = None
    if wallet.state == "frozen":
        eligible = 0
        reason = "wallet_frozen"
    else:
        eligible = min(mandate.maximum_minor, balance.posted_minor - balance.held_minor)
        if eligible == 0:
            reason = "no_available_funds"
    return RecoveryAttemptEligibility(
        mandate.id,
        notice.obligation_id,
        notice.inbox_id,
        notice.member_id,
        notice.membership_id,
        mandate.membership_version,
        notice.group_id,
        obligation.program_id,
        obligation.participation_id,
        obligation.cycle_id,
        obligation.round_id,
        obligation.branch_id,
        obligation.escrow_id,
        wallet.id,
        obligation.outstanding_minor,
        eligible,
        reason,
        visibility.observed_at,
        mandate.eligible_at,
        clock,
    )
