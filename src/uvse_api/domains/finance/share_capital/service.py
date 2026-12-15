"""Ledger-backed, member-attributed direct share purchases."""

from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import ColumnElement, case, func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionProgram,
    MerryGoRoundObligationAllocation,
)
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.merry_go_round.reversal_models import (
    MerryGoRoundAllocationReversal,
    MerryGoRoundReversalCase,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_member_wallet_for_movement,
)
from uvse_api.domains.finance.share_capital.models import (
    SHARE_CAPITAL_PURCHASE_SOURCE,
    SHARE_UNIT_PRICE_MINOR,
    FinanceShareCapitalPurchase,
)
from uvse_api.domains.organizations.contracts import MembershipSnapshot, OrganizationKind
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue


@dataclass(frozen=True, slots=True)
class ShareCapitalPosition:
    """Exact ledger capital plus whole units and the residual toward another share."""

    total_capital_minor: int
    owned_share_units: int
    residual_minor: int


@dataclass(frozen=True, slots=True)
class ShareCapitalAggregate:
    """Attributed capital for one exact organization scope."""

    organization_id: UUID
    organization_kind: OrganizationKind
    total_capital_minor: int
    contributor_count: int
    owned_share_units: int | None = None
    residual_minor: int | None = None


@dataclass(frozen=True, slots=True)
class ShareCapitalBranchPosition:
    branch_organization_id: UUID
    position: ShareCapitalPosition


def _unreversed_mgr_allocation() -> ColumnElement[bool]:
    return (
        ~select(MerryGoRoundAllocationReversal.allocation_id)
        .join(
            MerryGoRoundReversalCase,
            MerryGoRoundReversalCase.id == MerryGoRoundAllocationReversal.case_id,
        )
        .where(
            MerryGoRoundAllocationReversal.allocation_id == MerryGoRoundObligationAllocation.id,
            MerryGoRoundReversalCase.state == "posted",
        )
        .exists()
    )


def _unretired_direct_capital() -> ColumnElement[int]:
    return FinanceShareCapitalPurchase.amount_minor - (
        func.uvse_capital_redeemed_units(FinanceShareCapitalPurchase.id, func.statement_timestamp())
        * SHARE_UNIT_PRICE_MINOR
    )


def read_share_capital_aggregate(
    session: Session,
    *,
    organization_id: UUID,
    organization_kind: OrganizationKind,
    direct_membership_ids: tuple[UUID, ...] | None = None,
) -> ShareCapitalAggregate:
    """Aggregate member-attributed capital once at the requested Group/CBO/Branch level."""
    if organization_kind not in {
        OrganizationKind.BRANCH,
        OrganizationKind.CBO,
        OrganizationKind.GROUP,
    }:
        raise ValueError("finance_share_capital_scope_invalid")

    direct_statement = select(
        FinanceShareCapitalPurchase.member_identity_id,
        func.sum(_unretired_direct_capital()),
    ).group_by(FinanceShareCapitalPurchase.member_identity_id)
    if organization_kind is OrganizationKind.BRANCH:
        direct_statement = direct_statement.where(
            FinanceShareCapitalPurchase.branch_organization_id == organization_id
        )
    else:
        if direct_membership_ids is None:
            raise ValueError("finance_share_capital_scope_invalid")
        direct_statement = direct_statement.where(
            FinanceShareCapitalPurchase.membership_id.in_(direct_membership_ids)
        )
    member_amounts: dict[UUID, int] = {}
    for identity_id, amount_minor in session.execute(direct_statement):
        member_amounts[identity_id] = int(amount_minor or 0)

    mgr_scope_column = {
        OrganizationKind.BRANCH: MerryGoRoundObligationAllocation.branch_organization_id,
        OrganizationKind.CBO: MerryGoRoundObligationAllocation.cbo_organization_id,
        OrganizationKind.GROUP: ContributionProgram.scope_organization_id,
    }[organization_kind]
    mgr_statement = select(
        MerryGoRoundObligationAllocation.member_identity_id,
        func.sum(MerryGoRoundObligationAllocation.share_capital_minor),
    ).where(mgr_scope_column == organization_id, _unreversed_mgr_allocation())
    if organization_kind is OrganizationKind.GROUP:
        mgr_statement = mgr_statement.join(
            ContributionProgram,
            ContributionProgram.id == MerryGoRoundObligationAllocation.program_id,
        ).where(ContributionProgram.program_type == "merry_go_round")
    mgr_statement = mgr_statement.group_by(MerryGoRoundObligationAllocation.member_identity_id)
    for identity_id, amount_minor in session.execute(mgr_statement):
        member_amounts[identity_id] = member_amounts.get(identity_id, 0) + int(amount_minor or 0)

    if organization_kind is OrganizationKind.BRANCH:
        _reconcile_branch_capital_ledger(
            session, branch_organization_id=organization_id, attributed_amounts=member_amounts
        )

    member_amounts = {
        identity_id: amount for identity_id, amount in member_amounts.items() if amount
    }
    total = sum(member_amounts.values())
    if total < 0 or any(amount < 0 for amount in member_amounts.values()):
        raise ValueError("finance_share_capital_reconciliation_required")
    if organization_kind is OrganizationKind.BRANCH:
        return ShareCapitalAggregate(
            organization_id=organization_id,
            organization_kind=organization_kind,
            total_capital_minor=total,
            contributor_count=len(member_amounts),
            owned_share_units=sum(
                amount // SHARE_UNIT_PRICE_MINOR for amount in member_amounts.values()
            ),
            residual_minor=sum(
                amount % SHARE_UNIT_PRICE_MINOR for amount in member_amounts.values()
            ),
        )
    return ShareCapitalAggregate(
        organization_id=organization_id,
        organization_kind=organization_kind,
        total_capital_minor=total,
        contributor_count=len(member_amounts),
    )


def _reconcile_branch_capital_ledger(
    session: Session, *, branch_organization_id: UUID, attributed_amounts: dict[UUID, int]
) -> None:
    account_prefix = f"finance:mgr:share:{branch_organization_id}:"
    ledger_statement = (
        select(
            FinanceAccount.code,
            FinanceAccount.account_type,
            FinanceAccount.normal_side,
            func.sum(
                case(
                    (FinanceJournalEntry.direction == "credit", FinanceJournalEntry.amount_minor),
                    else_=-FinanceJournalEntry.amount_minor,
                )
            ),
        )
        .join(FinanceJournalEntry, FinanceJournalEntry.account_id == FinanceAccount.id)
        .where(FinanceAccount.code.startswith(account_prefix))
        .group_by(FinanceAccount.code, FinanceAccount.account_type, FinanceAccount.normal_side)
    )
    ledger_amounts: dict[UUID, int] = {}
    for code, account_type, normal_side, balance in session.execute(ledger_statement):
        try:
            identity_id = UUID(code.removeprefix(account_prefix))
        except ValueError:
            raise ValueError("finance_share_capital_reconciliation_required") from None
        amount = int(balance or 0)
        if account_type != "liability" or normal_side != "credit" or amount < 0:
            raise ValueError("finance_share_capital_reconciliation_required")
        if amount:
            ledger_amounts[identity_id] = amount
    source_amounts = {
        identity_id: amount for identity_id, amount in attributed_amounts.items() if amount
    }
    if ledger_amounts != source_amounts:
        raise ValueError("finance_share_capital_reconciliation_required")


def read_member_share_capital(
    session: Session, *, branch_organization_id: UUID, member_identity_id: UUID
) -> ShareCapitalPosition:
    """Read one member's Branch capital from the shared MGR/direct-purchase ledger account."""
    account_code = f"finance:mgr:share:{branch_organization_id}:{member_identity_id}"
    account = session.scalar(select(FinanceAccount).where(FinanceAccount.code == account_code))
    if account is None:
        total = 0
    else:
        total = int(
            session.scalar(
                select(
                    func.coalesce(
                        func.sum(
                            case(
                                (
                                    FinanceJournalEntry.direction == "credit",
                                    FinanceJournalEntry.amount_minor,
                                ),
                                else_=-FinanceJournalEntry.amount_minor,
                            )
                        ),
                        0,
                    )
                ).where(FinanceJournalEntry.account_id == account.id)
            )
            or 0
        )
    if total < 0 or (
        account is not None
        and (account.account_type != "liability" or account.normal_side != "credit")
    ):
        raise ValueError("finance_share_capital_reconciliation_required")
    return ShareCapitalPosition(
        total_capital_minor=total,
        owned_share_units=total // SHARE_UNIT_PRICE_MINOR,
        residual_minor=total % SHARE_UNIT_PRICE_MINOR,
    )


def read_member_share_capital_history(
    session: Session,
    *,
    member_identity_id: UUID,
    branch_organization_id: UUID | None = None,
) -> tuple[ShareCapitalBranchPosition, ...]:
    """Return the member's retained Branch positions after reconciling each ledger account."""
    direct_statement = (
        select(
            FinanceShareCapitalPurchase.branch_organization_id,
            func.sum(_unretired_direct_capital()),
        )
        .where(FinanceShareCapitalPurchase.member_identity_id == member_identity_id)
        .group_by(FinanceShareCapitalPurchase.branch_organization_id)
    )
    mgr_statement = (
        select(
            MerryGoRoundObligationAllocation.branch_organization_id,
            func.sum(MerryGoRoundObligationAllocation.share_capital_minor),
        )
        .where(
            MerryGoRoundObligationAllocation.member_identity_id == member_identity_id,
            _unreversed_mgr_allocation(),
        )
        .group_by(MerryGoRoundObligationAllocation.branch_organization_id)
    )
    account_prefix = "finance:mgr:share:"
    member_suffix = f":{member_identity_id}"
    account_statement = select(FinanceAccount.code).where(
        FinanceAccount.code.startswith(account_prefix),
        FinanceAccount.code.endswith(member_suffix),
    )
    if branch_organization_id is not None:
        direct_statement = direct_statement.where(
            FinanceShareCapitalPurchase.branch_organization_id == branch_organization_id
        )
        mgr_statement = mgr_statement.where(
            MerryGoRoundObligationAllocation.branch_organization_id == branch_organization_id
        )
        account_statement = account_statement.where(
            FinanceAccount.code == f"{account_prefix}{branch_organization_id}{member_suffix}"
        )

    source_amounts: dict[UUID, int] = {
        branch_id: int(amount_minor or 0)
        for branch_id, amount_minor in session.execute(direct_statement)
    }
    for branch_id, amount_minor in session.execute(mgr_statement):
        source_amounts[branch_id] = source_amounts.get(branch_id, 0) + int(amount_minor or 0)
    account_codes = session.scalars(account_statement)
    branch_ids = set(source_amounts)
    for code in account_codes:
        branch_value = code.removeprefix(account_prefix).removesuffix(member_suffix)
        try:
            branch_ids.add(UUID(branch_value))
        except ValueError:
            raise ValueError("finance_share_capital_reconciliation_required") from None

    positions: list[ShareCapitalBranchPosition] = []
    for branch_id in sorted(branch_ids, key=str):
        position = read_member_share_capital(
            session,
            branch_organization_id=branch_id,
            member_identity_id=member_identity_id,
        )
        if position.total_capital_minor != source_amounts.get(branch_id, 0):
            raise ValueError("finance_share_capital_reconciliation_required")
        if position.total_capital_minor:
            positions.append(ShareCapitalBranchPosition(branch_id, position))
    return tuple(positions)


def purchase_share_capital(
    session: Session,
    *,
    membership: MembershipSnapshot,
    branch_organization_id: UUID,
    source_wallet_id: UUID,
    units: int,
    environment: str,
    actor_identity_id: UUID,
    request_id: UUID,
) -> FinanceShareCapitalPurchase:
    """Debit a member's own wallet and credit 100% to Branch share capital."""
    require_transaction(session)
    if environment not in {"staging", "test"}:
        raise ValueError("finance_share_capital_sandbox_unavailable")
    if (
        type(units) is not int
        or units < 1
        or units * SHARE_UNIT_PRICE_MINOR > MAX_MINOR_UNITS
        or membership.user_id != actor_identity_id
        or membership.scope.kind not in {OrganizationKind.CBO, OrganizationKind.GROUP}
        or membership.cbo_id not in membership.scope.ancestry
        or branch_organization_id not in membership.scope.ancestry
    ):
        raise ValueError("finance_share_capital_purchase_invalid")

    source_wallet = lock_member_wallet_for_movement(session, actor_identity_id)
    if source_wallet.id != source_wallet_id:
        raise ValueError("finance_wallet_unavailable")

    amount_minor = units * SHARE_UNIT_PRICE_MINOR
    admitted_at: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    limit_policy_id = authorize_wallet_debit(
        session,
        source=source_wallet,
        total_debit_minor=amount_minor,
        environment=environment,
        admitted_at=admitted_at,
    )
    purchase_id = uuid4()
    account_id = ensure_account(
        session,
        code=f"finance:mgr:share:{branch_organization_id}:{actor_identity_id}",
        name="MGR member attributed Branch share capital",
        account_type="liability",
        normal_side="credit",
    )
    audit = append_audit(
        session,
        actor_type="user",
        actor_id=actor_identity_id,
        action="finance.share_capital.direct_purchase_posted",
        resource_type="finance_share_capital_purchase",
        resource_id=purchase_id,
        scope_id=branch_organization_id,
        request_id=request_id,
        outcome="success",
        details={
            "purpose": "direct_share_capital_purchase",
            "units": units,
            "unit_price_minor": SHARE_UNIT_PRICE_MINOR,
            "amount_minor": amount_minor,
            "source_wallet_id": str(source_wallet.id),
            **(
                {"debit_limit_policy_id": str(limit_policy_id)}
                if limit_policy_id is not None
                else {}
            ),
        },
    )
    journal_batch_id = post_journal(
        session,
        source_type=SHARE_CAPITAL_PURCHASE_SOURCE,
        source_id=purchase_id,
        audit_record_id=audit.id,
        posted_at=admitted_at,
        lines=(
            JournalLine(source_wallet.ledger_account_id, "debit", amount_minor),
            JournalLine(account_id, "credit", amount_minor),
        ),
    )
    purchase = FinanceShareCapitalPurchase(
        id=purchase_id,
        branch_organization_id=branch_organization_id,
        branch_organization_kind=OrganizationKind.BRANCH,
        member_identity_id=actor_identity_id,
        membership_id=membership.id,
        source_wallet_id=source_wallet.id,
        units=units,
        amount_minor=amount_minor,
        journal_batch_id=journal_batch_id,
        created_audit_id=audit.id,
        created_at=admitted_at,
    )
    session.add(purchase)
    session.flush()
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="finance_share_capital_purchase",
        resource_id=purchase.id,
    )
    return purchase
