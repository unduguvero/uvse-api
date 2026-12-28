"""Identity-bound, read-only financial inventory for a member's own records."""

from datetime import datetime
from typing import Literal, cast
from uuid import UUID

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from uvse_api.api.journeys.contracts import Contract, ErrorResponse
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.api.journeys.transport import JourneyError, command, execute
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionProgram,
)
from uvse_api.domains.finance.contributions.group_governance_models import (
    FinanceGroupPenaltyWaiver,
)
from uvse_api.domains.finance.contributions.models import (
    ContributionObligation,
    ContributionPayment,
    ContributionSubscription,
    FinanceGroupPenaltyAssessment,
    FinanceGroupPenaltyPayment,
)
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.merry_go_round.recovery_attempt_models import (
    MerryGoRoundRecoveryAttempt,
)
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.requests.models import FinanceDepositIntent, FinanceRequest
from uvse_api.domains.finance.savings.fixed_deposit_models import FinanceFixedDeposit
from uvse_api.domains.finance.savings.personal import read_personal_savings_position
from uvse_api.domains.finance.share_capital.models import SHARE_UNIT_PRICE_MINOR
from uvse_api.domains.finance.share_capital.service import read_member_share_capital_history
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.contracts import Audience

router = APIRouter(
    tags=["Finance exit inventory"],
    responses={code: {"model": ErrorResponse} for code in (401, 403, 409, 429, 503)},
)


type WalletState = Literal["active", "frozen", "closed"]
type RequestOperation = Literal["internal_transfer", "withdrawal"]
type MgrParticipationState = Literal["enrolled", "opted_out"]
type PenaltyState = Literal["unresolved", "paid", "waived", "partially_paid"]
type RecoveryReason = Literal[
    "collected", "wallet_frozen", "no_available_funds", "debit_limit_exhausted"
]
type SubscriptionState = Literal["invited", "requested", "active", "declined", "cancelled"]
type ObligationState = Literal["open", "closed", "cancelled"]
type PayoutState = Literal["pending_approval", "approved", "posted", "rejected", "held_for_review"]


class ExitWalletView(Contract):
    state: WalletState
    posted_minor: str
    held_minor: str
    available_minor: str


class ExitHoldView(Contract):
    source_type: str
    amount_minor: str
    state: Literal["active"]
    created_at: datetime
    expires_at: datetime | None


type RequestState = Literal[
    "pending_approval",
    "approved",
    "processing",
    "needs_reconciliation",
    "posted",
    "failed",
    "rejected",
    "cancelled",
    "expired",
]


class ExitRequestView(Contract):
    operation: RequestOperation
    amount_minor: str
    total_debit_minor: str
    state: RequestState
    created_at: datetime


class ExitShareCapitalView(Contract):
    branch_organization_id: UUID
    unit_price_minor: str
    total_capital_minor: str
    owned_share_units: int
    residual_minor: str


class ExitPersonalSavingsView(Contract):
    state: Literal["not_opened", "active", "frozen", "closed"]
    principal_minor: str


class ExitFixedDepositView(Contract):
    state: Literal["funded", "matured"]
    principal_minor: str
    interest_minor: str
    maturity_amount_minor: str
    funded_at: datetime
    matures_at: datetime
    matured_at: datetime | None


class ExitMgrCycleView(Contract):
    program_id: UUID
    cycle_number: int
    cycle_state: str
    participation_state: MgrParticipationState
    assigned_minor: str
    own_posted_minor: str
    own_pending_minor: str
    remaining_own_payment_minor: str


class ExitPenaltyView(Contract):
    assessed_minor: str
    paid_minor: str
    remaining_minor: str
    state: PenaltyState
    due_at: datetime
    assessed_at: datetime


class ExitMgrRecoveryAttemptView(Contract):
    submitted_minor: str
    eligible_minor: str
    applied_minor: str
    remaining_minor: str
    reason: RecoveryReason
    evaluated_at: datetime
    attempted_at: datetime


class ExitContributionAssignmentView(Contract):
    obligation_id: UUID
    state: SubscriptionState
    obligation_state: ObligationState
    assigned_minor: str | None
    own_paid_minor: str
    remaining_minor: None = None
    remaining_status: Literal["not_attributable_from_shared_obligation_ledger"] = (
        "not_attributable_from_shared_obligation_ledger"
    )


class ExitDepositView(Contract):
    amount_minor: str
    state: str
    created_at: datetime


class ExitPayoutView(Contract):
    amount_minor: str
    state: PayoutState
    created_at: datetime


class ExitInventoryCoverage(Contract):
    inventory_only: Literal[True] = True
    covered_sources: list[str]
    not_assessed_sources: list[str]
    truncated_sources: list[str]
    notice: str = (
        "Review each source on its own. The same money can appear in several records. "
        "Settlements and entitlements require separate review."
    )


class FinanceExitInventoryView(Contract):
    currency: Literal["KES"] = "KES"
    personal_wallet: ExitWalletView | None
    active_wallet_holds: list[ExitHoldView]
    personal_savings: ExitPersonalSavingsView
    share_capital_history: list[ExitShareCapitalView]
    fixed_deposits: list[ExitFixedDepositView]
    member_contribution_assignments: list[ExitContributionAssignmentView]
    merry_go_round_cycles: list[ExitMgrCycleView]
    merry_go_round_recovery_attempts: list[ExitMgrRecoveryAttemptView]
    group_penalties: list[ExitPenaltyView]
    personal_wallet_requests: list[ExitRequestView]
    personal_deposit_intents: list[ExitDepositView]
    own_beneficiary_payouts: list[ExitPayoutView]
    coverage: ExitInventoryCoverage


_COVERED_SOURCES = [
    "existing personal wallet balance and active holds",
    "personal savings principal",
    "retained share-capital history",
    "fixed-deposit records",
    "the authenticated member's recorded contribution assignments and own payments",
    "the authenticated member's MGR cycle assignments, own payments, pending payments, and recorded Group penalties",
    "the authenticated member's recorded own-wallet MGR recovery attempts",
    "the authenticated member's own-beneficiary payout records",
    "personal-wallet finance requests and the authenticated member's deposit intents",
]
_NOT_ASSESSED_SOURCES = [
    "collective Group or CBO savings and other organization-owned balances",
    "personal-goal escrow balances and closeout cases",
    "loan balances, repayment schedules, guarantor exposure, and collateral",
    "activation-fee disputes, provider reconciliation cases, and external claims",
    "legal redemption, dividend, withdrawal entitlement, and successor claims",
    "shared contribution-obligation amounts that cannot be attributed to one member's payments",
]


def _money(value: int) -> str:
    if type(value) is not int or not 0 <= value <= MAX_MINOR_UNITS:
        raise JourneyError("finance_exit_inventory_state_unavailable", 503)
    return str(value)


def _read_inventory(session: Session, identity_id: UUID) -> FinanceExitInventoryView:
    wallet = session.scalar(
        select(FinanceWallet).where(
            FinanceWallet.identity_id == identity_id,
            FinanceWallet.organization_id.is_(None),
            FinanceWallet.purpose == "personal",
        )
    )
    wallet_view = None
    holds: list[ExitHoldView] = []
    requests: list[ExitRequestView] = []
    deposit_intents: list[ExitDepositView] = []
    beneficiary_payouts: list[ExitPayoutView] = []
    if wallet is not None:
        balance = session.get(FinanceWalletBalance, wallet.id)
        ledger = session.get(FinanceAccount, wallet.ledger_account_id)
        if (
            balance is None
            or ledger is None
            or ledger.code != f"wallet:identity:{identity_id}:personal"
            or ledger.account_type != "liability"
            or ledger.normal_side != "credit"
            or ledger.currency != "KES"
            or balance.posted_minor < 0
            or balance.held_minor < 0
            or balance.held_minor > balance.posted_minor
        ):
            raise JourneyError("finance_exit_inventory_state_unavailable", 503)
        wallet_view = ExitWalletView(
            state=cast(WalletState, wallet.state),
            posted_minor=_money(balance.posted_minor),
            held_minor=_money(balance.held_minor),
            available_minor=_money(balance.posted_minor - balance.held_minor),
        )
        active_hold_total = session.scalar(
            select(func.coalesce(func.sum(FinanceHold.amount_minor), 0)).where(
                FinanceHold.wallet_id == wallet.id,
                FinanceHold.state == "active",
            )
        )
        booked = session.scalar(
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
            ).where(FinanceJournalEntry.account_id == ledger.id)
        )
        if active_hold_total != balance.held_minor or booked != balance.posted_minor:
            raise JourneyError("finance_exit_inventory_state_unavailable", 503)
        holds = [
            ExitHoldView(
                source_type=hold.source_type,
                amount_minor=_money(hold.amount_minor),
                state="active",
                created_at=hold.created_at,
                expires_at=hold.expires_at,
            )
            for hold in session.scalars(
                select(FinanceHold)
                .where(FinanceHold.wallet_id == wallet.id, FinanceHold.state == "active")
                .order_by(FinanceHold.created_at, FinanceHold.id)
                .limit(101)
            )
        ]
        requests = [
            ExitRequestView(
                operation=cast(RequestOperation, row.operation),
                amount_minor=_money(row.amount_minor),
                total_debit_minor=_money(row.total_debit_minor),
                state=cast(RequestState, row.state),
                created_at=row.created_at,
            )
            for row in session.scalars(
                select(FinanceRequest)
                .where(
                    FinanceRequest.requester_id == identity_id,
                    FinanceRequest.requester_audience == "client",
                    FinanceRequest.source_organization_id.is_(None),
                    FinanceRequest.source_wallet_id == wallet.id,
                )
                .order_by(FinanceRequest.created_at.desc(), FinanceRequest.id.desc())
                .limit(101)
            )
        ]

    try:
        savings = read_personal_savings_position(session, owner_identity_id=identity_id)
    except ValueError as error:
        code = str(error)
        if code == "finance_personal_savings_reconciliation_required":
            raise JourneyError(code, 503) from None
        raise JourneyError("finance_exit_inventory_state_unavailable", 503) from None
    try:
        capital_history = read_member_share_capital_history(session, member_identity_id=identity_id)
    except ValueError as error:
        if str(error) == "finance_share_capital_reconciliation_required":
            raise JourneyError(str(error), 503) from None
        raise JourneyError("finance_exit_inventory_state_unavailable", 503) from None

    deposits = list(
        session.scalars(
            select(FinanceFixedDeposit)
            .where(FinanceFixedDeposit.owner_identity_id == identity_id)
            .order_by(FinanceFixedDeposit.funded_at, FinanceFixedDeposit.id)
            .limit(101)
        )
    )
    mgr_rows = session.execute(
        select(ContributionCycleParticipation, ContributionCycle, ContributionProgram)
        .join(
            ContributionParticipation,
            ContributionParticipation.id == ContributionCycleParticipation.participation_id,
        )
        .join(ContributionCycle, ContributionCycle.id == ContributionCycleParticipation.cycle_id)
        .join(ContributionProgram, ContributionProgram.id == ContributionCycle.program_id)
        .where(
            ContributionParticipation.target_type == "member",
            ContributionParticipation.identity_id == identity_id,
            ContributionProgram.program_type == "merry_go_round",
        )
        .order_by(ContributionCycle.created_at, ContributionCycle.id)
        .limit(101)
    ).all()
    own_mgr_posted: dict[tuple[UUID, UUID], int] = {}
    own_mgr_pending: dict[tuple[UUID, UUID], int] = {}
    if wallet is not None and mgr_rows:
        cycle_ids = {cycle.id for _, cycle, _ in mgr_rows}
        payment = ContributionPaymentCommand
        allocation = ContributionPaymentAllocation
        own_payments = (
            payment.cycle_id.in_(cycle_ids),
            payment.payer_identity_id == identity_id,
            payment.source_wallet_id == wallet.id,
            payment.funding_basis == "owner_wallet",
        )
        own_mgr_posted = {
            (cycle_id, participation_id): int(amount or 0)
            for cycle_id, participation_id, amount in session.execute(
                select(
                    payment.cycle_id,
                    payment.participation_id,
                    func.sum(allocation.amount_minor - allocation.refunded_minor),
                )
                .join(allocation, allocation.payment_command_id == payment.id)
                .where(
                    *own_payments,
                    payment.state == "posted",
                    allocation.payer_identity_id == identity_id,
                    allocation.source_wallet_id == wallet.id,
                    allocation.cycle_id == payment.cycle_id,
                    allocation.participation_id == payment.participation_id,
                )
                .group_by(payment.cycle_id, payment.participation_id)
            )
        }
        own_mgr_pending = {
            (cycle_id, participation_id): int(amount or 0)
            for cycle_id, participation_id, amount in session.execute(
                select(payment.cycle_id, payment.participation_id, func.sum(payment.amount_minor))
                .where(*own_payments, payment.state == "pending")
                .group_by(payment.cycle_id, payment.participation_id)
            )
        }
    mgr_cycles: list[ExitMgrCycleView] = []
    for cycle_participation, cycle, program in mgr_rows:
        key = (cycle.id, cycle_participation.participation_id)
        own_posted = own_mgr_posted.get(key, 0)
        own_pending = own_mgr_pending.get(key, 0)
        if (
            own_posted < 0
            or own_pending < 0
            or own_posted > MAX_MINOR_UNITS
            or own_pending > MAX_MINOR_UNITS
            or own_posted > cycle_participation.assigned_minor
        ):
            raise JourneyError("finance_exit_inventory_state_unavailable", 503)
        mgr_cycles.append(
            ExitMgrCycleView(
                program_id=program.id,
                cycle_number=cycle.cycle_number,
                cycle_state=cycle.state,
                participation_state=cast(MgrParticipationState, cycle_participation.state),
                assigned_minor=_money(cycle_participation.assigned_minor),
                own_posted_minor=_money(own_posted),
                own_pending_minor=_money(own_pending),
                remaining_own_payment_minor=_money(
                    max(cycle_participation.assigned_minor - own_posted, 0)
                ),
            )
        )

    penalty_rows = session.execute(
        select(
            FinanceGroupPenaltyAssessment,
            FinanceGroupPenaltyPayment.amount_minor,
            FinanceGroupPenaltyWaiver.assessment_id,
        )
        .outerjoin(
            FinanceGroupPenaltyPayment,
            FinanceGroupPenaltyPayment.assessment_id
            == FinanceGroupPenaltyAssessment.cycle_participation_id,
        )
        .outerjoin(
            FinanceGroupPenaltyWaiver,
            FinanceGroupPenaltyWaiver.assessment_id
            == FinanceGroupPenaltyAssessment.cycle_participation_id,
        )
        .where(FinanceGroupPenaltyAssessment.member_id == identity_id)
        .order_by(
            FinanceGroupPenaltyAssessment.assessed_at,
            FinanceGroupPenaltyAssessment.cycle_participation_id,
        )
        .limit(101)
    ).all()
    penalties: list[ExitPenaltyView] = []
    recovery_attempts = [
        ExitMgrRecoveryAttemptView(
            submitted_minor=_money(item.submitted_minor),
            eligible_minor=_money(item.eligible_minor),
            applied_minor=_money(item.applied_minor),
            remaining_minor=_money(item.remaining_minor),
            reason=cast(RecoveryReason, item.reason),
            evaluated_at=item.evaluated_at,
            attempted_at=item.attempted_at,
        )
        for item in session.scalars(
            select(MerryGoRoundRecoveryAttempt)
            .where(MerryGoRoundRecoveryAttempt.member_id == identity_id)
            .order_by(
                MerryGoRoundRecoveryAttempt.attempted_at, MerryGoRoundRecoveryAttempt.obligation_id
            )
            .limit(101)
        )
    ]
    for assessment, paid_minor, waiver_id in penalty_rows:
        paid = paid_minor or 0
        if paid < 0 or paid > assessment.amount_minor:
            raise JourneyError("finance_exit_inventory_state_unavailable", 503)
        waived = waiver_id is not None
        remaining = 0 if waived else assessment.amount_minor - paid
        state: PenaltyState = (
            "waived"
            if waived
            else "paid"
            if remaining == 0
            else "partially_paid"
            if paid
            else "unresolved"
        )
        penalties.append(
            ExitPenaltyView(
                assessed_minor=_money(assessment.amount_minor),
                paid_minor=_money(paid),
                remaining_minor=_money(remaining),
                state=state,
                due_at=assessment.due_at,
                assessed_at=assessment.assessed_at,
            )
        )

    own_contribution_payments: dict[UUID, int] = {}
    if wallet is not None:
        own_contribution_payments = {
            obligation_id: int(amount_minor or 0)
            for obligation_id, amount_minor in session.execute(
                select(
                    ContributionPayment.obligation_id,
                    func.sum(ContributionPayment.amount_minor),
                )
                .join(FinanceRequest, FinanceRequest.id == ContributionPayment.request_id)
                .where(
                    ContributionPayment.payer_id == identity_id,
                    FinanceRequest.requester_id == identity_id,
                    FinanceRequest.source_wallet_id == wallet.id,
                )
                .group_by(ContributionPayment.obligation_id)
            )
        }
    assignment_rows = session.execute(
        select(ContributionSubscription, ContributionObligation)
        .join(
            ContributionObligation,
            ContributionObligation.id == ContributionSubscription.obligation_id,
        )
        .where(ContributionSubscription.member_id == identity_id)
        .order_by(ContributionSubscription.created_at, ContributionSubscription.id)
        .limit(101)
    ).all()
    contribution_assignments = [
        ExitContributionAssignmentView(
            obligation_id=obligation.id,
            state=cast(SubscriptionState, subscription.state),
            obligation_state=cast(ObligationState, obligation.state),
            assigned_minor=(
                _money(subscription.assigned_amount_minor)
                if subscription.assigned_amount_minor is not None
                else None
            ),
            own_paid_minor=_money(own_contribution_payments.get(obligation.id, 0)),
        )
        for subscription, obligation in assignment_rows
    ]
    beneficiary_payouts = [
        ExitPayoutView(
            amount_minor=_money(payout.amount_minor),
            state=cast(PayoutState, payout.state),
            created_at=payout.created_at,
        )
        for payout in session.scalars(
            select(ContributionPayout)
            .where(ContributionPayout.beneficiary_identity_id == identity_id)
            .order_by(ContributionPayout.created_at.desc(), ContributionPayout.id.desc())
            .limit(101)
        )
    ]

    if wallet is not None:
        personal_deposits = session.scalars(
            select(FinanceDepositIntent)
            .where(
                FinanceDepositIntent.member_id == identity_id,
                FinanceDepositIntent.wallet_id == wallet.id,
            )
            .order_by(FinanceDepositIntent.created_at.desc(), FinanceDepositIntent.id.desc())
            .limit(101)
        )
        for item in personal_deposits:
            deposit_intents.append(
                ExitDepositView(
                    amount_minor=_money(item.amount_minor),
                    state=item.state,
                    created_at=item.created_at,
                )
            )

    truncated_sources: list[str] = []
    capped_lists = (
        ("personal wallet holds", holds),
        ("personal wallet requests", requests),
        ("fixed deposits", deposits),
        ("MGR cycle records", mgr_cycles),
        ("Group penalty assessments", penalties),
        ("MGR recovery attempts", recovery_attempts),
        ("personal deposit intents", deposit_intents),
        ("member contribution assignments", contribution_assignments),
        ("own-beneficiary payout records", beneficiary_payouts),
    )
    for source, items in capped_lists:
        if len(items) > 100:
            truncated_sources.append(source)
            del items[100:]
    if len(capital_history) > 100:
        truncated_sources.append("retained share-capital history")
        capital_history = capital_history[:100]
    return FinanceExitInventoryView(
        personal_wallet=wallet_view,
        active_wallet_holds=holds,
        personal_savings=ExitPersonalSavingsView(
            state=savings.state, principal_minor=_money(savings.principal_minor)
        ),
        share_capital_history=[
            ExitShareCapitalView(
                branch_organization_id=item.branch_organization_id,
                unit_price_minor=str(SHARE_UNIT_PRICE_MINOR),
                total_capital_minor=_money(item.position.total_capital_minor),
                owned_share_units=item.position.owned_share_units,
                residual_minor=_money(item.position.residual_minor),
            )
            for item in capital_history
        ],
        fixed_deposits=[
            ExitFixedDepositView(
                state="matured" if item.matured_at is not None else "funded",
                principal_minor=_money(item.principal_minor),
                interest_minor=_money(item.interest_minor),
                maturity_amount_minor=_money(item.principal_minor + item.interest_minor),
                funded_at=item.funded_at,
                matures_at=item.matures_at,
                matured_at=item.matured_at,
            )
            for item in deposits
        ],
        member_contribution_assignments=contribution_assignments,
        merry_go_round_cycles=mgr_cycles,
        merry_go_round_recovery_attempts=recovery_attempts,
        group_penalties=penalties,
        personal_wallet_requests=requests,
        personal_deposit_intents=deposit_intents,
        own_beneficiary_payouts=beneficiary_payouts,
        coverage=ExitInventoryCoverage(
            covered_sources=_COVERED_SOURCES,
            not_assessed_sources=_NOT_ASSESSED_SOURCES,
            truncated_sources=truncated_sources,
        ),
    )


@router.get("/client/finance/exit-inventory", response_model=FinanceExitInventoryView)
def read_client_finance_exit_inventory(
    request: Request, response: Response
) -> FinanceExitInventoryView | JSONResponse:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    def run(session: Session) -> FinanceExitInventoryView | JSONResponse:
        workflow = RequestWorkflow(session, request)
        actor = workflow.actor(Audience.CLIENT, business=True)
        if workflow.settings.environment != "test" and not is_local_sandbox(workflow.settings):
            raise JourneyError("finance_exit_inventory_sandbox_unavailable", 503)
        workflow.budget("finance_exit_inventory", str(actor.user_id), limit=10)

        def read() -> FinanceExitInventoryView:
            inventory = _read_inventory(session, actor.user_id)
            if workflow.actor(Audience.CLIENT, business=True) != actor:
                raise JourneyError("authentication_required", 401)
            return inventory

        return command(request, session, read)

    return execute(request, run)
