"""Identify the exact original member account backing an MGR installment."""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from uvse_api.domains.finance.contribution_programs.models import (
    ContributionEscrowAccount,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
)
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.ledger.service import JournalLine
from uvse_api.domains.finance.merry_go_round.cbo_guarantee_sources import (
    CBO_GUARANTEE_BASIS,
    CBO_GUARANTEE_PAYMENT_SOURCE,
)
from uvse_api.domains.finance.merry_go_round.reversal_ledger import require_exact_journal
from uvse_api.domains.finance.merry_go_round.savings_application_models import (
    SAVINGS_RECOVERY_BASIS,
    SAVINGS_RECOVERY_PAYMENT_SOURCE,
    MerryGoRoundSavingsRecoveryApplication,
)
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.finance.wallets.models import FinanceWallet


@dataclass(frozen=True, slots=True)
class MerryGoRoundFundingSource:
    ledger_account_id: UUID
    wallet_id: UUID | None = None
    savings_account_id: UUID | None = None
    cbo_guarantee: bool = False


def require_mgr_payment_source(
    session: Session,
    payment: ContributionPaymentAllocation,
    escrow: ContributionEscrowAccount,
    *,
    require_active: bool = False,
) -> MerryGoRoundFundingSource:
    """Bind a payment's ledger debit to its original wallet or savings custody."""
    owner = payment.payer_identity_id
    command = session.get(
        ContributionPaymentCommand, payment.payment_command_id, populate_existing=True
    )
    error = "mgr_original_payment_source_unverified"
    if (
        command is None
        or command.state != "posted"
        or command.payer_identity_id != owner
        or command.cycle_id != payment.cycle_id
        or command.participation_id != payment.participation_id
        or command.journal_batch_id != payment.journal_batch_id
        or command.source_wallet_id != payment.source_wallet_id
        or command.source_savings_account_id != payment.source_savings_account_id
        or command.amount_minor != payment.amount_minor
        or command.currency != "KES"
        or payment.currency != "KES"
        or payment.escrow_account_id != escrow.id
    ):
        raise ValueError(error)

    if (
        command.funding_basis == SAVINGS_RECOVERY_BASIS
        and payment.source_savings_account_id is not None
    ):
        account = session.get(
            FinanceSavingsAccount, payment.source_savings_account_id, populate_existing=True
        )
        application = session.scalar(
            select(MerryGoRoundSavingsRecoveryApplication).where(
                MerryGoRoundSavingsRecoveryApplication.allocation_id == payment.id
            )
        )
        if (
            account is None
            or account.owner_identity_id != owner
            or account.owner_type != "identity"
            or account.owner_organization_id is not None
            or account.purpose != "personal_savings"
            or account.currency != "KES"
            or (require_active and account.state != "active")
            or payment.source_wallet_id is not None
            or application is None
            or application.savings_account_id != account.id
            or application.applied_minor != payment.amount_minor
            or application.payment_command_id != command.id
            or application.mandate_id != command.idempotency_key
            or session.scalar(
                select(FinanceWallet.id).where(
                    FinanceWallet.ledger_account_id == account.ledger_account_id
                )
            )
            is not None
        ):
            raise ValueError(error)
        source = MerryGoRoundFundingSource(account.ledger_account_id, savings_account_id=account.id)
        code = f"finance:savings:personal:{owner}"
        journal_source = SAVINGS_RECOVERY_PAYMENT_SOURCE
    elif command.funding_basis == CBO_GUARANTEE_BASIS and payment.source_wallet_id is not None:
        wallet = session.get(FinanceWallet, payment.source_wallet_id, populate_existing=True)
        if (
            wallet is None
            or wallet.organization_id is None
            or wallet.organization_kind != "cbo"
            or wallet.identity_id is not None
            or wallet.purpose != "general"
            or wallet.currency != "KES"
            or (require_active and wallet.state != "active")
            or payment.source_savings_account_id is not None
            or session.scalar(select(func.uvse_mgr_cbo_guarantee_payment_proven(payment.id)))
            is not True
        ):
            raise ValueError(error)
        source = MerryGoRoundFundingSource(
            wallet.ledger_account_id, wallet_id=wallet.id, cbo_guarantee=True
        )
        code = f"wallet:organization:{wallet.organization_id}:general"
        journal_source = CBO_GUARANTEE_PAYMENT_SOURCE
    elif (
        command.funding_basis in {"owner_wallet", "overdue_wallet_recovery"}
        and payment.source_wallet_id is not None
    ):
        wallet = session.get(FinanceWallet, payment.source_wallet_id, populate_existing=True)
        if (
            wallet is None
            or wallet.identity_id != owner
            or wallet.organization_id is not None
            or wallet.purpose != "personal"
            or wallet.currency != "KES"
            or (require_active and wallet.state != "active")
            or payment.source_savings_account_id is not None
        ):
            raise ValueError(error)
        source = MerryGoRoundFundingSource(wallet.ledger_account_id, wallet_id=wallet.id)
        code = None
        journal_source = "finance.contribution.payment"
    else:
        raise ValueError(error)

    ledger = session.get(FinanceAccount, source.ledger_account_id, populate_existing=True)
    if (
        ledger is None
        or (code is not None and ledger.code != code)
        or ledger.account_type != "liability"
        or ledger.normal_side != "credit"
        or ledger.currency != "KES"
        or (require_active and ledger.state != "active")
        or ledger.id == escrow.ledger_account_id
    ):
        raise ValueError(error)
    require_exact_journal(
        session,
        batch_id=payment.journal_batch_id,
        source_type=journal_source,
        source_id=command.id,
        audit_id=command.audit_record_id,
        lines=(
            JournalLine(source.ledger_account_id, "debit", payment.amount_minor),
            JournalLine(escrow.ledger_account_id, "credit", payment.amount_minor),
        ),
    )
    return source
