"""Recognize dedicated program savings custody and retain exact funding evidence."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.programs.contracts import grow_program_recurring_from_storage
from uvse_api.domains.finance.programs.contribution_mandate_models import (
    FinanceGrowContributionMandate,
)
from uvse_api.domains.finance.programs.contribution_schedule_models import (
    FinanceGrowContributionObligation,
)
from uvse_api.domains.finance.programs.models import FinanceGrowProgram, FinanceGrowProgramVersion
from uvse_api.domains.finance.programs.savings_funding_models import (
    GROW_SAVINGS_FUNDING_SOURCE,
    FinanceGrowSavingsCustody,
    FinanceGrowSavingsFunding,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.infrastructure.database.transactions import require_transaction
from uvse_api.infrastructure.outbox.service import enqueue

type GrowFundingOutcome = Literal[
    "posted",
    "insufficient_funds",
    "debit_limit",
    "authorization_ended",
    "window_closed",
    "custody_unavailable",
    "savings_limit",
    "eligibility_changed",
]


def latest_published_grow_version(
    session: Session, program_id: UUID
) -> FinanceGrowProgramVersion | None:
    return session.scalar(
        select(FinanceGrowProgramVersion)
        .where(
            FinanceGrowProgramVersion.program_id == program_id,
            FinanceGrowProgramVersion.state == "published",
        )
        .order_by(FinanceGrowProgramVersion.version.desc())
        .limit(1)
    )


def _custody_code(program_id: UUID) -> str:
    return f"finance:grow:{program_id}:savings"


def grow_savings_account(session: Session, program_id: UUID) -> FinanceAccount | None:
    """Recognize only the program's explicitly provisioned, isolated KES liability."""
    member_wallet = select(FinanceWallet.id).where(
        FinanceWallet.ledger_account_id == FinanceAccount.id
    )
    return session.scalar(
        select(FinanceAccount)
        .join(
            FinanceGrowSavingsCustody,
            FinanceGrowSavingsCustody.ledger_account_id == FinanceAccount.id,
        )
        .where(
            FinanceGrowSavingsCustody.program_id == program_id,
            FinanceAccount.code == _custody_code(program_id),
            FinanceAccount.account_type == "liability",
            FinanceAccount.normal_side == "credit",
            FinanceAccount.currency == "KES",
            FinanceAccount.state == "active",
            ~member_wallet.exists(),
        )
        .execution_options(populate_existing=True)
    )


def provision_grow_savings_custody(
    session: Session, *, program_id: UUID, request_id: UUID, environment: str
) -> FinanceGrowSavingsCustody:
    """Provision empty custody for published savings terms in the dedicated sandbox."""
    require_transaction(session)
    if environment not in {"test", "staging"}:
        raise ValueError("grow_program_savings_sandbox_required")
    program = session.get(FinanceGrowProgram, program_id, with_for_update=True)
    version = latest_published_grow_version(session, program_id) if program is not None else None
    terms = (
        grow_program_recurring_from_storage(version.recurring_contribution)
        if version is not None
        else None
    )
    if terms is None or terms.purpose != "program_savings":
        raise ValueError("grow_program_savings_terms_required")
    terms.require_supported_schedule()
    custody = session.get(FinanceGrowSavingsCustody, program_id)
    if custody is not None:
        if grow_savings_account(session, program_id) is None:
            raise ValueError("grow_program_savings_custody_unavailable")
        return custody
    account_id = ensure_account(
        session,
        code=_custody_code(program_id),
        name="Grow program savings custody",
        account_type="liability",
        normal_side="credit",
    )
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.grow.program_savings_custody_provisioned",
        resource_type="finance_grow_savings_custody",
        resource_id=program_id,
        scope_id=program_id,
        request_id=request_id,
        outcome="success",
    )
    custody = FinanceGrowSavingsCustody(
        program_id=program_id, ledger_account_id=account_id, audit_id=audit.id
    )
    session.add(custody)
    session.flush()
    return custody


def grow_savings_principal(session: Session, account_id: UUID) -> int:
    amount = session.scalar(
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
        ).where(FinanceJournalEntry.account_id == account_id)
    )
    return int(amount or 0)


def record_grow_savings_outcome(
    session: Session,
    *,
    obligation: FinanceGrowContributionObligation,
    mandate: FinanceGrowContributionMandate,
    outcome: GrowFundingOutcome,
    decided_at: datetime,
    request_id: UUID,
    debit_limit_policy_id: UUID | None = None,
    source: FinanceWallet | None = None,
    custody: FinanceAccount | None = None,
) -> AuditRecord:
    require_transaction(session)
    if outcome == "posted" and (
        source is None or custody is None or source.id != mandate.wallet_id
    ):
        raise ValueError("grow_program_savings_journal_authority_required")
    details: dict[str, str | int | bool | None] = {
        "reason_code": outcome,
        "amount_minor": obligation.amount_minor,
        "source_wallet_id": str(mandate.wallet_id),
    }
    if debit_limit_policy_id is not None:
        details["debit_limit_policy_id"] = str(debit_limit_policy_id)
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.grow.program_savings_funding_decided",
        resource_type="finance_grow_contribution_obligation",
        resource_id=obligation.id,
        scope_id=mandate.program_id,
        request_id=request_id,
        outcome="success" if outcome == "posted" else "failure",
        details=details,
    )
    journal_id = None
    if outcome == "posted":
        assert source is not None and custody is not None
        journal_id = post_journal(
            session,
            source_type=GROW_SAVINGS_FUNDING_SOURCE,
            source_id=obligation.id,
            audit_record_id=audit.id,
            posted_at=decided_at,
            lines=(
                JournalLine(source.ledger_account_id, "debit", obligation.amount_minor),
                JournalLine(custody.id, "credit", obligation.amount_minor),
            ),
        )
    session.add(
        FinanceGrowSavingsFunding(
            obligation_id=obligation.id,
            program_id=mandate.program_id,
            wallet_id=mandate.wallet_id,
            amount_minor=obligation.amount_minor,
            outcome=outcome,
            decided_at=decided_at,
            debit_limit_policy_id=debit_limit_policy_id,
            journal_batch_id=journal_id,
            audit_id=audit.id,
        )
    )
    enqueue(
        session,
        audit=audit,
        event_type=audit.action,
        resource_type="finance_grow_contribution_obligation",
        resource_id=obligation.id,
    )
    return audit
