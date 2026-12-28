"""Post explicitly authorized Grow savings installments only in the local sandbox."""

import argparse
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import Engine, func, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_grow_contribution_schedule_worker import _still_eligible
from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import Settings, get_settings
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_member_wallet_for_movement,
)
from uvse_api.domains.finance.programs.contracts import (
    grow_program_recurring_from_storage,
    grow_program_terms_digest,
)
from uvse_api.domains.finance.programs.contribution_mandate_models import (
    FinanceGrowContributionMandate,
)
from uvse_api.domains.finance.programs.contribution_schedule_models import (
    FinanceGrowContributionObligation,
)
from uvse_api.domains.finance.programs.models import (
    FinanceGrowProgram,
    FinanceGrowProgramEnrollment,
    FinanceGrowProgramTermsAcceptance,
    FinanceGrowProgramVersion,
)
from uvse_api.domains.finance.programs.savings_funding import (
    GrowFundingOutcome,
    grow_savings_account,
    grow_savings_principal,
    latest_published_grow_version,
    provision_grow_savings_custody,
    record_grow_savings_outcome,
)
from uvse_api.domains.finance.programs.savings_funding_models import FinanceGrowSavingsFunding
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.jobs.models import DurableJob
from uvse_api.infrastructure.jobs.service import (
    JobLease,
    claim_jobs,
    enqueue_job,
    execute_job,
    retry_job,
)

_JOB = "finance.grow.program_savings_funding"
_OBLIGATION = "finance_grow_contribution_obligation"
_RESULT = "finance_grow_savings_funding"
_ENQUEUE_LOCK = 438_170_130
_RETRYABLE_SQLSTATES = {"55P03", "40P01", "40001"}
_DEBIT_LIMIT_ERRORS = {
    "finance_debit_transaction_limit_exceeded",
    "finance_debit_daily_limit_exceeded",
    "finance_debit_monthly_limit_exceeded",
}


class _FundingDependencyUnavailable(RuntimeError):
    """A technical dependency prevented evaluation without a wallet decision."""


class _FundingAuthorityEnded(RuntimeError):
    outcome: GrowFundingOutcome

    def __init__(self, outcome: GrowFundingOutcome) -> None:
        self.outcome = outcome
        super().__init__(outcome)


def _clock(session: Session) -> datetime:
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return now


def _enqueue_due(session: Session, limit: int) -> None:
    if not session.scalar(select(func.pg_try_advisory_xact_lock(_ENQUEUE_LOCK))):
        return
    obligation = FinanceGrowContributionObligation
    mandate = FinanceGrowContributionMandate
    version = FinanceGrowProgramVersion
    assigned = (
        select(DurableJob.id)
        .where(DurableJob.job_type == _JOB, DurableJob.subject_id == obligation.id)
        .exists()
    )
    decided = (
        select(FinanceGrowSavingsFunding.obligation_id)
        .where(FinanceGrowSavingsFunding.obligation_id == obligation.id)
        .exists()
    )
    cases = session.execute(
        select(obligation.id, obligation.due_at, obligation.audit_id, mandate.program_id)
        .join(mandate, mandate.id == obligation.mandate_id)
        .join(version, version.id == mandate.version_id)
        .where(
            version.recurring_contribution["purpose"].as_string() == "program_savings",
            ~assigned,
            ~decided,
        )
        .order_by(obligation.due_at, obligation.id)
        .limit(limit)
    ).all()
    for obligation_id, due_at, audit_id, program_id in cases:
        enqueue_job(
            session,
            job_type=_JOB,
            dedupe_key=f"grow-savings:{obligation_id}",
            subject_type=_OBLIGATION,
            subject_id=obligation_id,
            scope_id=program_id,
            generation=1,
            scheduled_at=due_at,
            correlation_id=audit_id,
        )


def _process_job(session: Session, lease: JobLease, *, environment: str) -> tuple[str, UUID] | None:
    if lease.job_type != _JOB or lease.subject_type != _OBLIGATION or lease.generation != 1:
        return None
    obligation_hint = session.get(FinanceGrowContributionObligation, lease.subject_id)
    if obligation_hint is None:
        return None
    mandate_hint = session.get(FinanceGrowContributionMandate, obligation_hint.mandate_id)
    if mandate_hint is None or mandate_hint.program_id != lease.scope_id:
        return None

    # Match wallet admission: lock the owner before the program and acquire source debit
    # serialization before any wallet locks. Publication locks the program before its mandate.
    identity = session.get(
        Identity, mandate_hint.identity_id, with_for_update={"nowait": True}, populate_existing=True
    )
    program = session.get(
        FinanceGrowProgram, mandate_hint.program_id, with_for_update={"nowait": True}
    )
    mandate = session.get(
        FinanceGrowContributionMandate,
        mandate_hint.id,
        with_for_update={"nowait": True},
        populate_existing=True,
    )
    obligation = session.get(
        FinanceGrowContributionObligation,
        obligation_hint.id,
        with_for_update={"nowait": True},
        populate_existing=True,
    )
    if identity is None or program is None or mandate is None or obligation is None:
        return None
    if session.get(FinanceGrowSavingsFunding, obligation.id) is not None:
        return _RESULT, obligation.id

    def decline(outcome: GrowFundingOutcome) -> tuple[str, UUID]:
        record_grow_savings_outcome(
            session,
            obligation=obligation,
            mandate=mandate,
            outcome=outcome,
            decided_at=_clock(session),
            request_id=lease.job_id,
        )
        return _RESULT, obligation.id

    accepted_version = session.get(FinanceGrowProgramVersion, mandate.version_id)
    if accepted_version is None:
        return None
    terms = grow_program_recurring_from_storage(accepted_version.recurring_contribution)
    if terms is None or terms.purpose != "program_savings":
        return None
    if (
        mandate.revoked_at is not None
        or latest_published_grow_version(session, program.id) != accepted_version
    ):
        return decline("authorization_ended")
    acceptance = session.get(FinanceGrowProgramTermsAcceptance, mandate.acceptance_id)
    enrollment = session.get(FinanceGrowProgramEnrollment, mandate.enrollment_id)
    if (
        acceptance is None
        or enrollment is None
        or enrollment.state != "enrolled"
        or acceptance.enrollment_id != enrollment.id
        or acceptance.version_id != mandate.version_id
        or acceptance.terms_sha256 != mandate.terms_sha256
        or grow_program_terms_digest(accepted_version.terms, terms) != mandate.terms_sha256
        or not acceptance.accepted_at <= mandate.authorized_at <= obligation.due_at
        or obligation.enrollment_id != mandate.enrollment_id
        or obligation.amount_minor != terms.amount_minor
        or terms.due_at(obligation.installment) != obligation.due_at
    ):
        return decline("authorization_ended")
    ends_at = terms.collection_ends_at(obligation.installment)
    if _clock(session) < obligation.due_at:
        raise _FundingDependencyUnavailable("funding_installment_not_due")
    if _clock(session) >= ends_at:
        return decline("window_closed")
    try:
        source = lock_member_wallet_for_movement(session, identity.id)
    except ValueError as error:
        if str(error) != "finance_wallet_unavailable":
            raise
        return decline("eligibility_changed")
    if source.id != mandate.wallet_id:
        return decline("authorization_ended")
    custody = grow_savings_account(session, program.id)
    if custody is None or custody.id == source.ledger_account_id:
        return decline("custody_unavailable")
    accounts = list(
        session.scalars(
            select(FinanceAccount)
            .where(FinanceAccount.id.in_((source.ledger_account_id, custody.id)))
            .order_by(FinanceAccount.id)
            .with_for_update(nowait=True)
            .execution_options(populate_existing=True)
        )
    )
    payer_account = next(
        (account for account in accounts if account.id == source.ledger_account_id), None
    )
    if (
        payer_account is None
        or payer_account.code != f"wallet:identity:{identity.id}:personal"
        or payer_account.state != "active"
        or payer_account.account_type != "liability"
        or payer_account.normal_side != "credit"
        or payer_account.currency != "KES"
    ):
        return decline("source_unavailable")
    if len(accounts) != 2 or grow_savings_account(session, program.id) is None:
        return decline("custody_unavailable")
    source_balance = session.get(
        FinanceWalletBalance, source.id, with_for_update={"nowait": True}, populate_existing=True
    )
    if source_balance is None:
        return decline("eligibility_changed")

    def require_current() -> None:
        if not _still_eligible(session, mandate, program, accepted_version, identity):
            raise _FundingAuthorityEnded("eligibility_changed")
        if _clock(session) >= ends_at:
            raise _FundingAuthorityEnded("window_closed")

    try:
        require_current()
        if source_balance.posted_minor - source_balance.held_minor < obligation.amount_minor:
            return decline("insufficient_funds")
        assert terms.savings_limit_minor is not None
        if (
            grow_savings_principal(session, custody.id) + obligation.amount_minor
            > terms.savings_limit_minor
        ):
            return decline("savings_limit")
        # The policy query acquires a shared publication lock. Repeat the cap check if
        # its wait crosses a local ledger calendar boundary before taking the posting time.
        authorize_wallet_debit(
            session,
            source=source,
            total_debit_minor=obligation.amount_minor,
            environment=environment,
        )
        require_current()
        decided_at = _clock(session)
        policy_id = authorize_wallet_debit(
            session,
            source=source,
            total_debit_minor=obligation.amount_minor,
            environment=environment,
            admitted_at=decided_at,
        )
        with session.begin_nested():
            audit_id = record_grow_savings_outcome(
                session,
                obligation=obligation,
                mandate=mandate,
                outcome="posted",
                decided_at=decided_at,
                request_id=lease.job_id,
                debit_limit_policy_id=policy_id,
                source=source,
                custody=custody,
            )
            NotificationInboxService(session).enqueue(
                NotificationEvent(
                    audit_id,
                    mandate.identity_id,
                    Audience.CLIENT,
                    "finance.contribution.paid",
                    _OBLIGATION,
                    obligation.id,
                ),
                audit_record_id=audit_id,
                # This audit is program-scoped. Inbox organization_id has an organization FK.
                require_matching_resource=False,
            )
            require_current()
    except _FundingAuthorityEnded as ended:
        return decline(ended.outcome)
    except DBAPIError as error:
        if getattr(error.orig, "sqlstate", None) == "23514" and _clock(session) >= ends_at:
            return decline("window_closed")
        raise
    except ValueError as error:
        if str(error) in _DEBIT_LIMIT_ERRORS:
            return decline("debit_limit")
        if str(error) == "finance_debit_limit_policy_unavailable":
            raise _FundingDependencyUnavailable("funding_debit_policy_unavailable") from None
        raise
    return _RESULT, obligation.id


def dispatch_grow_savings_funding(engine: Engine, settings: Settings, *, limit: int = 25) -> int:
    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("grow_program_savings_funding_limit_invalid")
    if settings.environment != "test" and (
        not is_local_sandbox(settings)
        or settings.database_url is None
        or engine.url != make_url(settings.database_url)
    ):
        raise ValueError("grow_program_savings_sandbox_required")
    with Session(engine) as session, session.begin():
        _enqueue_due(session, limit)
    case_order = (
        select(FinanceGrowContributionObligation.due_at)
        .where(FinanceGrowContributionObligation.id == DurableJob.subject_id)
        .correlate(DurableJob)
        .scalar_subquery()
    )
    completed = 0
    for _ in range(limit):
        with Session(engine) as session, session.begin():
            leases = claim_jobs(
                session,
                worker_id="finance.grow.program_savings_funding",
                job_type=_JOB,
                limit=1,
                order_by=(case_order.asc().nulls_last(), DurableJob.subject_id.asc()),
            )
        if not leases:
            break
        lease = leases[0]
        with Session(engine) as session, session.begin():
            session.execute(text("SET LOCAL lock_timeout = '3s'"))
            try:
                if execute_job(
                    session,
                    lease,
                    lambda current, fenced: _process_job(
                        current, fenced, environment=settings.environment
                    ),
                ):
                    completed += 1
            except _FundingDependencyUnavailable:
                retry_job(session, lease, error_code="dependency_unavailable")
            except DBAPIError as error:
                if getattr(error.orig, "sqlstate", None) not in _RETRYABLE_SQLSTATES:
                    raise
                retry_job(session, lease, error_code="temporary_unavailable")
    return completed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=25)
    parser.add_argument("--prepare-custody", type=UUID, metavar="PROGRAM_ID")
    args = parser.parse_args()
    settings = get_settings()
    if not is_local_sandbox(settings):
        parser.error("Grow savings funding requires the dedicated local Finance sandbox")
    engine = get_engine()
    try:
        if args.prepare_custody is not None:
            with Session(engine) as session, session.begin():
                provision_grow_savings_custody(
                    session,
                    program_id=args.prepare_custody,
                    request_id=uuid4(),
                    environment=settings.environment,
                )
            print("custody=ready")
        else:
            print(f"completed={dispatch_grow_savings_funding(engine, settings, limit=args.limit)}")
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("grow_program_savings_funding_failed")


if __name__ == "__main__":
    main()
