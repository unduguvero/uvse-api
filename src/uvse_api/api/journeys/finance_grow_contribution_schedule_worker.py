"""Create due Grow contributions in the local sandbox without debit or settlement."""

import argparse
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import Engine, func, select
from sqlalchemy.exc import DBAPIError, SQLAlchemyError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import get_settings
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.compliance.contracts import get_kyc_snapshot, kyc_verification_applies
from uvse_api.domains.finance.policies.eligibility import evaluate_member_eligibility
from uvse_api.domains.finance.programs.contracts import (
    GrowProgramRecurringContribution,
    evaluate_grow_program_membership_eligibility,
    grow_program_recurring_from_storage,
    grow_program_terms_digest,
)
from uvse_api.domains.finance.programs.contribution_mandate_models import (
    FinanceGrowContributionMandate,
)
from uvse_api.domains.finance.programs.contribution_schedule_models import (
    FinanceGrowContributionObligation,
    FinanceGrowContributionSchedule,
)
from uvse_api.domains.finance.programs.models import FinanceGrowProgram, FinanceGrowProgramVersion
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.contracts import OrganizationKind
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.outbox.service import enqueue

_BLOCKED_RECHECK = timedelta(hours=1)
_BUSY_RECHECK = timedelta(minutes=1)


class _ScheduleBusy(RuntimeError):
    """An exact mandate or one of its required rows is held by another command."""


def _clock(session: Session) -> datetime:
    now: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
    return now


def _initialize_schedules(session: Session, limit: int) -> None:
    mandate = FinanceGrowContributionMandate
    cursor = FinanceGrowContributionSchedule
    rows = session.execute(
        select(mandate, FinanceGrowProgramVersion.recurring_contribution)
        .join(FinanceGrowProgramVersion, FinanceGrowProgramVersion.id == mandate.version_id)
        .outerjoin(cursor, cursor.mandate_id == mandate.id)
        .where(mandate.revoked_at.is_(None), cursor.mandate_id.is_(None))
        .order_by(mandate.authorized_at, mandate.id)
        .limit(limit)
        .with_for_update(of=mandate, key_share=True, skip_locked=True)
    )
    for owner, storage in rows:
        if session.get(cursor, owner.id) is not None:
            continue
        ordinal: int | None = None
        due: datetime | None = None
        unsupported_audit_id: UUID | None = None
        try:
            terms = grow_program_recurring_from_storage(storage)
            if terms is None:
                raise ValueError("grow_program_recurring_terms_missing")
            terms.require_supported_schedule()
            ordinal = terms.first_installment_at_or_after(owner.authorized_at)
            due = terms.due_at(ordinal) if ordinal is not None else None
        except (ValueError, OverflowError):
            ordinal = due = None
            unsupported_audit_id = append_audit(
                session,
                actor_type="system",
                action="finance.grow.contribution_schedule_unsupported",
                resource_type="finance_grow_contribution_schedule",
                resource_id=owner.id,
                scope_id=owner.program_id,
                request_id=uuid4(),
                outcome="failure",
                details={"reason_code": "unsupported_recurring_terms"},
            ).id
        session.add(
            cursor(
                mandate_id=owner.id,
                next_installment=ordinal,
                next_due_at=due,
                next_check_at=due,
                unsupported_audit_id=unsupported_audit_id,
            )
        )


def _still_eligible(
    session: Session,
    mandate: FinanceGrowContributionMandate,
    program: FinanceGrowProgram,
    version: FinanceGrowProgramVersion,
    identity: Identity,
) -> bool:
    wallet = session.get(
        FinanceWallet, mandate.wallet_id, with_for_update={"read": True}, populate_existing=True
    )
    pin = session.get(
        WalletPin, mandate.identity_id, with_for_update={"read": True}, populate_existing=True
    )
    if (
        identity.status != "active"
        or identity.activated_at is None
        or identity.security_version != mandate.security_version
        or pin is None
        or pin.revision != mandate.pin_revision
        or wallet is None
        or wallet.identity_id != mandate.identity_id
        or wallet.organization_id is not None
        or wallet.purpose != "personal"
        or wallet.state != "active"
        or wallet.currency != "KES"
    ):
        return False
    authority = SqlOrganizationAuthority(session)
    membership = authority.membership(
        mandate.membership_id, mandate.identity_id, now=_clock(session), lock=True
    )
    if membership is None:
        return False
    scope = authority.scope(membership.scope.organization_id, lock=True)
    if scope is None or scope != membership.scope:
        return False
    cbo = authority.scope(membership.cbo_id, lock=True)
    if cbo is None or cbo.kind is not OrganizationKind.CBO or len(cbo.ancestry) < 2:
        return False
    branch = authority.scope(cbo.ancestry[1], lock=True)
    if branch is None or branch.kind is not OrganizationKind.BRANCH:
        return False
    kyc = get_kyc_snapshot(session, mandate.identity_id, lock=True)
    now = _clock(session)
    if (
        identity.activated_at > now
        or authority.membership(membership.id, mandate.identity_id, now=now) != membership
        or not evaluate_grow_program_membership_eligibility(
            publisher_organization_id=program.publisher_organization_id,
            membership=membership,
            stored_rules=version.eligibility_rules,
        )[0]
    ):
        return False
    return not evaluate_member_eligibility(
        session,
        membership=membership,
        branch_organization_id=branch.organization_id,
        kyc_verified_for_scope=kyc_verification_applies(
            session,
            kyc,
            user_id=membership.user_id,
            membership_id=membership.id,
            organization_id=scope.organization_id,
        ),
        now=now,
    ).restricted


def _advance(
    schedule: FinanceGrowContributionSchedule,
    terms: GrowProgramRecurringContribution,
    installment: int,
) -> None:
    next_installment = installment + 1 if installment < terms.installments else None
    _point_cursor(schedule, terms, next_installment)


def _point_cursor(
    schedule: FinanceGrowContributionSchedule,
    terms: GrowProgramRecurringContribution,
    next_installment: int | None,
) -> None:
    scheduled = terms.due_at(next_installment) if next_installment is not None else None
    schedule.next_installment = next_installment
    schedule.next_due_at = scheduled
    schedule.next_check_at = scheduled


def _skip_elapsed_savings_slots(
    schedule: FinanceGrowContributionSchedule,
    terms: GrowProgramRecurringContribution,
    now: datetime,
) -> None:
    window = terms.collection_window_seconds
    if window is None or schedule.next_due_at is None:
        return
    elapsed_due = now - timedelta(seconds=window)
    if schedule.next_due_at <= elapsed_due:
        next_installment = terms.first_installment_at_or_after(
            elapsed_due + timedelta(microseconds=1)
        )
        _point_cursor(schedule, terms, next_installment)


def _record_installment(
    session: Session, mandate_id: UUID, identity_id: UUID, program_id: UUID
) -> bool:
    # Grant and wallet operations acquire the identity before program and account locks.
    identity = session.get(
        Identity,
        identity_id,
        with_for_update={"read": True, "skip_locked": True},
        populate_existing=True,
    )
    if identity is None:
        raise _ScheduleBusy("identity_locked")
    program = session.scalar(
        select(FinanceGrowProgram)
        .where(FinanceGrowProgram.id == program_id)
        .with_for_update(skip_locked=True)
        .execution_options(populate_existing=True)
    )
    if program is None:
        raise _ScheduleBusy("program_locked")
    mandate = session.get(
        FinanceGrowContributionMandate,
        mandate_id,
        with_for_update={"skip_locked": True},
        populate_existing=True,
    )
    if mandate is None:
        raise _ScheduleBusy("mandate_locked")
    if mandate.revoked_at is not None:
        return False
    schedule = session.get(
        FinanceGrowContributionSchedule,
        mandate_id,
        with_for_update={"skip_locked": True},
        populate_existing=True,
    )
    if schedule is None:
        raise _ScheduleBusy("cursor_locked")
    if schedule.next_installment is None or schedule.next_due_at is None:
        return False
    installment, due = schedule.next_installment, schedule.next_due_at
    if schedule.next_check_at is None or schedule.next_check_at > _clock(session):
        return False
    version = session.scalar(
        select(FinanceGrowProgramVersion)
        .where(
            FinanceGrowProgramVersion.program_id == program_id,
            FinanceGrowProgramVersion.state == "published",
        )
        .order_by(FinanceGrowProgramVersion.version.desc())
        .limit(1)
    )
    if version is None or version.id != mandate.version_id:
        schedule.next_check_at = _clock(session) + _BLOCKED_RECHECK
        return False
    terms = grow_program_recurring_from_storage(version.recurring_contribution)
    if (
        terms is None
        or grow_program_terms_digest(version.terms, terms) != mandate.terms_sha256
        or terms.due_at(installment) != due
        or not _still_eligible(session, mandate, program, version, identity)
    ):
        schedule.next_check_at = _clock(session) + _BLOCKED_RECHECK
        return False
    recorded_at = _clock(session)
    _skip_elapsed_savings_slots(schedule, terms, recorded_at)
    installment, due = schedule.next_installment, schedule.next_due_at
    if installment is None or due is None or due > recorded_at:
        return False
    if due < mandate.authorized_at:
        raise ValueError("grow_program_contribution_schedule_conflict")
    savings_ends_at = (
        terms.collection_ends_at(installment) if terms.purpose == "program_savings" else None
    )
    duplicate = session.scalar(
        select(FinanceGrowContributionObligation.id).where(
            FinanceGrowContributionObligation.enrollment_id == mandate.enrollment_id,
            FinanceGrowContributionObligation.installment == installment,
        )
    )
    if duplicate is not None:
        _advance(schedule, terms, installment)
        return False
    obligation_id = uuid4()
    blocked_at = None
    elapsed_at = None
    try:
        with session.begin_nested() as effects:
            audit = append_audit(
                session,
                actor_type="system",
                action="finance.grow.contribution_installment_due",
                resource_type="finance_grow_contribution_obligation",
                resource_id=obligation_id,
                scope_id=program_id,
                request_id=uuid4(),
                outcome="success",
                details={"count": installment, "amount_minor": terms.amount_minor},
            )
            session.add(
                FinanceGrowContributionObligation(
                    id=obligation_id,
                    mandate_id=mandate_id,
                    enrollment_id=mandate.enrollment_id,
                    installment=installment,
                    amount_minor=terms.amount_minor,
                    due_at=due,
                    recorded_at=recorded_at,
                    audit_id=audit.id,
                )
            )
            # The trigger checks the exact unadvanced cursor before accepting the new installment.
            session.flush()
            enqueue(
                session,
                audit=audit,
                event_type=audit.action,
                resource_type="finance_grow_contribution_obligation",
                resource_id=obligation_id,
            )
            if not _still_eligible(session, mandate, program, version, identity):
                blocked_at = _clock(session)
            checked_at = _clock(session)
            if savings_ends_at is not None and checked_at >= savings_ends_at:
                elapsed_at = checked_at
            if blocked_at is not None or elapsed_at is not None:
                effects.rollback()
    except DBAPIError as error:
        diagnostic = getattr(error.orig, "diag", None)
        if getattr(diagnostic, "constraint_name", None) != "grow_savings_due_window":
            raise
        elapsed_at = _clock(session)
    if elapsed_at is not None:
        _skip_elapsed_savings_slots(schedule, terms, elapsed_at)
        return False
    if blocked_at is not None:
        schedule.next_check_at = blocked_at + _BLOCKED_RECHECK
        return False
    _advance(schedule, terms, installment)
    return True


def schedule_grow_contribution_obligations(
    engine: Engine, *, environment: str, limit: int = 25
) -> int:
    if environment not in {"staging", "test"} or type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("grow_program_contribution_schedule_unavailable")
    scan_limit = max(16, 4 * limit)
    with Session(engine) as session, session.begin():
        _initialize_schedules(session, scan_limit)
        session.flush()
        mandate = FinanceGrowContributionMandate
        schedule = FinanceGrowContributionSchedule
        rows = session.execute(
            select(mandate.id, mandate.identity_id, mandate.program_id)
            .join(schedule, schedule.mandate_id == mandate.id)
            .where(mandate.revoked_at.is_(None), schedule.next_check_at <= _clock(session))
            .order_by(schedule.next_check_at, schedule.mandate_id)
            .limit(scan_limit)
        ).all()
    recorded = 0
    for mandate_id, identity_id, program_id in rows:
        try:
            with Session(engine) as session, session.begin():
                recorded += _record_installment(session, mandate_id, identity_id, program_id)
        except _ScheduleBusy:
            with Session(engine) as session, session.begin():
                checkpoint = session.get(
                    FinanceGrowContributionSchedule,
                    mandate_id,
                    with_for_update={"skip_locked": True},
                )
                now = _clock(session)
                if checkpoint and checkpoint.next_check_at and checkpoint.next_check_at <= now:
                    checkpoint.next_check_at = now + _BUSY_RECHECK
        if recorded == limit:
            break
    return recorded


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args()
    settings = get_settings()
    if not is_local_sandbox(settings):
        parser.error("Grow contribution schedules require the dedicated local Finance sandbox")
    try:
        count = schedule_grow_contribution_obligations(
            get_engine(), environment=settings.environment, limit=args.limit
        )
    except (SQLAlchemyError, RuntimeError, ValueError):
        parser.error("grow_program_contribution_batch_failed")
    print(f"recorded={count}")
