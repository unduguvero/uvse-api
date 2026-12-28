"""Assess the sandbox default against one member's approved Group MGR obligation."""

import argparse
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import ColumnElement, Engine, ScalarSelect, Select, and_, case, func, or_, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, aliased

from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import get_settings
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionProgram,
    ContributionRefund,
)
from uvse_api.domains.finance.contributions.group_governance_models import (
    FinanceGroupPenaltyResolution,
    FinanceGroupPenaltyWaiver,
)
from uvse_api.domains.finance.contributions.group_penalty_policy import group_penalty_for_cycle
from uvse_api.domains.finance.contributions.models import (
    FinanceGroupPenaltyAssessment,
    FinanceGroupPenaltyPayment,
)
from uvse_api.domains.finance.contributions.service import calculate_late_penalty_minor
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRound
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.organizations.contracts import OrganizationKind
from uvse_api.domains.organizations.models import Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.database.transactions import require_transaction, unit_of_work

_CYCLE_STATES = ("active", "release_pending", "completed", "expired")


def group_penalty_cycle_has_opened() -> ColumnElement[bool]:
    """Preserve elapsed collecting rounds and exclude durable missed-start evidence."""
    missed_start = (
        select(AuditRecord.id)
        .where(
            AuditRecord.resource_type == "finance_contribution_cycle",
            AuditRecord.resource_id == ContributionCycle.id,
            AuditRecord.scope_id == ContributionProgram.scope_organization_id,
            AuditRecord.actor_type == "system",
            AuditRecord.action == "finance.contribution.cycle_expired",
            AuditRecord.outcome == "success",
        )
        .correlate(ContributionCycle, ContributionProgram)
        .exists()
    )
    opened_round = (
        select(MerryGoRoundRound.id)
        .where(
            MerryGoRoundRound.program_id == ContributionCycle.program_id,
            MerryGoRoundRound.cycle_id == ContributionCycle.id,
            MerryGoRoundRound.state.in_(("collecting", "release_pending", "completed")),
        )
        .correlate(ContributionCycle)
        .exists()
    )
    return and_(~missed_start, or_(ContributionCycle.state != "expired", opened_round))


def _own_paid_at_deadline() -> ScalarSelect[int]:
    allocation = ContributionPaymentAllocation
    payment_journal = aliased(FinanceJournalBatch)
    refund_journal = aliased(FinanceJournalBatch)
    refunded_at_deadline = case(
        (
            (ContributionRefund.state == "posted")
            & (refund_journal.posted_at <= ContributionCycle.due_at),
            ContributionRefund.amount_minor,
        ),
        else_=0,
    )
    return (
        select(func.coalesce(func.sum(allocation.amount_minor - refunded_at_deadline), 0))
        .join(payment_journal, payment_journal.id == allocation.journal_batch_id)
        .join(FinanceWallet, FinanceWallet.id == allocation.source_wallet_id)
        .outerjoin(ContributionRefund, ContributionRefund.payment_allocation_id == allocation.id)
        .outerjoin(refund_journal, refund_journal.id == ContributionRefund.journal_batch_id)
        .where(
            allocation.program_id == ContributionProgram.id,
            allocation.cycle_id == ContributionCycle.id,
            allocation.participation_id == ContributionParticipation.id,
            allocation.payer_identity_id == ContributionParticipation.identity_id,
            FinanceWallet.identity_id == ContributionParticipation.identity_id,
            FinanceWallet.purpose == "personal",
            payment_journal.posted_at <= ContributionCycle.due_at,
        )
        .scalar_subquery()
    )


def member_has_unsettled_program_penalty(
    session: Session, *, program_id: UUID, member_id: UUID, now: datetime
) -> bool:
    """Include an overdue obligation even if its assessment job has not run."""
    enrollment = ContributionCycleParticipation
    assessment = FinanceGroupPenaltyAssessment
    resolution = FinanceGroupPenaltyResolution
    cycle = ContributionCycle
    participation = ContributionParticipation
    program = ContributionProgram
    unsettled = (
        select(enrollment.id)
        .join(participation, participation.id == enrollment.participation_id)
        .join(cycle, cycle.id == enrollment.cycle_id)
        .join(program, program.id == cycle.program_id)
        .outerjoin(assessment, assessment.cycle_participation_id == enrollment.id)
        .outerjoin(resolution, resolution.assessment_id == assessment.cycle_participation_id)
        .where(
            program.id == program_id,
            participation.program_id == program.id,
            participation.identity_id == member_id,
            or_(
                and_(
                    assessment.cycle_participation_id.is_not(None),
                    resolution.assessment_id.is_(None),
                ),
                and_(
                    assessment.cycle_participation_id.is_(None),
                    enrollment.state == "enrolled",
                    cycle.state.in_(_CYCLE_STATES),
                    cycle.due_at < now,
                    group_penalty_cycle_has_opened(),
                    enrollment.assigned_minor > _own_paid_at_deadline(),
                ),
            ),
        )
        .exists()
    )
    return bool(session.scalar(select(unsettled)))


def _unassessed_group_penalty_candidates(
    now: datetime | ColumnElement[datetime], *, require_active_scope: bool
) -> Select[
    ContributionCycleParticipation, ContributionParticipation, ContributionCycle, UUID, int
]:
    enrollment = ContributionCycleParticipation
    cycle = ContributionCycle
    participation = ContributionParticipation
    program = ContributionProgram
    assessment = FinanceGroupPenaltyAssessment
    own_paid = _own_paid_at_deadline()
    has_assessment = (
        select(assessment.cycle_participation_id)
        .where(assessment.cycle_participation_id == enrollment.id)
        .exists()
    )
    cbo = aliased(Organization)
    branch = aliased(Organization)
    foundation = aliased(Organization)
    eligible = (
        select(enrollment, participation, cycle, program.scope_organization_id, own_paid)
        .join(participation, participation.id == enrollment.participation_id)
        .join(cycle, cycle.id == enrollment.cycle_id)
        .join(program, program.id == cycle.program_id)
        .join(Organization, Organization.id == program.scope_organization_id)
        .join(cbo, cbo.id == Organization.parent_id)
        .join(branch, branch.id == cbo.parent_id)
        .join(foundation, foundation.id == branch.parent_id)
        .where(
            enrollment.state == "enrolled",
            participation.program_id == program.id,
            participation.target_type == "member",
            participation.state == "approved",
            participation.identity_id.is_not(None),
            cycle.state.in_(_CYCLE_STATES),
            group_penalty_cycle_has_opened(),
            cycle.due_at < now,
            program.program_type == "merry_go_round",
            program.owner_type == "organization",
            program.owner_organization_id == program.scope_organization_id,
            program.state.in_(("active", "paused", "completed")),
            Organization.kind == "group",
            cbo.kind == "cbo",
            branch.kind == "branch",
            foundation.kind == "foundation",
            ~has_assessment,
            enrollment.assigned_minor > own_paid,
        )
    )
    if require_active_scope:
        return eligible.where(
            Organization.state == "active",
            cbo.state == "active",
            branch.state == "active",
            foundation.state == "active",
        )
    return eligible


def member_has_unresolved_group_penalty(session: Session, member_id: UUID) -> bool:
    """Check both sides of assessment in one snapshot, including scopes that could reopen."""
    assessment = FinanceGroupPenaltyAssessment
    payment = FinanceGroupPenaltyPayment
    waiver = FinanceGroupPenaltyWaiver
    assessed = (
        select(assessment.cycle_participation_id)
        .outerjoin(payment, payment.assessment_id == assessment.cycle_participation_id)
        .outerjoin(waiver, waiver.assessment_id == assessment.cycle_participation_id)
        .where(
            assessment.member_id == member_id,
            assessment.amount_minor > func.coalesce(payment.amount_minor, 0),
            waiver.assessment_id.is_(None),
        )
        .exists()
    )
    unassessed = (
        _unassessed_group_penalty_candidates(func.statement_timestamp(), require_active_scope=False)
        .where(ContributionParticipation.identity_id == member_id)
        .exists()
    )
    return bool(session.scalar(select(or_(assessed, unassessed))))


def materialize_group_penalty_assessments(session: Session, *, now: datetime, limit: int) -> int:
    require_transaction(session)
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("finance_group_penalty_limit_invalid")
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("finance_contribution_due_at_invalid")

    enrollment = ContributionCycleParticipation
    cycle = ContributionCycle
    scoped = _unassessed_group_penalty_candidates(now, require_active_scope=True)
    selected = session.execute(
        scoped.order_by(cycle.due_at, enrollment.id)
        .limit(limit)
        .with_for_update(skip_locked=True, of=(cycle, enrollment))
    ).all()
    authority = SqlOrganizationAuthority(session)
    assessed = 0
    for snapshot, _participant, _period, group_id, _paid in selected:
        scope = authority.scope(group_id, lock=True)
        if scope is None or scope.kind is not OrganizationKind.GROUP:
            continue
        # A concurrent payment can commit after the candidate query's snapshot.
        current = session.execute(
            scoped.where(enrollment.id == snapshot.id).execution_options(populate_existing=True)
        ).one_or_none()
        if current is None:
            continue
        current_snapshot, member, period, _, paid = current
        member_id = member.identity_id
        if member_id is None:
            continue
        policy_version, penalty_minor = group_penalty_for_cycle(
            session, cycle_id=period.id, group_id=group_id
        )
        amount_minor = calculate_late_penalty_minor(
            target_minor=current_snapshot.assigned_minor,
            paid_minor=int(paid),
            due_at=period.due_at,
            assessed_at=now,
            penalty_minor=penalty_minor,
        )
        if amount_minor is None:
            continue
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.contribution.mgr.penalty_assessed",
            resource_type="finance_contribution_cycle_participation",
            resource_id=current_snapshot.id,
            scope_id=group_id,
            request_id=uuid4(),
            outcome="success",
            details={"amount_minor": amount_minor, "version": policy_version},
        )
        session.add(
            FinanceGroupPenaltyAssessment(
                cycle_participation_id=current_snapshot.id,
                member_id=member_id,
                group_id=group_id,
                currency="KES",
                amount_minor=amount_minor,
                outstanding_at_due_minor=current_snapshot.assigned_minor - int(paid),
                policy_version=policy_version,
                due_at=period.due_at,
                assessed_at=now,
                audit_record_id=audit.id,
            )
        )
        session.flush()
        assessed += 1
    return assessed


def run_group_penalty_assessments(
    engine: Engine, *, now: datetime | None = None, limit: int = 50
) -> int:
    with unit_of_work(engine) as session:
        clock = now or session.scalar(select(func.clock_timestamp()))
        if clock is None:
            raise RuntimeError("finance_clock_unavailable")
        return materialize_group_penalty_assessments(session, now=clock, limit=limit)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=50)
    args = parser.parse_args()
    if not is_local_sandbox(get_settings()):
        parser.error("Group penalty assessments require the dedicated local Finance sandbox")
    try:
        assessments = run_group_penalty_assessments(get_engine(), limit=args.limit)
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("finance_group_penalty_assessment_failed")
    print(f"assessments={assessments}")
