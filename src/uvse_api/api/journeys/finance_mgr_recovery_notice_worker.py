"""Publish overdue MGR notices privately, then observe committed inbox availability."""

import argparse
from uuid import UUID, uuid4

from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import get_settings
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.merry_go_round.recovery import (
    current_recovery_member,
    lock_recovery_obligation,
    read_recovery_obligation,
    recovery_clock,
    recovery_notice_intact,
    recovery_turn_active,
)
from uvse_api.domains.finance.merry_go_round.recovery_models import (
    NOTICE_RESOURCE,
    MerryGoRoundRecoveryNotice,
    MerryGoRoundRecoveryVisibility,
)
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.notifications.contracts import MGR_RECOVERY_NOTICE_KIND, NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.database.transactions import unit_of_work


def publish_recovery_notice(session: Session, obligation_id: UUID) -> bool:
    if not lock_recovery_obligation(session, obligation_id):
        return False
    if session.get(MerryGoRoundRecoveryNotice, obligation_id) is not None:
        return False
    obligation = read_recovery_obligation(session, obligation_id)
    if obligation is None or not recovery_turn_active(session, obligation):
        return False
    authority = SqlOrganizationAuthority(session)
    if authority.scope(obligation.group_id, lock=True) is None:
        return False
    now = recovery_clock(session)
    membership = authority.membership(
        obligation.membership_id, obligation.member_id, now=now, lock=True
    )
    if membership is None or membership.group_id != obligation.group_id:
        return False
    now = recovery_clock(session)
    if (
        obligation.due_at >= now
        or authority.membership(obligation.membership_id, obligation.member_id, now=now)
        != membership
    ):
        return False
    audit = append_audit(
        session,
        actor_type="system",
        action=MGR_RECOVERY_NOTICE_KIND,
        resource_type=NOTICE_RESOURCE,
        resource_id=obligation_id,
        scope_id=obligation.group_id,
        request_id=uuid4(),
        outcome="success",
        details={"amount_minor": obligation.outstanding_minor},
    )
    inbox_id = NotificationInboxService(session).enqueue(
        NotificationEvent(
            event_id=audit.id,
            recipient_id=obligation.member_id,
            audience=Audience.CLIENT,
            notice_kind=MGR_RECOVERY_NOTICE_KIND,
            resource_type=NOTICE_RESOURCE,
            resource_id=obligation_id,
            organization_id=obligation.group_id,
        ),
        audit_record_id=audit.id,
    )
    session.add(
        MerryGoRoundRecoveryNotice(
            obligation_id=obligation_id,
            member_id=obligation.member_id,
            membership_id=obligation.membership_id,
            group_id=obligation.group_id,
            program_id=obligation.program_id,
            cycle_id=obligation.cycle_id,
            participation_id=obligation.participation_id,
            round_id=obligation.round_id,
            branch_id=obligation.branch_id,
            escrow_id=obligation.escrow_id,
            due_at=obligation.due_at,
            inbox_id=inbox_id,
            audit_record_id=audit.id,
        )
    )
    session.flush()
    return True


def observe_recovery_notice(session: Session, obligation_id: UUID) -> bool:
    notice = session.get(MerryGoRoundRecoveryNotice, obligation_id, with_for_update=True)
    if notice is None or session.get(MerryGoRoundRecoveryVisibility, obligation_id) is not None:
        return False
    if session.scalar(
        text("SELECT :published = pg_current_xact_id()::text"),
        {"published": notice.publishing_transaction},
    ):
        return False
    authority = SqlOrganizationAuthority(session)
    if authority.scope(notice.group_id, lock=True) is None or not recovery_notice_intact(
        session, notice
    ):
        return False
    membership = authority.membership(
        notice.membership_id, notice.member_id, now=recovery_clock(session), lock=True
    )
    if (
        membership is None
        or membership.group_id != notice.group_id
        or not current_recovery_member(session, notice, now=recovery_clock(session))
    ):
        return False
    session.add(MerryGoRoundRecoveryVisibility(obligation_id=obligation_id))
    session.flush()
    return True


def run_mgr_recovery_notices(
    engine: Engine, *, environment: str, limit: int = 50
) -> tuple[int, int]:
    if environment not in {"test", "staging"} or type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("mgr_recovery_notice_configuration_invalid")
    with unit_of_work(engine) as session:
        pending = list(
            session.scalars(
                text("""
            SELECT assessment.cycle_participation_id FROM uvse_finance_group_penalty_assessment assessment
            JOIN LATERAL uvse_mgr_recovery_obligation(assessment.cycle_participation_id) obligation ON true
            LEFT JOIN uvse_finance_mgr_recovery_notice notice ON notice.obligation_id = assessment.cycle_participation_id
            JOIN uvse_finance_contribution_cycle cycle ON cycle.id = obligation.cycle_id
            JOIN uvse_finance_contribution_program program ON program.id = obligation.program_id
            WHERE notice.obligation_id IS NULL AND assessment.due_at < clock_timestamp()
                AND cycle.state = 'active' AND program.state = 'active'
                AND uvse_finance_group_member_current(obligation.membership_id, obligation.member_id, obligation.group_id, clock_timestamp())
            ORDER BY assessment.due_at, assessment.cycle_participation_id LIMIT :limit
        """),
                {"limit": limit},
            )
        )
    published = 0
    for obligation_id in pending:
        with unit_of_work(engine) as session:
            published += int(publish_recovery_notice(session, obligation_id))
    # New transaction, including after a prior worker stopped between these phases.
    with unit_of_work(engine) as session:
        unobserved = list(
            session.scalars(
                text("""
            SELECT notice.obligation_id FROM uvse_finance_mgr_recovery_notice notice
            LEFT JOIN uvse_finance_mgr_recovery_visibility observation ON observation.obligation_id = notice.obligation_id
            WHERE observation.obligation_id IS NULL AND uvse_mgr_penalty_group_current(notice.group_id)
                AND uvse_finance_group_member_current(notice.membership_id, notice.member_id, notice.group_id, clock_timestamp())
            ORDER BY notice.due_at, notice.obligation_id LIMIT :limit
        """),
                {"limit": limit},
            )
        )
    observed = 0
    for obligation_id in unobserved:
        with unit_of_work(engine) as session:
            observed += int(observe_recovery_notice(session, obligation_id))
    return published, observed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=50)
    args = parser.parse_args()
    settings = get_settings()
    if not is_local_sandbox(settings):
        parser.error("MGR recovery notices require the dedicated local Finance sandbox")
    try:
        published, observed = run_mgr_recovery_notices(
            get_engine(), environment=settings.environment, limit=args.limit
        )
    except (ValueError, RuntimeError, SQLAlchemyError):
        parser.error("mgr_recovery_notice_batch_failed")
    print(f"published={published} observed={observed}")


if __name__ == "__main__":
    main()
