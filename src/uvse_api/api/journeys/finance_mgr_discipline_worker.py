"""Publish a private MGR discipline notice and observe its committed availability."""

import argparse
from uuid import UUID, uuid4

from sqlalchemy import Engine, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from uvse_api.api.journeys.finance_sandbox_worker import is_local_sandbox
from uvse_api.core.config import get_settings
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.merry_go_round.discipline_models import (
    DISCIPLINE_RESOURCE,
    MerryGoRoundDisciplineCase,
    MerryGoRoundDisciplineNotice,
)
from uvse_api.domains.finance.merry_go_round.recovery import recovery_clock
from uvse_api.domains.iam.contracts import Audience
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.notifications.contracts import MGR_DISCIPLINE_NOTICE_KIND, NotificationEvent
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.database.session import get_engine
from uvse_api.infrastructure.database.transactions import unit_of_work


def _case_for_notice(session: Session, case_id: UUID) -> MerryGoRoundDisciplineCase | None:
    case = session.scalar(
        select(MerryGoRoundDisciplineCase)
        .where(MerryGoRoundDisciplineCase.id == case_id)
        .with_for_update(skip_locked=True, key_share=True)
    )
    if case is None:
        return None
    identity = session.scalar(
        select(Identity.id)
        .where(Identity.id == case.member_id, Identity.status == "active")
        .with_for_update(read=True, skip_locked=True)
    )
    if identity is None:
        return None
    authority = SqlOrganizationAuthority(session)
    if authority.scope(case.group_id, lock=True) is None:
        return None
    member = authority.membership(
        case.membership_id, case.member_id, now=recovery_clock(session), lock=True
    )
    if (
        member is None
        or member.group_id != case.group_id
        or authority.membership(case.membership_id, case.member_id, now=recovery_clock(session))
        != member
    ):
        return None
    return case


def publish_discipline_notice(session: Session, case_id: UUID) -> bool:
    case = _case_for_notice(session, case_id)
    if case is None or session.get(MerryGoRoundDisciplineNotice, case.id) is not None:
        return False
    audit = append_audit(
        session,
        actor_type="system",
        action=MGR_DISCIPLINE_NOTICE_KIND,
        resource_type=DISCIPLINE_RESOURCE,
        resource_id=case.id,
        scope_id=case.group_id,
        request_id=uuid4(),
        outcome="success",
        details={"rotation_number": case.rotation_number},
    )
    inbox_id = NotificationInboxService(session).enqueue(
        NotificationEvent(
            event_id=audit.id,
            recipient_id=case.member_id,
            audience=Audience.CLIENT,
            notice_kind=MGR_DISCIPLINE_NOTICE_KIND,
            resource_type=DISCIPLINE_RESOURCE,
            resource_id=case.id,
            organization_id=case.group_id,
        ),
        audit_record_id=audit.id,
    )
    session.add(MerryGoRoundDisciplineNotice(case_id=case.id, inbox_id=inbox_id, audit_id=audit.id))
    session.flush()
    return True


def observe_discipline_notice(session: Session, case_id: UUID) -> bool:
    case = _case_for_notice(session, case_id)
    if case is None:
        return False
    notice = session.get(MerryGoRoundDisciplineNotice, case.id)
    if (
        notice is None
        or notice.observed_at is not None
        or session.scalar(
            text("SELECT :publication = pg_current_xact_id()::text"),
            {"publication": notice.publication_xid},
        )
    ):
        return False
    notice.observed_at = recovery_clock(session)
    session.flush()
    return True


def run_mgr_discipline_notices(
    engine: Engine, *, environment: str, limit: int = 50
) -> tuple[int, int]:
    if environment not in {"test", "staging"} or type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("mgr_discipline_notice_configuration_invalid")
    with unit_of_work(engine) as session:
        case_ids = list(
            session.scalars(
                text("""
            SELECT case_row.id FROM uvse_finance_mgr_discipline_case case_row
            LEFT JOIN uvse_finance_mgr_discipline_notice notice ON notice.case_id = case_row.id
            WHERE notice.observed_at IS NULL AND uvse_mgr_penalty_group_current(case_row.group_id)
                AND uvse_finance_group_member_current(case_row.membership_id, case_row.member_id, case_row.group_id, clock_timestamp())
            ORDER BY case_row.captured_at, case_row.id LIMIT :limit
        """),
                {"limit": limit},
            )
        )
    publications = observations = 0
    for case_id in case_ids:
        with unit_of_work(engine) as session:
            publications += publish_discipline_notice(session, case_id)
        with unit_of_work(engine) as session:
            observations += observe_discipline_notice(session, case_id)
    return publications, observations


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=25)
    args = parser.parse_args()
    settings = get_settings()
    if not is_local_sandbox(settings):
        parser.error("MGR discipline notices require the dedicated local Finance sandbox")
    try:
        published, observed = run_mgr_discipline_notices(
            get_engine(), environment=settings.environment, limit=args.limit
        )
    except (SQLAlchemyError, ValueError, RuntimeError):
        parser.error("mgr_discipline_notice_batch_failed")
    print(f"published={published} observed={observed}")
