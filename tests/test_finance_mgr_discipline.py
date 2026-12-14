"""Disposable PostgreSQL tests from three actual recoveries to discipline review."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from alembic.script import ScriptDirectory
from conftest import migration_config
from fastapi import FastAPI
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_finance_group_penalty_policy import _close_turn, _program, _turn
from test_finance_group_penalty_waivers import GroupFixture, _key
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_mgr_recovery_attempt import _dispatch, _grant, _synthetic_committed_grace
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys.finance_group_penalties import run_group_penalty_assessments
from uvse_api.api.journeys.finance_mgr_discipline import router
from uvse_api.api.journeys.finance_mgr_discipline_worker import (
    observe_discipline_notice,
    publish_discipline_notice,
    run_mgr_discipline_notices,
)
from uvse_api.api.journeys.finance_mgr_recovery_notice_worker import run_mgr_recovery_notices
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import ensure_branch_escrow
from uvse_api.domains.finance.holds.service import create_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.merry_go_round.discipline import (
    future_rotation_discipline_exclusions,
    pending_discipline_case,
)
from uvse_api.domains.finance.merry_go_round.discipline_models import (
    MerryGoRoundDisciplineCase,
    MerryGoRoundDisciplineNotice,
)
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient
from uvse_api.domains.finance.merry_go_round.recovery_attempt import current_rotation_strikes
from uvse_api.domains.finance.merry_go_round.recovery_attempt_models import (
    MerryGoRoundRecoveryAttempt,
)
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.models import Membership
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


@dataclass(frozen=True, slots=True)
class DisciplineFixture:
    case_id: UUID
    program_id: UUID
    member_id: UUID
    journal_count: int


def _journals(session: Session) -> int:
    return session.execute(select(func.count()).select_from(FinanceJournalBatch)).scalar_one()


@pytest.fixture
def discipline_case(
    setup: Setup,
    group_waiver: GroupFixture,
    pg_engine: Engine,
) -> DisciplineFixture:
    group = group_waiver
    subject = group.beneficiary
    app = setup.client.app
    assert isinstance(app, FastAPI)
    app.include_router(router, prefix="/api/v1")
    with Session(pg_engine) as session, session.begin():
        program_id = _program(session, group).id
        session.add(
            ContributionParticipation(
                program_id=program_id,
                target_type="member",
                identity_id=subject[1],
                state="approved",
                assigned_minor=50_000,
            )
        )
        now = datetime.now(UTC)
        for position, member in enumerate((group.observer, group.replacement_two, subject), 1):
            session.add(
                MerryGoRoundRecipient(
                    program_id=program_id,
                    rotation_number=1,
                    position=position,
                    membership_id=member[2],
                    identity_id=member[1],
                    approved_by=group.proposer[1],
                    approved_at=now,
                )
            )
        session.flush()
        plan = session.get(ContributionProgram, program_id)
        assert plan is not None
        plan.state = "active"
        create_hold(
            session,
            wallet_id=group.wallet_id,
            amount_minor=25_000,
            source_type="test",
            source_id=uuid4(),
        )
        journal_count = _journals(session)

    obligations = []
    for position in (1, 2, 3):
        with Session(pg_engine) as session, session.begin():
            turn = _turn(
                session, group, program_id, rotation=1, position=position, cycle_number=position
            )
            cycle = session.get(ContributionCycle, turn.cycle_id)
            assert cycle is not None
            cycle.target_minor = 150_000
            cycle.escrow_account_id = ensure_branch_escrow(
                session,
                authority=SqlOrganizationAuthority(session),
                branch_organization_id=setup.branch_id,
            ).id
            obligation = session.execute(
                select(ContributionCycleParticipation.id)
                .join(ContributionParticipation)
                .where(
                    ContributionCycleParticipation.cycle_id == cycle.id,
                    ContributionParticipation.identity_id == subject[1],
                )
            ).scalar_one()
            obligations.append(obligation)
        assert run_group_penalty_assessments(pg_engine, limit=20) == 3
        assert run_mgr_recovery_notices(pg_engine, environment="test") == (3, 3)
        _synthetic_committed_grace(pg_engine, obligation)
        _grant(setup, member=subject, obligation_id=obligation, maximum_minor=1000)
        assert _dispatch(pg_engine) == 1
        assert _dispatch(pg_engine) == 0
        with Session(pg_engine) as session, session.begin():
            evidence = session.get(MerryGoRoundRecoveryAttempt, obligation)
            assert evidence is not None and evidence.reason == "no_available_funds"
            assert (
                current_rotation_strikes(session, program_id=program_id, member_id=subject[1])
                == position
            )
            recorded = session.scalars(select(MerryGoRoundDisciplineCase)).all()
            assert len(recorded) == int(position == 3)
            _close_turn(session, turn)
    with Session(pg_engine) as session, session.begin():
        case = session.scalars(select(MerryGoRoundDisciplineCase)).one()
        assert [case.strike_one_id, case.strike_two_id, case.strike_three_id] == obligations
        assert _journals(session) == journal_count
        return DisciplineFixture(case.id, program_id, subject[1], journal_count)


@pytest.mark.postgres
def test_private_response_and_unanimous_independent_future_exclusion(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    discipline_case: DisciplineFixture,
) -> None:
    case = discipline_case
    group = group_waiver
    subject = group.beneficiary
    member_path = f"/api/v1/client/finance/mgr/discipline/{case.case_id}"
    admin_path = f"/api/v1/admin/finance/mgr/discipline/{case.case_id}"
    admin, _ = kyc_reviewer(pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo")
    _add_recent_totp_proof(pg_engine, admin)

    with Session(pg_engine) as session, session.begin():
        assert publish_discipline_notice(session, case.case_id)
        assert not observe_discipline_notice(session, case.case_id)
        retained_notice = session.get(MerryGoRoundDisciplineNotice, case.case_id)
        assert retained_notice is not None and retained_notice.observed_at is None
    assert run_mgr_discipline_notices(pg_engine, environment="test") == (0, 1)
    assert run_mgr_discipline_notices(pg_engine, environment="test") == (0, 0)
    with Session(pg_engine) as session:
        notice = session.get(MerryGoRoundDisciplineNotice, case.case_id)
        assert notice is not None
        inbox_id = notice.inbox_id
    for headers, expected in ((subject[0], True), (group.replacement_one[0], False)):
        inbox = setup.client.get("/api/v1/client/notifications", headers=headers)
        assert inbox.status_code == 200
        assert any(item["id"] == str(inbox_id) for item in inbox.json()["items"]) == expected
    notice_path = f"/api/v1/client/finance/mgr/discipline/notices/{inbox_id}"
    view = setup.client.get(notice_path, headers=subject[0])
    assert view.status_code == 200 and view.headers["cache-control"] == "no-store", view.text
    assert view.json()["state"] == "response_window"
    assert datetime.fromisoformat(view.json()["response_due_at"]) - datetime.fromisoformat(
        view.json()["notice_available_at"]
    ) == timedelta(days=7)
    assert setup.client.get(notice_path, headers=group.replacement_one[0]).status_code == 404
    assert setup.client.get(admin_path, headers=setup.admin_headers).status_code == 404
    assert (
        setup.client.post(
            f"{member_path}/group-review/vote",
            headers=_key(group.proposer),
            json={"office": "chairperson", "approve": True},
        ).status_code
        == 409
    )

    member_headers = _key(subject)
    response = setup.client.post(
        f"{member_path}/response",
        headers=member_headers,
        json={"statement": "I request a chance to be heard."},
    )
    assert response.status_code == 200, response.text
    assert response.json()["state"] == "group_review"
    assert (
        setup.client.post(
            f"{member_path}/response",
            headers=member_headers,
            json={"statement": "I request a chance to be heard."},
        ).status_code
        == 200
    )
    assert (
        setup.client.post(
            f"{member_path}/response",
            headers=member_headers,
            json={"statement": "Different statement."},
        ).status_code
        == 409
    )

    def vote(member: tuple[dict[str, str], UUID, UUID], office: str):
        return setup.client.post(
            f"{member_path}/group-review/vote",
            headers=_key(member),
            json={"office": office, "approve": True},
        )

    assert vote(subject, "secretary").status_code == 404
    assert vote(group.proposer, "secretary").status_code == 404
    assert vote(group.outsider, "secretary").status_code == 404
    assert (
        setup.client.post(
            f"{admin_path}/decision",
            headers={**admin, "Idempotency-Key": token_urlsafe(24)},
            json={"confirm": True},
        ).status_code
        == 409
    )
    for office, member in (
        ("chairperson", group.proposer),
        ("secretary", group.replacement_one),
        ("treasurer", group.treasurer),
    ):
        result = vote(member, office)
        assert result.status_code == 200, result.text
    assert result.json()["state"] == "cbo_review"

    with Session(pg_engine) as session, session.begin():
        for position, member in enumerate((group.replacement_two, subject, group.observer), 1):
            session.add(
                MerryGoRoundRecipient(
                    program_id=case.program_id,
                    rotation_number=2,
                    position=position,
                    membership_id=member[2],
                    identity_id=member[1],
                    approved_by=group.proposer[1],
                    approved_at=datetime.now(UTC),
                )
            )
        session.flush()
        _turn(session, group, case.program_id, rotation=2, position=1, cycle_number=4)
        assert (
            current_rotation_strikes(session, program_id=case.program_id, member_id=case.member_id)
            == 0
        )
        assert pending_discipline_case(
            session, program_id=case.program_id, member_id=case.member_id
        )
    decision = setup.client.post(
        f"{admin_path}/decision",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={"confirm": True},
    )
    assert decision.status_code == 200, decision.text
    assert decision.json()["state"] == "confirmed"
    with Session(pg_engine) as session:
        assert not pending_discipline_case(
            session, program_id=case.program_id, member_id=case.member_id
        )
        assert (
            future_rotation_discipline_exclusions(
                session, group_id=group.group_id, program_id=case.program_id, rotation_number=2
            )
            == set()
        )
        assert future_rotation_discipline_exclusions(
            session, group_id=group.group_id, program_id=case.program_id, rotation_number=3
        ) == {case.member_id}
        membership = session.get(Membership, subject[2])
        assert membership is not None and membership.state == "active"
        assert _journals(session) == case.journal_count
        audit_details = session.scalars(
            select(AuditRecord.details).where(AuditRecord.resource_id == case.case_id)
        )
        assert all("chance to be heard" not in str(details) for details in audit_details)


@pytest.mark.postgres
def test_notice_immutability_deadline_refusal_and_evidence_downgrade_guard(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    discipline_case: DisciplineFixture,
) -> None:
    case = discipline_case
    member_path = f"/api/v1/client/finance/mgr/discipline/{case.case_id}"
    assert run_mgr_discipline_notices(pg_engine, environment="test") == (1, 1)
    with pytest.raises(IntegrityError, match="MGR discipline inbox history is immutable"):
        with Session(pg_engine) as session, session.begin():
            notice = session.get(MerryGoRoundDisciplineNotice, case.case_id)
            assert notice is not None
            row = session.get(NotificationInboxItem, notice.inbox_id)
            assert row is not None
            row.message = "Changed synthetic notice"
    with Session(pg_engine) as session, session.begin():
        # Advance only the observation clock in this disposable scenario.
        session.execute(
            text(
                "ALTER TABLE uvse_finance_mgr_discipline_notice DISABLE TRIGGER trg_mgr_discipline_notice_proof"
            )
        )
        session.execute(
            text(
                "UPDATE uvse_finance_mgr_discipline_notice "
                "SET inbox_created_at = clock_timestamp() - interval '8 days', "
                "observed_at = clock_timestamp() - interval '7 days 1 second' "
                "WHERE case_id = :case"
            ),
            {"case": case.case_id},
        )
        session.execute(
            text(
                "ALTER TABLE uvse_finance_mgr_discipline_notice ENABLE TRIGGER trg_mgr_discipline_notice_proof"
            )
        )
        session.execute(
            text("ALTER TABLE uvse_notification_inbox DISABLE TRIGGER trg_mgr_discipline_inbox")
        )
        session.execute(
            text(
                "UPDATE uvse_notification_inbox inbox SET created_at = notice.inbox_created_at "
                "FROM uvse_finance_mgr_discipline_notice notice "
                "WHERE notice.case_id = :case AND inbox.id = notice.inbox_id"
            ),
            {"case": case.case_id},
        )
        session.execute(
            text("ALTER TABLE uvse_notification_inbox ENABLE TRIGGER trg_mgr_discipline_inbox")
        )
    vote = setup.client.post(
        f"{member_path}/group-review/vote",
        headers=_key(group_waiver.proposer),
        json={"office": "chairperson", "approve": False},
    )
    assert vote.status_code == 200, vote.text
    assert vote.json()["state"] == "group_refused"
    with Session(pg_engine) as session:
        assert not pending_discipline_case(
            session, program_id=case.program_id, member_id=case.member_id
        )
        assert not future_rotation_discipline_exclusions(
            session, group_id=group_waiver.group_id, program_id=case.program_id, rotation_number=2
        )
        assert _journals(session) == case.journal_count
    config = migration_config()
    revision = ScriptDirectory.from_config(config).get_revision("0119_mgr_discipline")
    assert revision is not None and isinstance(revision.down_revision, str)
    with (
        pytest.raises(RuntimeError, match="discipline evidence prevents downgrade"),
        pg_engine.begin() as connection,
    ):
        config.attributes["connection"] = connection
        command.downgrade(config, revision.down_revision)
