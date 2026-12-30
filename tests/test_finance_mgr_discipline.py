"""Disposable PostgreSQL tests from three actual recoveries to discipline review."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from alembic.script import ScriptDirectory
from conftest import migration_config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_finance_group_penalty_policy import _close_turn, _program, _turn
from test_finance_group_penalty_waivers import GroupFixture, _key
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_mgr_recovery_attempt import _dispatch, _grant, _synthetic_committed_grace
from test_merry_go_round_wallet_collection import _wait_for_backend_lock
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys.finance_contribution_recurrence import prepare_recurring_cycles
from uvse_api.api.journeys.finance_group_penalties import run_group_penalty_assessments
from uvse_api.api.journeys.finance_merry_go_round_enrollment_service import current_rotation_cursor
from uvse_api.api.journeys.finance_merry_go_round_terms_service import TERMS_NOTICE
from uvse_api.api.journeys.finance_mgr_discipline_worker import (
    observe_discipline_notice,
    publish_discipline_notice,
    run_mgr_discipline_notices,
)
from uvse_api.api.journeys.finance_mgr_recovery_notice_worker import run_mgr_recovery_notices
from uvse_api.domains.audit.contracts import append_audit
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
    discipline_votes,
    pending_discipline_case,
    rotation_discipline_exclusions,
)
from uvse_api.domains.finance.merry_go_round.discipline_models import (
    MerryGoRoundDisciplineCase,
    MerryGoRoundDisciplineDecision,
    MerryGoRoundDisciplineNotice,
    MerryGoRoundDisciplineVote,
)
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient, MerryGoRoundRound
from uvse_api.domains.finance.merry_go_round.recovery_attempt import current_rotation_strikes
from uvse_api.domains.finance.merry_go_round.recovery_attempt_models import (
    MerryGoRoundRecoveryAttempt,
)
from uvse_api.domains.finance.merry_go_round.rotation_terms_models import MerryGoRoundTermsNotice
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.persons.service import SqlPersonLinkAuthority
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.models import (
    AdminAssignment,
    ExecutiveAppointment,
    Membership,
    Organization,
)
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


@dataclass(frozen=True, slots=True)
class DisciplineFixture:
    case_id: UUID
    program_id: UUID
    member_id: UUID
    journal_count: int


def _journals(session: Session) -> int:
    return session.execute(select(func.count()).select_from(FinanceJournalBatch)).scalar_one()


def _seed_second_roster(session: Session, program_id: UUID, group: GroupFixture) -> None:
    for position, member in enumerate(
        (group.replacement_two, group.beneficiary, group.observer), 1
    ):
        session.add(
            MerryGoRoundRecipient(
                program_id=program_id,
                rotation_number=2,
                position=position,
                membership_id=member[2],
                identity_id=member[1],
                approved_by=group.proposer[1],
                approved_at=datetime.now(UTC),
            )
        )
    session.flush()


@pytest.fixture
def discipline_case(
    setup: Setup,
    group_waiver: GroupFixture,
    pg_engine: Engine,
    request: pytest.FixtureRequest,
) -> DisciplineFixture:
    group = group_waiver
    subject = group.beneficiary
    populate_before_upgrade = getattr(request, "param", False) is True
    if populate_before_upgrade:
        # Create real strike evidence with the current ledger schema before running
        # the historical backfill. Later custody migrations changed the live ORM.
        with pg_engine.begin() as connection:
            connection.execute(
                text(
                    "ALTER TABLE uvse_finance_mgr_recovery_attempt "
                    "DISABLE TRIGGER trg_mgr_discipline_capture"
                )
            )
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
        plan.approved_by = group.proposer[1]
        plan.approved_at = now
        plan.proposed_target_minor = 50_000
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
            if not populate_before_upgrade:
                recorded = session.scalars(select(MerryGoRoundDisciplineCase)).all()
                assert len(recorded) == int(position == 3)
            _close_turn(session, turn)
    if populate_before_upgrade:
        with Session(pg_engine) as session, session.begin():
            _seed_second_roster(session, program_id, group)
            later = _turn(session, group, program_id, rotation=2, position=1, cycle_number=4)
            append_audit(
                session,
                actor_type="system",
                action="finance.contribution.cycle_started",
                resource_type="finance_contribution_cycle",
                resource_id=later.cycle_id,
                scope_id=group.group_id,
                request_id=uuid4(),
                outcome="success",
                details={"state": "active"},
            )
            assert (
                current_rotation_strikes(session, program_id=program_id, member_id=subject[1]) == 0
            )
        config = migration_config()
        revision = ScriptDirectory.from_config(config).get_revision("0119_mgr_discipline")
        assert revision is not None and isinstance(revision.down_revision, str)
        with pg_engine.begin() as connection:
            assert (
                connection.scalar(text("SELECT count(*) FROM uvse_finance_mgr_discipline_case"))
                == 0
            )
            config.attributes["connection"] = connection
            command.downgrade(config, revision.down_revision)
            command.upgrade(config, "head")
    with Session(pg_engine) as session, session.begin():
        case = session.scalars(select(MerryGoRoundDisciplineCase)).one()
        assert [case.strike_one_id, case.strike_two_id, case.strike_three_id] == obligations
        assert _journals(session) == journal_count
        return DisciplineFixture(case.id, program_id, subject[1], journal_count)


def _propose_terms(
    setup: Setup, program_id: UUID, group: GroupFixture, rotation: int
) -> tuple[str, UUID, str]:
    path = f"/api/v1/client/grow/merry-go-rounds/{program_id}/next-rotation-terms"
    response = setup.client.post(
        path,
        headers=_key(group.proposer),
        json={"rotation_number": rotation, "amount_minor": 60_000, "recurrence": "weekly"},
    )
    assert response.status_code == 201, response.text
    return path, UUID(response.json()["proposal_id"]), response.json()["terms_digest"]


def _approve_terms(
    setup: Setup,
    proposal: tuple[str, UUID, str],
    officer: tuple[dict[str, str], UUID, UUID],
    office: str,
) -> None:
    path, proposal_id, digest = proposal
    accepted = setup.client.post(
        f"{path}/{proposal_id}/approve",
        headers=_key(officer),
        json={"office": office, "terms_digest": digest, "approve": True},
    )
    assert accepted.status_code == 200, accepted.text


def _terms_notices(engine: Engine, proposal_id: UUID) -> dict[UUID, UUID]:
    with Session(engine) as session:
        return {
            row.recipient_id: row.id
            for row in session.scalars(
                select(NotificationInboxItem).where(
                    NotificationInboxItem.resource_id == proposal_id,
                    NotificationInboxItem.notice_kind == TERMS_NOTICE,
                )
            )
        }


@pytest.mark.postgres
@pytest.mark.parametrize("terms_delivered_before_exclusion", [True, False])
def test_private_response_and_unanimous_independent_future_exclusion(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    discipline_case: DisciplineFixture,
    terms_delivered_before_exclusion: bool,
) -> None:
    case = discipline_case
    group = group_waiver
    subject = group.beneficiary
    member_path = f"/api/v1/client/finance/mgr/discipline/{case.case_id}"
    admin_path = f"/api/v1/admin/finance/mgr/discipline/{case.case_id}"
    group_queue = f"/api/v1/client/finance/groups/{group.group_id}/mgr-discipline"
    cbo_queue = f"/api/v1/admin/finance/cbos/{setup.cbo_id}/mgr-discipline"
    case_reference = {
        "case_id": str(case.case_id),
        "program_id": str(case.program_id),
        "group_id": str(group.group_id),
        "rotation_number": 1,
    }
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

    for path, headers in ((group_queue, group.proposer[0]), (cbo_queue, admin)):
        queue = setup.client.get(path, headers=headers)
        assert queue.status_code == 200, queue.text
        assert queue.headers["cache-control"] == "no-store"
        assert queue.json() == {"items": [], "next_cursor": None}
    assert setup.client.get(group_queue, headers=group.outsider[0]).status_code == 404
    assert setup.client.get(cbo_queue, headers=setup.admin_headers).status_code == 404

    assert (
        setup.client.get(f"{member_path}/group-review", headers=group.proposer[0]).status_code
        == 404
    )
    assert setup.client.get(admin_path, headers=admin).status_code == 404
    ancestor, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    with Session(pg_engine) as session, session.begin():
        public_audit = append_audit(
            session,
            actor_type="system",
            action="test.review_scope_audit",
            resource_type="test_public_resource",
            scope_id=group.group_id,
            request_id=uuid4(),
            outcome="success",
        ).id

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

    assert setup.client.get(admin_path, headers=admin).status_code == 404
    other_substitute = setup.client.get(f"{member_path}/group-review", headers=group.observer[0])
    assert other_substitute.status_code == 200 and other_substitute.json()["response"]
    for reader in (admin, ancestor, setup.admin_headers):
        audit = setup.client.get(
            "/api/v1/admin/audit",
            headers=reader,
            params={"organization_id": str(group.group_id), "limit": 1},
        )
        assert audit.status_code == 200, audit.text
        assert [row["id"] for row in audit.json()["events"]] == [str(public_audit)]
        assert str(case.case_id) not in audit.text
        assert str(subject[1]) not in audit.text
    with Session(pg_engine) as session:
        stored = session.scalars(
            select(AuditRecord).where(
                AuditRecord.resource_id == case.case_id,
                AuditRecord.action == "finance.contribution.mgr.discipline.response",
            )
        ).one()
        assert stored.actor_id == subject[1]

    for eligible in (group.proposer, group.replacement_one):
        queue = setup.client.get(group_queue, headers=eligible[0], params={"limit": 1})
        assert queue.status_code == 200, queue.text
        assert queue.json() == {"items": [case_reference], "next_cursor": None}
        after = setup.client.get(
            group_queue, headers=eligible[0], params={"after": str(case.case_id)}
        )
        assert after.status_code == 200 and after.json()["items"] == []
    assert setup.client.get(group_queue, headers=subject[0]).json()["items"] == []

    # Remove a substitute's session while its queue is waiting on Group ancestry.
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            blocker.scalar(
                select(Organization.id).where(Organization.id == group.group_id).with_for_update()
            )
            queued = executor.submit(
                setup.client.get, group_queue, headers=group.replacement_two[0]
            )
            _wait_for_backend_lock(pg_engine, pid)
            login = blocker.scalars(
                select(IdentitySession).where(
                    IdentitySession.user_id == group.replacement_two[1],
                    IdentitySession.audience == "client",
                )
            ).one()
            login.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        expired = queued.result(timeout=10)
        assert expired.status_code == 401, expired.text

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
    chair = vote(group.proposer, "chairperson")
    assert chair.status_code == 200, chair.text
    assert chair.json() == {"case_id": str(case.case_id), "state": "group_review"}
    secretary_headers = _key(group.replacement_one)
    secretary = setup.client.post(
        f"{member_path}/group-review/vote",
        headers=secretary_headers,
        json={"office": "secretary", "approve": True},
    )
    assert secretary.status_code == 200, secretary.text
    assert secretary.json() == {"case_id": str(case.case_id), "state": "group_review"}
    for member in (group.observer, group.replacement_one):
        inaccessible = setup.client.get(f"{member_path}/group-review", headers=member[0])
        assert inaccessible.status_code == 404
        assert "chance to be heard" not in inaccessible.text
    assert setup.client.get(admin_path, headers=admin).status_code == 404
    result = vote(group.treasurer, "treasurer")
    assert result.status_code == 200, result.text
    assert result.json() == {"case_id": str(case.case_id), "state": "cbo_review"}
    cbo_detail = setup.client.get(admin_path, headers=admin)
    assert cbo_detail.status_code == 200 and cbo_detail.json()["response"]
    expire_admin, expire_assignment = kyc_reviewer(
        pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo"
    )
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            blocker.scalar(
                select(MerryGoRoundDisciplineCase.id)
                .where(MerryGoRoundDisciplineCase.id == case.case_id)
                .with_for_update(key_share=True)
            )
            waiting_detail = executor.submit(setup.client.get, admin_path, headers=expire_admin)
            _wait_for_backend_lock(pg_engine, pid)
            login = blocker.scalars(
                select(IdentitySession).where(IdentitySession.assignment_id == expire_assignment)
            ).one()
            login.expires_at = datetime.now(UTC) - timedelta(milliseconds=1)
        assert waiting_detail.result(timeout=10).status_code == 401

    pending_admin = setup.client.get(cbo_queue, headers=admin)
    assert pending_admin.status_code == 200, pending_admin.text
    assert pending_admin.json() == {"items": [case_reference], "next_cursor": None}
    assert setup.client.get(group_queue, headers=group.proposer[0]).json()["items"] == []

    historical = _propose_terms(setup, case.program_id, group, 2)
    _approve_terms(setup, historical, group.replacement_one, "chairperson")
    _approve_terms(setup, historical, subject, "secretary")
    _approve_terms(setup, historical, group.treasurer, "treasurer")
    historical_notice = _terms_notices(pg_engine, historical[1])[subject[1]]

    decision_headers = {**admin, "Idempotency-Key": token_urlsafe(24)}
    with Session(pg_engine) as session, session.begin():
        _seed_second_roster(session, case.program_id, group)
        for position in (1, 2, 3):
            turn = _turn(
                session,
                group,
                case.program_id,
                rotation=2,
                position=position,
                cycle_number=3 + position,
            )
            assert (
                current_rotation_strikes(
                    session, program_id=case.program_id, member_id=case.member_id
                )
                == 0
            )
            cycle = session.get(ContributionCycle, turn.cycle_id)
            assert cycle is not None
            cycle.target_minor = 150_000
            cycle.escrow_account_id = ensure_branch_escrow(
                session,
                authority=SqlOrganizationAuthority(session),
                branch_organization_id=setup.branch_id,
            ).id
            _close_turn(session, turn)
        assert pending_discipline_case(
            session, program_id=case.program_id, member_id=case.member_id
        )
        deferred = setup.client.post(
            f"{admin_path}/decision", headers=decision_headers, json={"confirm": True}
        )
        assert deferred.status_code == 409, deferred.text
        assert deferred.json()["error"]["code"] in {
            "mgr_discipline_scope_busy",
            "mgr_discipline_roster_busy",
        }
    with Session(pg_engine) as blocker, blocker.begin():
        assert blocker.scalar(
            text("SELECT uvse_try_lock_mgr_discipline_roster(:group_id)"),
            {"group_id": group.group_id},
        )
        deferred = setup.client.post(
            f"{admin_path}/decision", headers=decision_headers, json={"confirm": True}
        )
        assert deferred.status_code == 409, deferred.text
        assert deferred.json()["error"]["code"] == "mgr_discipline_roster_busy"

    prospective = _propose_terms(setup, case.program_id, group, 3)
    _approve_terms(setup, prospective, group.replacement_one, "chairperson")
    _approve_terms(setup, prospective, subject, "secretary")
    if terms_delivered_before_exclusion:
        _approve_terms(setup, prospective, group.treasurer, "treasurer")

    # Suspend the real CBO request after it acquires the Group fence but before it commits.
    gate = 83_649_216
    with Session(pg_engine) as session, session.begin():
        session.execute(
            text(f"""
            CREATE FUNCTION uvse_test_mgr_discipline_decision_wait() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.action = 'finance.contribution.mgr.discipline.cbo_confirmed' THEN
                    PERFORM pg_advisory_xact_lock({gate});
                END IF;
                RETURN NEW;
            END
            $$;
            CREATE TRIGGER uvse_test_mgr_discipline_decision_wait BEFORE INSERT ON uvse_audit_record
            FOR EACH ROW EXECUTE FUNCTION uvse_test_mgr_discipline_decision_wait();
        """)
        )
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            blocker.execute(select(func.pg_advisory_xact_lock(gate)))
            waiting = executor.submit(
                setup.client.post,
                f"{admin_path}/decision",
                headers=decision_headers,
                json={"confirm": True},
            )
            _wait_for_backend_lock(pg_engine, pid)
            with Session(pg_engine) as session, session.begin():
                assert (
                    prepare_recurring_cycles(
                        session,
                        protector=setup.crypto,
                        now=datetime.now(UTC),
                        mgr_enrollment_enabled=True,
                    )
                    == 0
                )
        decision = waiting.result(timeout=10)
    assert decision.status_code == 200, decision.text
    assert decision.json() == {"case_id": str(case.case_id), "state": "confirmed"}
    assert setup.client.get(admin_path, headers=admin).status_code == 404
    assert (
        setup.client.get(f"{member_path}/group-review", headers=group.treasurer[0]).status_code
        == 404
    )
    owner_read = setup.client.get(notice_path, headers=subject[0])
    assert owner_read.status_code == 200
    assert owner_read.json()["response"] == "I request a chance to be heard."
    for replay in (
        setup.client.post(
            f"{admin_path}/decision", headers=decision_headers, json={"confirm": True}
        ),
        setup.client.post(
            f"{member_path}/group-review/vote",
            headers=secretary_headers,
            json={"office": "secretary", "approve": True},
        ),
    ):
        assert replay.status_code == 200, replay.text
        assert replay.json() == {"case_id": str(case.case_id), "state": "confirmed"}
    assert setup.client.get(cbo_queue, headers=admin).json()["items"] == []
    earlier = setup.client.get(
        f"/api/v1/client/notifications/{historical_notice}/merry-go-round-terms",
        headers=subject[0],
    )
    assert earlier.status_code == 200 and earlier.json()["rotation_number"] == 2
    continuing_ids = {group.observer[1], group.replacement_two[1]}
    if terms_delivered_before_exclusion:
        notices = _terms_notices(pg_engine, prospective[1])
        assert set(notices) == continuing_ids | {subject[1]}
        owner_inbox = setup.client.get("/api/v1/client/notifications", headers=subject[0])
        assert any(item["id"] == str(notices[subject[1]]) for item in owner_inbox.json()["items"])
        path = f"/api/v1/client/notifications/{notices[subject[1]]}/merry-go-round-terms"
        assert setup.client.get(path, headers=subject[0]).status_code == 404
        assert (
            setup.client.post(
                f"{path}/accept",
                headers=_key(subject),
                json={"terms_digest": prospective[2], "accept_terms": True},
            ).status_code
            == 404
        )
        with pytest.raises(
            IntegrityError, match="MGR prospective terms recipient has a confirmed exclusion"
        ):
            with Session(pg_engine) as session, session.begin():
                offered = session.scalars(
                    select(MerryGoRoundTermsNotice).where(
                        MerryGoRoundTermsNotice.inbox_id == notices[subject[1]],
                    )
                ).one()
                offered.accepted_at = datetime.now(UTC)
                session.flush()
    else:
        _approve_terms(setup, prospective, group.treasurer, "treasurer")
        assert set(_terms_notices(pg_engine, prospective[1])) == continuing_ids

    with pytest.raises(
        IntegrityError, match="MGR future roster includes a member with confirmed exclusion"
    ):
        with Session(pg_engine) as session, session.begin():
            session.add(
                MerryGoRoundRecipient(
                    program_id=case.program_id,
                    rotation_number=3,
                    position=1,
                    membership_id=subject[2],
                    identity_id=subject[1],
                    approved_by=group.proposer[1],
                    approved_at=datetime.now(UTC),
                )
            )
            session.flush()
    with Session(pg_engine) as session, session.begin():
        assert (
            prepare_recurring_cycles(
                session, protector=setup.crypto, now=datetime.now(UTC), mgr_enrollment_enabled=True
            )
            == 1
        )
        next_members = set(
            session.scalars(
                select(MerryGoRoundRecipient.identity_id).where(
                    MerryGoRoundRecipient.program_id == case.program_id,
                    MerryGoRoundRecipient.rotation_number == 3,
                )
            )
        )
        assert next_members == {group.observer[1], group.replacement_two[1]}
        obligation_members = set(
            session.scalars(
                select(ContributionParticipation.identity_id)
                .join(ContributionCycleParticipation)
                .join(ContributionCycle)
                .where(
                    ContributionCycle.program_id == case.program_id,
                    ContributionCycle.cycle_number == 7,
                )
            )
        )
        assert obligation_members == next_members
        old_obligations = session.scalar(
            select(func.count())
            .select_from(ContributionCycleParticipation)
            .join(ContributionCycle)
            .join(ContributionParticipation)
            .where(
                ContributionCycle.program_id == case.program_id,
                ContributionCycle.cycle_number <= 6,
                ContributionParticipation.identity_id == case.member_id,
            )
        )
        assert old_obligations == 6
        cursor = current_rotation_cursor(session, case.program_id)
        assert cursor.number == 3 and cursor.next_recipient is not None
        remaining_recipient = cursor.next_recipient.id
        for current_cycle_number in (7, 8):
            first = session.scalars(
                select(MerryGoRoundRound).where(
                    MerryGoRoundRound.program_id == case.program_id,
                    MerryGoRoundRound.round_number == current_cycle_number,
                )
            ).one()
            cycle = session.get(ContributionCycle, first.cycle_id)
            assert cycle is not None and cycle.due_at is not None
            assert first.state == "scheduled"
            if current_cycle_number == 8:
                assert first.recipient_id == remaining_recipient
            # Advance the synthetic vested turn to terminal for the real preparation worker.
            first.state = "completed"
            first.completed_at = datetime.now(UTC)
            cycle.state = "completed"
            session.flush()
            assert (
                prepare_recurring_cycles(
                    session,
                    protector=setup.crypto,
                    now=cycle.due_at + timedelta(seconds=1),
                    mgr_enrollment_enabled=True,
                )
                == 1
            )
        final = current_rotation_cursor(session, case.program_id)
        assert final.number == 4
        assert {recipient.identity_id for recipient in final.roster} == next_members
        assert not pending_discipline_case(
            session, program_id=case.program_id, member_id=case.member_id
        )
        assert (
            rotation_discipline_exclusions(
                session, group_id=group.group_id, program_id=case.program_id, rotation_number=2
            )
            == set()
        )
        assert rotation_discipline_exclusions(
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
@pytest.mark.parametrize("discipline_case", [True], indirect=True)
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
        assert not rotation_discipline_exclusions(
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


@pytest.mark.postgres
def test_stale_discipline_ballots_allow_one_current_independent_replacement(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    discipline_case: DisciplineFixture,
) -> None:
    case = discipline_case
    group = group_waiver
    member_path = f"/api/v1/client/finance/mgr/discipline/{case.case_id}"
    admin_path = f"/api/v1/admin/finance/mgr/discipline/{case.case_id}"
    group_queue = f"/api/v1/client/finance/groups/{group.group_id}/mgr-discipline"
    cbo_queue = f"/api/v1/admin/finance/cbos/{setup.cbo_id}/mgr-discipline"
    admin, _ = kyc_reviewer(pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo")
    _add_recent_totp_proof(pg_engine, admin)
    _add_recent_totp_proof(pg_engine, group.observer[0])
    second_substitute = _seed_contribution_client_member(
        setup, pg_engine, group_id=group.group_id, email="second-discipline-substitute@example.test"
    )
    _add_recent_totp_proof(pg_engine, second_substitute[0])
    assert run_mgr_discipline_notices(pg_engine, environment="test") == (1, 1)
    response = setup.client.post(
        f"{member_path}/response",
        headers=_key(group.beneficiary),
        json={"statement": "Please consider my response."},
    )
    assert response.status_code == 200, response.text

    def vote(
        member: tuple[dict[str, str], UUID, UUID], office: str, *, client: TestClient = setup.client
    ):
        return client.post(
            f"{member_path}/group-review/vote",
            headers=_key(member),
            json={"office": office, "approve": True},
        )

    for voter, office in (
        (group.proposer, "chairperson"),
        (group.replacement_one, "secretary"),
        (group.treasurer, "treasurer"),
    ):
        accepted = vote(voter, office)
        assert accepted.status_code == 200, accepted.text
    assert setup.client.get(admin_path, headers=admin).status_code == 200
    assert vote(second_substitute, "secretary").status_code == 409
    assert (
        setup.client.get(f"{member_path}/group-review", headers=second_substitute[0]).status_code
        == 404
    )
    with Session(pg_engine) as session:
        original = {
            ballot.office: ballot.audit_id for ballot in discipline_votes(session, case.case_id)
        }
    # Reapply the revision with legacy root ballots already retained.
    config = migration_config()
    revision = ScriptDirectory.from_config(config).get_revision("0125_mgr_ballot_supersession")
    assert revision is not None and isinstance(revision.down_revision, str)
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, revision.down_revision)
        assert set(
            connection.scalars(
                text("SELECT audit_id FROM uvse_finance_mgr_discipline_vote WHERE case_id = :case"),
                {"case": case.case_id},
            )
        ) == set(original.values())
        command.upgrade(config, "head")
    assert setup.client.get(admin_path, headers=admin).status_code == 200

    # Database writes also reject displacement of a still-valid ballot.
    with pytest.raises(IntegrityError, match="current Group ballot proof missing"):
        with Session(pg_engine) as session, session.begin():
            audit = append_audit(
                session,
                actor_type="user",
                actor_id=second_substitute[1],
                action="finance.contribution.mgr.discipline.group_approved",
                resource_type="finance_mgr_discipline_case",
                resource_id=case.case_id,
                scope_id=group.group_id,
                request_id=uuid4(),
                outcome="success",
            )
            incumbent = session.get(MerryGoRoundDisciplineVote, original["secretary"])
            assert incumbent is not None
            session.add(
                MerryGoRoundDisciplineVote(
                    case_id=case.case_id,
                    office="secretary",
                    appointment_id=incumbent.appointment_id,
                    voter_id=second_substitute[1],
                    membership_id=second_substitute[2],
                    person_key=second_substitute[1],
                    approved=True,
                    audit_id=audit.id,
                    supersedes_audit_id=incumbent.audit_id,
                )
            )
            session.flush()

    with Session(pg_engine) as session, session.begin():
        old_chair = session.scalars(
            select(ExecutiveAppointment).where(
                ExecutiveAppointment.member_user_id == group.proposer[1],
                ExecutiveAppointment.organization_id == group.group_id,
                ExecutiveAppointment.state == "active",
            )
        ).one()
        old_chair.state = "revoked"
        old_chair.revoked_at = datetime.now(UTC)
        old_chair.version += 1

    # An empty office stays empty until a current executive appointment exists.
    assert vote(group.observer, "chairperson").status_code == 404
    denied = setup.client.post(
        f"{admin_path}/decision",
        headers={**admin, "Idempotency-Key": token_urlsafe(24)},
        json={"confirm": True},
    )
    assert denied.status_code == 409, denied.text
    assert setup.client.get(admin_path, headers=admin).status_code == 404
    with Session(pg_engine) as session, session.begin():
        session.add(
            ExecutiveAppointment(
                membership_id=group.observer[2],
                member_user_id=group.observer[1],
                organization_id=group.group_id,
                organization_kind="group",
                office="chairperson",
                state="active",
                appointed_by=group.treasurer[1],
                appointed_at=datetime.now(UTC),
            )
        )

    queue = setup.client.get(group_queue, headers=group.observer[0])
    assert [item["case_id"] for item in queue.json()["items"]] == [str(case.case_id)]
    detail = setup.client.get(f"{member_path}/group-review", headers=group.observer[0])
    assert detail.status_code == 200 and detail.json()["eligible_offices"] == ["chairperson"]
    accepted = vote(group.observer, "chairperson")
    assert accepted.status_code == 200 and accepted.json()["state"] == "cbo_review", accepted.text
    assert setup.client.get(admin_path, headers=admin).status_code == 200

    # Two people can exchange offices and each cast a fresh ballot. Their stale
    # ballots in their former offices do not count toward the current quorum.
    with Session(pg_engine) as session, session.begin():
        chair_replacement = next(
            ballot.audit_id
            for ballot in discipline_votes(session, case.case_id)
            if ballot.office == "chairperson"
        )
        current_seats = session.scalars(
            select(ExecutiveAppointment).where(
                ExecutiveAppointment.organization_id == group.group_id,
                ExecutiveAppointment.office.in_(("chairperson", "treasurer")),
                ExecutiveAppointment.state == "active",
            )
        ).all()
        now = datetime.now(UTC)
        for seat in current_seats:
            seat.state = "revoked"
            seat.revoked_at = now
            seat.version += 1
        session.flush()
        for changed_office, holder in (
            ("chairperson", group.treasurer),
            ("treasurer", group.observer),
        ):
            session.add(
                ExecutiveAppointment(
                    membership_id=holder[2],
                    member_user_id=holder[1],
                    organization_id=group.group_id,
                    organization_kind="group",
                    office=changed_office,
                    state="active",
                    appointed_by=group.proposer[1],
                    appointed_at=now,
                )
            )
    assert setup.client.get(admin_path, headers=admin).status_code == 404
    for swapped_voter, office in (
        (group.treasurer, "chairperson"),
        (group.observer, "treasurer"),
    ):
        queue = setup.client.get(group_queue, headers=swapped_voter[0])
        assert [item["case_id"] for item in queue.json()["items"]] == [str(case.case_id)]
        swapped = vote(swapped_voter, office)
        assert swapped.status_code == 200, swapped.text
    assert setup.client.get(admin_path, headers=admin).status_code == 200

    # An old chair's link through a person already shared with this CBO
    # reviewer must serialize even though neither is a current Group voter.
    linked_admin, linked_assignment = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
    )
    assert linked_assignment is not None
    _add_recent_totp_proof(pg_engine, linked_admin)
    with Session(pg_engine) as session, session.begin():
        assignment = session.get(AdminAssignment, linked_assignment)
        assert assignment is not None
        reviewer_person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(reviewer_person)
        session.flush()
        shared_person_id = reviewer_person.id
        session.add_all(
            IdentityPersonBinding(person_id=shared_person_id, identity_id=identity_id)
            for identity_id in (assignment.user_id, group.outsider[1])
        )
    assert setup.client.get(admin_path, headers=linked_admin).status_code == 200
    linked_headers = {**linked_admin, "Idempotency-Key": token_urlsafe(24)}
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            SqlPersonLinkAuthority(blocker).lock_identities((group.outsider[1], group.proposer[1]))
            blocker.add(
                IdentityPersonBinding(person_id=shared_person_id, identity_id=group.proposer[1])
            )
            blocker.flush()
            during_link = executor.submit(
                setup.client.post,
                f"{admin_path}/decision",
                headers=linked_headers,
                json={"confirm": True},
            ).result(timeout=10)
            assert during_link.status_code == 409, during_link.text
            assert during_link.json()["error"]["code"] == "mgr_discipline_scope_busy"
    assert setup.client.get(admin_path, headers=linked_admin).status_code == 404
    denied_after_link = setup.client.post(
        f"{admin_path}/decision",
        headers=linked_headers,
        json={"confirm": True},
    )
    assert denied_after_link.status_code == 404
    with Session(pg_engine) as session:
        assert session.get(MerryGoRoundDisciplineDecision, case.case_id) is None
    assert setup.client.get(admin_path, headers=admin).status_code == 200

    # Change the original substitute's verified-person proof while their request
    # is waiting on the case row.
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            blocker.scalar(
                select(MerryGoRoundDisciplineCase.id)
                .where(MerryGoRoundDisciplineCase.id == case.case_id)
                .with_for_update(key_share=True)
            )
            stale_request = executor.submit(vote, group.replacement_one, "secretary")
            _wait_for_backend_lock(pg_engine, pid)
            verified = VerifiedPerson(verification_method="manual_photo_id")
            blocker.add(verified)
            blocker.flush()
            blocker.add_all(
                IdentityPersonBinding(person_id=verified.id, identity_id=member[1])
                for member in (group.beneficiary, group.replacement_one)
            )
        assert stale_request.result(timeout=10).status_code == 404

    assert setup.client.get(admin_path, headers=admin).status_code == 404
    assert setup.client.get(cbo_queue, headers=admin).json()["items"] == []
    assert vote(group.replacement_one, "secretary").status_code == 404
    for member in (group.replacement_two, second_substitute):
        queue = setup.client.get(group_queue, headers=member[0])
        assert [item["case_id"] for item in queue.json()["items"]] == [str(case.case_id)]
    lock_key = 94_207_181
    with Session(pg_engine) as session, session.begin():
        session.execute(
            text(f"""
            CREATE FUNCTION uvse_test_mgr_ballot_replacement_wait() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.action = 'finance.contribution.mgr.discipline.group_approved'
                   AND NEW.actor_id = '{group.replacement_two[1]}'::uuid THEN
                    PERFORM pg_advisory_xact_lock({lock_key});
                END IF;
                RETURN NEW;
            END
            $$;
            CREATE TRIGGER uvse_test_mgr_ballot_replacement_wait BEFORE INSERT ON uvse_audit_record
            FOR EACH ROW EXECUTE FUNCTION uvse_test_mgr_ballot_replacement_wait();
        """)
        )

    # The CBO request and second substitute use independent HTTP peer budgets and wait
    # on the case row held by the first replacement rather than a shared rate-limit row.
    first_peer = TestClient(setup.client.app, client=("127.0.0.12", 4321))
    second_peer = TestClient(setup.client.app, client=("127.0.0.13", 4321))
    review_peer = TestClient(setup.client.app, client=("127.0.0.14", 4321))
    with ThreadPoolExecutor(max_workers=3) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            gate_pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            blocker.execute(select(func.pg_advisory_xact_lock(lock_key)))
            first = executor.submit(vote, group.replacement_two, "secretary", client=first_peer)
            replacement_pid = _wait_for_backend_lock(pg_engine, gate_pid)
            review = executor.submit(
                review_peer.post,
                f"{admin_path}/decision",
                headers={**admin, "Idempotency-Key": token_urlsafe(24)},
                json={"confirm": True},
            )
            _wait_for_backend_lock(pg_engine, replacement_pid)
            second = executor.submit(vote, second_substitute, "secretary", client=second_peer)
        first_result = first.result(timeout=10)
        second_result = second.result(timeout=10)
        decision = review.result(timeout=10)
    assert first_result.status_code == 200, first_result.text
    assert second_result.status_code == 409, second_result.text
    assert decision.status_code == 200 and decision.json()["state"] == "confirmed", decision.text

    with Session(pg_engine) as session:
        ballots = session.scalars(
            select(MerryGoRoundDisciplineVote).where(
                MerryGoRoundDisciplineVote.case_id == case.case_id,
            )
        ).all()
        assert len(ballots) == 7
        assert {ballot.audit_id for ballot in ballots if ballot.supersedes_audit_id is None} == set(
            original.values()
        )
        assert {
            ballot.supersedes_audit_id
            for ballot in ballots
            if ballot.supersedes_audit_id is not None
        } == {
            original["chairperson"],
            original["secretary"],
            original["treasurer"],
            chair_replacement,
        }
        current = {
            ballot.office: ballot.voter_id for ballot in discipline_votes(session, case.case_id)
        }
        assert current == {
            "chairperson": group.treasurer[1],
            "secretary": group.replacement_two[1],
            "treasurer": group.observer[1],
        }
        assert session.get(MerryGoRoundDisciplineDecision, case.case_id) is not None
        assert _journals(session) == case.journal_count
    with pytest.raises(IntegrityError, match="immutable"):
        with Session(pg_engine) as session, session.begin():
            retained = session.get(MerryGoRoundDisciplineVote, original["chairperson"])
            assert retained is not None
            retained.approved = False
    with (
        pytest.raises(RuntimeError, match="superseded ballot history prevents downgrade"),
        pg_engine.begin() as connection,
    ):
        config.attributes["connection"] = connection
        command.downgrade(config, revision.down_revision)


@pytest.mark.postgres
@pytest.mark.parametrize("different_identity", [False, True], ids=["same-voter", "shared-person"])
def test_discipline_downgrade_refuses_incompatible_initial_ballots(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    discipline_case: DisciplineFixture,
    different_identity: bool,
) -> None:
    case = discipline_case
    group = group_waiver
    path = f"/api/v1/client/finance/mgr/discipline/{case.case_id}"
    incoming = group.observer if different_identity else group.proposer
    if different_identity:
        _add_recent_totp_proof(pg_engine, incoming[0])
        with Session(pg_engine) as session, session.begin():
            shared_person = VerifiedPerson(verification_method="manual_photo_id")
            session.add(shared_person)
            session.flush()
            session.add_all(
                IdentityPersonBinding(person_id=shared_person.id, identity_id=member[1])
                for member in (group.proposer, incoming)
            )
    assert run_mgr_discipline_notices(pg_engine, environment="test") == (1, 1)
    answered = setup.client.post(
        f"{path}/response",
        headers=_key(group.beneficiary),
        json={"statement": "Please review."},
    )
    assert answered.status_code == 200, answered.text
    first = setup.client.post(
        f"{path}/group-review/vote",
        headers=_key(group.proposer),
        json={"office": "chairperson", "approve": True},
    )
    assert first.status_code == 200, first.text

    with Session(pg_engine) as session, session.begin():
        old = session.scalars(
            select(ExecutiveAppointment).where(
                ExecutiveAppointment.organization_id == group.group_id,
                ExecutiveAppointment.office.in_(("chairperson", "treasurer")),
                ExecutiveAppointment.state == "active",
            )
        ).all()
        assert len(old) == 2
        now = datetime.now(UTC)
        for seat in old:
            seat.state = "revoked"
            seat.revoked_at = now
            seat.version += 1
        session.flush()
        for office, member in (("chairperson", group.replacement_two), ("treasurer", incoming)):
            session.add(
                ExecutiveAppointment(
                    membership_id=member[2],
                    member_user_id=member[1],
                    organization_id=group.group_id,
                    organization_kind="group",
                    office=office,
                    state="active",
                    appointed_by=group.proposer[1],
                    appointed_at=now,
                )
            )

    second = setup.client.post(
        f"{path}/group-review/vote",
        headers=_key(incoming),
        json={"office": "treasurer", "approve": True},
    )
    assert second.status_code == 200, second.text
    with Session(pg_engine) as session:
        approvals = discipline_votes(session, case.case_id)
        assert len(approvals) == 2
        assert all(ballot.supersedes_audit_id is None for ballot in approvals)
        assert len({ballot.voter_id for ballot in approvals}) == (2 if different_identity else 1)
        assert len({ballot.person_key for ballot in approvals}) == 1
        audit_ids = {ballot.audit_id for ballot in approvals}
        current_revision = session.scalar(text("SELECT version_num FROM alembic_version"))

    config = migration_config()
    revision = ScriptDirectory.from_config(config).get_revision("0125_mgr_ballot_supersession")
    assert revision is not None and isinstance(revision.down_revision, str)
    with (
        pytest.raises(
            RuntimeError, match="initial ballot history has duplicate voter or person keys"
        ),
        pg_engine.begin() as connection,
    ):
        config.attributes["connection"] = connection
        command.downgrade(config, revision.down_revision)
    with Session(pg_engine) as session:
        assert {ballot.audit_id for ballot in discipline_votes(session, case.case_id)} == audit_ids
        assert session.scalar(text("SELECT version_num FROM alembic_version")) == current_revision
