"""Next-rotation consent, immutable roster proofs and scheduler integration."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from queue import Queue
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from conftest import downgrade_migration_step, migration_config
from sqlalchemy import Engine, func, inspect, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_fixed_deposits import _publish_kyc_requirement
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
    kyc_reviewer,
)
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import application
from uvse_api.api.journeys.finance_contribution_recurrence import (
    activate_scheduled_cycles,
    prepare_recurring_cycles,
)
from uvse_api.api.journeys.finance_merry_go_round_enrollment_service import audit_enrollment
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionParticipation,
    ContributionPayout,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import (
    ensure_branch_escrow,
    post_contribution_payment,
)
from uvse_api.domains.finance.merry_go_round.models import (
    MerryGoRoundEnrollment,
    MerryGoRoundRecipient,
    MerryGoRoundRound,
)
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.organizations.models import AdminAssignment, Membership
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.outbox.models import OutboxEvent

_AMOUNT_MINOR = 50_000


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


def _seed_rotation(
    session: Session,
    setup: Setup,
    members: list[tuple[UUID, UUID]],
    reviewer_id: UUID,
    now: datetime,
) -> tuple[UUID, UUID, UUID]:
    """Set up rotation 1 with one assigned turn and a still-pending isolated payout."""
    escrow = ensure_branch_escrow(
        session,
        authority=SqlOrganizationAuthority(session),
        branch_organization_id=setup.branch_id,
    )
    program = ContributionProgram(
        owner_type="organization",
        owner_organization_id=setup.group_id,
        scope_organization_id=setup.group_id,
        initiator_identity_id=members[0][0],
        program_type="merry_go_round",
        funding_mode="rotation",
        title="Synthetic next rotation",
        beneficiary_type="member",
        beneficiary_identity_id=members[0][0],
        recurrence="weekly",
        proposed_target_minor=_AMOUNT_MINOR,
        proposed_due_at=now + timedelta(days=1),
        state="proposed",
        version=1,
        approved_by=reviewer_id,
        approved_at=now,
    )
    session.add(program)
    session.flush()
    cycle = ContributionCycle(
        program_id=program.id,
        cycle_number=1,
        program_version=program.version,
        target_minor=len(members) * _AMOUNT_MINOR,
        collected_minor=len(members) * _AMOUNT_MINOR,
        state="release_pending",
        escrow_account_id=escrow.id,
        starts_at=now - timedelta(days=6),
        due_at=now + timedelta(days=1),
    )
    session.add(cycle)
    session.flush()
    recipients = []
    for position, (identity_id, membership_id) in enumerate(members, start=1):
        participation = ContributionParticipation(
            program_id=program.id,
            target_type="member",
            identity_id=identity_id,
            state="approved",
            assigned_minor=_AMOUNT_MINOR,
            approved_by=reviewer_id,
            approved_at=now,
        )
        session.add(participation)
        session.flush()
        session.add(
            ContributionCycleParticipation(
                cycle_id=cycle.id,
                participation_id=participation.id,
                assigned_minor=_AMOUNT_MINOR,
                state="enrolled",
            )
        )
        recipient = MerryGoRoundRecipient(
            program_id=program.id,
            rotation_number=1,
            position=position,
            membership_id=membership_id,
            identity_id=identity_id,
            approved_by=reviewer_id,
            approved_at=now,
        )
        session.add(recipient)
        recipients.append(recipient)
    session.flush()
    program.state = "active"
    session.add(
        MerryGoRoundRound(
            program_id=program.id,
            cycle_id=cycle.id,
            round_number=1,
            recipient_id=recipients[0].id,
            state="release_pending",
        )
    )
    recipient_wallet = ensure_personal_wallet(session, identity_id=members[0][0])
    payout = ContributionPayout(
        cycle_id=cycle.id,
        beneficiary_identity_id=members[0][0],
        beneficiary_organization_id=None,
        destination_wallet_id=recipient_wallet.id,
        amount_minor=25_000,
        state="pending_approval",
    )
    session.add(payout)
    session.flush()
    return program.id, cycle.id, payout.id


@pytest.mark.postgres
def test_enrollment_seals_only_into_next_rotation_with_durable_consent(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    leader, assignment_id = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="next-rotation-leader@example.com",
    )
    seeded = [
        _seed_contribution_client_member(
            setup, pg_engine, group_id=setup.group_id, email=f"next-rotation-{index}@example.com"
        )
        for index in range(4)
    ]
    old_members = [(identity, membership) for _, identity, membership in seeded[:2]]
    applicant, applicant_id, applicant_membership = seeded[2]
    pending, pending_id, _ = seeded[3]
    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        assignment = session.get(AdminAssignment, assignment_id)
        assert assignment is not None
        program_id, initial_cycle_id, prior_payout_id = _seed_rotation(
            session, setup, old_members, assignment.user_id, now
        )
        reviewer_id = assignment.user_id

    client_path = f"/api/v1/client/grow/merry-go-rounds/{program_id}/next-rotation-enrollment"
    admin_path = f"/api/v1/admin/grow/merry-go-rounds/{program_id}/next-rotation-enrollments"
    preview = setup.client.get(client_path, headers=applicant)
    assert preview.status_code == 200, preview.text
    terms = preview.json()
    assert terms["rotation_number"] == 2 and terms["assigned_minor"] == str(_AMOUNT_MINOR)
    assent = {"rotation_number": 2, "terms_digest": terms["terms_digest"], "accept_terms": True}
    for implicit_value in (False, 1, 1.0, "true"):
        invalid_assent = setup.client.post(
            client_path, headers=_key(applicant), json={**assent, "accept_terms": implicit_value}
        )
        assert invalid_assent.status_code == 422, invalid_assent.text
    hosted = application.get_settings().model_copy(update={"environment": "production"})
    with monkeypatch.context() as context:
        context.setattr(application, "get_settings", lambda: hosted)
        blocked = setup.client.post(client_path, headers=_key(applicant), json=assent)
        assert blocked.status_code == 503, blocked.text
        assert blocked.json()["error"]["code"] == "merry_go_round_enrollment_sandbox_unavailable"
    invalid = setup.client.post(
        client_path, headers=_key(applicant), json={**assent, "terms_digest": "f" * 64}
    )
    assert invalid.status_code == 409, invalid.text
    assent_headers = _key(applicant)
    requested = setup.client.post(client_path, headers=assent_headers, json=assent)
    assert requested.status_code == 200, requested.text
    pending_request = setup.client.post(client_path, headers=_key(pending), json=assent)
    assert pending_request.status_code == 200, pending_request.text
    enrollment_id = UUID(requested.json()["enrollment_id"])
    decision_path = f"{admin_path}/{enrollment_id}/decision"
    decision = {
        "decision": "approve",
        "expected_revision": 1,
        "terms_digest": terms["terms_digest"],
    }
    denied = setup.client.post(decision_path, headers=setup.admin_headers, json=decision)
    assert denied.status_code == 403, denied.text
    queue = setup.client.get(admin_path, headers=leader)
    assert queue.status_code == 200 and len(queue.json()["items"]) == 2
    decision_headers = _key(leader)
    approved = setup.client.post(decision_path, headers=decision_headers, json=decision)
    assert approved.status_code == 200, approved.text
    assert approved.json()["state"] == "approved"

    with Session(pg_engine) as session, session.begin():
        assert (
            prepare_recurring_cycles(
                session, protector=setup.crypto, now=now, mgr_enrollment_enabled=True
            )
            == 1
        )
        second = session.execute(
            select(ContributionCycle).where(
                ContributionCycle.program_id == program_id, ContributionCycle.cycle_number == 2
            )
        ).scalar_one()
        queued = session.get(MerryGoRoundEnrollment, enrollment_id)
        assert queued is not None and queued.state == "approved"
        assert (
            session.scalar(
                select(ContributionParticipation.id).where(
                    ContributionParticipation.program_id == program_id,
                    ContributionParticipation.identity_id == applicant_id,
                )
            )
            is None
        )
        assert second.starts_at is not None
        second_id, starts_at = second.id, second.starts_at

    scheduled = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{second_id}/schedule",
        headers=_key(leader),
        json={},
    )
    assert scheduled.status_code == 200, scheduled.text
    with Session(pg_engine) as session, session.begin():
        assert (
            activate_scheduled_cycles(
                session, protector=setup.crypto, now=starts_at, mgr_enrollment_enabled=True
            )
            == 1
        )
        active = session.get(ContributionCycle, second_id)
        assert active is not None and active.state == "active"
        with (
            pytest.raises(DBAPIError, match="roster addition lacks applied consent"),
            session.begin_nested(),
        ):
            session.add(
                MerryGoRoundRecipient(
                    program_id=program_id,
                    rotation_number=2,
                    position=3,
                    membership_id=applicant_membership,
                    identity_id=applicant_id,
                    approved_by=reviewer_id,
                    approved_at=now,
                )
            )
            session.flush()
        with pytest.raises(DBAPIError, match="seal with the first cycle"), session.begin_nested():
            false_apply = session.get(MerryGoRoundEnrollment, enrollment_id)
            assert false_apply is not None
            false_apply.resolution_audit_id = audit_enrollment(
                session,
                enrollment=false_apply,
                group_id=setup.group_id,
                action="applied",
                request_id=enrollment_id,
            )
            false_apply.state = "applied"
            false_apply.applied_cycle_id = second_id
            false_apply.revision += 1
            session.flush()
            session.execute(text("SET CONSTRAINTS trg_mgr_enrollment_seal IMMEDIATE"))

    with Session(pg_engine) as session, session.begin():
        assert prepare_recurring_cycles(session, protector=setup.crypto, now=starts_at) == 0
        still_queued = session.get(MerryGoRoundEnrollment, enrollment_id)
        assert still_queued is not None and still_queued.state == "approved"

    def prepare() -> int:
        with Session(pg_engine) as session, session.begin():
            return prepare_recurring_cycles(
                session, protector=setup.crypto, now=starts_at, mgr_enrollment_enabled=True
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = (executor.submit(prepare), executor.submit(prepare))
        assert sorted(future.result(timeout=10) for future in futures) == [0, 1]
    with Session(pg_engine) as session:
        enrollment = session.get(MerryGoRoundEnrollment, enrollment_id)
        assert enrollment is not None and enrollment.state == "applied"
        new_cycle = session.get(ContributionCycle, enrollment.applied_cycle_id)
        assert new_cycle is not None and new_cycle.cycle_number == 3
        assert new_cycle.target_minor == 3 * _AMOUNT_MINOR
        assert new_cycle.starts_at is not None
        new_cycle_id, new_starts_at, new_due_at = (
            new_cycle.id,
            new_cycle.starts_at,
            new_cycle.due_at,
        )
        round_two_ids = set(
            session.scalars(
                select(MerryGoRoundRecipient.identity_id).where(
                    MerryGoRoundRecipient.program_id == program_id,
                    MerryGoRoundRecipient.rotation_number == 2,
                )
            )
        )
        assert round_two_ids == {identity for identity, _ in old_members} | {applicant_id}
        assert pending_id not in round_two_ids
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionCycleParticipation)
                .where(ContributionCycleParticipation.cycle_id == initial_cycle_id)
            )
            == 2
        )
        prior_payout = session.get(ContributionPayout, prior_payout_id)
        assert prior_payout is not None and prior_payout.state == "pending_approval"
        recorded = set(
            session.scalars(
                select(AuditRecord.action)
                .join(OutboxEvent, OutboxEvent.audit_record_id == AuditRecord.id)
                .where(
                    AuditRecord.resource_id == enrollment_id,
                    AuditRecord.action == OutboxEvent.event_type,
                    AuditRecord.resource_type == "finance_mgr_enrollment",
                )
            )
        )
        assert recorded == {
            f"finance.contribution.merry_go_round.enrollment.{state}"
            for state in ("requested", "approved", "applied")
        }
    assert (
        setup.client.post(client_path, headers=assent_headers, json=assent).json()
        == requested.json()
    )
    assert (
        setup.client.post(decision_path, headers=decision_headers, json=decision).json()
        == approved.json()
    )
    late = setup.client.post(
        f"{admin_path}/{pending_request.json()['enrollment_id']}/decision",
        headers=_key(leader),
        json=decision,
    )
    assert late.status_code == 409, late.text
    stale = setup.client.get(client_path, headers=pending)
    assert stale.status_code == 200, stale.text
    assert stale.json()["enrollment"]["state"] == "stale"
    assert stale.json()["enrollment"]["stale_reason"] == "rotation_closed"

    client_history = f"/api/v1/client/grow/merry-go-rounds/{program_id}/cycles"
    history = setup.client.get(client_history, headers=applicant, params={"limit": 1})
    assert history.status_code == 200, history.text
    assert [item["cycle"]["cycle_number"] for item in history.json()["items"]] == [3]
    assert history.json()["has_more"] is False
    older = setup.client.get(client_history, headers=applicant, params={"before_cycle_number": 3})
    assert older.status_code == 200, older.text
    assert older.json()["items"] == []

    scheduled = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{new_cycle_id}/schedule",
        headers=_key(leader),
        json={},
    )
    assert scheduled.status_code == 200, scheduled.text
    with Session(pg_engine) as session, session.begin():
        assert activate_scheduled_cycles(session, protector=setup.crypto, now=new_due_at) == 0
        still_scheduled = session.get(ContributionCycle, new_cycle_id)
        assert still_scheduled is not None and still_scheduled.state == "scheduled"

    paid_minor = 1_234
    with Session(pg_engine) as session, session.begin():
        assert (
            activate_scheduled_cycles(
                session, protector=setup.crypto, now=new_starts_at, mgr_enrollment_enabled=True
            )
            == 1
        )
        participation_id = session.execute(
            select(ContributionParticipation.id).where(
                ContributionParticipation.program_id == program_id,
                ContributionParticipation.identity_id == applicant_id,
            )
        ).scalar_one()
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=applicant_id, amount_minor=paid_minor
        )
        post_contribution_payment(
            session,
            payer_identity_id=applicant_id,
            source_wallet_id=wallet_id,
            participation_id=participation_id,
            cycle_id=new_cycle_id,
            amount_minor=paid_minor,
            idempotency_key=uuid4(),
            request_id=uuid4(),
        )
    admin_history = setup.client.get(
        f"/api/v1/admin/grow/merry-go-rounds/{program_id}/cycles",
        headers=leader,
        params={"limit": 1},
    )
    assert admin_history.status_code == 200, admin_history.text
    (item,) = admin_history.json()["items"]
    assert item["cycle"]["cycle_number"] == 3
    statement = next(
        row for row in item["participants"] if row["membership_id"] == str(applicant_membership)
    )
    assert statement["assigned_minor"] == str(_AMOUNT_MINOR)
    assert statement["paid_minor"] == str(paid_minor)
    assert statement["remaining_minor"] == str(_AMOUNT_MINOR - paid_minor)

    with (
        pytest.raises(RuntimeError, match="MGR installment admission history prevents downgrade"),
        pg_engine.begin() as connection,
    ):
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0101_investment_catalogue")
    with (
        pytest.raises(RuntimeError, match="enrollment history must be retained"),
        pg_engine.begin() as connection,
    ):
        downgrade_migration_step(connection, "0102_mgr_rotation_enrollment")
    with Session(pg_engine) as session:
        retained = session.get(MerryGoRoundEnrollment, enrollment_id)
        assert retained is not None and retained.state == "applied"


@pytest.mark.postgres
def test_empty_mgr_enrollment_schema_downgrades_and_reupgrades(pg_engine: Engine) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0101_investment_catalogue")
        assert not inspect(connection).has_table("uvse_finance_mgr_enrollment")
        command.upgrade(config, "head")
        assert inspect(connection).has_table("uvse_finance_mgr_enrollment")


@pytest.mark.postgres
@pytest.mark.parametrize("deadline_elapses", [False, True], ids=["eligibility", "missed-start"])
def test_two_approved_queues_cannot_commit_one_member_to_two_rotations(
    setup: Setup, pg_engine: Engine, deadline_elapses: bool
) -> None:
    leader, assignment_id = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="rotation-overlap-leader@example.com",
    )
    seeded = [
        _seed_contribution_client_member(
            setup, pg_engine, group_id=setup.group_id, email=f"rotation-overlap-{index}@example.com"
        )
        for index in range(5)
    ]
    applicant, applicant_id, applicant_membership_id = seeded[-1]
    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        assignment = session.get(AdminAssignment, assignment_id)
        assert assignment is not None
        programs = [
            _seed_rotation(
                session,
                setup,
                [
                    (identity_id, membership_id)
                    for _, identity_id, membership_id in seeded[start : start + 2]
                ],
                assignment.user_id,
                now,
            )[0]
            for start in (0, 2)
        ]
    enrollment_ids: list[UUID] = []
    for program_id in programs:
        path = f"/api/v1/client/grow/merry-go-rounds/{program_id}/next-rotation-enrollment"
        preview = setup.client.get(path, headers=applicant)
        assert preview.status_code == 200, preview.text
        terms = preview.json()
        requested = setup.client.post(
            path,
            headers=_key(applicant),
            json={
                "accept_terms": True,
                "rotation_number": terms["rotation_number"],
                "terms_digest": terms["terms_digest"],
            },
        )
        assert requested.status_code == 200, requested.text
        enrollment_id = UUID(requested.json()["enrollment_id"])
        enrollment_ids.append(enrollment_id)
        admin_path = f"/api/v1/admin/grow/merry-go-rounds/{program_id}/next-rotation-enrollments"
        decision_headers = _key(leader)
        decision = {
            "decision": "approve",
            "expected_revision": 1,
            "terms_digest": terms["terms_digest"],
        }
        approved = setup.client.post(
            f"{admin_path}/{enrollment_id}/decision", headers=decision_headers, json=decision
        )
        assert approved.status_code == 200 and approved.json()["state"] == "approved", approved.text
        wrong_program_id = next(candidate for candidate in programs if candidate != program_id)
        wrong_program = setup.client.post(
            f"/api/v1/admin/grow/merry-go-rounds/{wrong_program_id}"
            f"/next-rotation-enrollments/{enrollment_id}/decision",
            headers=decision_headers,
            json=decision,
        )
        assert wrong_program.status_code == 404, wrong_program.text

    with Session(pg_engine) as session, session.begin():
        assert (
            prepare_recurring_cycles(
                session, protector=setup.crypto, now=now, mgr_enrollment_enabled=True
            )
            == 2
        )
        second = session.scalars(
            select(ContributionCycle).where(
                ContributionCycle.program_id.in_(programs), ContributionCycle.cycle_number == 2
            )
        ).all()
        assert len(second) == 2
        second_ids = [cycle.id for cycle in second]
        starts_at = second[0].starts_at
        assert starts_at is not None
    for cycle_id in second_ids:
        scheduled = setup.client.post(
            f"/api/v1/admin/grow/contribution-cycles/{cycle_id}/schedule",
            headers=_key(leader),
            json={},
        )
        assert scheduled.status_code == 200, scheduled.text
    with Session(pg_engine) as session, session.begin():
        assert (
            activate_scheduled_cycles(
                session, protector=setup.crypto, now=starts_at, mgr_enrollment_enabled=True
            )
            == 2
        )

    def prepare() -> int:
        with Session(pg_engine) as session, session.begin():
            return prepare_recurring_cycles(
                session, protector=setup.crypto, now=starts_at, limit=1, mgr_enrollment_enabled=True
            )

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = (executor.submit(prepare), executor.submit(prepare))
        assert [future.result(timeout=10) for future in futures] == [1, 1]
    with Session(pg_engine) as session:
        outcomes = session.scalars(
            select(MerryGoRoundEnrollment).where(MerryGoRoundEnrollment.id.in_(enrollment_ids))
        ).all()
        assert sorted(row.state for row in outcomes) == ["applied", "stale"]
        assert (
            next(row.stale_reason for row in outcomes if row.state == "stale")
            == "active_rotation_conflict"
        )
        applied = next(row for row in outcomes if row.state == "applied")
        cycle = session.get(ContributionCycle, applied.applied_cycle_id)
        assert cycle is not None and cycle.starts_at is not None
        applied_cycle_id, new_start = cycle.id, cycle.starts_at
        assert (
            session.scalar(
                select(func.count())
                .select_from(MerryGoRoundRecipient)
                .where(
                    MerryGoRoundRecipient.identity_id == applicant_id,
                    MerryGoRoundRecipient.program_id.in_(programs),
                )
            )
            == 1
        )
    scheduled = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{applied_cycle_id}/schedule",
        headers=_key(leader),
        json={},
    )
    assert scheduled.status_code == 200, scheduled.text
    with Session(pg_engine) as session, session.begin():
        _publish_kyc_requirement(
            session,
            setup,
            published_at=now - timedelta(days=1),
            notice_effective_at=now - timedelta(hours=1),
        )
    if deadline_elapses:
        _activate_after_locked_membership_deadline(
            setup, pg_engine, cycle_id=applied_cycle_id, membership_id=applicant_membership_id
        )
    else:
        with Session(pg_engine) as session, session.begin():
            assert (
                activate_scheduled_cycles(
                    session, protector=setup.crypto, now=new_start, mgr_enrollment_enabled=True
                )
                == 1
            )
    with Session(pg_engine) as session:
        unopened = session.get(ContributionCycle, applied_cycle_id)
        assert unopened is not None
        expected = "expired" if deadline_elapses else "cancelled"
        assert (unopened.state, unopened.collected_minor) == (expected, 0)
        assert (
            session.scalar(
                select(AuditRecord.id).where(
                    AuditRecord.resource_id == applied_cycle_id,
                    AuditRecord.action == f"finance.contribution.cycle_{expected}",
                )
            )
            is not None
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionPayout)
                .where(ContributionPayout.state == "pending_approval")
            )
            == 2
        )


def _activate_after_locked_membership_deadline(
    setup: Setup, pg_engine: Engine, *, cycle_id: UUID, membership_id: UUID
) -> None:
    with Session(pg_engine) as session, session.begin():
        cycle = session.get(ContributionCycle, cycle_id)
        assert cycle is not None
        starts_at = session.execute(select(func.clock_timestamp())).scalar_one()
        due_at = starts_at + timedelta(seconds=4)
        cycle.starts_at = starts_at
        cycle.due_at = due_at

    backend: Queue[int] = Queue()

    def activate() -> int:
        with Session(pg_engine) as session, session.begin():
            backend.put(session.execute(select(func.pg_backend_pid())).scalar_one())
            return activate_scheduled_cycles(
                session, protector=setup.crypto, now=starts_at, mgr_enrollment_enabled=True
            )

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as blocker, blocker.begin():
            assert (
                blocker.scalar(
                    select(Membership.id).where(Membership.id == membership_id).with_for_update()
                )
                == membership_id
            )
            future = executor.submit(activate)
            worker_id = backend.get(timeout=2)
            time_limit = monotonic() + 2
            while monotonic() < time_limit:
                blocked = blocker.scalar(
                    text("SELECT pg_backend_pid() = ANY(pg_blocking_pids(:worker))"),
                    {"worker": worker_id},
                )
                if blocked:
                    break
                if future.done():
                    pytest.fail(
                        f"activation completed before the membership lock: {future.result()}"
                    )
                sleep(0.02)
            else:
                pytest.fail("activation did not wait for the selected membership")
            assert blocker.execute(select(func.clock_timestamp())).scalar_one() < due_at
            while blocker.execute(select(func.clock_timestamp())).scalar_one() < due_at:
                sleep(0.03)
        assert future.result(timeout=10) == 1
