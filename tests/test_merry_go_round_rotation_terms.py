"""Verify Group governance, addressed member consent and the next MGR rotation boundary."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import partial
from queue import Queue
from threading import Barrier, Event
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from sqlalchemy import Engine, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_merry_go_round_enrollment import _key, _seed_rotation
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import application, finance_contribution_recurrence
from uvse_api.api.journeys.finance_contribution_recurrence import (
    activate_scheduled_cycles,
    next_cycle_window,
    prepare_recurring_cycles,
)
from uvse_api.api.journeys.finance_merry_go_round_terms_service import (
    TERMS_NOTICE,
    TermsStaleReason,
    resolve_rotation_terms,
    write_terms_audit,
)
from uvse_api.api.journeys.finance_requests import RequestWorkflow
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionPayout,
    ContributionProgram,
)
from uvse_api.domains.finance.merry_go_round.models import (
    MerryGoRoundEnrollment,
    MerryGoRoundVoluntaryExit,
)
from uvse_api.domains.finance.merry_go_round.rotation_terms import advance_rotation_cadence
from uvse_api.domains.finance.merry_go_round.rotation_terms_models import (
    MerryGoRoundTermsNotice,
    MerryGoRoundTermsOutcome,
    MerryGoRoundTermsProposal,
)
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.models import AdminAssignment, ExecutiveAppointment, Membership

type Member = tuple[dict[str, str], UUID, UUID]

_OLD_AMOUNT = 50_000
_NEW_AMOUNT = 64_001


@dataclass(frozen=True, slots=True)
class TermsGroup:
    program_id: UUID
    cycle_id: UUID
    payout_id: UUID
    proposer: Member
    continuing: Member
    secretary: Member
    treasurer: Member
    replacements: tuple[Member, Member]
    unrelated: Member
    leader: dict[str, str]

    @property
    def path(self) -> str:
        return f"/api/v1/client/grow/merry-go-rounds/{self.program_id}/next-rotation-terms"


@pytest.fixture
def terms_group(setup: Setup, pg_engine: Engine) -> TermsGroup:
    role_names = ("chairperson", "secretary", "treasurer", "continuing", "alternate1", "alternate2")
    members = [
        _seed_contribution_client_member(
            setup, pg_engine, group_id=setup.group_id, email=f"mgr-terms-{role}@example.com"
        )
        for role in role_names
    ]
    for member in members:
        _add_recent_totp_proof(pg_engine, member[0])
    unrelated = _seed_contribution_client_member(
        setup, pg_engine, email="mgr-terms-unrelated@example.com"
    )
    leader, assignment_id = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="mgr-terms-leader@example.com",
    )
    proposer, secretary, treasurer, continuing, first, second = members
    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        assignment = session.get(AdminAssignment, assignment_id)
        assert assignment is not None
        for office, member in zip(role_names[:3], members[:3], strict=True):
            session.add(
                ExecutiveAppointment(
                    membership_id=member[2],
                    member_user_id=member[1],
                    organization_id=setup.group_id,
                    organization_kind="group",
                    office=office,
                    state="active",
                    appointed_by=proposer[1],
                    appointed_at=now - timedelta(seconds=1),
                )
            )
        program_id, cycle_id, payout_id = _seed_rotation(
            session,
            setup,
            [(proposer[1], proposer[2]), (continuing[1], continuing[2])],
            assignment.user_id,
            now,
        )
    return TermsGroup(
        program_id,
        cycle_id,
        payout_id,
        proposer,
        continuing,
        secretary,
        treasurer,
        (first, second),
        unrelated,
        leader,
    )


def _advance_boundary(setup: Setup, pg_engine: Engine, group: TermsGroup) -> tuple[datetime, UUID]:
    """Schedule and open the last turn in the previous rotation while its first pot is held."""
    with Session(pg_engine) as session, session.begin():
        assert (
            prepare_recurring_cycles(
                session,
                protector=setup.crypto,
                now=datetime.now(UTC),
                mgr_enrollment_enabled=True,
            )
            == 1
        )
        last = session.scalar(
            select(ContributionCycle).where(
                ContributionCycle.program_id == group.program_id,
                ContributionCycle.cycle_number == 2,
            )
        )
        assert last is not None and last.starts_at is not None
        second_id, starts = last.id, last.starts_at
    scheduled = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{second_id}/schedule",
        headers=_key(group.leader),
        json={},
    )
    assert scheduled.status_code == 200, scheduled.text
    with Session(pg_engine) as session, session.begin():
        assert (
            activate_scheduled_cycles(
                session,
                protector=setup.crypto,
                now=starts,
                mgr_enrollment_enabled=True,
            )
            == 1
        )
    return starts, second_id


@pytest.mark.postgres
@pytest.mark.parametrize("stale_reason", [None, "not_all_members_accepted", "authority_changed"])
def test_rotation_terms_require_three_distinct_votes_and_exact_notified_member_assent(
    setup: Setup,
    pg_engine: Engine,
    terms_group: TermsGroup,
    stale_reason: str | None,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    group = terms_group
    proposed_terms = {"rotation_number": 2, "amount_minor": _NEW_AMOUNT, "recurrence": "monthly"}
    production = application.get_settings().model_copy(update={"environment": "production"})
    with monkeypatch.context() as context:
        context.setattr(application, "get_settings", lambda: production)
        unavailable = setup.client.post(
            group.path, headers=_key(group.proposer[0]), json=proposed_terms
        )
        assert unavailable.status_code == 503
        assert unavailable.json()["error"]["code"] == "merry_go_round_terms_sandbox_unavailable"

    denied = setup.client.post(group.path, headers=_key(group.continuing[0]), json=proposed_terms)
    assert denied.status_code == 403, denied.text
    proposed = setup.client.post(group.path, headers=_key(group.proposer[0]), json=proposed_terms)
    assert proposed.status_code == 201, proposed.text
    draft = proposed.json()
    proposal_id = UUID(draft["proposal_id"])
    assert draft["state"] == "awaiting_approval"
    vote_path = f"{group.path}/{proposal_id}/approve"

    def vote(member: Member, office: str, digest: str = draft["terms_digest"]) -> int:
        response = setup.client.post(
            vote_path,
            headers=_key(member[0]),
            json={"office": office, "terms_digest": digest, "approve": True},
        )
        return response.status_code

    assert vote(group.proposer, "chairperson") == 403
    assert vote(group.replacements[0], "secretary") == 403
    assert vote(group.unrelated, "chairperson") == 404
    assert vote(group.secretary, "chairperson") == 403
    assert vote(group.secretary, "secretary", "f" * 64) == 409
    if stale_reason is None:
        linked = _seed_contribution_client_member(
            setup,
            pg_engine,
            group_id=setup.group_id,
            email="mgr-terms-linked-secretary@example.com",
        )
        _add_recent_totp_proof(pg_engine, linked[0])
        with Session(pg_engine) as session, session.begin():
            person = VerifiedPerson(verification_method="manual_photo_id")
            session.add(person)
            session.flush()
            session.add_all(
                IdentityPersonBinding(person_id=person.id, identity_id=member[1])
                for member in (group.secretary, linked)
            )
        assert vote(linked, "chairperson") == 403
    assert vote(group.secretary, "secretary") == 200
    assert vote(group.secretary, "chairperson") == 403
    with ThreadPoolExecutor(max_workers=2) as executor:
        votes = [executor.submit(vote, member, "chairperson") for member in group.replacements]
        assert sorted(future.result(timeout=10) for future in votes) == [200, 409]
    notices = select(NotificationInboxItem).where(
        NotificationInboxItem.resource_id == proposal_id,
        NotificationInboxItem.notice_kind == TERMS_NOTICE,
    )
    with Session(pg_engine) as session:
        assert list(session.scalars(notices)) == []
    assert vote(group.treasurer, "treasurer") == 200
    with Session(pg_engine) as session:
        rows = list(session.scalars(notices))
        assert {(row.recipient_id, row.audience) for row in rows} == {
            (group.proposer[1], "client"),
            (group.continuing[1], "client"),
        }
        notification_by_actor = {row.recipient_id: row.id for row in rows}

    for member in (group.proposer, group.continuing):
        inbox_id = notification_by_actor[member[1]]
        notice_path = f"/api/v1/client/notifications/{inbox_id}/merry-go-round-terms"
        denied = setup.client.get(notice_path, headers=group.treasurer[0])
        assert denied.status_code == 404, denied.text
        read = setup.client.get(notice_path, headers=member[0])
        assert read.status_code == 200, read.text
        assert read.json()["amount_minor"] == str(_NEW_AMOUNT)
        old_digest = setup.client.post(
            notice_path + "/accept",
            headers=_key(member[0]),
            json={"terms_digest": "f" * 64, "accept_terms": True},
        )
        assert old_digest.status_code == 409, old_digest.text
        if member is group.proposer or stale_reason != "not_all_members_accepted":
            body = {"terms_digest": draft["terms_digest"], "accept_terms": True}
            headers = _key(member[0])
            first = setup.client.post(notice_path + "/accept", headers=headers, json=body)
            assert first.status_code == 200, first.text
            replay = setup.client.post(notice_path + "/accept", headers=headers, json=body)
            assert replay.json() == first.json()

    new_entrant = group.replacements[0]
    admission = f"/api/v1/client/grow/merry-go-rounds/{group.program_id}/next-rotation-enrollment"
    old = setup.client.get(admission, headers=new_entrant[0])
    assert old.status_code == 200, old.text
    assert old.json()["assigned_minor"] == str(_OLD_AMOUNT)
    requested = setup.client.post(
        admission,
        headers=_key(new_entrant[0]),
        json={
            "rotation_number": 2,
            "terms_digest": old.json()["terms_digest"],
            "accept_terms": True,
        },
    )
    assert requested.status_code == 200, requested.text
    enrollment_id = UUID(requested.json()["enrollment_id"])
    reviewed = setup.client.post(
        f"/api/v1/admin/grow/merry-go-rounds/{group.program_id}/next-rotation-enrollments/{enrollment_id}/decision",
        headers=_key(group.leader),
        json={
            "decision": "approve",
            "expected_revision": 1,
            "terms_digest": old.json()["terms_digest"],
        },
    )
    assert reviewed.status_code == 200, reviewed.text

    if stale_reason == "authority_changed":
        with Session(pg_engine) as session, session.begin():
            seat = session.scalar(
                select(ExecutiveAppointment).where(
                    ExecutiveAppointment.member_user_id == group.treasurer[1]
                )
            )
            assert seat is not None
            seat.state = "revoked"
            seat.revoked_at = datetime.now(UTC)
            seat.version += 1

    now, second_id = _advance_boundary(setup, pg_engine, group)
    with Session(pg_engine) as session, session.begin():
        assert session.get(MerryGoRoundTermsOutcome, proposal_id) is None
        original = session.get(ContributionProgram, group.program_id)
        assert original is not None
        old_version = original.version
        assert (
            prepare_recurring_cycles(
                session,
                protector=setup.crypto,
                now=now,
                mgr_enrollment_enabled=True,
            )
            == 1
        )
        assert (
            prepare_recurring_cycles(
                session,
                protector=setup.crypto,
                now=now,
                mgr_enrollment_enabled=True,
            )
            == 0
        )
        outcome = session.get(MerryGoRoundTermsOutcome, proposal_id)
        next_cycle = session.scalar(
            select(ContributionCycle).where(
                ContributionCycle.program_id == group.program_id,
                ContributionCycle.cycle_number == 3,
            )
        )
        enrollment = session.get(MerryGoRoundEnrollment, enrollment_id)
        held = session.get(ContributionPayout, group.payout_id)
        assert held is not None and held.state == "pending_approval"
        assert outcome is not None and next_cycle is not None and enrollment is not None
        assert original.version == old_version and original.recurrence == "weekly"
        if stale_reason is None:
            assert outcome.state == "applied" and outcome.cycle_id == next_cycle.id
            assert next_cycle.target_minor == 2 * _NEW_AMOUNT
            assert (
                next_cycle.starts_at is not None
                and next_cycle.due_at - next_cycle.starts_at >= timedelta(days=28)
            )
            assert enrollment.state == "stale" and enrollment.stale_reason == "terms_changed"
        else:
            assert outcome.state == "stale" and outcome.stale_reason == stale_reason
            assert next_cycle.target_minor == 3 * _OLD_AMOUNT
            assert enrollment.state == "applied"
        for cycle_id in (group.cycle_id, second_id):
            assert set(
                session.scalars(
                    select(ContributionCycleParticipation.assigned_minor).where(
                        ContributionCycleParticipation.cycle_id == cycle_id,
                    )
                )
            ) == {_OLD_AMOUNT}
        revised_cycle_id = next_cycle.id
        assert next_cycle.starts_at is not None
        override_due = next_cycle.starts_at + timedelta(days=4)
        if stale_reason is None:
            with (
                pytest.raises(DBAPIError, match="no longer matches its exact roster"),
                session.begin_nested(),
            ):
                session.execute(
                    text(
                        "UPDATE uvse_finance_contribution_cycle_participation "
                        "SET assigned_minor = assigned_minor + 1 WHERE cycle_id = :cycle"
                    ),
                    {"cycle": revised_cycle_id},
                )
                session.execute(text("SET CONSTRAINTS trg_mgr_terms_final_seal IMMEDIATE"))
        with pytest.raises(DBAPIError, match="evidence is immutable"), session.begin_nested():
            session.execute(
                text(
                    "UPDATE uvse_finance_mgr_terms_proposal SET amount_minor = amount_minor + 1 WHERE id = :id"
                ),
                {"id": proposal_id},
            )

    if stale_reason is None:
        programmes = setup.client.get(
            "/api/v1/client/grow/contribution-programs", headers=group.continuing[0]
        )
        assert programmes.status_code == 200, programmes.text
        item = next(
            row for row in programmes.json()["items"] if row["program_id"] == str(group.program_id)
        )
        assert (item["recurrence"], item["assigned_minor"]) == ("monthly", str(_NEW_AMOUNT))
        scheduled = setup.client.post(
            f"/api/v1/admin/grow/contribution-cycles/{revised_cycle_id}/schedule",
            headers=_key(group.leader),
            json={"due_at": override_due.isoformat()},
        )
        assert scheduled.status_code == 200, scheduled.text
        with Session(pg_engine) as session, session.begin():
            revised = session.get(ContributionCycle, revised_cycle_id)
            assert revised is not None and revised.starts_at is not None
            assert revised.due_at == override_due
            assert (
                activate_scheduled_cycles(
                    session,
                    protector=setup.crypto,
                    now=revised.starts_at,
                    mgr_enrollment_enabled=True,
                )
                == 1
            )
            assert (
                prepare_recurring_cycles(
                    session,
                    protector=setup.crypto,
                    now=revised.starts_at,
                    mgr_enrollment_enabled=True,
                )
                == 1
            )
            following = session.scalar(
                select(ContributionCycle).where(
                    ContributionCycle.program_id == group.program_id,
                    ContributionCycle.cycle_number == revised.cycle_number + 1,
                )
            )
            assert following is not None and following.starts_at is not None
            assert following.due_at == advance_rotation_cadence(following.starts_at, "monthly")
            assert following.target_minor == 2 * _NEW_AMOUNT

    unused_applicant = group.replacements[1]
    future = setup.client.get(admission, headers=unused_applicant[0])
    assert future.status_code == 200, future.text
    assert future.json()["assigned_minor"] == str(
        _NEW_AMOUNT if stale_reason is None else _OLD_AMOUNT
    )
    future_request = setup.client.post(
        admission,
        headers=_key(unused_applicant[0]),
        json={
            "rotation_number": 3,
            "terms_digest": future.json()["terms_digest"],
            "accept_terms": True,
        },
    )
    assert future_request.status_code == 200, future_request.text


@pytest.mark.postgres
def test_empty_rotation_terms_migration_reverses_the_enrollment_and_inbox_proofs(
    pg_engine: Engine,
) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0109_fixed_maturity_notice")
        source = connection.scalar(
            text("SELECT pg_get_functiondef('uvse_guard_mgr_enrollment()'::regprocedure)")
        )
        assert isinstance(source, str) and "uvse_mgr_terms_enrollment" not in source
        command.upgrade(config, "0110_mgr_rotation_terms")
        source = connection.scalar(
            text("SELECT pg_get_functiondef('uvse_guard_mgr_enrollment()'::regprocedure)")
        )
        assert isinstance(source, str) and "uvse_mgr_terms_enrollment" in source


def test_governed_monthly_deadline_uses_actual_start_after_an_admin_override() -> None:
    start, due = next_cycle_window(
        datetime(2028, 1, 31, 12, tzinfo=UTC),
        datetime(2028, 2, 4, 12, tzinfo=UTC),
        recurrence="monthly",
        now=datetime(2028, 2, 2, 12, tzinfo=UTC),
        governed_cadence=True,
    )
    assert start == datetime(2028, 2, 29, 12, tzinfo=UTC)
    assert due == datetime(2028, 3, 29, 12, tzinfo=UTC)


def _open_terms(setup: Setup, group: TermsGroup, path: str) -> tuple[str, str]:
    response = setup.client.post(
        path,
        headers=_key(group.proposer[0]),
        json={"rotation_number": 2, "amount_minor": _NEW_AMOUNT, "recurrence": "monthly"},
    )
    assert response.status_code == 201, response.text
    result = response.json()
    return f"{path}/{result['proposal_id']}/approve", result["terms_digest"]


@pytest.mark.postgres
@pytest.mark.parametrize("from_notice", [False, True])
def test_terms_read_reauthorizes_after_membership_expires_in_budget_wait(
    setup: Setup,
    pg_engine: Engine,
    terms_group: TermsGroup,
    from_notice: bool,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    group = terms_group
    approve_path, digest = _open_terms(setup, group, group.path)
    path = group.path
    if from_notice:
        for voter, office in zip(
            (group.replacements[0], group.secretary, group.treasurer),
            ("chairperson", "secretary", "treasurer"),
            strict=True,
        ):
            accepted = setup.client.post(
                approve_path,
                headers=_key(voter[0]),
                json={"office": office, "terms_digest": digest, "approve": True},
            )
            assert accepted.status_code == 200, accepted.text
        with Session(pg_engine) as session:
            notice_id = session.scalar(
                select(NotificationInboxItem.id).where(
                    NotificationInboxItem.recipient_id == group.continuing[1],
                    NotificationInboxItem.notice_kind == TERMS_NOTICE,
                )
            )
            assert notice_id is not None
        path = f"/api/v1/client/notifications/{notice_id}/merry-go-round-terms"
    assert setup.client.get(path, headers=group.continuing[0]).status_code == 200
    key_queue: Queue[str] = Queue()
    resume = Event()
    original_budget = RequestWorkflow.budget

    def observe_budget(
        workflow: RequestWorkflow, operation: str, subject: str, *, limit: int = 10
    ) -> None:
        key_queue.put(workflow.protector.digest(subject, context=f"rate-limit:{operation}:subject"))
        assert resume.wait(timeout=10)
        original_budget(workflow, operation, subject, limit=limit)

    monkeypatch.setattr(RequestWorkflow, "budget", observe_budget)
    with ThreadPoolExecutor(max_workers=1) as pool:
        request = pool.submit(setup.client.get, path, headers=group.continuing[0])
        budget = key_queue.get(timeout=10)
        with Session(pg_engine) as session, session.begin():
            expiry = session.scalar(text("SELECT clock_timestamp() + interval '4 seconds'"))
            member = session.get(Membership, group.continuing[2])
            assert expiry is not None and member is not None
            member.expires_at = expiry
        with Session(pg_engine) as holder, holder.begin():
            holder.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                {"key": f"uvse.rate:{budget}"},
            )
            backend = holder.scalar(text("SELECT pg_backend_pid()"))
            resume.set()
            deadline = monotonic() + 3
            while monotonic() < deadline:
                if holder.scalar(
                    text(
                        "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND NOT granted "
                        "AND :backend = ANY(pg_blocking_pids(pid)))"
                    ),
                    {"backend": backend},
                ):
                    break
                sleep(0.025)
            else:
                pytest.fail("Terms request did not reach the held budget lock before expiry")
            while holder.scalar(text("SELECT clock_timestamp() < :expiry"), {"expiry": expiry}):
                sleep(0.025)
        response = request.result(timeout=10)
    assert response.status_code in {403, 404}, response.text
    assert "amount_minor" not in response.json()


@pytest.mark.postgres
def test_two_programs_share_executives_without_a_lock_upgrade_deadlock(
    setup: Setup, pg_engine: Engine, terms_group: TermsGroup, monkeypatch: pytest.MonkeyPatch
) -> None:
    group = terms_group
    with Session(pg_engine) as session, session.begin():
        approved = session.get(ContributionProgram, group.program_id)
        assert approved is not None and approved.approved_by is not None
        second, _, _ = _seed_rotation(
            session,
            setup,
            [(group.secretary[1], group.secretary[2]), (group.treasurer[1], group.treasurer[2])],
            approved.approved_by,
            datetime.now(UTC),
        )
    second_path = f"/api/v1/client/grow/merry-go-rounds/{second}/next-rotation-terms"
    first_path, first_digest = _open_terms(setup, group, group.path)
    second_vote_path, second_digest = _open_terms(setup, group, second_path)
    rendezvous = Barrier(2)
    monkeypatch.setattr(RequestWorkflow, "budget", lambda *_args, **_kwargs: None)

    def approve(path: str, digest: str, member: Member, office: str) -> int:
        rendezvous.wait(timeout=10)
        result = setup.client.post(
            path,
            headers=_key(member[0]),
            json={"office": office, "terms_digest": digest, "approve": True},
        )
        if result.status_code == 409:
            assert result.json()["error"]["code"] == "merry_go_round_terms_authority_busy"
        return result.status_code

    challenges = (
        (first_path, first_digest, group.secretary, "secretary"),
        (second_vote_path, second_digest, group.treasurer, "treasurer"),
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        approvals = [pool.submit(approve, *challenge) for challenge in challenges]
        statuses = [approval.result(timeout=10) for approval in approvals]
    assert statuses.count(200) >= 1 and all(status in {200, 409} for status in statuses)
    for status, (path, digest, member, office) in zip(statuses, challenges, strict=True):
        if status == 409:
            retry = setup.client.post(
                path,
                headers=_key(member[0]),
                json={"office": office, "terms_digest": digest, "approve": True},
            )
            assert retry.status_code == 200, retry.text


@pytest.mark.postgres
def test_disabled_worker_and_database_reject_unproved_amendment_activation(
    setup: Setup, pg_engine: Engine, terms_group: TermsGroup, monkeypatch: pytest.MonkeyPatch
) -> None:
    group = terms_group
    approve_path, digest = _open_terms(setup, group, group.path)
    proposal_id = UUID(approve_path.split("/")[-2])

    # Proposals must suspend disabled preparation even without any enrollment or exit.
    with Session(pg_engine) as session, session.begin():
        assert session.scalar(select(MerryGoRoundEnrollment)) is None
        assert session.scalar(select(MerryGoRoundVoluntaryExit)) is None
        assert (
            prepare_recurring_cycles(
                session,
                protector=setup.crypto,
                now=datetime.now(UTC),
                limit=1,
            )
            == 0
        )
        assert session.get(MerryGoRoundTermsOutcome, proposal_id) is None

    now, _ = _advance_boundary(setup, pg_engine, group)
    for voter, office in zip(
        (group.replacements[0], group.secretary, group.treasurer),
        ("chairperson", "secretary", "treasurer"),
        strict=True,
    ):
        recorded = setup.client.post(
            approve_path,
            headers=_key(voter[0]),
            json={"office": office, "terms_digest": digest, "approve": True},
        )
        assert recorded.status_code == 200, recorded.text

    with Session(pg_engine) as session, session.begin():
        proposal = session.get(MerryGoRoundTermsProposal, proposal_id)
        assert proposal is not None
        for acceptance_expression in (
            "clock_timestamp() + interval '1 day'",
            "clock_timestamp() - interval '1 day'",
        ):
            with (
                pytest.raises(DBAPIError, match="Invalid MGR rotation terms acceptance evidence"),
                session.begin_nested(),
            ):
                audit_id = write_terms_audit(
                    session,
                    proposal,
                    "accepted",
                    request_id=uuid4(),
                    actor_id=group.continuing[1],
                )
                session.execute(
                    text(
                        "UPDATE uvse_finance_mgr_terms_notice "
                        f"SET accepted_at = {acceptance_expression}, acceptance_audit_id = :audit "
                        "WHERE proposal_id = :proposal AND identity_id = :identity"
                    ),
                    {"audit": audit_id, "proposal": proposal_id, "identity": group.continuing[1]},
                )
        notices = dict(
            session.execute(
                select(MerryGoRoundTermsNotice.identity_id, MerryGoRoundTermsNotice.inbox_id).where(
                    MerryGoRoundTermsNotice.proposal_id == proposal_id
                )
            ).all()
        )

    for member in (group.proposer, group.continuing):
        accepted = setup.client.post(
            f"/api/v1/client/notifications/{notices[member[1]]}/merry-go-round-terms/accept",
            headers=_key(member[0]),
            json={"terms_digest": digest, "accept_terms": True},
        )
        assert accepted.status_code == 200, accepted.text

    with Session(pg_engine) as session, session.begin():
        assert prepare_recurring_cycles(session, protector=setup.crypto, now=now, limit=1) == 0
        assert session.get(MerryGoRoundTermsOutcome, proposal_id) is None

        def violate_resolution(
            current: Session,
            proposal: MerryGoRoundTermsProposal,
            *,
            cycle_id: UUID | None,
            stale_reason: TermsStaleReason | None,
            alteration: str,
        ) -> None:
            forced_time: datetime | None = None
            if alteration == "backdated":
                accepted_at = current.scalar(
                    text(
                        "SELECT max(accepted_at) FROM uvse_finance_mgr_terms_notice WHERE proposal_id = :proposal"
                    ),
                    {"proposal": proposal.id},
                )
                assert isinstance(accepted_at, datetime)
                forced_time = accepted_at - timedelta(microseconds=1)
            elif alteration == "future":
                forced_time = datetime.now(UTC) + timedelta(days=1)
            else:
                statements = {
                    "inactive_member": (
                        "UPDATE uvse_membership SET state = 'suspended' WHERE id = :membership"
                    ),
                    "opted_out_snapshot": (
                        "UPDATE uvse_finance_contribution_cycle_participation SET state = 'opted_out' "
                        "WHERE cycle_id = :cycle"
                    ),
                    "unapproved_participation": (
                        "UPDATE uvse_finance_contribution_participation SET state = 'requested' "
                        "WHERE program_id = :program AND identity_id = :identity"
                    ),
                }
                current.execute(
                    text(statements[alteration]),
                    {
                        "membership": group.continuing[2],
                        "cycle": cycle_id,
                        "program": group.program_id,
                        "identity": group.continuing[1],
                    },
                )
            resolve_rotation_terms(current, proposal, cycle_id=cycle_id, stale_reason=stale_reason)
            outcome = next(row for row in current.new if isinstance(row, MerryGoRoundTermsOutcome))
            assert outcome.state == "applied" and outcome.cycle_id is not None
            if forced_time is not None:
                outcome.resolved_at = forced_time

        for alteration in (
            "backdated",
            "future",
            "inactive_member",
            "opted_out_snapshot",
            "unapproved_participation",
        ):
            with (
                pytest.raises(DBAPIError, match="Invalid (applied )?MGR rotation terms .*evidence"),
                session.begin_nested(),
                monkeypatch.context() as context,
            ):
                context.setattr(
                    finance_contribution_recurrence,
                    "resolve_rotation_terms",
                    partial(violate_resolution, alteration=alteration),
                )
                prepare_recurring_cycles(
                    session,
                    protector=setup.crypto,
                    now=now,
                    mgr_enrollment_enabled=True,
                )
            assert session.get(MerryGoRoundTermsOutcome, proposal_id) is None

        assert (
            prepare_recurring_cycles(
                session,
                protector=setup.crypto,
                now=now,
                mgr_enrollment_enabled=True,
            )
            == 1
        )
        outcome = session.get(MerryGoRoundTermsOutcome, proposal_id)
        assert outcome is not None and outcome.cycle_id is not None
        applied_cycle = outcome.cycle_id

    with Session(pg_engine) as session, session.begin():
        # Current eligibility was an application condition. Later lifecycle changes
        # must preserve the historical seal without reapplying that condition.
        session.execute(
            text("UPDATE uvse_membership SET state = 'suspended' WHERE id = :membership"),
            {"membership": group.continuing[2]},
        )
        session.execute(
            text(
                "UPDATE uvse_finance_contribution_cycle_participation SET state = 'opted_out' "
                "WHERE cycle_id = :cycle"
            ),
            {"cycle": applied_cycle},
        )
        session.execute(text("SET CONSTRAINTS trg_mgr_terms_final_seal IMMEDIATE"))
