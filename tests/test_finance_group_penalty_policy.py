"""Group decisions bind immutable penalty amounts at the actual MGR rotation seal."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from queue import Queue
from threading import Barrier, Event
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from alembic.script import ScriptDirectory
from conftest import migration_config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_group_penalty_waivers import GroupFixture, Member, _key
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_signup_http import Setup
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import finance_group_penalty_policy
from uvse_api.api.journeys.finance_group_penalties import run_group_penalty_assessments
from uvse_api.api.journeys.finance_merry_go_round_enrollment_service import lock_enrollment_members
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.contributions.group_penalty_policy import group_penalty_for_cycle
from uvse_api.domains.finance.contributions.group_penalty_policy_models import (
    FinanceGroupPenaltyPolicyProposal,
    FinanceGroupPenaltyPolicyVersion,
    FinanceGroupPenaltyPolicyVote,
    FinanceGroupPenaltyRotationPolicy,
)
from uvse_api.domains.finance.contributions.models import FinanceGroupPenaltyAssessment
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient, MerryGoRoundRound
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.organizations.models import Membership
from uvse_api.infrastructure.outbox.models import OutboxEvent


@pytest.fixture
def policy_path(group_waiver: GroupFixture) -> str:
    return f"/api/v1/client/finance/groups/{group_waiver.group_id}/penalty-policy"


def _propose(
    setup: Setup, path: str, actor: Member, *, current: int = 1, amount: int = 12_345
) -> tuple[str, str]:
    headers = _key(actor)
    body = {"expected_version": current, "amount_minor": amount}
    created = setup.client.post(f"{path}/proposals", json=body, headers=headers)
    assert created.status_code == 201, created.text
    assert (
        setup.client.post(f"{path}/proposals", json=body, headers=headers).json() == created.json()
    )
    payload = created.json()
    assert payload["state"] == "pending" and payload["approved_offices"] == []
    return f"{path}/proposals/{payload['proposal_id']}", str(payload["terms_digest"])


def _ballot(terms: str, office: str) -> dict[str, str | bool]:
    return {"terms_digest": terms, "office": office, "approve": True}


@pytest.mark.postgres
def test_policy_proposal_detail_reports_only_the_current_callers_available_seats(
    setup: Setup, group_waiver: GroupFixture, policy_path: str
) -> None:
    group = group_waiver
    path, terms = _propose(setup, policy_path, group.proposer)

    assert setup.client.get(path, headers=group.proposer[0]).json()["available_offices"] == []
    for member, expected in (
        (group.beneficiary, ["secretary"]),
        (group.treasurer, ["treasurer"]),
        (group.observer, ["chairperson"]),
    ):
        response = setup.client.get(path, headers=member[0])
        assert response.status_code == 200, response.text
        assert response.json()["available_offices"] == expected

    first_vote = setup.client.post(
        f"{path}/approve",
        json=_ballot(terms, "secretary"),
        headers=_key(group.beneficiary),
    )
    assert first_vote.status_code == 200, first_vote.text
    assert first_vote.json()["available_offices"] == []
    assert setup.client.get(path, headers=group.beneficiary[0]).json()["available_offices"] == []
    assert setup.client.get(path, headers=group.outsider[0]).status_code == 404


def _wait_for_lock(session: Session, holding_pid: int, *, locktype: str | None = None) -> None:
    deadline = monotonic() + 8
    while monotonic() < deadline:
        if session.scalar(
            text("""
                SELECT EXISTS (SELECT 1 FROM pg_locks locked
                    WHERE (CAST(:locktype AS text) IS NULL OR locked.locktype = :locktype)
                        AND NOT locked.granted
                        AND :holding_pid = ANY(pg_blocking_pids(locked.pid)))
            """),
            {"holding_pid": holding_pid, "locktype": locktype},
        ):
            return
        sleep(0.02)
    pytest.fail("the request did not reach the expected PostgreSQL lock")


@dataclass(frozen=True, slots=True)
class TurnFixture:
    cycle_id: UUID
    round_id: UUID
    obligation_ids: tuple[UUID, ...]


def _program(session: Session, group: GroupFixture) -> ContributionProgram:
    row = ContributionProgram(
        owner_type="organization",
        owner_organization_id=group.group_id,
        scope_organization_id=group.group_id,
        initiator_identity_id=group.observer[1],
        program_type="merry_go_round",
        funding_mode="rotation",
        title="Synthetic penalty policy rotation",
        beneficiary_type="member",
        beneficiary_identity_id=group.observer[1],
        recurrence="weekly",
        state="proposed",
    )
    session.add(row)
    session.flush()
    for member in (group.observer, group.replacement_two):
        session.add(
            ContributionParticipation(
                program_id=row.id,
                target_type="member",
                identity_id=member[1],
                state="approved",
                assigned_minor=50_000,
            )
        )
    session.flush()
    return row


def _turn(
    session: Session,
    group: GroupFixture,
    program_id: UUID,
    *,
    rotation: int,
    position: int,
    cycle_number: int | None = None,
) -> TurnFixture:
    now = datetime.now(UTC)
    existing = session.scalar(
        select(MerryGoRoundRecipient.id)
        .where(
            MerryGoRoundRecipient.program_id == program_id,
            MerryGoRoundRecipient.rotation_number == rotation,
        )
        .limit(1)
    )
    if existing is None:
        order = (
            (group.observer, group.replacement_two)
            if rotation == 1
            else (group.replacement_two, group.observer)
        )
        for number, member in enumerate(order, 1):
            session.add(
                MerryGoRoundRecipient(
                    program_id=program_id,
                    rotation_number=rotation,
                    position=number,
                    membership_id=member[2],
                    identity_id=member[1],
                    approved_by=group.observer[1],
                    approved_at=now,
                )
            )
        session.flush()
        program = session.get(ContributionProgram, program_id)
        assert program is not None
        program.state = "active"
    recipient = session.scalars(
        select(MerryGoRoundRecipient).where(
            MerryGoRoundRecipient.program_id == program_id,
            MerryGoRoundRecipient.rotation_number == rotation,
            MerryGoRoundRecipient.position == position,
        )
    ).one()
    count = cycle_number if cycle_number is not None else 2 * (rotation - 1) + position
    cycle = ContributionCycle(
        program_id=program_id,
        cycle_number=count,
        program_version=1,
        target_minor=100_000,
        state="active",
        starts_at=now - timedelta(days=8),
        due_at=now - timedelta(days=1),
    )
    session.add(cycle)
    session.flush()
    obligations = []
    for member in session.scalars(
        select(ContributionParticipation).where(ContributionParticipation.program_id == program_id)
    ):
        obligation_id = uuid4()
        # The legacy rotation fixture also runs at the pre-policy revision, before
        # the current ORM's time-of-admission fields exist.
        session.execute(
            text(
                "INSERT INTO uvse_finance_contribution_cycle_participation "
                "(id, cycle_id, participation_id, assigned_minor, state) "
                "VALUES (:id, :cycle_id, :participation_id, 50000, 'enrolled')"
            ),
            {"id": obligation_id, "cycle_id": cycle.id, "participation_id": member.id},
        )
        obligations.append(obligation_id)
    round_row = MerryGoRoundRound(
        program_id=program_id,
        cycle_id=cycle.id,
        round_number=count,
        recipient_id=recipient.id,
        state="collecting",
    )
    session.add(round_row)
    session.flush()
    return TurnFixture(cycle.id, round_row.id, tuple(obligations))


def _close_turn(session: Session, turn: TurnFixture) -> None:
    row = session.get(MerryGoRoundRound, turn.round_id)
    cycle = session.get(ContributionCycle, turn.cycle_id)
    assert row is not None and cycle is not None
    row.state = "completed"
    row.completed_at = datetime.now(UTC)
    cycle.state = "completed"
    session.flush()


@pytest.mark.postgres
def test_penalty_publication_requires_reserved_distinct_group_seats_and_current_terms(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    policy_path: str,
) -> None:
    group = group_waiver
    defaults = setup.client.get(policy_path, headers=group.proposer[0])
    assert defaults.status_code == 200 and defaults.headers["Cache-Control"] == "no-store"
    assert defaults.json()["version"] == 1 and defaults.json()["amount_minor"] == "10000"
    assert setup.client.get(policy_path, headers=group.outsider[0]).status_code == 404
    assert setup.client.get(policy_path, headers=setup.admin_headers).status_code == 401
    outside_exact_range = setup.client.post(
        f"{policy_path}/proposals",
        headers=_key(group.proposer),
        json={"expected_version": 1, "amount_minor": 9_000_000_000_000_001},
    )
    assert outside_exact_range.status_code == 422
    assert (
        setup.client.post(
            f"{policy_path}/proposals",
            headers=_key(group.replacement_one),
            json={
                "expected_version": 1,
                "amount_minor": 12_345,
            },
        ).status_code
        == 403
    )
    review, terms = _propose(setup, policy_path, group.proposer)
    target = f"{review}/approve"
    assert setup.client.get(review, headers=group.observer[0]).json()["state"] == "pending"
    for prohibited in (group.proposer, group.beneficiary):
        denied = setup.client.post(
            target, json=_ballot(terms, "chairperson"), headers=_key(prohibited)
        )
        assert denied.status_code == 403, denied.text
    with Session(pg_engine) as session, session.begin():
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        for actor in (group.treasurer, group.replacement_two):
            session.add(IdentityPersonBinding(identity_id=actor[1], person_id=person.id))
    denied_alias = setup.client.post(
        target, json=_ballot(terms, "chairperson"), headers=_key(group.replacement_two)
    )
    assert denied_alias.status_code == 403, denied_alias.text
    assert (
        setup.client.post(
            target, json=_ballot("0" * 64, "secretary"), headers=_key(group.beneficiary)
        ).status_code
        == 409
    )

    for actor, seat, expected in [
        (group.replacement_one, "chairperson", "pending"),
        (group.beneficiary, "secretary", "pending"),
        (group.treasurer, "treasurer", "published"),
    ]:
        headers = _key(actor)
        response = setup.client.post(target, json=_ballot(terms, seat), headers=headers)
        assert response.status_code == 200, response.text
        assert response.json()["state"] == expected
        assert (
            setup.client.post(target, json=_ballot(terms, seat), headers=headers).json()
            == response.json()
        )
    assert (
        setup.client.get(policy_path, headers=group.observer[0]).json()["amount_minor"] == "12345"
    )
    proposal_id = UUID(review.split("/")[-1])
    with Session(pg_engine) as session, session.begin():
        history = session.get(FinanceGroupPenaltyPolicyVersion, proposal_id)
        assert history is not None and history.version == 2
        votes = session.scalars(
            select(FinanceGroupPenaltyPolicyVote).where(
                FinanceGroupPenaltyPolicyVote.proposal_id == proposal_id
            )
        ).all()
        assert len(votes) == 3 and all(vote.approved_at <= history.published_at for vote in votes)
        actions = session.scalars(
            select(AuditRecord.action)
            .join(OutboxEvent, OutboxEvent.audit_record_id == AuditRecord.id)
            .where(OutboxEvent.resource_id == proposal_id)
        ).all()
        assert sorted(action.rsplit(".", maxsplit=1)[1] for action in actions) == [
            "approved",
            "approved",
            "approved",
            "proposed",
            "published",
        ]
        with pytest.raises(DBAPIError, match="immutable"), session.begin_nested():
            session.execute(
                update(FinanceGroupPenaltyPolicyVersion)
                .where(FinanceGroupPenaltyPolicyVersion.proposal_id == proposal_id)
                .values(published_at=history.published_at - timedelta(days=1))
            )
        with pytest.raises(DBAPIError, match="immutable"), session.begin_nested():
            session.execute(
                update(FinanceGroupPenaltyPolicyVote)
                .where(FinanceGroupPenaltyPolicyVote.proposal_id == proposal_id)
                .values(approved_at=history.published_at)
            )


@pytest.mark.postgres
def test_penalty_assessment_keeps_sealed_rate_when_policy_write_retries(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    policy_path: str,
) -> None:
    group = group_waiver
    review, terms = _propose(setup, policy_path, group.proposer)
    for actor, seat in ((group.replacement_one, "chairperson"), (group.beneficiary, "secretary")):
        accepted = setup.client.post(
            f"{review}/approve", json=_ballot(terms, seat), headers=_key(actor)
        )
        assert accepted.status_code == 200, accepted.text

    ballot, headers = _ballot(terms, "treasurer"), _key(group.treasurer)
    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as session, session.begin():
            program_id = _program(session, group).id
            first = _turn(session, group, program_id, rotation=1, position=1)
            competing = executor.submit(
                setup.client.post,
                f"{policy_path}/proposals",
                json={"expected_version": 1, "amount_minor": 23_456},
                headers=_key(group.proposer),
            )
            rejected = competing.result(timeout=10)
            assert rejected.status_code == 409, rejected.text
            assert rejected.json()["error"]["code"] == "finance_group_penalty_policy_scope_busy"
            attempted = executor.submit(
                setup.client.post, f"{review}/approve", json=ballot, headers=headers
            )
            deferred = attempted.result(timeout=10)
            assert deferred.status_code == 409, deferred.text
            assert deferred.json()["error"]["code"] == "finance_group_penalty_policy_scope_busy"
            assert (
                session.scalar(select(func.count()).select_from(FinanceGroupPenaltyPolicyProposal))
                == 1
            )
            assert (
                session.scalar(select(func.count()).select_from(FinanceGroupPenaltyPolicyVote)) == 2
            )
            assert (
                session.scalar(select(func.count()).select_from(FinanceGroupPenaltyPolicyVersion))
                == 0
            )
            proposal_id = UUID(review.rsplit("/", maxsplit=1)[1])
            assert (
                session.scalar(
                    select(func.count())
                    .select_from(AuditRecord)
                    .where(
                        AuditRecord.resource_type == "finance_group_penalty_policy_proposal",
                        AuditRecord.scope_id == group.group_id,
                    )
                )
                == 3
            )
            assert (
                session.scalar(
                    select(func.count())
                    .select_from(OutboxEvent)
                    .where(OutboxEvent.resource_id == proposal_id)
                )
                == 3
            )
    published = setup.client.post(f"{review}/approve", json=ballot, headers=headers)
    assert published.status_code == 200, published.text
    assert published.json()["state"] == "published"
    with Session(pg_engine) as session, session.begin():
        old = session.get(FinanceGroupPenaltyRotationPolicy, (program_id, 1))
        assert old is not None and old.policy_proposal_id is None
        assert old.sealed_at < datetime.fromisoformat(str(published.json()["published_at"]))
        _close_turn(session, first)
        later = _turn(session, group, program_id, rotation=1, position=2)
        _close_turn(session, later)
        new = _turn(session, group, program_id, rotation=2, position=1)
        next_turn = _turn(session, group, program_id, rotation=2, position=2)
        for turn in (first, later):
            assert group_penalty_for_cycle(
                session, cycle_id=turn.cycle_id, group_id=group.group_id
            ) == (1, 10_000)
        for turn in (new, next_turn):
            assert group_penalty_for_cycle(
                session, cycle_id=turn.cycle_id, group_id=group.group_id
            ) == (2, 12_345)
        journal_count = session.scalar(select(func.count()).select_from(FinanceJournalBatch))

    assert run_group_penalty_assessments(pg_engine, limit=15) == 8
    assert run_group_penalty_assessments(pg_engine, limit=15) == 0
    with Session(pg_engine) as session:
        for turn, expected in (
            (first, (1, 10_000)),
            (later, (1, 10_000)),
            (new, (2, 12_345)),
            (next_turn, (2, 12_345)),
        ):
            for obligation_id in turn.obligation_ids:
                assessment = session.get(FinanceGroupPenaltyAssessment, obligation_id)
                assert (
                    assessment is not None
                    and (assessment.policy_version, assessment.amount_minor) == expected
                )
        legacy = session.get(FinanceGroupPenaltyAssessment, group.assessment_id)
        assert legacy is not None and (legacy.policy_version, legacy.amount_minor) == (1, 10_000)
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == journal_count
        )


@pytest.mark.postgres
def test_penalty_publication_rechecks_a_prior_substitute_membership(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    policy_path: str,
) -> None:
    group = group_waiver
    review, terms = _propose(setup, policy_path, group.proposer)
    for actor, seat in ((group.replacement_one, "chairperson"), (group.beneficiary, "secretary")):
        accepted = setup.client.post(
            f"{review}/approve", json=_ballot(terms, seat), headers=_key(actor)
        )
        assert accepted.status_code == 200, accepted.text
    with Session(pg_engine) as session, session.begin():
        session.execute(
            update(Membership)
            .where(Membership.id == group.replacement_one[2])
            .values(expires_at=func.clock_timestamp())
        )
    denied = setup.client.post(
        f"{review}/approve", json=_ballot(terms, "treasurer"), headers=_key(group.treasurer)
    )
    assert (
        denied.status_code == 409
        and denied.json()["error"]["code"] == "finance_group_penalty_policy_vote_stale"
    )
    assert setup.client.get(policy_path, headers=group.proposer[0]).json()["version"] == 1


@pytest.mark.postgres
def test_waiting_rotation_seals_the_inflight_publication_after_it_commits(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    policy_path: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    group = group_waiver
    review, terms = _propose(setup, policy_path, group.proposer)
    for actor, seat in ((group.replacement_one, "chairperson"), (group.beneficiary, "secretary")):
        accepted = setup.client.post(
            f"{review}/approve", json=_ballot(terms, seat), headers=_key(actor)
        )
        assert accepted.status_code == 200, accepted.text

    publisher: Queue[int] = Queue()
    release = Event()
    original = finance_group_penalty_policy._view

    def hold_publication(
        session: Session,
        proposal: FinanceGroupPenaltyPolicyProposal,
        votes: list[FinanceGroupPenaltyPolicyVote],
    ) -> finance_group_penalty_policy.GroupPenaltyProposalView:
        receipt = original(session, proposal, votes)
        if receipt.state == "published":
            publisher.put(session.execute(select(func.pg_backend_pid())).scalar_one())
            assert release.wait(timeout=15)
        return receipt

    def seal() -> TurnFixture:
        with Session(pg_engine) as session, session.begin():
            program_id = _program(session, group).id
            return _turn(session, group, program_id, rotation=1, position=1)

    monkeypatch.setattr(finance_group_penalty_policy, "_view", hold_publication)
    with ThreadPoolExecutor(max_workers=2) as executor:
        publication = executor.submit(
            setup.client.post,
            f"{review}/approve",
            json=_ballot(terms, "treasurer"),
            headers=_key(group.treasurer),
        )
        pid = publisher.get(timeout=10)
        waiting_turn = executor.submit(seal)
        try:
            with Session(pg_engine) as observer:
                _wait_for_lock(observer, pid, locktype="advisory")
        finally:
            release.set()
        published = publication.result(timeout=10)
        turn = waiting_turn.result(timeout=10)
    assert published.status_code == 200, published.text
    with Session(pg_engine) as session:
        assert group_penalty_for_cycle(
            session, cycle_id=turn.cycle_id, group_id=group.group_id
        ) == (2, 12_345)


@pytest.mark.postgres
def test_policy_retry_releases_member_locks_for_next_program_in_scheduler_batch(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    policy_path: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    group = group_waiver
    review, terms = _propose(setup, policy_path, group.proposer)
    endpoint = f"{review}/approve"
    for actor, seat in ((group.replacement_one, "chairperson"), (group.beneficiary, "secretary")):
        accepted = setup.client.post(endpoint, json=_ballot(terms, seat), headers=_key(actor))
        assert accepted.status_code == 200, accepted.text
    ballot, headers = _ballot(terms, "treasurer"), _key(group.treasurer)

    first_rotation_sealed = Event()
    start_next_program = Event()
    proceed_with_policy = Event()
    publisher: Queue[int] = Queue()
    original = finance_group_penalty_policy._require_policy_write_lock

    def coordinate_policy(session: Session, group_id: UUID) -> None:
        if not proceed_with_policy.is_set():
            publisher.put(session.execute(select(func.pg_backend_pid())).scalar_one())
            assert proceed_with_policy.wait(timeout=15)
        original(session, group_id)

    def prepare_batch() -> tuple[TurnFixture, TurnFixture]:
        with Session(pg_engine) as session, session.begin():
            first = _turn(session, group, _program(session, group).id, rotation=1, position=1)
            first_rotation_sealed.set()
            assert start_next_program.wait(timeout=15)
            next_program = _program(session, group).id
            # Recurrence locks the roster and queued candidates before admitting a new rotation.
            members = (group.observer, group.replacement_two, group.treasurer)
            lock_enrollment_members(
                session,
                membership_ids=[member[2] for member in members],
                identity_ids=[member[1] for member in members],
            )
            second = _turn(session, group, next_program, rotation=1, position=1)
            return first, second

    monkeypatch.setattr(
        finance_group_penalty_policy, "_require_policy_write_lock", coordinate_policy
    )
    with ThreadPoolExecutor(max_workers=2) as executor:
        batch = executor.submit(prepare_batch)
        try:
            assert first_rotation_sealed.wait(timeout=10)
            attempted = executor.submit(setup.client.post, endpoint, json=ballot, headers=headers)
            publisher_pid = publisher.get(timeout=10)
            start_next_program.set()
            with Session(pg_engine) as observer:
                _wait_for_lock(observer, publisher_pid)
        finally:
            start_next_program.set()
            proceed_with_policy.set()
        deferred = attempted.result(timeout=10)
        turns = batch.result(timeout=10)
    assert deferred.status_code == 409, deferred.text
    assert deferred.json()["error"]["code"] == "finance_group_penalty_policy_scope_busy"

    published = setup.client.post(endpoint, json=ballot, headers=headers)
    assert published.status_code == 200, published.text
    assert published.json()["state"] == "published"
    with Session(pg_engine) as session:
        for turn in turns:
            assert group_penalty_for_cycle(
                session, cycle_id=turn.cycle_id, group_id=group.group_id
            ) == (1, 10_000)
        assert session.scalar(select(func.count()).select_from(FinanceGroupPenaltyPolicyVote)) == 3
        assert (
            session.scalar(select(func.count()).select_from(FinanceGroupPenaltyPolicyVersion)) == 1
        )


@pytest.mark.postgres
def test_policy_migration_downgrade_refuses_immutable_group_history(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    policy_path: str,
) -> None:
    config = migration_config()
    revision = ScriptDirectory.from_config(config).get_revision("0112_group_mgr_penalty_policy")
    assert revision is not None and isinstance(revision.down_revision, str)
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, revision.down_revision)
        command.upgrade(config, "head")
    path, terms = _propose(setup, policy_path, group_waiver.proposer)
    with pytest.raises(RuntimeError, match="must be retained"), pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, revision.down_revision)
    persisted = setup.client.get(path, headers=group_waiver.proposer[0])
    assert persisted.status_code == 200 and persisted.json()["terms_digest"] == terms


@pytest.mark.postgres
@pytest.mark.parametrize("expires", ["membership", "session"])
def test_penalty_read_reauthorizes_after_membership_lock_wait(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    policy_path: str,
    expires: str,
) -> None:
    actor = group_waiver.proposer
    review, _ = _propose(setup, policy_path, actor)
    with Session(pg_engine) as session, session.begin():
        expiry = session.execute(select(func.clock_timestamp())).scalar_one() + timedelta(seconds=4)
        if expires == "membership":
            session.execute(
                update(Membership).where(Membership.id == actor[2]).values(expires_at=expiry)
            )
        else:
            session.execute(
                update(IdentitySession)
                .where(IdentitySession.user_id == actor[1])
                .values(expires_at=expiry)
            )

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as session, session.begin():
            session.execute(
                select(Membership.id).where(Membership.id == actor[2]).with_for_update()
            ).scalar_one()
            holder = session.execute(select(func.pg_backend_pid())).scalar_one()
            request = executor.submit(
                setup.client.get,
                review if expires == "membership" else policy_path,
                headers=actor[0],
            )
            _wait_for_lock(session, holder)
            assert session.execute(select(func.clock_timestamp())).scalar_one() < expiry
            deadline = monotonic() + 6
            while session.execute(select(func.clock_timestamp())).scalar_one() < expiry:
                assert monotonic() < deadline
                sleep(0.02)
        result = request.result(timeout=10)
    assert result.status_code == (403 if expires == "membership" else 401), result.text
    assert "amount_minor" not in result.json()


@pytest.mark.postgres
def test_simultaneous_seat_approvals_publish_one_current_policy_without_deadlock(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    policy_path: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    group = group_waiver
    review, terms = _propose(setup, policy_path, group.proposer)
    endpoint = f"{review}/approve"
    first = setup.client.post(
        endpoint, json=_ballot(terms, "chairperson"), headers=_key(group.replacement_one)
    )
    assert first.status_code == 200, first.text
    at_proposal_lock = Barrier(2)
    original = finance_group_penalty_policy._proposal

    def sync_proposal(
        session: Session,
        group_id: UUID,
        proposal_id: UUID,
        *,
        lock: bool = False,
    ) -> FinanceGroupPenaltyPolicyProposal:
        if lock:
            at_proposal_lock.wait(timeout=10)
        return original(session, group_id, proposal_id, lock=lock)

    monkeypatch.setattr(finance_group_penalty_policy, "_proposal", sync_proposal)
    # These requests must reach the command concurrently through distinct socket peer budgets.
    with (
        TestClient(setup.client.app, client=("192.0.2.10", 50100)) as secretary,
        TestClient(setup.client.app, client=("192.0.2.11", 50101)) as treasurer,
        ThreadPoolExecutor(max_workers=2) as executor,
    ):
        peers = [
            executor.submit(client.post, endpoint, json=_ballot(terms, seat), headers=_key(actor))
            for client, seat, actor in (
                (secretary, "secretary", group.beneficiary),
                (treasurer, "treasurer", group.treasurer),
            )
        ]
        responses = [peer.result(timeout=15) for peer in peers]
    assert [response.status_code for response in responses] == [200, 200], [
        response.text for response in responses
    ]
    assert sorted(response.json()["state"] for response in responses) == ["pending", "published"]
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(FinanceGroupPenaltyPolicyVersion)) == 1
        )
        assert session.scalar(select(func.count()).select_from(FinanceGroupPenaltyPolicyVote)) == 3


@pytest.mark.postgres
def test_policy_vote_releases_identity_locks_when_initial_roster_holds_membership(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    policy_path: str,
) -> None:
    group = group_waiver
    review, terms = _propose(setup, policy_path, group.proposer)
    endpoint = f"{review}/approve"
    ballot, headers = _ballot(terms, "secretary"), _key(group.beneficiary)

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as session, session.begin():
            session.execute(
                select(Membership.id).where(Membership.id == group.treasurer[2]).with_for_update()
            ).scalar_one()
            attempted = executor.submit(setup.client.post, endpoint, json=ballot, headers=headers)
            denied = attempted.result(timeout=10)
            assert (
                denied.status_code == 409
                and denied.json()["error"]["code"] == "finance_group_penalty_policy_scope_busy"
            )
    accepted = setup.client.post(endpoint, json=ballot, headers=headers)
    assert accepted.status_code == 200 and accepted.json()["approved_offices"] == ["secretary"]


@pytest.mark.postgres
@pytest.mark.parametrize("legacy", [False, True])
def test_cancelled_opening_retry_preserves_original_policy_and_nonfirst_opening_seals(
    setup: Setup,
    pg_engine: Engine,
    group_waiver: GroupFixture,
    policy_path: str,
    legacy: bool,
) -> None:
    group = group_waiver
    config = migration_config()
    if legacy:
        revision = ScriptDirectory.from_config(config).get_revision("0112_group_mgr_penalty_policy")
        assert revision is not None and isinstance(revision.down_revision, str)
        with pg_engine.begin() as connection:
            config.attributes["connection"] = connection
            command.downgrade(config, revision.down_revision)
    with Session(pg_engine) as session, session.begin():
        original_program = _program(session, group).id
        original = _turn(session, group, original_program, rotation=1, position=1)
        round_row = session.get(MerryGoRoundRound, original.round_id)
        cycle = session.get(ContributionCycle, original.cycle_id)
        assert round_row is not None and cycle is not None
        round_row.state = "cancelled"
        cycle.state = "expired"
    if legacy:
        with pg_engine.begin() as connection:
            config.attributes["connection"] = connection
            command.upgrade(config, "head")

    review, terms = _propose(setup, policy_path, group.proposer)
    for actor, seat in (
        (group.replacement_one, "chairperson"),
        (group.beneficiary, "secretary"),
        (group.treasurer, "treasurer"),
    ):
        accepted = setup.client.post(
            f"{review}/approve", json=_ballot(terms, seat), headers=_key(actor)
        )
        assert accepted.status_code == 200, accepted.text
    assert accepted.json()["state"] == "published"

    with Session(pg_engine) as session, session.begin():
        retry = _turn(session, group, original_program, rotation=1, position=1, cycle_number=2)
        earlier = session.get(FinanceGroupPenaltyRotationPolicy, (original_program, 1))
        if legacy:
            assert earlier is None
        else:
            assert earlier is not None and earlier.first_round_id == original.round_id
            assert earlier.policy_proposal_id is None
        assert group_penalty_for_cycle(
            session, cycle_id=retry.cycle_id, group_id=group.group_id
        ) == (1, 10_000)

        new_program = _program(session, group).id
        alternate_opening = _turn(
            session, group, new_program, rotation=1, position=2, cycle_number=1
        )
        later_first_position = _turn(
            session, group, new_program, rotation=1, position=1, cycle_number=2
        )
        snapshot = session.get(FinanceGroupPenaltyRotationPolicy, (new_program, 1))
        assert snapshot is not None and snapshot.first_round_id == alternate_opening.round_id
        assert snapshot.policy_proposal_id == UUID(review.split("/")[-1])
        for turn in (alternate_opening, later_first_position):
            assert group_penalty_for_cycle(
                session, cycle_id=turn.cycle_id, group_id=group.group_id
            ) == (2, 12_345)
