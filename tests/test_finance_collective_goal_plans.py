"""G06 business-plan authority and append-only evidence without a money command."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from io import BytesIO
from secrets import token_bytes, token_urlsafe
from time import monotonic, sleep
from uuid import UUID

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from conftest import downgrade_migration_step, migration_config
from fastapi.testclient import TestClient
from PIL import Image
from sqlalchemy import Engine, func, inspect, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.collective_goal_models import (
    CollectiveGoalPlan,
    CollectiveGoalPlanVote,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionPayout,
    ContributionProgram,
)
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.organizations.models import (
    AdminAssignment,
    ExecutiveAppointment,
    Membership,
    Organization,
)
from uvse_api.infrastructure.outbox.models import OutboxEvent

type Member = tuple[dict[str, str], UUID, UUID]


@dataclass(frozen=True, slots=True)
class Case:
    goal_id: UUID
    organization_id: UUID
    kind: str
    reviewer: dict[str, str]
    wrong_reviewer: dict[str, str]
    proposer: Member
    secretary: Member
    beneficiary: Member
    alternate: Member
    second_alternate: Member
    linked: Member
    outsider: Member
    person_id: UUID

    @property
    def path(self) -> str:
        return f"/api/v1/client/grow/collective-goals/{self.goal_id}/business-plans"

    @property
    def admin_path(self) -> str:
        return f"/api/v1/admin/grow/collective-goals/{self.goal_id}/business-plans/current"


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


def _previous_revision(config: Config) -> str:
    revision = ScriptDirectory.from_config(config).get_revision("0116_collective_goal_plan")
    assert revision is not None and isinstance(revision.down_revision, str)
    return revision.down_revision


def _case(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    *,
    kind: str,
    organization_beneficiary: bool = False,
    email_domain: str = "example.test",
) -> Case:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    reviewer_role = "group_leader" if kind == "group" else "cbo_admin"
    organization_id = setup.group_id if kind == "group" else setup.cbo_id
    reviewer, assignment_id = kyc_reviewer(
        pg_engine,
        role=reviewer_role,
        organization_id=organization_id,
        kind=kind,
        email=f"collective-plan-reviewer@{email_domain}",
    )
    wrong_reviewer, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin" if kind == "group" else "group_leader",
        organization_id=setup.cbo_id if kind == "group" else setup.group_id,
        kind="cbo" if kind == "group" else "group",
    )
    names = ("chair", "secretary", "beneficiary", "alternate", "second", "linked", "outsider")
    members = []
    for name in names:
        if kind == "group":
            group_id = None if name == "outsider" else setup.group_id
        else:
            # A formal CBO office may be held by a Group member. An ordinary
            # Group member cannot substitute for a CBO seat.
            group_id = setup.group_id if name in {"secretary", "outsider"} else None
        member = _seed_contribution_client_member(
            setup, pg_engine, group_id=group_id, email=f"plan-{name}@{email_domain}"
        )
        _add_recent_totp_proof(pg_engine, member[0])
        members.append(member)
    now = datetime.now(UTC)
    with Session(pg_engine) as session, session.begin():
        assignment = session.get(AdminAssignment, assignment_id)
        assert assignment is not None
        for office, member in zip(
            ("chairperson", "secretary", "treasurer"), members[:3], strict=True
        ):
            session.add(
                ExecutiveAppointment(
                    membership_id=member[2],
                    member_user_id=member[1],
                    organization_id=organization_id,
                    organization_kind=kind,
                    office=office,
                    appointed_at=now,
                    appointed_by=assignment.user_id,
                )
            )
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        session.add_all(
            [
                IdentityPersonBinding(person_id=person.id, identity_id=members[index][1])
                for index in (0, 5)
            ]
        )
        goal = ContributionProgram(
            owner_type="organization",
            owner_organization_id=organization_id,
            scope_organization_id=organization_id,
            initiator_identity_id=members[0][1],
            program_type="organization_goal",
            funding_mode="fixed_total",
            title="Collective business plan",
            beneficiary_type="organization" if organization_beneficiary else "member",
            beneficiary_identity_id=None if organization_beneficiary else members[2][1],
            beneficiary_organization_id=organization_id if organization_beneficiary else None,
            proposed_target_minor=100_000,
            state="active",
            version=2,
            approved_by=assignment.user_id,
            approved_at=now,
        )
        session.add(goal)
        session.flush()
        goal_id, person_id = goal.id, person.id
    return Case(
        goal_id,
        organization_id,
        kind,
        reviewer,
        wrong_reviewer,
        members[0],
        members[1],
        members[2],
        members[3],
        members[4],
        members[5],
        members[6],
        person_id,
    )


def _image(image_format: str = "PNG", *, width: int = 8) -> bytes:
    buffer = BytesIO()
    with Image.frombytes("RGB", (width, width), token_bytes(width * width * 3)) as image:
        image.save(buffer, format=image_format)
    return buffer.getvalue()


def _upload_evidence(
    setup: Setup, path: str, headers: dict[str, str], *, content: bytes | None = None
) -> dict[str, str]:
    upload = setup.client.post(
        f"{path}/evidence",
        headers={**headers, "Content-Type": "image/png"},
        content=content if content is not None else _image(),
    )
    assert upload.status_code == 201, upload.text
    return {
        "reference_id": str(upload.json()["reference_id"]),
        "sha256": str(upload.json()["sha256"]),
    }


def _proposal(
    setup: Setup,
    case: Case,
    *,
    evidence: list[dict[str, str]] | None = None,
) -> dict[str, object]:
    day = datetime.now(UTC).date()
    return {
        "expected_goal_version": 2,
        "expected_plan_revision": 0,
        "purpose": "Equipment for a shared “repair” room",
        "objective": 'Open the community room and buy the workshop’s "listed" equipment.',
        "budget_minor": "96000",
        "starts_on": day.isoformat(),
        "ends_on": (day + timedelta(days=40)).isoformat(),
        "evidence_refs": evidence
        if evidence is not None
        else [
            _upload_evidence(setup, case.path, case.proposer[0]),
            _upload_evidence(setup, case.path, case.proposer[0]),
        ],
    }


@pytest.mark.postgres
@pytest.mark.parametrize("kind", ["group", "cbo"])
def test_collective_plan_binds_three_current_independent_exact_scope_votes(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind=kind)
    proposal = _proposal(setup, case)
    assert (
        setup.client.post(case.path, headers=_key(case.reviewer), json=proposal).status_code == 401
    )
    assert setup.client.post(
        case.path, headers=_key(case.outsider[0]), json=proposal
    ).status_code in (403, 404)
    denied_evidence = setup.client.post(
        case.path,
        headers=_key(case.proposer[0]),
        json={
            **proposal,
            "evidence_refs": [{"reference_id": "https://invalid.test", "sha256": "a" * 64}],
        },
    )
    assert denied_evidence.status_code == 422, denied_evidence.text
    keys = _key(case.proposer[0])
    opened = setup.client.post(case.path, headers=keys, json=proposal)
    assert opened.status_code == 201, opened.text
    receipt = opened.json()
    replay = setup.client.post(case.path, headers=keys, json=proposal)
    assert replay.status_code == 201 and replay.json() == receipt
    changed = setup.client.post(case.path, headers=keys, json={**proposal, "budget_minor": "97000"})
    assert changed.status_code == 409, changed.text
    assert setup.client.get(case.admin_path, headers=case.wrong_reviewer).status_code == 403
    assert setup.client.get(case.admin_path, headers=case.proposer[0]).status_code == 401
    assert setup.client.get(f"{case.path}/current", headers=case.outsider[0]).status_code == 404
    details = setup.client.get(case.admin_path, headers=case.reviewer)
    assert details.status_code == 200, details.text
    assert details.headers["cache-control"] == "no-store"
    plan = details.json()
    assert plan["governance_state"] == "pending_governance"
    assert plan["organization_id"] == str(case.organization_id)
    assert plan["organization_kind"] == kind
    assert plan["goal_target_minor"] == "100000" and plan["budget_minor"] == "96000"
    assert plan["beneficiary_identity_id"] == str(case.beneficiary[1])
    assert plan["beneficiary_membership_id"] == str(case.beneficiary[2])

    ballot_path = f"{case.path}/{receipt['plan_id']}/votes"
    ballot = {
        "office": "chairperson",
        "decision": "approve",
        "terms_digest": receipt["terms_digest"],
    }
    for member in (case.proposer, case.linked, case.secretary, case.outsider):
        denied = setup.client.post(ballot_path, headers=_key(member[0]), json=ballot)
        assert denied.status_code in (403, 404), denied.text
    assert (
        setup.client.post(ballot_path, headers=_key(case.reviewer), json=ballot).status_code == 401
    )
    bad_terms = setup.client.post(
        ballot_path, headers=_key(case.alternate[0]), json={**ballot, "terms_digest": "f" * 64}
    )
    assert bad_terms.status_code == 409, bad_terms.text

    ballot_key = _key(case.alternate[0])
    voted = setup.client.post(ballot_path, headers=ballot_key, json=ballot)
    assert voted.status_code == 200, voted.text
    assert setup.client.post(ballot_path, headers=ballot_key, json=ballot).json() == voted.json()
    changing_vote = setup.client.post(
        ballot_path, headers=ballot_key, json={**ballot, "decision": "decline"}
    )
    assert changing_vote.status_code == 409, changing_vote.text
    duplicate_person = setup.client.post(
        ballot_path, headers=_key(case.alternate[0]), json={**ballot, "office": "treasurer"}
    )
    assert duplicate_person.status_code == 409, duplicate_person.text
    assert duplicate_person.json()["error"]["code"] == "finance_collective_goal_duplicate_person"
    beneficiary = setup.client.post(
        ballot_path, headers=_key(case.beneficiary[0]), json={**ballot, "office": "treasurer"}
    )
    assert beneficiary.status_code == 403, beneficiary.text
    for member, office in ((case.secretary, "secretary"), (case.second_alternate, "treasurer")):
        signed = setup.client.post(
            ballot_path, headers=_key(member[0]), json={**ballot, "office": office}
        )
        assert signed.status_code == 200, signed.text
    complete = setup.client.get(case.admin_path, headers=case.reviewer)
    assert complete.status_code == 200, complete.text
    assert complete.json()["governance_state"] == "business_approved"
    assert complete.json()["approved_offices"] == ["chairperson", "secretary", "treasurer"]
    assert (
        setup.client.post(case.admin_path, headers=_key(case.reviewer), json={}).status_code == 405
    )

    with Session(pg_engine) as session, session.begin():
        plan_id = UUID(receipt["plan_id"])
        votes = session.scalars(
            select(CollectiveGoalPlanVote).where(CollectiveGoalPlanVote.plan_id == plan_id)
        ).all()
        assert {vote.voter_id for vote in votes} == {
            case.alternate[1],
            case.secretary[1],
            case.second_alternate[1],
        }
        audit_count = session.scalar(
            select(func.count())
            .select_from(AuditRecord)
            .join(OutboxEvent, OutboxEvent.audit_record_id == AuditRecord.id)
            .where(AuditRecord.resource_id == plan_id, AuditRecord.scope_id == case.organization_id)
        )
        assert audit_count == 4
        for model in (FinanceJournalBatch, FinanceHold, ContributionPayout):
            assert session.scalar(select(func.count()).select_from(model)) == 0
        with pytest.raises(DBAPIError, match="Collective goal business evidence is immutable"):
            with session.begin_nested():
                session.execute(
                    update(CollectiveGoalPlan)
                    .where(CollectiveGoalPlan.id == plan_id)
                    .values(budget_minor=1)
                )
        session.add(IdentityPersonBinding(person_id=case.person_id, identity_id=case.alternate[1]))
    stale = setup.client.get(case.admin_path, headers=case.reviewer)
    assert stale.status_code == 200 and stale.json()["governance_state"] == "stale"
    assert setup.client.post(ballot_path, headers=ballot_key, json=ballot).status_code == 409

    def revise(budget: str) -> int:
        response = setup.client.post(
            case.path,
            headers=_key(case.proposer[0]),
            json={**proposal, "expected_plan_revision": 1, "budget_minor": budget},
        )
        return response.status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(revise, ("90000", "91000"))) == [201, 409]
    revised = setup.client.get(case.admin_path, headers=case.reviewer).json()
    assert revised["revision"] == 2 and revised["terms_digest"] != receipt["terms_digest"]
    assert revised["governance_state"] == "pending_governance" and revised["approved_offices"] == []
    assert setup.client.post(ballot_path, headers=ballot_key, json=ballot).status_code == 404

    with (
        pytest.raises(RuntimeError, match="Collective goal business evidence must be retained"),
        pg_engine.begin() as connection,
    ):
        downgrade_migration_step(connection, "0116_collective_goal_plan")


@pytest.mark.postgres
def test_empty_collective_goal_plan_migration_round_trip(pg_engine: Engine) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, _previous_revision(config))
        assert not inspect(connection).has_table("uvse_finance_collective_goal_plan")
        command.upgrade(config, "head")
        assert inspect(connection).has_table("uvse_finance_collective_goal_plan_vote")


def _open_test_plan(setup: Setup, case: Case) -> tuple[str, str]:
    response = setup.client.post(
        case.path, headers=_key(case.proposer[0]), json=_proposal(setup, case)
    )
    assert response.status_code == 201, response.text
    receipt = response.json()
    return f"{case.path}/{receipt['plan_id']}/votes", str(receipt["terms_digest"])


def _wait_for_workers(blocker: Session, *, count: int, fragment: str = "") -> None:
    deadline = monotonic() + 5
    while monotonic() < deadline:
        blocker.execute(text("SELECT pg_stat_clear_snapshot()"))
        waiting = blocker.execute(
            text(
                "WITH RECURSIVE waiting(pid) AS ("
                "  SELECT pg_backend_pid() UNION "
                "  SELECT activity.pid FROM pg_stat_activity activity JOIN waiting parent "
                "    ON parent.pid = ANY(pg_blocking_pids(activity.pid)) "
                "  WHERE activity.datname = current_database()"
                ") SELECT count(*) FROM waiting JOIN pg_stat_activity USING (pid) "
                "WHERE waiting.pid <> pg_backend_pid() AND strpos(query, :fragment) > 0"
            ),
            {"fragment": fragment},
        ).scalar_one()
        if waiting == count:
            return
        sleep(0.025)
    pytest.fail("Governance command did not reach the expected PostgreSQL lock")


@pytest.mark.postgres
def test_collective_goal_peer_votes_and_duplicate_retries_share_ordered_locks(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind="group", organization_beneficiary=True)
    path, digest = _open_test_plan(setup, case)

    def vote(client: TestClient, headers: dict[str, str], office: str) -> dict[str, object]:
        response = client.post(
            path,
            headers=headers,
            json={"office": office, "decision": "approve", "terms_digest": digest},
        )
        assert response.status_code == 200, response.text
        result: dict[str, object] = response.json()
        return result

    secretary_key = _key(case.secretary[0])
    # Use separate socket peers so the real peer budget cannot serialize both votes
    # and conceal a governance lock inversion.
    with (
        ThreadPoolExecutor(max_workers=2) as executor,
        closing(TestClient(setup.client.app, client=("198.51.100.11", 50000))) as peer,
    ):
        with Session(pg_engine) as blocker, blocker.begin():
            first_identity = min(case.proposer[1], case.secretary[1], case.beneficiary[1])
            blocker.execute(
                select(Identity.id).where(Identity.id == first_identity).with_for_update()
            )
            first = executor.submit(vote, setup.client, secretary_key, "secretary")
            second = executor.submit(vote, peer, _key(case.beneficiary[0]), "treasurer")
            _wait_for_workers(blocker, count=2, fragment="uvse_identity")
        secretary_vote = first.result(timeout=10)
        assert second.result(timeout=10)["office"] == "treasurer"
        duplicates = [
            executor.submit(vote, client, secretary_key, "secretary")
            for client in (setup.client, peer)
        ]
        assert all(future.result(timeout=10) == secretary_vote for future in duplicates)
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(CollectiveGoalPlanVote)) == 2


@pytest.mark.postgres
@pytest.mark.parametrize("replay", [False, True], ids=["write", "receipt"])
def test_collective_goal_rolls_back_if_prior_authority_expires_during_trailing_wait(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, replay: bool
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind="group", organization_beneficiary=True)
    path, digest = _open_test_plan(setup, case)
    secretary = _key(case.secretary[0])
    secretary_body = {"office": "secretary", "decision": "approve", "terms_digest": digest}
    prior = setup.client.post(path, headers=secretary, json=secretary_body)
    assert prior.status_code == 200, prior.text

    treasurer = _key(case.beneficiary[0])
    treasurer_body = {**secretary_body, "office": "treasurer"}
    if replay:
        earlier = setup.client.post(path, headers=treasurer, json=treasurer_body)
        assert earlier.status_code == 200, earlier.text
    with Session(pg_engine) as session, session.begin():
        expires_at = session.execute(select(func.clock_timestamp())).scalar_one() + timedelta(
            seconds=7
        )
        member = session.get(Membership, case.secretary[2])
        assert member is not None
        member.expires_at = expires_at

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as blocker, blocker.begin():
            if replay:
                key_digest = sha256(treasurer["Idempotency-Key"].encode()).hexdigest()
                operation = "finance.collective_goal.plan.vote"
                material = f"{case.beneficiary[1]}:{operation}:{key_digest}".encode()
                lock_id = int.from_bytes(sha256(material).digest()[:8], "big", signed=True)
                blocker.execute(select(func.pg_advisory_xact_lock(lock_id)))
                statement = "pg_advisory_xact_lock"
            else:
                blocker.execute(text(f"LOCK TABLE {OutboxEvent.__tablename__} IN SHARE MODE"))
                statement = f"INSERT INTO {OutboxEvent.__tablename__}"
            future = executor.submit(
                setup.client.post, path, headers=treasurer, json=treasurer_body
            )
            _wait_for_workers(blocker, count=1, fragment=statement)
            assert blocker.execute(select(func.clock_timestamp())).scalar_one() < expires_at
            deadline = monotonic() + 9
            while blocker.execute(select(func.clock_timestamp())).scalar_one() < expires_at:
                assert monotonic() < deadline
                sleep(0.03)
        result = future.result(timeout=10)
    assert result.status_code == 409, result.text
    assert result.json()["error"]["code"] == "finance_collective_goal_plan_stale"
    with Session(pg_engine) as session:
        vote_count = 2 if replay else 1
        assert (
            session.scalar(select(func.count()).select_from(CollectiveGoalPlanVote)) == vote_count
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .join(OutboxEvent, OutboxEvent.audit_record_id == AuditRecord.id)
                .where(AuditRecord.resource_type == "finance_collective_goal_plan")
            )
            == vote_count + 1
        )


@pytest.mark.postgres
def test_cbo_governance_waits_for_appointed_members_child_group_ancestry(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind="cbo", organization_beneficiary=True)
    path, digest = _open_test_plan(setup, case)
    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as blocker, blocker.begin():
            child = blocker.scalar(
                select(Organization).where(Organization.id == setup.group_id).with_for_update()
            )
            assert child is not None
            future = executor.submit(
                setup.client.post,
                path,
                headers=_key(case.secretary[0]),
                json={"office": "secretary", "decision": "approve", "terms_digest": digest},
            )
            _wait_for_workers(blocker, count=1, fragment="uvse_organization")
            child.state = "inactive"
            child.version += 1
        response = future.result(timeout=10)
    assert response.status_code in (403, 404, 409), response.text
    current = setup.client.get(case.admin_path, headers=case.reviewer)
    assert current.status_code == 200 and current.json()["governance_state"] == "stale"
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(CollectiveGoalPlanVote)) == 0
