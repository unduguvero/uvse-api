"""G06 business-plan authority and append-only evidence without a money command."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from secrets import token_urlsafe
from uuid import UUID

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from conftest import migration_config
from fastapi import FastAPI
from sqlalchemy import Engine, func, inspect, select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import application, finance_requests
from uvse_api.api.journeys.finance_collective_goal_plans import router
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
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.organizations.models import AdminAssignment, ExecutiveAppointment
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


def _case(setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, *, kind: str) -> Case:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    app = setup.client.app
    assert isinstance(app, FastAPI)
    if not any(
        getattr(route, "path", None)
        == "/api/v1/client/grow/collective-goals/{goal_id}/business-plans"
        for route in app.routes
    ):
        app.include_router(router, prefix="/api/v1")

    reviewer_role = "group_leader" if kind == "group" else "cbo_admin"
    organization_id = setup.group_id if kind == "group" else setup.cbo_id
    reviewer, assignment_id = kyc_reviewer(
        pg_engine, role=reviewer_role, organization_id=organization_id, kind=kind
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
            setup, pg_engine, group_id=group_id, email=f"plan-{name}@example.test"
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
            beneficiary_type="member",
            beneficiary_identity_id=members[2][1],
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


def _proposal() -> dict[str, object]:
    day = datetime.now(UTC).date()
    return {
        "expected_goal_version": 2,
        "expected_plan_revision": 0,
        "purpose": "Equipment for a shared “repair” room",
        "objective": 'Open the community room and buy the workshop’s "listed" equipment.',
        "budget_minor": "96000",
        "starts_on": day.isoformat(),
        "ends_on": (day + timedelta(days=40)).isoformat(),
        "evidence_refs": [
            {"reference_id": "f86141f1-3ee9-46c3-8d20-ae502970af07", "sha256": "a" * 64},
            {"reference_id": "dde141f1-3ee9-46c3-8d20-ae502970af07", "sha256": "b" * 64},
        ],
    }


@pytest.mark.postgres
@pytest.mark.parametrize("kind", ["group", "cbo"])
def test_collective_plan_binds_three_current_independent_exact_scope_votes(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind=kind)
    proposal = _proposal()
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
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, _previous_revision(config))


@pytest.mark.postgres
def test_empty_collective_goal_plan_migration_round_trip(pg_engine: Engine) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, _previous_revision(config))
        assert not inspect(connection).has_table("uvse_finance_collective_goal_plan")
        command.upgrade(config, "head")
        assert inspect(connection).has_table("uvse_finance_collective_goal_plan_vote")
