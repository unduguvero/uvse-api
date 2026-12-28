"""Evidence-bound collective installments reserve budget without moving value."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import timedelta
from hashlib import sha256
from time import monotonic, sleep
from uuid import uuid4

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from conftest import downgrade_migration_step, migration_config
from fastapi.testclient import TestClient
from httpx2 import Response
from sqlalchemy import Engine, func, inspect, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_collective_goal_plans import (
    Case,
    _case,
    _image,
    _key,
    _proposal,
    _upload_evidence,
    _wait_for_workers,
)
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.collective_installment_models import (
    CollectiveGoalInstallment,
    CollectiveGoalInstallmentDecision,
)
from uvse_api.domains.finance.contribution_programs.models import ContributionPayout
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.organizations.models import AdminAssignment
from uvse_api.infrastructure.outbox.models import OutboxEvent


def _previous(config: Config) -> str:
    revision = ScriptDirectory.from_config(config).get_revision("0120_collective_installments")
    assert revision is not None and isinstance(revision.down_revision, str)
    return revision.down_revision


def _propose(setup: Setup, case: Case, *, prior: int = 0) -> dict[str, object]:
    response = setup.client.post(
        case.path,
        headers=_key(case.proposer[0]),
        json={**_proposal(setup, case), "expected_plan_revision": prior},
    )
    assert response.status_code == 201, response.text
    result: dict[str, object] = response.json()
    return result


def _approve_business_plan(setup: Setup, case: Case, receipt: dict[str, object]) -> None:
    for member, office in (
        (case.alternate, "chairperson"),
        (case.secretary, "secretary"),
        (case.second_alternate, "treasurer"),
    ):
        vote = setup.client.post(
            f"{case.path}/{receipt['plan_id']}/votes",
            headers=_key(member[0]),
            json={"office": office, "decision": "approve", "terms_digest": receipt["terms_digest"]},
        )
        assert vote.status_code == 200, vote.text


def _request_path(case: Case, plan: dict[str, object]) -> str:
    return f"{case.path}/{plan['plan_id']}/installments"


def _admin(path: str) -> str:
    return path.replace("/client/", "/admin/", 1)


def _body(
    plan: dict[str, object],
    amount: int,
    evidence: dict[str, str] | None = None,
) -> dict[str, object]:
    if evidence is None:
        invalid_ref = uuid4()
        evidence = {
            "reference_id": str(invalid_ref),
            "sha256": sha256(invalid_ref.bytes).hexdigest(),
        }
    return {
        "expected_plan_revision": plan["revision"],
        "plan_terms_digest": plan["terms_digest"],
        "amount_minor": str(amount),
        "purpose": "Approved equipment “delivery” — tranche based on the signed quote.",
        "installment_reference_id": str(uuid4()),
        "evidence_reference_id": evidence["reference_id"],
        "evidence_sha256": evidence["sha256"],
    }


def _uploaded_body(
    setup: Setup,
    path: str,
    headers: dict[str, str],
    plan: dict[str, object],
    amount: int,
) -> dict[str, object]:
    return _body(plan, amount, _upload_evidence(setup, path, headers))


def _decision(path: str, receipt: dict[str, object]) -> str:
    return f"{_admin(path)}/{receipt['installment_id']}/decision"


def _review_body(receipt: dict[str, object], *, action: str = "approve") -> dict[str, object]:
    return {"expected_version": 1, "terms_digest": receipt["terms_digest"], "decision": action}


@pytest.mark.postgres
@pytest.mark.parametrize("kind", ["group", "cbo"])
def test_collective_installments_reserve_and_review_exact_evidence_with_no_custody(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind=kind)
    plan = _propose(setup, case)
    path = _request_path(case, plan)
    pending_body = _body(plan, 60_000)
    before_quorum = setup.client.post(path, headers=_key(case.proposer[0]), json=pending_body)
    assert before_quorum.status_code == 409, before_quorum.text
    _approve_business_plan(setup, case, plan)
    assert (
        setup.client.post(path, headers=_key(case.reviewer), json=pending_body).status_code == 401
    )
    denied = setup.client.post(path, headers=_key(case.outsider[0]), json=pending_body)
    assert denied.status_code in (403, 404), denied.text

    first_body = _uploaded_body(setup, path, case.proposer[0], plan, 60_000)
    other_body = _uploaded_body(setup, path, case.secretary[0], plan, 60_000)
    first_key, other_key = _key(case.proposer[0]), _key(case.secretary[0])
    with (
        ThreadPoolExecutor(max_workers=2) as executor,
        closing(TestClient(setup.client.app, client=("198.51.100.21", 50000))) as peer,
    ):
        with Session(pg_engine) as blocker, blocker.begin():
            blocker.execute(
                text(
                    "SELECT id FROM uvse_finance_contribution_program WHERE id = :goal FOR UPDATE"
                ),
                {"goal": case.goal_id},
            )
            first = executor.submit(setup.client.post, path, headers=first_key, json=first_body)
            other = executor.submit(peer.post, path, headers=other_key, json=other_body)
            # One writer reaches the held goal row. The other queues behind it
            # on their shared business-governance identity locks.
            _wait_for_workers(blocker, count=2)
        responses = [first.result(timeout=10), other.result(timeout=10)]
    assert sorted(response.status_code for response in responses) == [201, 409]
    accepted, exhausted = sorted(responses, key=lambda response: response.status_code)
    assert exhausted.json()["error"]["code"] == "finance_collective_installment_budget_exceeded"
    receipt = accepted.json()
    headers, body = (first_key, first_body) if accepted is responses[0] else (other_key, other_body)
    assert setup.client.post(path, headers=headers, json=body).json() == receipt
    duplicate = setup.client.post(path, headers=_key(headers), json=body)
    assert duplicate.status_code == 409, duplicate.text
    assert (
        duplicate.json()["error"]["code"]
        == "finance_collective_installment_evidence_already_reserved"
    )
    queue = setup.client.get(_admin(path), headers=case.reviewer)
    assert queue.status_code == 200, queue.text
    view = queue.json()
    assert view["reserved_minor"] == "60000" and view["available_minor"] == "36000"
    assert view["items"][0]["beneficiary_identity_id"] == str(case.beneficiary[1])
    assert view["items"][0]["state"] == "pending_financial_review"

    review_body = _review_body(receipt)
    decision_path = _decision(path, receipt)
    no_mfa = setup.client.post(decision_path, headers=_key(case.reviewer), json=review_body)
    assert (
        no_mfa.status_code == 403 and no_mfa.json()["error"]["code"] == "mfa_recent_proof_required"
    )
    _add_recent_totp_proof(pg_engine, case.reviewer)
    _add_recent_totp_proof(pg_engine, case.wrong_reviewer)
    assert (
        setup.client.post(
            decision_path, headers=_key(case.wrong_reviewer), json=review_body
        ).status_code
        == 404
    )

    linked, linked_assignment_id = kyc_reviewer(
        pg_engine,
        role="group_leader" if kind == "group" else "cbo_admin",
        organization_id=case.organization_id,
        kind=kind,
    )
    _add_recent_totp_proof(pg_engine, linked)
    with Session(pg_engine) as session, session.begin():
        assignment = session.get(AdminAssignment, linked_assignment_id)
        assert assignment is not None
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        session.add_all(
            [
                IdentityPersonBinding(person_id=person.id, identity_id=identity_id)
                for identity_id in (case.alternate[1], assignment.user_id)
            ]
        )
        # A newly linked business voter first makes the signed person snapshot
        # stale. Reissue a fresh plan and vote with the existing person key below.
    stale = setup.client.post(decision_path, headers=_key(linked), json=review_body)
    assert (
        stale.status_code == 409
        and stale.json()["error"]["code"] == "finance_collective_installment_plan_stale"
    )
    with Session(pg_engine) as session, session.begin():
        from sqlalchemy import delete

        session.execute(
            delete(IdentityPersonBinding).where(
                IdentityPersonBinding.identity_id == case.alternate[1]
            )
        )

    approval_key = _key(case.reviewer)
    result = setup.client.post(decision_path, headers=approval_key, json=review_body)
    assert result.status_code == 200, result.text
    assert result.json()["state"] == "financially_approved"
    assert result.json()["reservation_version"] == 2
    with ThreadPoolExecutor(max_workers=2) as executor:
        replays = [
            executor.submit(
                setup.client.post, decision_path, headers=approval_key, json=review_body
            )
            for _ in range(2)
        ]
        assert all(replay.result(timeout=10).json() == result.json() for replay in replays)
    denied_receipt = setup.client.get(
        f"{path}/{receipt['installment_id']}",
        headers=case.outsider[0],
    )
    assert denied_receipt.status_code == 404

    second = setup.client.post(
        path,
        headers=_key(case.proposer[0]),
        json=_uploaded_body(setup, path, case.proposer[0], plan, 30_000),
    )
    assert second.status_code == 201, second.text
    second_receipt = second.json()
    declined = setup.client.post(
        _decision(path, second_receipt),
        headers=_key(case.reviewer),
        json=_review_body(second_receipt, action="decline"),
    )
    assert declined.status_code == 200 and declined.json()["state"] == "declined"

    with Session(pg_engine) as session, session.begin():
        for model in (FinanceJournalBatch, FinanceHold, ContributionPayout):
            assert session.scalar(select(func.count()).select_from(model)) == 0
        assert session.scalar(select(func.count()).select_from(CollectiveGoalInstallment)) == 2
        assert (
            session.scalar(select(func.count()).select_from(CollectiveGoalInstallmentDecision)) == 2
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .join(OutboxEvent, OutboxEvent.audit_record_id == AuditRecord.id)
                .where(AuditRecord.resource_type == "finance_collective_installment")
            )
            == 4
        )
        with pytest.raises(DBAPIError, match="Collective goal business evidence is immutable"):
            with session.begin_nested():
                session.execute(update(CollectiveGoalInstallment).values(amount_minor=1))
    with (
        pytest.raises(RuntimeError, match="Collective installment evidence must be retained"),
        pg_engine.begin() as connection,
    ):
        downgrade_migration_step(connection, "0120_collective_installments")


@pytest.mark.postgres
def test_installment_budget_and_independent_actor_follow_the_exact_plan_revision(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind="group")
    _add_recent_totp_proof(pg_engine, case.reviewer)
    linked_reviewers = []
    for identity_id in (case.proposer[1], case.beneficiary[1], case.alternate[1]):
        linked, assignment_id = kyc_reviewer(
            pg_engine, role="group_leader", organization_id=case.organization_id, kind="group"
        )
        _add_recent_totp_proof(pg_engine, linked)
        with Session(pg_engine) as session, session.begin():
            assignment = session.get(AdminAssignment, assignment_id)
            assert assignment is not None
            person_id = session.scalar(
                select(IdentityPersonBinding.person_id).where(
                    IdentityPersonBinding.identity_id == identity_id
                )
            )
            if person_id is None:
                person = VerifiedPerson(verification_method="manual_photo_id")
                session.add(person)
                session.flush()
                person_id = person.id
                session.add(IdentityPersonBinding(person_id=person_id, identity_id=identity_id))
            session.add(IdentityPersonBinding(person_id=person_id, identity_id=assignment.user_id))
        linked_reviewers.append(linked)
    first = _propose(setup, case)
    _approve_business_plan(setup, case, first)
    before = _request_path(case, first)
    original_image = _image()
    old_evidence = _body(
        first,
        60_000,
        _upload_evidence(setup, before, case.proposer[0], content=original_image),
    )
    booked = setup.client.post(before, headers=_key(case.proposer[0]), json=old_evidence)
    assert booked.status_code == 201, booked.text
    receipt = booked.json()
    for linked in linked_reviewers:
        linked_review = setup.client.post(
            _decision(before, receipt), headers=_key(linked), json=_review_body(receipt)
        )
        assert linked_review.status_code == 403, linked_review.text
        assert (
            linked_review.json()["error"]["code"]
            == "finance_collective_installment_independence_required"
        )

    approved = setup.client.post(
        _decision(before, receipt), headers=_key(case.reviewer), json=_review_body(receipt)
    )
    assert approved.status_code == 200, approved.text
    old_pending = setup.client.post(
        before,
        headers=_key(case.proposer[0]),
        json=_uploaded_body(setup, before, case.proposer[0], first, 30_000),
    )
    assert old_pending.status_code == 201, old_pending.text

    revised = _propose(setup, case, prior=1)
    _approve_business_plan(setup, case, revised)
    after = _request_path(case, revised)
    old_queue = setup.client.get(_admin(before), headers=case.reviewer)
    assert old_queue.status_code == 200, old_queue.text
    assert {item["state"] for item in old_queue.json()["items"]} == {
        "financially_approved",
        "superseded",
    }
    assert old_queue.json()["reserved_minor"] == "60000"
    assert old_queue.json()["budget_plan_id"] == revised["plan_id"]
    assert old_queue.json()["budget_plan_revision"] == revised["revision"]
    superseded = setup.client.post(
        _decision(before, old_pending.json()),
        headers=_key(case.reviewer),
        json=_review_body(old_pending.json()),
    )
    assert superseded.status_code == 409, superseded.text
    used_ref = setup.client.post(
        after,
        headers=_key(case.proposer[0]),
        json={
            **old_evidence,
            "amount_minor": "1000",
            "plan_terms_digest": revised["terms_digest"],
            "expected_plan_revision": revised["revision"],
        },
    )
    assert used_ref.status_code == 404, used_ref.text
    assert used_ref.json()["error"]["code"] == "finance_collective_evidence_unavailable"
    duplicate_image = _upload_evidence(setup, after, case.proposer[0], content=original_image)
    assert duplicate_image["sha256"] == old_evidence["evidence_sha256"]
    verified_duplicate = setup.client.post(
        after, headers=_key(case.proposer[0]), json=_body(revised, 1000, duplicate_image)
    )
    assert verified_duplicate.status_code == 409, verified_duplicate.text
    assert (
        verified_duplicate.json()["error"]["code"]
        == "finance_collective_installment_evidence_already_reserved"
    )
    exceeded = setup.client.post(
        after,
        headers=_key(case.proposer[0]),
        json=_uploaded_body(setup, after, case.proposer[0], revised, 36_001),
    )
    assert exceeded.status_code == 409, exceeded.text
    final = setup.client.post(
        after,
        headers=_key(case.proposer[0]),
        json=_uploaded_body(setup, after, case.proposer[0], revised, 36_000),
    )
    assert final.status_code == 201, final.text
    confirmed = setup.client.post(
        _decision(after, final.json()), headers=_key(case.reviewer), json=_review_body(final.json())
    )
    assert confirmed.status_code == 200, confirmed.text
    assert setup.client.get(_admin(after), headers=case.reviewer).json()["available_minor"] == "0"


@pytest.mark.postgres
def test_collective_installment_stale_admin_approval_rolls_back_after_outbox_wait(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind="cbo")
    _add_recent_totp_proof(pg_engine, case.reviewer)
    plan = _propose(setup, case)
    _approve_business_plan(setup, case, plan)
    path = _request_path(case, plan)
    reserved = setup.client.post(
        path,
        headers=_key(case.proposer[0]),
        json=_uploaded_body(setup, path, case.proposer[0], plan, 25_000),
    )
    assert reserved.status_code == 201, reserved.text
    receipt = reserved.json()
    with Session(pg_engine) as session, session.begin():
        expires = session.execute(select(func.clock_timestamp())).scalar_one() + timedelta(
            seconds=8
        )
        admin = session.scalars(
            select(AdminAssignment).where(
                AdminAssignment.organization_id == case.organization_id,
                AdminAssignment.role == "cbo_admin",
            )
        ).one()
        admin.expires_at = expires

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as blocker, blocker.begin():
            blocker.execute(text(f"LOCK TABLE {OutboxEvent.__tablename__} IN SHARE MODE"))
            future = executor.submit(
                setup.client.post,
                _decision(path, receipt),
                headers=_key(case.reviewer),
                json=_review_body(receipt),
            )
            _wait_for_workers(blocker, count=1, fragment=f"INSERT INTO {OutboxEvent.__tablename__}")
            assert blocker.execute(select(func.clock_timestamp())).scalar_one() < expires
            deadline = monotonic() + 11
            while blocker.execute(select(func.clock_timestamp())).scalar_one() < expires:
                assert monotonic() < deadline
                sleep(0.04)
        response: Response = future.result(timeout=10)
    assert response.status_code in (403, 404), response.text
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(CollectiveGoalInstallmentDecision)) == 0
        )
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.resource_type == "finance_collective_installment")
            )
            == 1
        )


@pytest.mark.postgres
def test_empty_collective_installment_migration_round_trip(pg_engine: Engine) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, _previous(config))
        assert not inspect(connection).has_table("uvse_finance_collective_installment")
        command.upgrade(config, "head")
        assert inspect(connection).has_table("uvse_finance_collective_installment_decision")
