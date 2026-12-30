"""Collective installment authority, revision races and legacy payout fencing."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from queue import Queue
from threading import Event
from time import monotonic, sleep
from typing import Literal
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from sqlalchemy import Engine, func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_collective_goal_installments import (
    _admin,
    _approve_business_plan,
    _decision,
    _previous,
    _propose,
    _request_path,
    _review_body,
    _uploaded_body,
)
from test_finance_collective_goal_plans import _case, _key, _proposal, _wait_for_workers
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import Setup, kyc_reviewer
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import finance_collective_goal_installments
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.contribution_programs.collective_goal_models import CollectiveGoalPlan
from uvse_api.domains.finance.contribution_programs.collective_installment_models import (
    CollectiveGoalInstallment,
    CollectiveGoalInstallmentDecision,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCloseoutRequest,
    ContributionCycle,
    ContributionPayout,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.wallets.models import FinanceWallet
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.persons.models import (
    IdentityLinkRequest,
    IdentityPersonBinding,
    IdentityPersonEvent,
)
from uvse_api.domains.iam.persons.service import SqlPersonLinkAuthority
from uvse_api.domains.organizations.models import AdminAssignment, Membership


@pytest.mark.postgres
@pytest.mark.parametrize("historical", [False, True], ids=["current-link", "historical-link"])
def test_independent_installment_review_excludes_a_linked_nonvoting_proposer(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, historical: bool
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind="group")
    linked_admin, assignment_id = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=case.organization_id,
        kind="group",
    )
    assert assignment_id is not None
    _add_recent_totp_proof(pg_engine, linked_admin)
    with Session(pg_engine) as session, session.begin():
        identity_id = session.execute(
            select(AdminAssignment.user_id).where(AdminAssignment.id == assignment_id)
        ).scalar_one()
        if historical:
            now = session.execute(select(func.clock_timestamp())).scalar_one()
            historical_audit = append_audit(
                session,
                actor_type="user",
                actor_id=identity_id,
                action="test.identity.history",
                resource_type="identity_link_request",
                request_id=uuid4(),
                outcome="success",
            )
            link = IdentityLinkRequest(
                kind="link",
                state="accepted",
                requester_id=case.proposer[1],
                target_id=identity_id,
                requester_audience="client",
                target_audience="admin",
                person_id=case.person_id,
                audit_record_id=historical_audit.id,
                expires_at=now + timedelta(hours=1),
                accepted_at=now,
            )
            session.add(link)
            session.flush()
            for uid, audience in ((case.proposer[1], "client"), (identity_id, "admin")):
                session.add(
                    IdentityPersonEvent(
                        person_id=case.person_id,
                        identity_id=uid,
                        request_id=link.id,
                        event_type="linked",
                        actor_id=uid,
                        audience=audience,
                        audit_record_id=historical_audit.id,
                    )
                )
            session.flush()
            authority = SqlPersonLinkAuthority(session)
            assert authority.shared_person(case.proposer[1], identity_id) is None
            assert authority.ever_shared_person(case.proposer[1], identity_id)
        else:
            session.add(IdentityPersonBinding(person_id=case.person_id, identity_id=identity_id))

    plan = _propose(setup, case)
    _approve_business_plan(setup, case, plan)
    path = _request_path(case, plan)
    # The signer requests, the proposer never voted and is not the beneficiary.
    request = setup.client.post(
        path,
        headers=_key(case.secretary[0]),
        json=_uploaded_body(setup, path, case.secretary[0], plan, 12_000),
    )
    assert request.status_code == 201, request.text
    receipt = request.json()
    rejected = setup.client.post(
        _decision(path, receipt),
        headers=_key(linked_admin),
        json=_review_body(receipt),
    )
    assert rejected.status_code == 403, rejected.text
    assert (
        rejected.json()["error"]["code"] == "finance_collective_installment_independence_required"
    )
    with Session(pg_engine) as session, session.begin():
        installment = session.get(CollectiveGoalInstallment, UUID(receipt["installment_id"]))
        assert installment is not None
        with (
            pytest.raises(DBAPIError, match="current independent financial authority"),
            session.begin_nested(),
        ):
            proof = append_audit(
                session,
                actor_type="user",
                actor_id=identity_id,
                action="finance.collective_installment.reviewed",
                resource_type="finance_collective_installment",
                resource_id=installment.id,
                scope_id=case.organization_id,
                request_id=uuid4(),
                outcome="success",
                details={
                    "version": 1,
                    "amount_minor": 12_000,
                    "terms_sha256": f"sha256:{receipt['terms_digest']}",
                    "state": "approve",
                },
            )
            session.add(
                CollectiveGoalInstallmentDecision(
                    installment_id=installment.id,
                    reviewer_id=identity_id,
                    reviewer_assignment_id=assignment_id,
                    decision="approve",
                    decided_at=session.execute(select(func.clock_timestamp())).scalar_one(),
                    audit_record_id=proof.id,
                )
            )
            session.flush()


@pytest.mark.postgres
@pytest.mark.parametrize("winner", ["approve", "revision"])
def test_collective_budget_floor_survives_both_approval_revision_lock_orders(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, winner: str
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind="group")
    _add_recent_totp_proof(pg_engine, case.reviewer)
    plan = _propose(setup, case)
    _approve_business_plan(setup, case, plan)
    path = _request_path(case, plan)
    prior = setup.client.post(
        path,
        headers=_key(case.proposer[0]),
        json=_uploaded_body(setup, path, case.proposer[0], plan, 20_000),
    )
    assert prior.status_code == 201, prior.text
    prior_receipt = prior.json()
    approved = setup.client.post(
        _decision(path, prior_receipt),
        headers=_key(case.reviewer),
        json=_review_body(prior_receipt),
    )
    assert approved.status_code == 200, approved.text
    pending = setup.client.post(
        path,
        headers=_key(case.proposer[0]),
        json=_uploaded_body(setup, path, case.proposer[0], plan, 50_000),
    )
    assert pending.status_code == 201, pending.text
    pending_receipt = pending.json()

    def approve() -> int:
        response = setup.client.post(
            _decision(path, pending_receipt),
            headers=_key(case.reviewer),
            json=_review_body(pending_receipt),
        )
        if response.status_code == 409:
            assert response.json()["error"]["code"] == "finance_collective_installment_plan_stale"
        return response.status_code

    revision_body = {**_proposal(setup, case), "expected_plan_revision": 1, "budget_minor": "30000"}

    def revise() -> int:
        response = setup.client.post(
            case.path,
            headers=_key(case.proposer[0]),
            json=revision_body,
        )
        if response.status_code == 409:
            assert (
                response.json()["error"]["code"]
                == "finance_collective_goal_budget_below_approved_installments"
            )
        return response.status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        with Session(pg_engine) as blocker, blocker.begin():
            blocker.execute(
                text(
                    "SELECT id FROM uvse_finance_contribution_program WHERE id = :goal FOR UPDATE"
                ),
                {"goal": case.goal_id},
            )
            first = executor.submit(approve if winner == "approve" else revise)
            _wait_for_workers(blocker, count=1, fragment="uvse_finance_contribution_program")
            second = executor.submit(revise if winner == "approve" else approve)
            _wait_for_workers(blocker, count=2)
        assert first.result(timeout=10) == (200 if winner == "approve" else 201)
        assert second.result(timeout=10) == 409

    with Session(pg_engine) as session, session.begin():
        decisions = list(session.scalars(select(CollectiveGoalInstallmentDecision)))
        assert {str(decision.installment_id) for decision in decisions} == (
            {prior_receipt["installment_id"], pending_receipt["installment_id"]}
            if winner == "approve"
            else {prior_receipt["installment_id"]}
        )
        latest = session.scalars(
            select(CollectiveGoalPlan).order_by(CollectiveGoalPlan.revision.desc()).limit(1)
        ).one()
        assert latest.budget_minor == (96_000 if winner == "approve" else 30_000)
        duplicate = {
            column.name: getattr(latest, column.name) for column in latest.__table__.columns
        }
        duplicate.update(id=uuid4(), revision=latest.revision + 1, budget_minor=19_999)
        with pytest.raises(
            DBAPIError, match="Collective goal budget is below approved installments"
        ):
            with session.begin_nested():
                session.add(CollectiveGoalPlan(**duplicate))
                session.flush()


@pytest.mark.postgres
@pytest.mark.parametrize("reader", ["admin", "client"])
def test_collective_installment_private_read_rechecks_scope_after_goal_snapshot_wait(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, reader: str
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind="cbo")
    plan = _propose(setup, case)
    _approve_business_plan(setup, case, plan)
    path = _request_path(case, plan)
    booked = setup.client.post(
        path,
        headers=_key(case.proposer[0]),
        json=_uploaded_body(setup, path, case.proposer[0], plan, 12_000),
    )
    assert booked.status_code == 201, booked.text
    with Session(pg_engine) as session, session.begin():
        expires = session.execute(select(func.clock_timestamp())).scalar_one() + timedelta(
            seconds=8
        )
        if reader == "admin":
            assignment = session.scalars(
                select(AdminAssignment).where(
                    AdminAssignment.organization_id == case.organization_id,
                    AdminAssignment.role == "cbo_admin",
                )
            ).one()
            assignment.expires_at = expires
        else:
            member = session.get(Membership, case.proposer[2])
            assert member is not None
            member.expires_at = expires

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as blocker, blocker.begin():
            blocker.execute(
                text(
                    "SELECT id FROM uvse_finance_contribution_program WHERE id = :goal FOR UPDATE"
                ),
                {"goal": case.goal_id},
            )
            future = executor.submit(
                setup.client.get,
                _admin(path) if reader == "admin" else f"{path}/{booked.json()['installment_id']}",
                headers=case.reviewer if reader == "admin" else case.proposer[0],
            )
            _wait_for_workers(blocker, count=1, fragment="uvse_finance_contribution_program")
            assert blocker.execute(select(func.clock_timestamp())).scalar_one() < expires
            deadline = monotonic() + 11
            while blocker.execute(select(func.clock_timestamp())).scalar_one() < expires:
                assert monotonic() < deadline
                sleep(0.03)
        denied = future.result(timeout=10)
    assert denied.status_code in (401, 403, 404), denied.text
    assert "evidence_sha256" not in denied.json() and "items" not in denied.json()


@pytest.mark.postgres
def test_collective_generic_payout_entrypoints_and_legacy_ledger_are_fenced(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind="group")
    branch, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
    )
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, _previous(config))
        with Session(bind=connection) as session, session.begin():
            now = session.execute(select(func.clock_timestamp())).scalar_one()
            cycles = []
            states: list[Literal["active", "release_pending", "completion_requested"]] = [
                "active",
                "release_pending",
                "completion_requested",
            ]
            for number, state in enumerate(states, 1):
                cycle = ContributionCycle(
                    program_id=case.goal_id,
                    cycle_number=number,
                    program_version=2,
                    target_minor=9_000,
                    collected_minor=9_000,
                    state=state,
                    starts_at=now - timedelta(days=1),
                    due_at=now + timedelta(days=4),
                )
                session.add(cycle)
                cycles.append(cycle)
            session.flush()
            cash_request, pending, requested_closeout = cycles
            wallet = ensure_personal_wallet(session, identity_id=case.beneficiary[1])
            legacy = ContributionPayout(
                cycle_id=pending.id,
                beneficiary_identity_id=case.beneficiary[1],
                destination_wallet_id=wallet.id,
                amount_minor=9_000,
                state="pending_approval",
            )
            evidence = append_audit(
                session,
                actor_type="user",
                actor_id=case.proposer[1],
                action="test.collective.closeout",
                resource_type="contribution_cycle",
                resource_id=requested_closeout.id,
                request_id=uuid4(),
                outcome="success",
            )
            closeout = ContributionCloseoutRequest(
                cycle_id=requested_closeout.id,
                requester_identity_id=case.proposer[1],
                requester_person_key=case.person_id,
                state="pending",
                request_type="completion",
                reason="Collective goal closeout requested before the dedicated custody fence.",
                created_audit_id=evidence.id,
            )
            session.add_all([legacy, closeout])
            session.flush()
            active_cycle_id, legacy_cycle_id, legacy_id, closeout_id, wallet_id = (
                cash_request.id,
                pending.id,
                legacy.id,
                closeout.id,
                wallet.id,
            )
        command.upgrade(config, "head")

    operations = (
        (
            f"/api/v1/admin/grow/contribution-cycles/{active_cycle_id}/payout",
            case.reviewer,
            {},
        ),
        (
            f"/api/v1/admin/grow/contribution-cycles/{legacy_cycle_id}/payout",
            case.reviewer,
            {},
        ),
        (
            f"/api/v1/admin/grow/contribution-payouts/{legacy_id}/approve/owner_admin",
            case.reviewer,
            {},
        ),
        (
            f"/api/v1/admin/grow/contribution-payouts/{legacy_id}/approve/branch_custodian",
            branch,
            {},
        ),
        (
            f"/api/v1/admin/grow/contribution-closeouts/{closeout_id}/decision",
            case.reviewer,
            {"decision": "approve", "expected_cycle_version": 1},
        ),
        (
            f"/api/v1/client/grow/contribution-cycles/{active_cycle_id}/closeout",
            case.proposer[0],
            {
                "request_type": "completion",
                "expected_cycle_version": 1,
                "reason": "Synthetic payout request",
            },
        ),
    )
    for path, headers, body in operations:
        denied = setup.client.post(path, headers=_key(headers), json=body)
        assert denied.status_code == 409, denied.text
        assert (
            denied.json()["error"]["code"]
            == "finance_collective_goal_dedicated_disbursement_required"
        )
    release_queue = setup.client.get(
        f"/api/v1/admin/grow/contribution-releases?organization_id={case.organization_id}",
        headers=case.reviewer,
    )
    assert release_queue.status_code == 200, release_queue.text
    assert release_queue.json()["items"] == []

    with Session(pg_engine) as session, session.begin():
        assert session.scalar(select(func.count()).select_from(ContributionPayout)) == 1
        legacy_row = session.get(ContributionPayout, legacy_id)
        assert legacy_row is not None and legacy_row.state == "pending_approval"
        wallet_row = session.get(FinanceWallet, wallet_id)
        assert wallet_row is not None
        with pytest.raises(DBAPIError, match="Collective goal requires dedicated disbursement"):
            with session.begin_nested():
                session.execute(
                    update(ContributionPayout)
                    .where(ContributionPayout.id == legacy_id)
                    .values(state="approved")
                )
        with pytest.raises(DBAPIError, match="Collective goal requires dedicated disbursement"):
            with session.begin_nested():
                evidence = append_audit(
                    session,
                    actor_type="system",
                    action="test.collective.legacy_payout",
                    resource_type="contribution_cycle",
                    resource_id=legacy_cycle_id,
                    request_id=uuid4(),
                    outcome="success",
                )
                cash = ensure_account(
                    session,
                    code="finance:test:collective-cash",
                    name="Synthetic test cash",
                    account_type="asset",
                    normal_side="debit",
                )
                post_journal(
                    session,
                    source_type="finance.contribution.payout",
                    source_id=legacy_id,
                    audit_record_id=evidence.id,
                    lines=(
                        JournalLine(cash, "debit", 1),
                        JournalLine(wallet_row.ledger_account_id, "credit", 1),
                    ),
                )
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 0


@pytest.mark.postgres
def test_collective_installment_queue_keeps_review_rows_and_budget_in_one_snapshot(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = _case(setup, pg_engine, monkeypatch, kind="group")
    writer, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=case.organization_id, kind="group"
    )
    _add_recent_totp_proof(pg_engine, writer)
    plan = _propose(setup, case)
    _approve_business_plan(setup, case, plan)
    path = _request_path(case, plan)
    booked = setup.client.post(
        path,
        headers=_key(case.proposer[0]),
        json=_uploaded_body(setup, path, case.proposer[0], plan, 12_000),
    )
    assert booked.status_code == 201, booked.text
    reader_pid: Queue[int] = Queue(maxsize=1)
    ready = Event()
    release = Event()
    original_budget = finance_collective_goal_installments.budget_reserved

    def pause_budget(session: Session, current_plan: CollectiveGoalPlan) -> int:
        if not ready.is_set():
            reader_pid.put(session.execute(select(func.pg_backend_pid())).scalar_one())
            ready.set()
            if not release.wait(9):
                raise RuntimeError("observer did not release the queue snapshot")
        return original_budget(session, current_plan)

    monkeypatch.setattr(finance_collective_goal_installments, "budget_reserved", pause_budget)
    with ThreadPoolExecutor(max_workers=2) as executor:
        queued = executor.submit(setup.client.get, _admin(path), headers=case.reviewer)
        try:
            pid = reader_pid.get(timeout=6)
            declining = executor.submit(
                setup.client.post,
                _decision(path, booked.json()),
                headers=_key(writer),
                json=_review_body(booked.json(), action="decline"),
            )
            deadline = monotonic() + 6
            with Session(pg_engine) as observer:
                while monotonic() < deadline:
                    observer.execute(text("SELECT pg_stat_clear_snapshot()"))
                    blocked = observer.execute(
                        text(
                            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity "
                            "WHERE datname = current_database() "
                            "AND :reader = ANY(pg_blocking_pids(pid)) "
                            "AND strpos(query, 'uvse_finance_contribution_program') > 0)"
                        ),
                        {"reader": pid},
                    ).scalar_one()
                    if blocked:
                        break
                    sleep(0.03)
                else:
                    pytest.fail("the decision did not wait for the queue snapshot goal lock")
        finally:
            release.set()
        before = queued.result(timeout=10)
        after_review = declining.result(timeout=10)
    assert before.status_code == 200, before.text
    assert before.json()["items"][0]["state"] == "pending_financial_review"
    assert before.json()["reserved_minor"] == "12000"
    assert after_review.status_code == 200, after_review.text
    after = setup.client.get(_admin(path), headers=case.reviewer)
    assert after.status_code == 200, after.text
    assert after.json()["items"][0]["state"] == "declined"
    assert after.json()["reserved_minor"] == "0"
