"""A cancelled collective goal returns its exact residual only through the approved case."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from uuid import UUID, uuid4

import pytest
from conftest import downgrade_migration_step, migrate, migration_config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_collective_goal_installments import _approve_business_plan, _propose
from test_finance_collective_goal_plans import _key, _wait_for_workers
from test_finance_collective_installment_settlement import _funded_goal, _installment
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _prepare_synthetic_goal_payment,
)
from test_signup_http import setup as setup

from alembic import command
from uvse_api.domains.finance.contribution_programs.collective_residual import proportional_minor
from uvse_api.domains.finance.contribution_programs.collective_residual_models import (
    COLLECTIVE_RESIDUAL_JOURNAL,
    CollectiveGoalResidualCase,
    CollectiveGoalResidualSettlement,
)
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionEscrowAccount,
    ContributionParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import reconcile_contribution_cycle
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.models import Membership


def test_residual_rounding_conserves_cents_and_breaks_ties_by_wallet_uuid() -> None:
    first, second, third = (UUID(int=value) for value in (1, 2, 3))
    assert proportional_minor({third: 1, second: 1, first: 1}, 2) == {
        first: 1,
        second: 1,
        third: 0,
    }
    assert proportional_minor({second: 25_001, first: 50_000}, 45_001) == {
        first: 30_000,
        second: 15_001,
    }


@pytest.mark.postgres
@pytest.mark.parametrize("kind", ["group", "cbo"])
def test_collective_residual_requires_exact_quorum_and_returns_to_original_payers(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    funded = _funded_goal(setup, pg_engine, monkeypatch, kind=kind)
    case = funded.case
    beneficiary_headers, beneficiary_id, _ = case.beneficiary
    _prepare_synthetic_goal_payment(pg_engine, beneficiary_headers, beneficiary_id)
    with Session(pg_engine) as session, session.begin():
        # The historical plan fixture also seeds an unused goal without a deadline.
        cycle_due_at = session.get_one(ContributionCycle, funded.cycle_id).due_at
        for unused in session.scalars(
            select(ContributionProgram).where(
                ContributionProgram.scope_organization_id == case.organization_id,
                ContributionProgram.proposed_due_at.is_(None),
            )
        ):
            unused.proposed_due_at = cycle_due_at
        assert (
            _fund_synthetic_personal_wallet(
                session, identity_id=beneficiary_id, amount_minor=30_000
            )
            == funded.beneficiary_wallet_id
        )
        participant = ContributionParticipation(
            program_id=case.goal_id,
            target_type="member",
            identity_id=beneficiary_id,
            state="approved",
            assigned_minor=25_001,
        )
        session.add(participant)
        session.flush()
        participation_id = participant.id
        session.add(
            ContributionCycleParticipation(
                cycle_id=funded.cycle_id,
                participation_id=participation_id,
                assigned_minor=25_001,
                state="enrolled",
            )
        )

    beneficiary_payment = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{funded.cycle_id}/payments",
        headers=_key(beneficiary_headers),
        json={
            "participation_id": str(participation_id),
            "amount_minor": "25001",
            "wallet_pin": "123456",
        },
    )
    assert beneficiary_payment.status_code == 201, beneficiary_payment.text

    _add_recent_totp_proof(pg_engine, case.reviewer)
    _add_recent_totp_proof(pg_engine, case.wrong_reviewer)
    plan = _propose(setup, case)
    _approve_business_plan(setup, case, plan)
    path, terms, review_path, review = _installment(setup, funded, plan, 30_000)
    reviewed = setup.client.post(review_path, headers=_key(case.reviewer), json=review)
    assert reviewed.status_code == 200, reviewed.text
    paid = setup.client.post(path, headers=_key(case.reviewer), json=terms)
    assert paid.status_code == 200, paid.text
    with Session(pg_engine) as session:
        version = session.get_one(ContributionCycle, funded.cycle_id).version

    cancelled = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{funded.cycle_id}/closeout",
        headers=_key(case.proposer[0]),
        json={
            "request_type": "end",
            "expected_cycle_version": version,
            "reason": "Approved synthetic cancellation after the completed installment",
        },
    )
    assert cancelled.status_code == 201, cancelled.text
    closeout_id = cancelled.json()["closeout_id"]
    closeout_path = f"/api/v1/admin/grow/contribution-closeouts/{closeout_id}/decision"
    pending_version = cancelled.json()["cycle_version"]
    with (
        ThreadPoolExecutor(max_workers=2) as executor,
        closing(TestClient(setup.client.app, client=("198.51.100.22", 50002))) as peer,
    ):
        with Session(pg_engine) as blocker, blocker.begin():
            blocker.execute(
                select(ContributionProgram.id)
                .where(ContributionProgram.id == case.goal_id)
                .with_for_update()
            )
            approve = executor.submit(
                setup.client.post,
                closeout_path,
                headers=_key(case.reviewer),
                json={"decision": "approve", "expected_cycle_version": pending_version},
            )
            _wait_for_workers(blocker, count=1, fragment="uvse_finance_contribution_program")
            decline = executor.submit(
                peer.post,
                closeout_path,
                headers=_key(case.reviewer),
                json={"decision": "decline", "expected_cycle_version": pending_version},
            )
            _wait_for_workers(blocker, count=2, fragment="uvse_finance_contribution_program")
        hold, superseded = approve.result(timeout=15), decline.result(timeout=15)
    assert hold.status_code == 200, hold.text
    assert hold.json()["resolution_type"] == "residual_review"
    assert hold.json()["cycle_state"] == "refund_pending"
    assert superseded.status_code == 409, superseded.text
    assert superseded.json()["error"]["code"] == "contribution_closeout_not_pending"
    with (
        pytest.raises(RuntimeError, match="Collective residual case and journal history"),
        pg_engine.begin() as connection,
    ):
        downgrade_migration_step(connection, "0166_collective_residual_refund")
    with (
        pytest.raises(RuntimeError, match="Resolve held collective residual refunds"),
        pg_engine.begin() as connection,
    ):
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0167_provider_payout_costs")
    scoped = setup.client.get(
        "/api/v1/admin/grow/contribution-programs",
        headers=case.reviewer,
        params={"organization_id": str(case.organization_id)},
    )
    assert scoped.status_code == 200, scoped.text
    assert (
        next(item for item in scoped.json()["items"] if item["program_id"] == str(case.goal_id))[
            "residual_closeout_id"
        ]
        == closeout_id
    )

    client = f"/api/v1/client/grow/collective-goals/{case.goal_id}/residual-refunds/{closeout_id}"
    admin = client.replace("/client/", "/admin/")
    before = setup.client.get(client, headers=case.proposer[0])
    assert before.status_code == 200, before.text
    assert before.headers["Cache-Control"] == "no-store"
    assert before.json()["state"] == "awaiting_proposal"
    assert before.json()["can_propose"] is True
    assert before.json()["amount_minor"] == "45001"
    assert before.json()["payer_count"] == 2
    assert setup.client.get(client, headers=case.outsider[0]).status_code == 404
    assert setup.client.get(admin, headers=case.wrong_reviewer).status_code in {403, 404}
    proposal = setup.client.post(
        client,
        headers=_key(case.proposer[0]),
        json={"expected_cycle_version": hold.json()["cycle_version"]},
    )
    assert proposal.status_code == 200, proposal.text
    digest = proposal.json()["terms_digest"]
    assert proposal.json()["state"] == "pending_office_approval"
    assert proposal.json()["approved_offices"] == []
    assert str(beneficiary_id) not in proposal.text
    assert str(funded.payer_wallet_id) not in proposal.text
    rejected = setup.client.post(
        f"{admin}/settlement", headers=_key(case.reviewer), json={"terms_digest": digest}
    )
    assert rejected.status_code == 409, rejected.text
    assert rejected.json()["error"]["code"] == "finance_collective_residual_quorum_required"

    conflicted = setup.client.post(
        f"{client}/votes",
        headers=_key(case.proposer[0]),
        json={"terms_digest": digest, "office": "chairperson"},
    )
    assert conflicted.status_code == 403, conflicted.text
    for person, office in (
        (case.alternate, "chairperson"),
        (case.secretary, "secretary"),
        (case.second_alternate, "treasurer"),
    ):
        review = setup.client.get(client, headers=person[0])
        assert review.status_code == 200, review.text
        assert office in review.json()["available_offices"]
        key = _key(person[0])
        payload = {"terms_digest": digest, "office": office}
        vote = setup.client.post(f"{client}/votes", headers=key, json=payload)
        assert vote.status_code == 200, vote.text
        assert setup.client.post(f"{client}/votes", headers=key, json=payload).json() == vote.json()

    ready = setup.client.get(admin, headers=case.reviewer)
    assert ready.status_code == 200, ready.text
    assert ready.json()["can_settle"] is True
    assert ready.json()["state"] == "ready_for_settlement"
    admin_queue = setup.client.get(
        "/api/v1/admin/grow/collective-goal-residual-refunds",
        params={"limit": 1},
        headers=case.reviewer,
    )
    assert admin_queue.status_code == 200, admin_queue.text
    assert admin_queue.json() == {
        "items": [
            {
                "goal_id": str(case.goal_id),
                "closeout_id": closeout_id,
                "amount_minor": "45001",
                "state": "ready_for_settlement",
                "can_settle": True,
            }
        ],
        "next_after": None,
    }
    with Session(pg_engine) as session, session.begin():
        stored_case = session.get_one(CollectiveGoalResidualCase, UUID(closeout_id))
        held_cycle = session.get_one(ContributionCycle, funded.cycle_id)
        escrow = session.get_one(ContributionEscrowAccount, held_cycle.escrow_account_id)
        original_wallet = session.get_one(FinanceWallet, funded.payer_wallet_id)
        with (
            pytest.raises(DBAPIError, match="exactly match its approved original payer"),
            session.begin_nested(),
        ):
            post_journal(
                session,
                source_type=COLLECTIVE_RESIDUAL_JOURNAL,
                source_id=uuid4(),
                audit_record_id=stored_case.audit_id,
                lines=(
                    JournalLine(escrow.ledger_account_id, "debit", 1),
                    JournalLine(original_wallet.ledger_account_id, "credit", 1),
                ),
            )
            session.execute(text("SET CONSTRAINTS collective_residual_batch_proof IMMEDIATE"))
        session.get_one(FinanceWallet, funded.beneficiary_wallet_id).state = "frozen"
    key = _key(case.reviewer)
    body = {"terms_digest": digest}
    blocked = setup.client.post(f"{admin}/settlement", headers=key, json=body)
    assert blocked.status_code == 409, blocked.text
    with Session(pg_engine) as session, session.begin():
        assert session.get(CollectiveGoalResidualSettlement, UUID(closeout_id)) is None
        assert reconcile_contribution_cycle(session, cycle_id=funded.cycle_id) == 45_001
        session.get_one(FinanceWallet, funded.beneficiary_wallet_id).state = "active"

    posted = setup.client.post(f"{admin}/settlement", headers=key, json=body)
    assert posted.status_code == 200, posted.text
    assert posted.json()["state"] == "posted"
    assert posted.json()["refund_count"] == 2
    assert posted.json()["can_settle"] is False
    assert setup.client.post(f"{admin}/settlement", headers=key, json=body).json() == posted.json()
    assert (
        setup.client.post(f"{admin}/settlement", headers=_key(case.reviewer), json=body).json()
        == posted.json()
    )
    receipt = setup.client.get(admin, headers=case.reviewer)
    assert receipt.status_code == 200, receipt.text
    assert receipt.json()["state"] == "posted"
    assert receipt.json()["refund_count"] == 2
    assert setup.client.get(
        "/api/v1/admin/grow/collective-goal-residual-refunds",
        headers=case.reviewer,
    ).json() == {"items": [], "next_after": None}
    with Session(pg_engine) as session, session.begin():
        assert session.get_one(FinanceWalletBalance, funded.payer_wallet_id).posted_minor == 80_000
        assert (
            session.get_one(FinanceWalletBalance, funded.beneficiary_wallet_id).posted_minor
            == 50_100
        )
        assert reconcile_contribution_cycle(session, cycle_id=funded.cycle_id) == 0
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(FinanceJournalBatch.source_type == COLLECTIVE_RESIDUAL_JOURNAL)
            )
            == 2
        )
        notices = session.execute(
            select(NotificationInboxItem.recipient_id, NotificationInboxItem.audience).where(
                NotificationInboxItem.notice_kind == COLLECTIVE_RESIDUAL_JOURNAL,
                NotificationInboxItem.resource_id == UUID(closeout_id),
            )
        )
        assert {(recipient, audience) for recipient, audience in notices} == {
            (case.proposer[1], "client"),
            (beneficiary_id, "client"),
        }
        with pytest.raises(DBAPIError), session.begin_nested():
            session.execute(
                text(
                    "UPDATE uvse_finance_collective_residual_case SET amount_minor = 1 WHERE closeout_id = :case_id"
                ),
                {"case_id": UUID(closeout_id)},
            )
        assert session.get_one(CollectiveGoalResidualCase, UUID(closeout_id)).amount_minor == 45_001


@pytest.mark.postgres
def test_empty_collective_residual_migration_restores_the_original_custody_guard(
    pg_engine: Engine,
) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0165_welfare_private_evidence")
        assert (
            connection.scalar(text("SELECT to_regclass('uvse_finance_collective_residual_case')"))
            is None
        )
        custody_guard = connection.scalar(
            text(
                "SELECT pg_get_triggerdef(oid) FROM pg_trigger WHERE tgname = 'collective_custody_journal'"
            )
        )
        assert (
            isinstance(custody_guard, str)
            and "uvse_is_collective_residual_batch" not in custody_guard
        )
    migrate(pg_engine)
    with pg_engine.connect() as connection:
        assert (
            connection.scalar(text("SELECT to_regclass('uvse_finance_collective_residual_case')"))
            is not None
        )


@pytest.mark.postgres
def test_client_residual_discovery_scopes_actionable_cases_and_rejects_stale_membership(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    funded = _funded_goal(setup, pg_engine, monkeypatch, kind="group")
    case = funded.case
    _add_recent_totp_proof(pg_engine, case.reviewer)
    plan = _propose(setup, case)
    _approve_business_plan(setup, case, plan)
    settlement_path, settlement_terms, review_path, review = _installment(
        setup, funded, plan, 30_000
    )
    reviewed = setup.client.post(review_path, headers=_key(case.reviewer), json=review)
    assert reviewed.status_code == 200, reviewed.text
    installment = setup.client.post(
        settlement_path, headers=_key(case.reviewer), json=settlement_terms
    )
    assert installment.status_code == 200, installment.text
    with Session(pg_engine) as session:
        cycle_version = session.get_one(ContributionCycle, funded.cycle_id).version

    closeout_path = f"/api/v1/client/grow/contribution-cycles/{funded.cycle_id}/closeout"
    requested = setup.client.post(
        closeout_path,
        headers=_key(case.proposer[0]),
        json={
            "request_type": "end",
            "expected_cycle_version": cycle_version,
            "reason": "Approved synthetic cancellation with residual funds",
        },
    )
    assert requested.status_code == 201, requested.text
    closeout_id = requested.json()["closeout_id"]
    approved = setup.client.post(
        f"/api/v1/admin/grow/contribution-closeouts/{closeout_id}/decision",
        headers=_key(case.reviewer),
        json={
            "decision": "approve",
            "expected_cycle_version": requested.json()["cycle_version"],
        },
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["resolution_type"] == "residual_review"

    # Keep this approved return older than the generic Admin program page. The
    # residual queue must discover the obligation directly from its own cases.
    with Session(pg_engine) as session, session.begin():
        due_at = session.get_one(ContributionCycle, funded.cycle_id).due_at
        session.add_all(
            ContributionProgram(
                owner_type="member",
                owner_identity_id=case.proposer[1],
                owner_organization_id=None,
                scope_organization_id=case.organization_id,
                initiator_identity_id=case.proposer[1],
                program_type="personal_goal",
                funding_mode="fixed_total",
                title=f"Recent unrelated goal {index}",
                beneficiary_type="member",
                beneficiary_identity_id=case.proposer[1],
                beneficiary_organization_id=None,
                recurrence=None,
                proposed_target_minor=1_000,
                proposed_due_at=due_at,
                state="active",
                version=1,
            )
            for index in range(105)
        )

    admin_discovery_path = "/api/v1/admin/grow/collective-goal-residual-refunds"
    from uvse_api.api.journeys import finance_collective_goal_residual as residual_workflow
    from uvse_api.api.journeys.finance_collective_goal_residual import (
        AdminResidualDiscoveryItem,
    )
    from uvse_api.api.journeys.finance_requests import RequestWorkflow
    from uvse_api.domains.iam.contracts import AuthenticatedActor

    discover_item = residual_workflow._admin_discovery_item
    released_goal_locks: list[UUID] = []

    def verify_case_lock_released(
        workflow: RequestWorkflow,
        actor: AuthenticatedActor,
        goal_id: UUID,
        candidate_closeout_id: UUID,
    ) -> AdminResidualDiscoveryItem | None:
        item = discover_item(workflow, actor, goal_id, candidate_closeout_id)
        if item is not None and not released_goal_locks:
            with Session(pg_engine) as verifier, verifier.begin():
                locked_goal_id = verifier.scalar(
                    select(ContributionProgram.id)
                    .where(ContributionProgram.id == goal_id)
                    .with_for_update(nowait=True)
                )
                assert locked_goal_id == goal_id
            released_goal_locks.append(goal_id)
        return item

    monkeypatch.setattr(residual_workflow, "_admin_discovery_item", verify_case_lock_released)
    admin_page = setup.client.get(
        admin_discovery_path,
        params={"limit": 1},
        headers=case.reviewer,
    )
    assert admin_page.status_code == 200, admin_page.text
    assert admin_page.headers["cache-control"] == "no-store"
    assert admin_page.headers["pragma"] == "no-cache"
    assert admin_page.json() == {
        "items": [
            {
                "goal_id": str(case.goal_id),
                "closeout_id": closeout_id,
                "amount_minor": "20000",
                "state": "awaiting_proposal",
                "can_settle": False,
            }
        ],
        "next_after": None,
    }
    assert str(case.proposer[1]) not in admin_page.text
    assert str(case.beneficiary[1]) not in admin_page.text
    assert str(funded.payer_wallet_id) not in admin_page.text
    assert released_goal_locks == [case.goal_id]
    _add_recent_totp_proof(pg_engine, case.wrong_reviewer)
    valid_cursor = setup.client.get(
        admin_discovery_path,
        params={"after": closeout_id},
        headers=case.reviewer,
    )
    assert valid_cursor.status_code == 200, valid_cursor.text
    assert valid_cursor.json() == {"items": [], "next_after": None}
    wrong_scope = setup.client.get(
        admin_discovery_path,
        headers=case.wrong_reviewer,
    )
    assert wrong_scope.status_code == 200, wrong_scope.text
    assert wrong_scope.json() == {"items": [], "next_after": None}
    foreign_cursor = setup.client.get(
        admin_discovery_path,
        params={"after": closeout_id},
        headers=case.wrong_reviewer,
    )
    assert foreign_cursor.status_code == 422, foreign_cursor.text
    assert foreign_cursor.json()["error"]["code"] == "finance_collective_residual_cursor_invalid"
    unauthenticated_audience = setup.client.get(
        admin_discovery_path,
        headers=case.proposer[0],
    )
    assert unauthenticated_audience.status_code == 401, unauthenticated_audience.text

    discovery_path = "/api/v1/client/grow/collective-goal-residual-refunds"
    before = setup.client.get(f"{discovery_path}?limit=1", headers=case.proposer[0])
    assert before.status_code == 200, before.text
    assert before.headers["cache-control"] == "no-store"
    assert before.headers["pragma"] == "no-cache"
    assert before.json()["next_after"] is None
    assert before.json()["items"] == [
        {
            "goal_id": str(case.goal_id),
            "closeout_id": closeout_id,
            "amount_minor": "20000",
            "state": "awaiting_proposal",
            "terms_digest": None,
            "can_propose": True,
            "available_offices": [],
        }
    ]
    assert str(case.proposer[1]) not in before.text
    assert str(funded.payer_wallet_id) not in before.text
    alternate_before = setup.client.get(discovery_path, headers=case.alternate[0])
    assert alternate_before.status_code == 200, alternate_before.text
    assert alternate_before.json() == {"items": [], "next_after": None}

    detail_path = (
        f"/api/v1/client/grow/collective-goals/{case.goal_id}/residual-refunds/{closeout_id}"
    )
    detail = setup.client.get(detail_path, headers=case.proposer[0])
    assert detail.status_code == 200, detail.text
    proposed = setup.client.post(
        detail_path,
        headers=_key(case.proposer[0]),
        json={"expected_cycle_version": detail.json()["cycle_version"]},
    )
    assert proposed.status_code == 200, proposed.text
    assert setup.client.get(discovery_path, headers=case.proposer[0]).json() == {
        "items": [],
        "next_after": None,
    }

    alternate = setup.client.get(discovery_path, headers=case.alternate[0])
    assert alternate.status_code == 200, alternate.text
    assert alternate.json()["items"] == [
        {
            "goal_id": str(case.goal_id),
            "closeout_id": closeout_id,
            "amount_minor": "20000",
            "state": "pending_office_approval",
            "terms_digest": proposed.json()["terms_digest"],
            "can_propose": False,
            "available_offices": ["chairperson", "treasurer"],
        }
    ]
    assert setup.client.get(discovery_path, headers=case.linked[0]).json() == {
        "items": [],
        "next_after": None,
    }
    foreign_cursor = setup.client.get(
        f"{discovery_path}?after={closeout_id}", headers=case.outsider[0]
    )
    assert foreign_cursor.status_code == 422, foreign_cursor.text
    assert foreign_cursor.json()["error"]["code"] == "finance_collective_residual_cursor_invalid"

    vote = setup.client.post(
        f"{detail_path}/votes",
        headers=_key(case.alternate[0]),
        json={"terms_digest": proposed.json()["terms_digest"], "office": "chairperson"},
    )
    assert vote.status_code == 200, vote.text
    assert setup.client.get(discovery_path, headers=case.alternate[0]).json() == {
        "items": [],
        "next_after": None,
    }
    stale_cursor = setup.client.get(
        f"{discovery_path}?after={closeout_id}", headers=case.alternate[0]
    )
    assert stale_cursor.status_code == 422, stale_cursor.text
    assert stale_cursor.json()["error"]["code"] == "finance_collective_residual_cursor_invalid"

    with Session(pg_engine) as session, session.begin():
        membership = session.get_one(Membership, case.alternate[2])
        revoked_at = session.scalar(select(func.clock_timestamp()))
        membership.state = "revoked"
        membership.revoked_at = revoked_at
        membership.version += 1
    revoked = setup.client.get(discovery_path, headers=case.alternate[0])
    assert revoked.status_code == 403, revoked.text
