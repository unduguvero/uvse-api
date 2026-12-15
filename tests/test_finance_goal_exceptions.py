"""Probe the sandbox goal exception using real selected audiences and journal evidence."""

import hashlib
import hmac
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from queue import Queue
from secrets import token_urlsafe
from threading import Event
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from alembic.script import ScriptDirectory
from conftest import migration_config
from sqlalchemy import Engine, delete, func, inspect, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_fixed_deposits import _publish_kyc_requirement
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import (
    Setup,
    _create_active_personal_goal,
    _fund_synthetic_personal_wallet,
    _publish_synthetic_goal_debit_limits,
    _seed_contribution_client_member,
    kyc_reviewer,
)
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import (
    application,
    finance_contribution_programs,
    finance_goal_exceptions,
    finance_requests,
)
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionEscrowAccount,
    ContributionGoalException,
    ContributionGoalWithdrawal,
    ContributionGoalWithdrawalQuota,
    ContributionParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.persons.models import (
    IdentityLinkRequest,
    IdentityPersonBinding,
    IdentityPersonEvent,
    VerifiedPerson,
)
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.models import AdminAssignment, Membership, Organization
from uvse_api.infrastructure.idempotency.models import IdempotencyRecord
from uvse_api.infrastructure.outbox.models import OutboxEvent

_ADMIN = "/api/v1/admin/grow/goal-withdrawal-exceptions"
_CLIENT = "/api/v1/client/grow/goal-withdrawal-exceptions"


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


def _session_record(session: Session, headers: dict[str, str]) -> IdentitySession:
    token = headers["Authorization"].partition(" ")[2]
    return session.execute(
        select(IdentitySession).where(
            IdentitySession.token_digest == hashlib.sha256(token.encode()).hexdigest()
        )
    ).scalar_one()


@dataclass(frozen=True)
class Goal:
    owner: dict[str, str]
    owner_id: UUID
    membership_id: UUID
    branch: dict[str, str]
    branch_assignment: UUID
    cbo: dict[str, str]
    program_id: UUID
    cycle_id: UUID
    participation_id: UUID
    wallet_id: UUID

    @property
    def cycle_path(self) -> str:
        return f"/api/v1/client/grow/contribution-cycles/{self.cycle_id}"


@pytest.fixture
def goal(setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch) -> Goal:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    monkeypatch.setattr(
        finance_contribution_programs,
        "get_settings",
        lambda: application.get_settings().model_copy(
            update={"finance_calendar_timezone": "Africa/Nairobi"}
        ),
    )
    owner, owner_id, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="goal-case-owner@example.com"
    )
    cbo, _ = kyc_reviewer(
        pg_engine,
        role="cbo_admin",
        organization_id=setup.cbo_id,
        kind="cbo",
        email="goal-case-cbo@example.com",
    )
    branch, branch_assignment = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
        email="goal-case-branch@example.com",
    )
    assert branch_assignment is not None
    _add_recent_totp_proof(pg_engine, owner)
    _add_recent_totp_proof(pg_engine, branch)
    program_id, cycle_id, participation_id = _create_active_personal_goal(
        setup,
        member_headers=owner,
        admin_headers=cbo,
        title="Emergency synthetic goal",
        target_minor=20_000,
    )
    with Session(pg_engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=owner_id, amount_minor=12_000
        )
        pin = hmac.new(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + owner_id.bytes + b"\0" + b"123456", hashlib.sha256
        ).hexdigest()
        session.add(
            WalletPin(
                user_id=owner_id,
                password_hash=hash_password(pin),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        _publish_synthetic_goal_debit_limits(session)
    row = Goal(
        owner,
        owner_id,
        membership_id,
        branch,
        branch_assignment,
        cbo,
        program_id,
        cycle_id,
        participation_id,
        wallet_id,
    )
    payment = setup.client.post(
        f"{row.cycle_path}/payments",
        headers=_key(owner),
        json={
            "participation_id": str(participation_id),
            "amount_minor": "10000",
            "wallet_pin": "123456",
        },
    )
    assert payment.status_code == 201, payment.text
    return row


def _ordinary(setup: Setup, goal: Goal) -> None:
    for _ in range(3):
        result = setup.client.post(
            f"{goal.cycle_path}/withdrawals",
            headers=_key(goal.owner),
            json={"amount_minor": "1000", "wallet_pin": "123456"},
        )
        assert result.status_code == 201, result.text


def _propose_body(engine: Engine, goal: Goal, *, kind: str, amount: int) -> dict[str, str | int]:
    with Session(engine) as session:
        cycle = session.get(ContributionCycle, goal.cycle_id)
        assert cycle is not None
        revision = cycle.version
    return {
        "kind": kind,
        "amount_minor": str(amount),
        "expected_cycle_version": revision,
        "wallet_pin": "123456",
        "reason": "Synthetic emergency medical transport",
    }


def _propose(setup: Setup, engine: Engine, goal: Goal, *, kind: str, amount: int) -> dict:
    body = _propose_body(engine, goal, kind=kind, amount=amount)
    headers = _key(goal.owner)
    path = f"{goal.cycle_path}/withdrawal-exceptions"
    first = setup.client.post(path, headers=headers, json=body)
    assert first.status_code == 201, first.text
    assert "reason" not in first.json()
    assert setup.client.post(path, headers=headers, json=body).json() == first.json()
    conflict = setup.client.post(path, headers=headers, json={**body, "reason": "different terms"})
    assert conflict.status_code == 409, conflict.text
    return first.json()


def _decide(setup: Setup, goal: Goal, case: dict, *, decision: str = "approve") -> dict:
    headers = _key(goal.branch)
    path = f"{_ADMIN}/{case['case_id']}/decision"
    body = {"terms_digest": case["terms_digest"], "decision": decision}
    first = setup.client.post(path, headers=headers, json=body)
    assert first.status_code == 200, first.text
    assert setup.client.post(path, headers=headers, json=body).json() == first.json()
    denied = setup.client.post(path, headers=_key(goal.branch), json=body)
    assert denied.status_code == 409, denied.text
    return first.json()


@pytest.mark.postgres
def test_emergency_withdrawal_and_incomplete_closure_preserve_ordinary_allowance(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    denied = setup.client.post(
        f"{goal.cycle_path}/withdrawal-exceptions",
        headers=_key(goal.owner),
        json=_propose_body(pg_engine, goal, kind="withdrawal", amount=2_000),
    )
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "finance_goal_exception_allowance_available"
    _ordinary(setup, goal)
    fourth = setup.client.post(
        f"{goal.cycle_path}/withdrawals",
        headers=_key(goal.owner),
        json={"amount_minor": "1000", "wallet_pin": "123456"},
    )
    assert fourth.status_code == 409, fourth.text
    assert fourth.json()["error"]["code"] == "finance_goal_withdrawal_limit_reached"

    request = _propose(setup, pg_engine, goal, kind="withdrawal", amount=2_000)
    page = setup.client.get(_ADMIN, headers=goal.branch)
    assert page.status_code == 200, page.text
    assert page.json()["items"] == [request]
    read = setup.client.get(f"{_ADMIN}/{request['case_id']}", headers=goal.branch)
    assert read.status_code == 200, read.text
    assert read.headers["Cache-Control"] == "no-store"
    assert read.json()["reason"] == "Synthetic emergency medical transport"
    assert setup.client.get(f"{_ADMIN}/{request['case_id']}", headers=goal.cbo).status_code == 404
    scoped_read = setup.client.get(f"{_CLIENT}/{request['case_id']}", headers=goal.owner)
    assert scoped_read.status_code == 200, scoped_read.text
    wrong_digest = setup.client.post(
        f"{_ADMIN}/{request['case_id']}/decision",
        headers=_key(goal.branch),
        json={"terms_digest": "0" * 64, "decision": "approve"},
    )
    assert wrong_digest.status_code == 409
    with Session(pg_engine) as session, session.begin():
        case = session.get(ContributionGoalException, UUID(request["case_id"]))
        assert case is not None
        reviewer = _session_record(session, goal.branch).user_id
        with (
            pytest.raises(
                DBAPIError, match="Goal exception receipt must match exact decision and ledger"
            ),
            session.begin_nested(),
        ):
            proof = append_audit(
                session,
                actor_type="user",
                actor_id=reviewer,
                action="finance.contribution.goal_exception_approved",
                resource_type="contribution_goal_exception",
                resource_id=case.id,
                scope_id=setup.branch_id,
                request_id=uuid4(),
                outcome="success",
                details={"terms_sha256": f"sha256:{case.terms_digest}"},
            )
            decided_at = session.execute(select(func.clock_timestamp())).scalar_one()
            case.state = "approved"
            case.decided_by = reviewer
            case.assignment_id = goal.branch_assignment
            case.decided_at = decided_at
            case.decision_audit_id = proof.id
            session.flush()
            session.execute(text("SET CONSTRAINTS uvse_goal_exception_decision_receipt IMMEDIATE"))
    partial = _decide(setup, goal, request)
    assert partial["state"] == "approved" and partial["withdrawal_id"] is not None
    path = f"{_ADMIN}/{request['case_id']}"
    original_review = setup.client.get(path, headers=goal.branch)
    assert original_review.status_code == 200, original_review.text
    assert original_review.json()["reason"] == read.json()["reason"]
    owner_review = setup.client.get(f"{_CLIENT}/{request['case_id']}", headers=goal.owner)
    assert owner_review.status_code == 200, owner_review.text
    assert owner_review.headers["Cache-Control"] == "no-store"
    assert owner_review.json()["reason"] == read.json()["reason"]
    new_reviewer, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
        email="goal-case-terminal-private@example.com",
    )
    _add_recent_totp_proof(pg_engine, new_reviewer)
    hidden = setup.client.get(path, headers=new_reviewer)
    assert hidden.status_code == 404, hidden.text
    assert read.json()["reason"] not in hidden.text

    invalid_close = setup.client.post(
        f"{goal.cycle_path}/withdrawal-exceptions",
        headers=_key(goal.owner),
        json=_propose_body(pg_engine, goal, kind="close", amount=4_999),
    )
    assert invalid_close.status_code == 409, invalid_close.text
    invalid_withdrawal = setup.client.post(
        f"{goal.cycle_path}/withdrawal-exceptions",
        headers=_key(goal.owner),
        json=_propose_body(pg_engine, goal, kind="withdrawal", amount=5_000),
    )
    assert invalid_withdrawal.status_code == 409, invalid_withdrawal.text
    assert (
        invalid_withdrawal.json()["error"]["code"]
        == "finance_goal_exception_explicit_close_required"
    )
    close = _propose(setup, pg_engine, goal, kind="close", amount=5_000)
    decision = _decide(setup, goal, close)
    assert decision["state"] == "approved" and decision["withdrawal_id"] is not None
    with Session(pg_engine) as session, session.begin():
        cycle = session.get(ContributionCycle, goal.cycle_id)
        program = session.get(ContributionProgram, goal.program_id)
        balance = session.get(FinanceWalletBalance, goal.wallet_id)
        assert cycle is not None and cycle.escrow_account_id is not None and program is not None
        assert cycle.state == program.state == "cancelled"
        assert cycle.collected_minor == 0 and cycle.ended_at is not None
        assert balance is not None and balance.posted_minor == 12_000 and balance.held_minor == 0
        quota = session.get(
            ContributionGoalWithdrawalQuota, (goal.owner_id, decision["calendar_year"])
        )
        assert quota is not None and quota.withdrawal_count == 3
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionGoalWithdrawal)
                .where(ContributionGoalWithdrawal.member_identity_id == goal.owner_id)
            )
            == 5
        )
        escrow = session.get(ContributionEscrowAccount, cycle.escrow_account_id)
        wallet = session.get(FinanceWallet, goal.wallet_id)
        assert escrow is not None and wallet is not None
        for response, amount in ((partial, 2_000), (decision, 5_000)):
            receipt = session.get(ContributionGoalWithdrawal, UUID(response["withdrawal_id"]))
            case = session.get(ContributionGoalException, UUID(response["case_id"]))
            assert receipt is not None and case is not None and case.id == receipt.exception_id
            assert receipt.destination_wallet_id == wallet.id
            batch = session.get(FinanceJournalBatch, receipt.journal_batch_id)
            assert batch is not None and batch.source_id == receipt.id
            entries = session.scalars(
                select(FinanceJournalEntry).where(FinanceJournalEntry.journal_batch_id == batch.id)
            )
            assert {(line.account_id, line.direction, line.amount_minor) for line in entries} == {
                (escrow.ledger_account_id, "debit", amount),
                (wallet.ledger_account_id, "credit", amount),
            }
            reviewer = _session_record(session, goal.branch).user_id
            proof = session.get(AuditRecord, case.decision_audit_id)
            assert (
                proof is not None
                and proof.actor_id == reviewer
                and proof.scope_id == setup.branch_id
            )
            assert "reason" not in proof.details
            assert (
                session.scalar(
                    select(func.count())
                    .select_from(OutboxEvent)
                    .where(OutboxEvent.resource_id == case.id)
                )
                == 2
            )
        with (
            pytest.raises(DBAPIError, match="Goal exception history is immutable"),
            session.begin_nested(),
        ):
            session.execute(
                text("UPDATE uvse_finance_goal_exception SET reason = :reason WHERE id = :id"),
                {"id": UUID(close["case_id"]), "reason": "replaced reason"},
            )


@pytest.mark.postgres
def test_goal_exception_denies_other_branch_linked_review_and_stale_membership(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    _ordinary(setup, goal)
    request = _propose(setup, pg_engine, goal, kind="withdrawal", amount=2_000)
    path = f"{_ADMIN}/{request['case_id']}"
    body = {"terms_digest": request["terms_digest"], "decision": "approve"}
    stranger, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="goal-case-stranger@example.com"
    )
    assert setup.client.get(f"{_CLIENT}/{request['case_id']}", headers=stranger).status_code == 404
    with Session(pg_engine) as session, session.begin():
        other_branch = Organization(
            kind="branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
            state="active",
            name="Different branch for synthetic denial",
        )
        session.add(other_branch)
        session.flush()
        other_id = other_branch.id
        linked = VerifiedPerson(verification_method="manual_photo_id")
        session.add(linked)
        session.flush()
        actor_id = _session_record(session, goal.branch).user_id
        session.add_all(
            (
                IdentityPersonBinding(person_id=linked.id, identity_id=goal.owner_id),
                IdentityPersonBinding(person_id=linked.id, identity_id=actor_id),
            )
        )
    other, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=other_id,
        kind="branch",
        email="goal-case-wrong-branch@example.com",
    )
    _add_recent_totp_proof(pg_engine, other)
    assert setup.client.get(path, headers=other).status_code == 404
    wrong = setup.client.post(f"{path}/decision", headers=_key(other), json=body)
    assert wrong.status_code == 404, wrong.text
    linked_result = setup.client.post(f"{path}/decision", headers=_key(goal.branch), json=body)
    assert linked_result.status_code == 403, linked_result.text
    assert (
        linked_result.json()["error"]["code"]
        == "finance_goal_exception_independent_approval_required"
    )
    with Session(pg_engine) as session, session.begin():
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        link_id = uuid4()
        proof = append_audit(
            session,
            actor_type="user",
            actor_id=actor_id,
            action="identity.link.accepted",
            resource_type="identity_link_request",
            resource_id=link_id,
            request_id=uuid4(),
            outcome="success",
        )
        person_id = session.execute(
            select(IdentityPersonBinding.person_id).where(
                IdentityPersonBinding.identity_id == goal.owner_id
            )
        ).scalar_one()
        session.add(
            IdentityLinkRequest(
                id=link_id,
                kind="link",
                state="accepted",
                requester_id=goal.owner_id,
                target_id=actor_id,
                requester_audience="client",
                target_audience="admin",
                person_id=person_id,
                audit_record_id=proof.id,
                created_at=clock - timedelta(minutes=1),
                accepted_at=clock,
                expires_at=clock + timedelta(minutes=10),
            )
        )
        session.flush()
        session.add_all(
            IdentityPersonEvent(
                person_id=person_id,
                identity_id=identity_id,
                request_id=link_id,
                event_type="linked",
                audience=audience,
                actor_id=actor_id,
                audit_record_id=proof.id,
            )
            for identity_id, audience in ((goal.owner_id, "client"), (actor_id, "admin"))
        )
        session.execute(
            delete(IdentityPersonBinding).where(IdentityPersonBinding.person_id == person_id)
        )
    historical = setup.client.post(f"{path}/decision", headers=_key(goal.branch), json=body)
    assert historical.status_code == 403, historical.text
    assert (
        historical.json()["error"]["code"] == "finance_goal_exception_independent_approval_required"
    )

    independent, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
        email="goal-case-independent-branch@example.com",
    )
    _add_recent_totp_proof(pg_engine, independent)
    with Session(pg_engine) as session, session.begin():
        member = session.get(Membership, goal.membership_id)
        assert member is not None
        member.group_id = setup.group_id
        member.group_parent_id = setup.cbo_id
    assert setup.client.get(path, headers=independent).status_code == 404
    stale = setup.client.post(f"{path}/decision", headers=_key(independent), json=body)
    assert stale.status_code == 404, stale.text
    with Session(pg_engine) as session:
        case = session.get(ContributionGoalException, UUID(request["case_id"]))
        assert case is not None and case.state == "pending"
        assert (
            session.scalar(
                select(ContributionGoalWithdrawal.id).where(
                    ContributionGoalWithdrawal.exception_id == case.id
                )
            )
            is None
        )


@pytest.mark.postgres
def test_goal_exception_concurrent_approval_and_exact_stale_terms(
    setup: Setup, pg_engine: Engine, goal: Goal, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ordinary(setup, goal)
    request = _propose(setup, pg_engine, goal, kind="withdrawal", amount=2_000)
    next_year = datetime(request["calendar_year"] + 1, 1, 2, tzinfo=UTC)
    path = f"{_ADMIN}/{request['case_id']}/decision"
    body = {"terms_digest": request["terms_digest"], "decision": "approve"}
    with monkeypatch.context() as simulated_clock:
        simulated_clock.setattr(finance_goal_exceptions, "_now", lambda _workflow: next_year)
        stale = setup.client.post(path, headers=_key(goal.branch), json=body)
        assert stale.status_code == 409, stale.text
        assert stale.json()["error"]["code"] == "finance_goal_exception_terms_changed"

    second, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
        email="goal-case-concurrent-branch@example.com",
    )
    _add_recent_totp_proof(pg_engine, second)
    old_terms = _propose(setup, pg_engine, goal, kind="withdrawal", amount=1_700)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(
                lambda headers: setup.client.post(path, headers=_key(headers), json=body),
                (goal.branch, second),
            )
        )
    assert sorted(response.status_code for response in results) == [200, 409], [
        r.text for r in results
    ]
    stale_terms = setup.client.post(
        f"{_ADMIN}/{old_terms['case_id']}/decision",
        headers=_key(goal.branch),
        json={"terms_digest": old_terms["terms_digest"], "decision": "approve"},
    )
    assert stale_terms.status_code == 409
    assert stale_terms.json()["error"]["code"] == "finance_goal_exception_terms_changed"
    terminal = _decide(setup, goal, old_terms, decision="decline")
    assert terminal["state"] == "declined" and terminal["withdrawal_id"] is None
    with Session(pg_engine) as session:
        cycle = session.get(ContributionCycle, goal.cycle_id)
        assert cycle is not None and cycle.collected_minor == 5_000
        assert (
            session.scalar(
                select(func.count())
                .select_from(ContributionGoalWithdrawal)
                .where(ContributionGoalWithdrawal.exception_id.is_not(None))
            )
            == 1
        )


@pytest.mark.postgres
def test_exception_close_preserves_unresolved_cosaver_claim(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    _ordinary(setup, goal)
    _, cosaver, _ = _seed_contribution_client_member(
        setup, pg_engine, email="goal-case-cosaver@example.com"
    )
    with Session(pg_engine) as session, session.begin():
        session.add(
            ContributionParticipation(
                program_id=goal.program_id,
                target_type="member",
                identity_id=cosaver,
                state="approved",
                assigned_minor=4_000,
            )
        )
    blocked = setup.client.post(
        f"{goal.cycle_path}/withdrawal-exceptions",
        headers=_key(goal.owner),
        json=_propose_body(pg_engine, goal, kind="close", amount=7_000),
    )
    assert blocked.status_code == 409, blocked.text
    assert blocked.json()["error"]["code"] == "finance_goal_exception_source_claim_unresolved"
    with Session(pg_engine) as session:
        cycle = session.get(ContributionCycle, goal.cycle_id)
        assert cycle is not None and cycle.state == "active" and cycle.collected_minor == 7_000


@pytest.mark.postgres
def test_goal_exception_rechecks_approval_expiring_during_wallet_wait(
    setup: Setup, pg_engine: Engine, goal: Goal, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ordinary(setup, goal)
    request = _propose(setup, pg_engine, goal, kind="withdrawal", amount=2_000)
    path = f"{_ADMIN}/{request['case_id']}/decision"
    body = {"terms_digest": request["terms_digest"], "decision": "approve"}
    backend: Queue[int] = Queue()
    decide = finance_goal_exceptions.decide_goal_exception

    def observe(session: Session, **terms):
        backend.put(session.execute(select(func.pg_backend_pid())).scalar_one())
        return decide(session, **terms)

    monkeypatch.setattr(finance_goal_exceptions, "decide_goal_exception", observe)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with Session(pg_engine) as blocker, blocker.begin():
            blocker.execute(
                select(FinanceWallet.id).where(FinanceWallet.id == goal.wallet_id).with_for_update()
            ).scalar_one()
            with Session(pg_engine) as setup_session, setup_session.begin():
                assignment = setup_session.get(AdminAssignment, goal.branch_assignment)
                assert assignment is not None
                expiry = setup_session.execute(
                    select(func.clock_timestamp())
                ).scalar_one() + timedelta(seconds=8)
                assignment.expires_at = expiry
            run = pool.submit(setup.client.post, path, headers=_key(goal.branch), json=body)
            worker_pid = backend.get(timeout=5)
            start = monotonic()
            while not blocker.scalar(
                text("SELECT pg_backend_pid() = ANY(pg_blocking_pids(:worker))"),
                {"worker": worker_pid},
            ):
                assert not run.done() and monotonic() - start < 6, (
                    "Approval must reach the held wallet row"
                )
                sleep(0.025)
            while blocker.execute(select(func.clock_timestamp())).scalar_one() <= expiry:
                sleep(0.025)
        result = run.result(timeout=10)
    assert result.status_code in {403, 404}, result.text
    with Session(pg_engine) as session:
        case = session.get(ContributionGoalException, UUID(request["case_id"]))
        balance = session.get(FinanceWalletBalance, goal.wallet_id)
        cycle = session.get(ContributionCycle, goal.cycle_id)
        assert case is not None and case.state == "pending"
        assert balance is not None and balance.posted_minor == 5_000
        assert cycle is not None and cycle.collected_minor == 7_000
        assert (
            session.scalar(
                select(ContributionGoalWithdrawal.id).where(
                    ContributionGoalWithdrawal.exception_id == case.id
                )
            )
            is None
        )


def _wait_for_lock(engine: Engine, *, worker_pid: int, holder_pid: int) -> None:
    deadline = monotonic() + 8
    with Session(engine) as observer:
        while not observer.scalar(
            text("SELECT :holder = ANY(pg_blocking_pids(:worker))"),
            {"holder": holder_pid, "worker": worker_pid},
        ):
            assert monotonic() < deadline, "Expected the case operation to wait for the holder"
            sleep(0.025)


@pytest.mark.postgres
def test_goal_exception_reason_serializes_with_same_admin_approval(
    setup: Setup, pg_engine: Engine, goal: Goal, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ordinary(setup, goal)
    case = _propose(setup, pg_engine, goal, kind="withdrawal", amount=2_000)
    path = f"{_ADMIN}/{case['case_id']}"
    body = {"terms_digest": case["terms_digest"], "decision": "approve"}
    waiting: Queue[int] = Queue()
    reading: Queue[int] = Queue()
    release = Event()
    recent = finance_goal_exceptions._recent_mfa
    hint = finance_goal_exceptions._branch_assignment_hint

    def pause_read(workflow, actor) -> None:
        if workflow.request.method == "GET":
            reading.put(workflow.session.execute(select(func.pg_backend_pid())).scalar_one())
            assert release.wait(15)
        recent(workflow, actor)

    def observe_approval(workflow, actor, branch_id):
        assignment = hint(workflow, actor, branch_id)
        if workflow.request.method == "POST":
            waiting.put(workflow.session.execute(select(func.pg_backend_pid())).scalar_one())
        return assignment

    monkeypatch.setattr(finance_goal_exceptions, "_recent_mfa", pause_read)
    monkeypatch.setattr(finance_goal_exceptions, "_branch_assignment_hint", observe_approval)
    with ThreadPoolExecutor(max_workers=2) as pool:
        review = pool.submit(setup.client.get, path, headers=goal.branch)
        try:
            reader_pid = reading.get(timeout=8)
            approve = pool.submit(
                setup.client.post, f"{path}/decision", headers=_key(goal.branch), json=body
            )
            _wait_for_lock(pg_engine, worker_pid=waiting.get(timeout=8), holder_pid=reader_pid)
        finally:
            release.set()
        read_result = review.result(timeout=10)
        decision = approve.result(timeout=10)
    assert read_result.status_code == 200, read_result.text
    assert read_result.json()["state"] == "pending"
    assert decision.status_code == 200, decision.text
    assert decision.json()["state"] == "approved"


@pytest.mark.postgres
def test_goal_exception_uses_exact_current_group_and_rechecks_after_scope_wait(
    setup: Setup, pg_engine: Engine, goal: Goal, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ordinary(setup, goal)
    with Session(pg_engine) as session, session.begin():
        membership = session.get(Membership, goal.membership_id)
        program = session.get(ContributionProgram, goal.program_id)
        assert membership is not None and program is not None
        membership.group_id = setup.group_id
        membership.group_parent_id = setup.cbo_id
        program.scope_organization_id = setup.group_id
    case = _propose(setup, pg_engine, goal, kind="withdrawal", amount=2_000)
    path = f"{_ADMIN}/{case['case_id']}"
    assert setup.client.get(_ADMIN, headers=goal.branch).json()["items"] == [case]
    assert setup.client.get(path, headers=goal.branch).status_code == 200
    backends: Queue[int] = Queue()
    hold_scope = finance_goal_exceptions._lock_membership_scope

    def observe_scope(workflow, owner_id, membership_id):
        backends.put(workflow.session.execute(select(func.pg_backend_pid())).scalar_one())
        return hold_scope(workflow, owner_id, membership_id)

    monkeypatch.setattr(finance_goal_exceptions, "_lock_membership_scope", observe_scope)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with Session(pg_engine) as blocker, blocker.begin():
            organization = blocker.get(Organization, setup.group_id, with_for_update=True)
            assert organization is not None
            holder_pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            review = pool.submit(setup.client.get, path, headers=goal.branch)
            _wait_for_lock(pg_engine, worker_pid=backends.get(timeout=8), holder_pid=holder_pid)
            organization.state = "inactive"
        denied = review.result(timeout=10)
    assert denied.status_code == 404, denied.text
    assert "Synthetic emergency medical transport" not in denied.text
    assert setup.client.get(_ADMIN, headers=goal.branch).json()["items"] == []
    result = setup.client.post(
        f"{path}/decision",
        headers=_key(goal.branch),
        json={"terms_digest": case["terms_digest"], "decision": "approve"},
    )
    assert result.status_code == 404, result.text

    with Session(pg_engine) as session, session.begin():
        organization = session.get(Organization, setup.group_id)
        program = session.get(ContributionProgram, goal.program_id)
        assert organization is not None and program is not None
        organization.state = "active"
        program.initiator_identity_id = _session_record(session, goal.branch).user_id
    assert setup.client.get(_ADMIN, headers=goal.branch).json()["items"] == []
    assert setup.client.get(path, headers=goal.branch).status_code == 404


@pytest.mark.postgres
def test_goal_exception_rechecks_eligibility_after_notices_and_preserves_authorized_replay(
    setup: Setup, pg_engine: Engine, goal: Goal, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ordinary(setup, goal)
    case = _propose(setup, pg_engine, goal, kind="withdrawal", amount=2_000)
    path = f"{_ADMIN}/{case['case_id']}/decision"
    headers = _key(goal.branch)
    body = {"terms_digest": case["terms_digest"], "decision": "approve"}
    notify = finance_goal_exceptions._notify
    staged_receipts: list[UUID] = []

    def restrict_owner(session: Session) -> None:
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        _publish_kyc_requirement(
            session,
            setup,
            published_at=now - timedelta(days=2),
            notice_effective_at=now - timedelta(days=1),
        )

    def notify_and_restrict(workflow, **notice) -> None:
        notify(workflow, **notice)
        staged_receipts.append(notice["resource_id"])
        restrict_owner(workflow.session)

    with monkeypatch.context() as late_policy:
        late_policy.setattr(finance_goal_exceptions, "_notify", notify_and_restrict)
        denied = setup.client.post(path, headers=headers, json=body)
    assert denied.status_code == 403, denied.text
    assert denied.json()["error"]["code"] == "finance_member_restricted"
    (rolled_back_receipt,) = staged_receipts
    with Session(pg_engine) as session:
        row = session.get(ContributionGoalException, UUID(case["case_id"]))
        cycle = session.get(ContributionCycle, goal.cycle_id)
        balance = session.get(FinanceWalletBalance, goal.wallet_id)
        assert row is not None and row.state == "pending"
        assert cycle is not None and cycle.collected_minor == 7_000
        assert balance is not None and balance.posted_minor == 5_000
        assert session.get(ContributionGoalWithdrawal, rolled_back_receipt) is None
        assert (
            session.scalar(
                select(NotificationInboxItem.id).where(
                    NotificationInboxItem.resource_id == rolled_back_receipt
                )
            )
            is None
        )
        assert (
            session.scalar(
                select(IdempotencyRecord.id).where(
                    IdempotencyRecord.key_digest
                    == hashlib.sha256(headers["Idempotency-Key"].encode()).hexdigest()
                )
            )
            is None
        )

    approved = setup.client.post(path, headers=headers, json=body)
    assert approved.status_code == 200, approved.text
    another = _propose(setup, pg_engine, goal, kind="withdrawal", amount=1_000)
    with Session(pg_engine) as session, session.begin():
        restrict_owner(session)
    blocked = setup.client.post(
        f"{_ADMIN}/{another['case_id']}/decision",
        headers=_key(goal.branch),
        json={"terms_digest": another["terms_digest"], "decision": "approve"},
    )
    assert blocked.status_code == 403, blocked.text
    replay = setup.client.post(path, headers=headers, json=body)
    assert replay.status_code == 200, replay.text
    assert replay.json() == approved.json()


@pytest.mark.postgres
def test_goal_exception_cannot_take_over_existing_refund_pending(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    _ordinary(setup, goal)
    case = _propose(setup, pg_engine, goal, kind="close", amount=7_000)
    with Session(pg_engine) as session, session.begin():
        cycle = session.get(ContributionCycle, goal.cycle_id)
        assert cycle is not None
        cycle.state = "refund_pending"
    propose = setup.client.post(
        f"{goal.cycle_path}/withdrawal-exceptions",
        headers=_key(goal.owner),
        json=_propose_body(pg_engine, goal, kind="close", amount=7_000),
    )
    decide = setup.client.post(
        f"{_ADMIN}/{case['case_id']}/decision",
        headers=_key(goal.branch),
        json={"terms_digest": case["terms_digest"], "decision": "approve"},
    )
    for denied in (propose, decide):
        assert denied.status_code == 409, denied.text
        assert denied.json()["error"]["code"] == "finance_goal_withdrawal_unavailable"
    with Session(pg_engine) as session:
        cycle = session.get(ContributionCycle, goal.cycle_id)
        row = session.get(ContributionGoalException, UUID(case["case_id"]))
        assert (
            cycle is not None and cycle.state == "refund_pending" and cycle.collected_minor == 7_000
        )
        assert row is not None and row.state == "pending"


@pytest.mark.postgres
def test_goal_exception_migration_upgrades_existing_ordinary_history_and_preserves_cases(
    setup: Setup, pg_engine: Engine, goal: Goal
) -> None:
    _ordinary(setup, goal)
    config = migration_config()
    revision = ScriptDirectory.from_config(config).get_revision("0111_goal_withdrawal_exception")
    assert revision is not None and isinstance(revision.down_revision, str)
    predecessor = revision.down_revision
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, predecessor)
        assert not inspect(connection).has_table("uvse_finance_goal_exception")
        count = connection.execute(
            text("SELECT count(*) FROM uvse_finance_goal_withdrawal")
        ).scalar_one()
        assert count == 3
        command.upgrade(config, "head")
        command.check(config)
        assert (
            connection.execute(
                text("SELECT count(*) FROM uvse_finance_goal_withdrawal WHERE exception_id IS NULL")
            ).scalar_one()
            == 3
        )

    request = _propose(setup, pg_engine, goal, kind="withdrawal", amount=2_000)
    _decide(setup, goal, request)
    with (
        pytest.raises(RuntimeError, match="Goal exception history must be retained"),
        pg_engine.begin() as connection,
    ):
        config.attributes["connection"] = connection
        command.downgrade(config, predecessor)


@pytest.mark.postgres
def test_goal_exception_routes_are_disabled_outside_the_guarded_sandbox(
    setup: Setup, pg_engine: Engine, goal: Goal, monkeypatch: pytest.MonkeyPatch
) -> None:
    body = _propose_body(pg_engine, goal, kind="withdrawal", amount=1_000)
    hosted = application.get_settings().model_copy(
        update={"environment": "staging", "database_url": None}
    )
    monkeypatch.setattr(finance_requests, "get_settings", lambda: hosted)
    monkeypatch.setattr(application, "get_settings", lambda: hosted)
    request = setup.client.post(
        f"{goal.cycle_path}/withdrawal-exceptions", headers=_key(goal.owner), json=body
    )
    listing = setup.client.get(_ADMIN, headers=goal.branch)
    for result in (request, listing):
        assert result.status_code == 503, result.text
        assert result.json()["error"]["code"] == "finance_goal_exception_sandbox_unavailable"
