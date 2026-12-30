"""Sandbox collective goal funding and historical custody boundaries."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from hmac import digest
from secrets import token_urlsafe
from typing import cast
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo

import pytest
from alembic.script import ScriptDirectory
from conftest import downgrade_migration_step, migration_config
from sqlalchemy import Engine, delete, func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_collective_goal_plans import _wait_for_workers
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
    kyc_reviewer,
)
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.contribution_programs import service as contribution_service
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionEscrowAccount,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionPayout,
    ContributionProgram,
    ContributionRefund,
)
from uvse_api.domains.finance.contribution_programs.service import (
    ensure_branch_escrow,
    reconcile_contribution_cycle,
    request_contribution_payout,
)
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.policies.debit_limits import (
    authorize_wallet_debit,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.policies.models import FinanceDebitLimitPolicy
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.models import AdminAssignment, ExecutiveAppointment
from uvse_api.domains.organizations.service import SqlOrganizationAuthority

_PIN = "123456"


@pytest.fixture(autouse=True)
def _local_wallet_settings(setup: Setup, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)


@dataclass(frozen=True, slots=True)
class GoalMember:
    scope_id: UUID
    identity_id: UUID
    membership_id: UUID
    wallet_id: UUID
    client: dict[str, str]
    reviewer: dict[str, str]
    reviewer_id: UUID


def _key(headers: dict[str, str]) -> dict[str, str]:
    return {**headers, "Idempotency-Key": token_urlsafe(24)}


def _member(setup: Setup, pg_engine: Engine, *, kind: str) -> GoalMember:
    scope_id = setup.group_id if kind == "group" else setup.cbo_id
    headers, member_id, membership_id = _seed_contribution_client_member(
        setup,
        pg_engine,
        email=f"custody-{kind}@example.com",
        group_id=setup.group_id if kind == "group" else None,
    )
    reviewer, assignment_id = kyc_reviewer(
        pg_engine,
        role="group_leader" if kind == "group" else "cbo_admin",
        organization_id=scope_id,
        kind=kind,
        email=f"custody-{kind}-reviewer@example.com",
    )
    with Session(pg_engine) as session, session.begin():
        assignment = session.get(AdminAssignment, assignment_id)
        assert assignment is not None
        reviewer_id = assignment.user_id
        session.add(
            ExecutiveAppointment(
                membership_id=membership_id,
                member_user_id=member_id,
                organization_id=scope_id,
                organization_kind=kind,
                office="chairperson",
                appointed_at=datetime.now(UTC),
                appointed_by=reviewer_id,
            )
        )
        pin_hash = digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + member_id.bytes + b"\0" + _PIN.encode(), "sha256"
        ).hex()
        session.add(
            WalletPin(
                user_id=member_id,
                password_hash=hash_password(pin_hash),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=member_id, amount_minor=100_000
        )
    return GoalMember(scope_id, member_id, membership_id, wallet_id, headers, reviewer, reviewer_id)


def _propose(setup: Setup, member: GoalMember, title: str) -> str:
    response = setup.client.post(
        "/api/v1/client/grow/contribution-programs",
        headers=_key(member.client),
        json={
            "scope_organization_id": str(member.scope_id),
            "program_type": "organization_goal",
            "title": title,
            "target_minor": "10000",
            "due_at": (datetime.now(UTC) + timedelta(days=15)).isoformat(),
        },
    )
    assert response.status_code == 201, response.text
    return str(response.json()["program_id"])


def _approve(setup: Setup, member: GoalMember, goal_id: str) -> tuple[UUID, UUID]:
    response = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{goal_id}/approve",
        headers=_key(member.reviewer),
    )
    assert response.status_code == 200, response.text
    view = response.json()
    return UUID(view["cycle_id"]), UUID(view["participation_id"])


def _request(cycle: UUID, participant: UUID, amount: int) -> tuple[str, dict[str, str]]:
    path = f"/api/v1/client/grow/contribution-cycles/{cycle}/payments"
    return path, {
        "participation_id": str(participant),
        "amount_minor": str(amount),
        "wallet_pin": _PIN,
    }


@pytest.mark.postgres
def test_collective_goal_custody_isolated_by_goal_and_never_generically_released(
    setup: Setup, pg_engine: Engine
) -> None:
    group = _member(setup, pg_engine, kind="group")
    cbo = _member(setup, pg_engine, kind="cbo")
    group_goal = _propose(setup, group, "Group irrigation supplies")
    cbo_goal = _propose(setup, cbo, "CBO workshop equipment")
    with Session(pg_engine) as session, session.begin():
        branch_pool_id = ensure_branch_escrow(
            session,
            authority=SqlOrganizationAuthority(session),
            branch_organization_id=setup.branch_id,
        ).id
    group_cycle, group_participant = _approve(setup, group, group_goal)
    cbo_cycle, cbo_participant = _approve(setup, cbo, cbo_goal)
    assert _approve(setup, group, group_goal) == (group_cycle, group_participant)
    group_path, group_body = _request(group_cycle, group_participant, 10_000)
    cbo_path, cbo_body = _request(cbo_cycle, cbo_participant, 3_000)
    missing_proof = setup.client.post(group_path, headers=_key(group.client), json=group_body)
    assert missing_proof.status_code == 403
    assert missing_proof.json()["error"]["code"] == "mfa_recent_proof_required"
    denied_other = setup.client.post(group_path, headers=_key(cbo.client), json=group_body)
    assert denied_other.status_code == 404
    _add_recent_totp_proof(pg_engine, group.client)
    _add_recent_totp_proof(pg_engine, cbo.client)
    bad_pin = setup.client.post(
        group_path, headers=_key(group.client), json={**group_body, "wallet_pin": "111111"}
    )
    assert bad_pin.status_code == 422 and bad_pin.json()["error"]["code"] == "wallet_pin_invalid"
    for path, body, member in ((group_path, group_body, group), (cbo_path, cbo_body, cbo)):
        response = setup.client.post(path, headers=_key(member.client), json=body)
        assert response.status_code == 201, response.text
        assert response.json()["collected_minor"] == body["amount_minor"]
    release = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{group_cycle}/payout", headers=_key(group.reviewer)
    )
    assert release.status_code == 409, release.text
    assert (
        release.json()["error"]["code"] == "finance_collective_goal_dedicated_disbursement_required"
    )
    with Session(pg_engine) as session, session.begin():
        custody = {
            escrow.goal_program_id: escrow
            for escrow in session.scalars(select(ContributionEscrowAccount))
        }
        pool = custody[None]
        assert pool.id == branch_pool_id
        assert len(custody) == 3
        assert {escrow.branch_organization_id for escrow in custody.values()} == {setup.branch_id}
        for goal, cycle_id, member, amount in (
            (group_goal, group_cycle, group, 10_000),
            (cbo_goal, cbo_cycle, cbo, 3_000),
        ):
            escrow = custody[UUID(goal)]
            account = session.get(FinanceAccount, escrow.ledger_account_id)
            assert account is not None
            assert account.code == f"finance:contribution:escrow:goal:{goal}"
            assert (account.account_type, account.normal_side, account.currency) == (
                "liability",
                "credit",
                "KES",
            )
            assert (
                session.scalar(
                    select(FinanceWallet.id).where(FinanceWallet.ledger_account_id == account.id)
                )
                is None
            )
            payment = session.scalars(
                select(ContributionPaymentAllocation).where(
                    ContributionPaymentAllocation.cycle_id == cycle_id
                )
            ).one()
            wallet = session.get(FinanceWallet, member.wallet_id)
            balance = session.get(FinanceWalletBalance, member.wallet_id)
            assert wallet is not None and balance is not None
            assert payment.escrow_account_id == escrow.id
            assert balance.posted_minor == 100_000 - amount
            lines = session.scalars(
                select(FinanceJournalEntry).where(
                    FinanceJournalEntry.journal_batch_id == payment.journal_batch_id
                )
            )
            assert {(line.account_id, line.direction, line.amount_minor) for line in lines} == {
                (wallet.ledger_account_id, "debit", amount),
                (account.id, "credit", amount),
            }
            assert reconcile_contribution_cycle(session, cycle_id=cycle_id) == amount
        assert (
            session.scalar(
                select(FinanceJournalEntry.id).where(
                    FinanceJournalEntry.account_id == pool.ledger_account_id
                )
            )
            is None
        )
        assert session.scalar(select(ContributionPayout.id)) is None
        group_payment = session.scalars(
            select(ContributionPaymentAllocation).where(
                ContributionPaymentAllocation.cycle_id == group_cycle
            )
        ).one()
        with pytest.raises(DBAPIError, match="Posted custody command is immutable"):
            with session.begin_nested():
                session.execute(
                    update(ContributionPaymentCommand)
                    .where(ContributionPaymentCommand.id == group_payment.payment_command_id)
                    .values(source_wallet_id=cbo.wallet_id)
                )
        with pytest.raises(DBAPIError, match="Posted custody allocation is immutable"):
            with session.begin_nested():
                session.execute(
                    update(ContributionPaymentAllocation)
                    .where(ContributionPaymentAllocation.id == group_payment.id)
                    .values(source_wallet_id=cbo.wallet_id)
                )
        with pytest.raises(
            DBAPIError, match="Collective refund counter requires original-source journal proof"
        ):
            with session.begin_nested():
                session.execute(
                    update(ContributionPaymentAllocation)
                    .where(ContributionPaymentAllocation.id == group_payment.id)
                    .values(refunded_minor=group_payment.amount_minor)
                )
                session.execute(text("SET CONSTRAINTS collective_custody_refund_counter IMMEDIATE"))
        with pytest.raises(
            ValueError, match="finance_collective_goal_dedicated_disbursement_required"
        ):
            request_contribution_payout(
                session, cycle_id=group_cycle, actor_id=group.reviewer_id, request_id=uuid4()
            )
        with pytest.raises(DBAPIError, match="Collective cycle custody mismatch"):
            with session.begin_nested():
                session.execute(
                    update(ContributionCycle)
                    .where(ContributionCycle.id == group_cycle)
                    .values(escrow_account_id=pool.id)
                )
                session.execute(text("SET CONSTRAINTS collective_custody_cycle IMMEDIATE"))
        with pytest.raises(DBAPIError, match="Unsupported collective custody journal"):
            with session.begin_nested():
                group_wallet = session.get(FinanceWallet, group.wallet_id)
                assert group_wallet is not None
                audit = append_audit(
                    session,
                    actor_type="system",
                    action="finance.test.unsupported_journal",
                    resource_type="contribution_cycle",
                    resource_id=group_cycle,
                    request_id=uuid4(),
                    outcome="success",
                )
                post_journal(
                    session,
                    source_type="test.unapproved_custody_release",
                    source_id=uuid4(),
                    audit_record_id=audit.id,
                    lines=(
                        JournalLine(custody[UUID(group_goal)].ledger_account_id, "debit", 100),
                        JournalLine(group_wallet.ledger_account_id, "credit", 100),
                    ),
                )
                session.execute(text("SET CONSTRAINTS collective_custody_journal IMMEDIATE"))
        with pytest.raises(DBAPIError, match="Collective custody survives downgrade"):
            with session.begin_nested():
                downgrade_migration_step(session.connection(), "0123_collective_goal_custody")


@pytest.mark.postgres
def test_duplicate_collective_funding_posts_once_and_replays_while_wallet_frozen(
    setup: Setup, pg_engine: Engine
) -> None:
    member = _member(setup, pg_engine, kind="group")
    cycle, participant = _approve(setup, member, _propose(setup, member, "Shared rainwater tank"))
    _add_recent_totp_proof(pg_engine, member.client)
    path, body = _request(cycle, participant, 6_000)
    headers = _key(member.client)
    with ThreadPoolExecutor(max_workers=2) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            lock_wallet_debit_admission(blocker, member.wallet_id)
            pending = [
                executor.submit(setup.client.post, path, headers=headers, json=body)
                for _ in range(2)
            ]
            _wait_for_workers(blocker, count=2)
        responses = [future.result(timeout=10) for future in pending]
    assert all(response.status_code == 201 for response in responses), [r.text for r in responses]
    assert responses[0].json() == responses[1].json()
    with Session(pg_engine) as session, session.begin():
        wallet = session.get(FinanceWallet, member.wallet_id)
        assert wallet is not None
        wallet.state = "frozen"
    frozen_replay = setup.client.post(path, headers=headers, json=body)
    assert frozen_replay.status_code == 201, frozen_replay.text
    assert frozen_replay.json() == responses[0].json()
    changed = setup.client.post(path, headers=headers, json={**body, "amount_minor": "1000"})
    assert changed.status_code == 409, changed.text
    fresh = setup.client.post(
        path, headers=_key(member.client), json={**body, "amount_minor": "1000"}
    )
    assert fresh.status_code == 403, fresh.text
    with Session(pg_engine) as session, session.begin():
        assert session.scalar(select(func.count()).select_from(ContributionPaymentAllocation)) == 1
        assert reconcile_contribution_cycle(session, cycle_id=cycle) == 6_000
        balance = session.get(FinanceWalletBalance, member.wallet_id)
        assert balance is not None and balance.posted_minor == 94_000


@pytest.mark.postgres
def test_collective_goal_provisioning_and_new_funding_are_unavailable_in_hosted_staging(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    member = _member(setup, pg_engine, kind="cbo")
    goal_id = _propose(setup, member, "CBO hand tools")
    cycle, participant = _approve(setup, member, _propose(setup, member, "CBO rainwater tank"))
    _add_recent_totp_proof(pg_engine, member.client)
    settings = application.get_settings().model_copy(
        update={"environment": "staging", "database_url": None}
    )
    monkeypatch.setattr(application, "get_settings", lambda: settings)
    approval = setup.client.post(
        f"/api/v1/admin/grow/contribution-programs/{goal_id}/approve",
        headers=_key(member.reviewer),
    )
    assert approval.status_code == 403, approval.text
    assert approval.json()["error"]["code"] == "finance_collective_goal_custody_unavailable"
    path, body = _request(cycle, participant, 3_000)
    funding = setup.client.post(path, headers=_key(member.client), json=body)
    assert funding.status_code == 403, funding.text
    assert funding.json()["error"]["code"] == "finance_collective_goal_custody_unavailable"
    with Session(pg_engine) as session, session.begin():
        assert session.scalar(select(func.count()).select_from(ContributionEscrowAccount)) == 1
        assert session.scalar(select(func.count()).select_from(ContributionPaymentAllocation)) == 0
        assert reconcile_contribution_cycle(session, cycle_id=cycle) == 0


@pytest.mark.postgres
def test_invited_child_group_member_can_fund_exact_cbo_goal(
    setup: Setup, pg_engine: Engine
) -> None:
    cbo = _member(setup, pg_engine, kind="cbo")
    child = _member(setup, pg_engine, kind="group")
    goal = _propose(setup, cbo, "CBO community equipment")
    cycle, _ = _approve(setup, cbo, goal)
    owner_path = f"/api/v1/admin/grow/contribution-programs/{goal}"
    request_path = f"/api/v1/client/grow/contribution-programs/{goal}/participation/request"
    denied = setup.client.post(request_path, headers=_key(child.client))
    assert denied.status_code == 404, denied.text
    invited = setup.client.post(
        f"{owner_path}/organizations/{setup.group_id}/invite",
        headers=_key(cbo.reviewer),
    )
    assert invited.status_code == 201, invited.text
    invitation_id = invited.json()["participation_id"]
    accepted = setup.client.post(
        f"/api/v1/admin/grow/contribution-organization-invitations/{invitation_id}/respond",
        headers=_key(child.reviewer),
        json={"decision": "accept"},
    )
    assert accepted.status_code == 200, accepted.text
    requested = setup.client.post(request_path, headers=_key(child.client))
    assert requested.status_code == 201, requested.text
    assigned = setup.client.post(
        f"{owner_path}/participants/{child.membership_id}/approve",
        headers=_key(cbo.reviewer),
        json={"assigned_minor": "3000", "expected_program_version": 2},
    )
    assert assigned.status_code == 200, assigned.text
    _add_recent_totp_proof(pg_engine, child.client)
    participation = UUID(requested.json()["participation_id"])
    path, body = _request(cycle, participation, 3_000)
    paid = setup.client.post(path, headers=_key(child.client), json=body)
    assert paid.status_code == 201, paid.text
    with Session(pg_engine) as session, session.begin():
        payment = session.scalars(select(ContributionPaymentAllocation)).one()
        escrow = session.get(ContributionEscrowAccount, payment.escrow_account_id)
        assert escrow is not None and escrow.goal_program_id == UUID(goal)
        assert payment.payer_identity_id == child.identity_id
        assert payment.source_wallet_id == child.wallet_id
        assert reconcile_contribution_cycle(session, cycle_id=cycle) == 3_000


def _publish_limit(
    engine: Engine, *, version: int, daily: int, monthly: int, timezone: str = "Africa/Nairobi"
) -> UUID:
    with Session(engine) as session, session.begin():
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.debit_policy",
            resource_type="finance_debit_limit_policy",
            request_id=uuid4(),
            outcome="success",
        )
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        policy = FinanceDebitLimitPolicy(
            version=version,
            time_zone=timezone,
            member_transaction_minor=30_000,
            member_daily_minor=daily,
            member_monthly_minor=monthly,
            organization_transaction_minor=30_000,
            organization_daily_minor=daily,
            organization_monthly_minor=monthly,
            created_audit_id=audit.id,
            published_audit_id=audit.id,
            created_at=now,
            published_at=now,
        )
        session.add(policy)
        session.flush()
        return policy.id


@pytest.mark.postgres
def test_collective_goal_funding_counts_ordinary_wallet_use_in_daily_and_monthly_caps(
    setup: Setup, pg_engine: Engine
) -> None:
    member = _member(setup, pg_engine, kind="cbo")
    cycle, participant = _approve(setup, member, _propose(setup, member, "Shared equipment"))
    _add_recent_totp_proof(pg_engine, member.client)
    policy_id = _publish_limit(pg_engine, version=1, daily=30_000, monthly=36_000)
    ordinary_url = "/api/v1/client/finance/personal-savings/funding"
    ordinary_body = {"amount_minor": 25_000, "wallet_pin": _PIN}
    ordinary = setup.client.post(ordinary_url, headers=_key(member.client), json=ordinary_body)
    assert ordinary.status_code == 201, ordinary.text
    path, body = _request(cycle, participant, 3_000)
    paid = setup.client.post(path, headers=_key(member.client), json=body)
    assert paid.status_code == 201, paid.text
    daily = setup.client.post(path, headers=_key(member.client), json=body)
    assert (
        daily.status_code == 409
        and daily.json()["error"]["code"] == "finance_debit_daily_limit_exceeded"
    )
    _publish_limit(pg_engine, version=2, daily=36_000, monthly=36_000)
    ordinary_daily = setup.client.post(
        ordinary_url, headers=_key(member.client), json={**ordinary_body, "amount_minor": 10_000}
    )
    assert ordinary_daily.status_code == 409
    assert ordinary_daily.json()["error"]["code"] == "finance_debit_daily_limit_exceeded"
    now = datetime.now(UTC)
    for timezone in ("Pacific/Kiritimati", "Etc/GMT+12"):
        local_now = now.astimezone(ZoneInfo(timezone))
        next_day = local_now + timedelta(days=1)
        if local_now.month == next_day.month:
            break
    else:
        pytest.fail("Could not choose an admission date in the same local month")
    _publish_limit(pg_engine, version=3, daily=36_000, monthly=36_000, timezone=timezone)
    with Session(pg_engine) as session, session.begin():
        assert reconcile_contribution_cycle(session, cycle_id=cycle) == 3_000
        record = session.scalars(
            select(AuditRecord).where(AuditRecord.action == "finance.contribution.payment_posted")
        ).one()
        assert record.details["debit_limit_policy_id"] == str(policy_id)
        wallet = session.get(FinanceWallet, member.wallet_id)
        assert wallet is not None
        lock_wallet_debit_admission(session, wallet.id)
        with pytest.raises(ValueError, match="finance_debit_monthly_limit_exceeded"):
            authorize_wallet_debit(
                session,
                source=wallet,
                total_debit_minor=10_000,
                environment="test",
                admitted_at=next_day,
            )


def _record_legacy_pool_payment(
    pg_engine: Engine,
    setup: Setup,
    *,
    goal_id: UUID,
    member: GoalMember,
    headers: dict[str, str],
) -> tuple[UUID, UUID]:
    """Record the exact historical evidence shape used before dedicated custody."""
    with Session(pg_engine) as session, session.begin():
        pool = ensure_branch_escrow(
            session,
            authority=SqlOrganizationAuthority(session),
            branch_organization_id=setup.branch_id,
        )
        goal = session.get(ContributionProgram, goal_id)
        wallet = session.get(FinanceWallet, member.wallet_id)
        assert goal is not None and wallet is not None and goal.proposed_due_at is not None
        participation = session.scalars(
            select(ContributionParticipation).where(ContributionParticipation.program_id == goal_id)
        ).one()
        clock = session.execute(select(func.clock_timestamp())).scalar_one()
        goal.state = "active"
        goal.version = 2
        goal.approved_by = member.reviewer_id
        goal.approved_at = clock
        participation.state = "approved"
        participation.assigned_minor = 10_000
        participation.approved_by = member.reviewer_id
        participation.approved_at = clock
        cycle = ContributionCycle(
            program_id=goal_id,
            cycle_number=1,
            program_version=2,
            state="active",
            target_minor=10_000,
            collected_minor=3_000,
            starts_at=clock,
            due_at=goal.proposed_due_at,
            escrow_account_id=pool.id,
        )
        session.add(cycle)
        session.flush()
        session.add(
            ContributionCycleParticipation(
                cycle_id=cycle.id,
                participation_id=participation.id,
                assigned_minor=10_000,
                state="enrolled",
            )
        )
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=member.identity_id,
            action="finance.contribution.payment_posted",
            resource_type="contribution_cycle",
            resource_id=cycle.id,
            scope_id=goal.scope_organization_id,
            request_id=uuid4(),
            outcome="success",
        )
        command = ContributionPaymentCommand(
            cycle_id=cycle.id,
            participation_id=participation.id,
            payer_identity_id=member.identity_id,
            source_wallet_id=wallet.id,
            idempotency_key=UUID(bytes=sha256(headers["Idempotency-Key"].encode()).digest()[:16]),
            amount_minor=3_000,
            currency="KES",
            state="pending",
            funding_basis="owner_wallet",
            audit_record_id=audit.id,
        )
        session.add(command)
        session.flush()
        batch_id = post_journal(
            session,
            source_type="finance.contribution.payment",
            source_id=command.id,
            audit_record_id=audit.id,
            lines=(
                JournalLine(wallet.ledger_account_id, "debit", 3_000),
                JournalLine(pool.ledger_account_id, "credit", 3_000),
            ),
        )
        command.journal_batch_id = batch_id
        command.state = "posted"
        session.add(
            ContributionPaymentAllocation(
                program_id=goal_id,
                cycle_id=cycle.id,
                participation_id=participation.id,
                payer_identity_id=member.identity_id,
                source_wallet_id=wallet.id,
                escrow_account_id=pool.id,
                payment_command_id=command.id,
                journal_batch_id=batch_id,
                amount_minor=3_000,
                currency="KES",
            )
        )
        return cycle.id, participation.id


@pytest.mark.postgres
@pytest.mark.parametrize("legacy", [True, False])
def test_collective_goal_refunds_keep_the_exact_original_payer_and_source(
    setup: Setup, pg_engine: Engine, legacy: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    member = _member(setup, pg_engine, kind="group")
    goal = _propose(setup, member, "Community lighting equipment")
    payment_headers = _key(member.client)
    if legacy:
        cycle, participant = _record_legacy_pool_payment(
            pg_engine, setup, goal_id=UUID(goal), member=member, headers=payment_headers
        )
        config = migration_config()
        revision = ScriptDirectory.from_config(config).get_revision("0123_collective_goal_custody")
        assert revision is not None and isinstance(revision.down_revision, str)
        with pg_engine.begin() as connection:
            config.attributes["connection"] = connection
            command.downgrade(config, revision.down_revision)
            assert (
                connection.scalar(
                    text(
                        "SELECT collected_minor FROM uvse_finance_contribution_cycle WHERE id = :id"
                    ),
                    {"id": cycle},
                )
                == 3_000
            )
            connection.execute(
                text(
                    "INSERT INTO uvse_finance_contribution_refund"
                    " (id, payment_allocation_id, destination_wallet_id, amount_minor, "
                    "state, owner_approved_by) "
                    "SELECT :refund, id, source_wallet_id, amount_minor, 'approved', :actor "
                    "FROM uvse_finance_contribution_payment_allocation WHERE cycle_id = :cycle"
                ),
                {"refund": uuid4(), "actor": member.reviewer_id, "cycle": cycle},
            )
            connection.execute(
                text(
                    "UPDATE uvse_finance_contribution_cycle SET state = 'refund_pending' WHERE id = :id"
                ),
                {"id": cycle},
            )
            command.upgrade(config, "head")
        assert _approve(setup, member, goal) == (cycle, participant)
    else:
        _add_recent_totp_proof(pg_engine, member.client)
        cycle, participant = _approve(setup, member, goal)
    path, body = _request(cycle, participant, 3_000)
    if legacy:
        del body["wallet_pin"]
    paid = setup.client.post(path, headers=payment_headers, json=body)
    assert paid.status_code == 201, paid.text
    if legacy:
        fresh = setup.client.post(path, headers=_key(member.client), json=body)
        assert fresh.status_code == 409, fresh.text
        assert fresh.json()["error"]["code"] == "finance_collective_goal_custody_unavailable"

    branch, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
        email="custody-branch-reviewer@example.com",
    )
    request = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{cycle}/refunds", headers=_key(member.reviewer)
    )
    assert request.status_code == 200, request.text
    [refund] = request.json()
    base = f"/api/v1/admin/grow/contribution-refunds/{refund['record_id']}/approve"
    if legacy:
        queue = setup.client.get(
            "/api/v1/admin/grow/contribution-releases",
            params={"organization_id": str(setup.group_id)},
            headers=member.reviewer,
        )
        assert queue.status_code == 200, queue.text
        [pending] = queue.json()["items"]
        assert pending["release_id"] == refund["record_id"]
        assert pending["owner_approved"] is False
        missing_grant = setup.client.post(f"{base}/branch_custodian", headers=_key(branch))
        assert missing_grant.status_code == 409, missing_grant.text
        assert (
            missing_grant.json()["error"]["code"]
            == "finance_collective_refund_prior_approval_stale"
        )
    approved = setup.client.post(f"{base}/owner_admin", headers=_key(member.reviewer))
    assert approved.status_code == 200 and approved.json()["state"] == "approved", approved.text
    if legacy:

        def incorrect_settlement_audit(session: Session, **fields: object) -> AuditRecord:
            if fields["action"] == "finance.contribution.refund_posted":
                fields["action"] = "finance.contribution.refund_approved"
            return cast(Callable[..., AuditRecord], append_audit)(session, **fields)

        with monkeypatch.context() as patch:
            patch.setattr(contribution_service, "append_audit", incorrect_settlement_audit)
            invalid = setup.client.post(f"{base}/branch_custodian", headers=_key(branch))
        assert invalid.status_code == 503, invalid.text
        with Session(pg_engine) as session, session.begin():
            retained = session.get(ContributionRefund, UUID(refund["record_id"]))
            assert retained is not None and retained.branch_approval_audit_id is None
            assert retained.state == "approved" and retained.journal_batch_id is None
            assert reconcile_contribution_cycle(session, cycle_id=cycle) == 3_000
    posted = setup.client.post(f"{base}/branch_custodian", headers=_key(branch))
    assert posted.status_code == 200 and posted.json()["state"] == "posted", posted.text
    retried = setup.client.post(f"{base}/branch_custodian", headers=_key(branch))
    assert retried.status_code == 200 and retried.json() == posted.json(), retried.text
    with Session(pg_engine) as session, session.begin():
        balance = session.get(FinanceWalletBalance, member.wallet_id)
        wallet = session.get(FinanceWallet, member.wallet_id)
        assert balance is not None and wallet is not None and balance.posted_minor == 100_000
        allocation = session.scalars(select(ContributionPaymentAllocation)).one()
        escrow = session.get(ContributionEscrowAccount, allocation.escrow_account_id)
        refund_record = session.scalars(select(ContributionRefund)).one()
        assert escrow is not None and escrow.goal_program_id == (None if legacy else UUID(goal))
        assert refund_record.destination_wallet_id == allocation.source_wallet_id == wallet.id
        lines = session.scalars(
            select(FinanceJournalEntry).where(
                FinanceJournalEntry.journal_batch_id == refund_record.journal_batch_id
            )
        )
        assert {(line.account_id, line.direction, line.amount_minor) for line in lines} == {
            (escrow.ledger_account_id, "debit", 3_000),
            (wallet.ledger_account_id, "credit", 3_000),
        }
        assert reconcile_contribution_cycle(session, cycle_id=cycle) == 0


def _funded_refund_request(
    setup: Setup, pg_engine: Engine, *, owner_key: str | None = None
) -> tuple[GoalMember, UUID, str, dict[str, str]]:
    member = _member(setup, pg_engine, kind="group")
    _add_recent_totp_proof(pg_engine, member.client)
    cycle, participant = _approve(setup, member, _propose(setup, member, "Shared workshop tools"))
    path, body = _request(cycle, participant, 3_000)
    paid = setup.client.post(path, headers=_key(member.client), json=body)
    assert paid.status_code == 201, paid.text
    request = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{cycle}/refunds", headers=_key(member.reviewer)
    )
    assert request.status_code == 200, request.text
    [refund] = request.json()
    base = f"/api/v1/admin/grow/contribution-refunds/{refund['record_id']}/approve"
    approved = setup.client.post(
        f"{base}/owner_admin",
        headers={**member.reviewer, "Idempotency-Key": owner_key or token_urlsafe(24)},
    )
    assert approved.status_code == 200 and approved.json()["state"] == "approved", approved.text
    branch, _ = kyc_reviewer(
        pg_engine,
        role="branch_admin",
        organization_id=setup.branch_id,
        kind="branch",
        email="custody-branch-reviewer@example.com",
    )
    return member, cycle, base, branch


@pytest.mark.postgres
def test_collective_refund_preserves_stale_prior_decision_until_fresh_same_side_approval(
    setup: Setup, pg_engine: Engine
) -> None:
    member, cycle, base, branch = _funded_refund_request(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        grant = session.scalars(
            select(AdminAssignment).where(AdminAssignment.user_id == member.reviewer_id)
        ).one()
        grant.revoked_at = session.execute(select(func.clock_timestamp())).scalar_one()
        grant.state = "revoked"
        revoked_grant_id = grant.id
    stale = setup.client.post(f"{base}/branch_custodian", headers=_key(branch))
    assert stale.status_code == 409, stale.text
    assert stale.json()["error"]["code"] == "finance_collective_refund_prior_approval_stale"
    with Session(pg_engine) as session, session.begin():
        refund = session.scalars(select(ContributionRefund)).one()
        assert refund.state == "approved" and refund.branch_approved_by is None
        assert refund.owner_approval_assignment_id == revoked_grant_id
        assert reconcile_contribution_cycle(session, cycle_id=cycle) == 3_000
    replacement, replacement_id = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="custody-replacement-reviewer@example.com",
    )
    accepted = setup.client.post(f"{base}/owner_admin", headers=_key(replacement))
    assert accepted.status_code == 200 and accepted.json()["state"] == "approved", accepted.text
    posted = setup.client.post(f"{base}/branch_custodian", headers=_key(branch))
    assert posted.status_code == 200 and posted.json()["state"] == "posted", posted.text
    with Session(pg_engine) as session, session.begin():
        refund = session.scalars(select(ContributionRefund)).one()
        assert refund.owner_approval_assignment_id == replacement_id
        assert reconcile_contribution_cycle(session, cycle_id=cycle) == 0
        audits = session.scalars(
            select(AuditRecord).where(
                AuditRecord.resource_id == cycle,
                AuditRecord.action == "finance.contribution.refund_approved",
            )
        ).all()
        assert len(audits) == 2
        assert len({row.details["terms_sha256"] for row in audits}) == 2


@pytest.mark.postgres
def test_collective_refund_approval_audit_cannot_be_reused_for_another_valid_grant(
    setup: Setup, pg_engine: Engine
) -> None:
    member, cycle, base, branch = _funded_refund_request(setup, pg_engine)
    alternate, alternate_id = kyc_reviewer(
        pg_engine,
        role="group_leader",
        organization_id=setup.group_id,
        kind="group",
        email="custody-alternate-reviewer@example.com",
    )
    denied = setup.client.post(f"{base}/owner_admin", headers=_key(alternate))
    assert denied.status_code == 409, denied.text
    with Session(pg_engine) as session, session.begin():
        alternate_grant = session.get(AdminAssignment, alternate_id)
        refund = session.scalars(select(ContributionRefund)).one()
        assert alternate_grant is not None and alternate_grant.state == "active"
        assert refund.owner_approved_by == member.reviewer_id
        original_audit_id = refund.owner_approval_audit_id
        assert original_audit_id is not None
        with pytest.raises(DBAPIError, match="Collective refund request is retained"):
            with session.begin_nested():
                session.execute(
                    delete(ContributionRefund).where(ContributionRefund.id == refund.id)
                )
        with pytest.raises(DBAPIError, match="Collective refund approval audit does not match"):
            with session.begin_nested():
                branch_actor = session.scalar(
                    select(AdminAssignment.user_id).where(
                        AdminAssignment.organization_id == setup.branch_id,
                        AdminAssignment.role == "branch_admin",
                    )
                )
                assert branch_actor is not None
                session.execute(
                    update(ContributionRefund)
                    .where(ContributionRefund.id == refund.id)
                    .values(branch_approved_by=branch_actor)
                )
                session.execute(text("SET CONSTRAINTS collective_custody_refund IMMEDIATE"))
        with pytest.raises(DBAPIError, match="Collective refund approval audit does not match"):
            with session.begin_nested():
                session.execute(
                    update(ContributionRefund)
                    .where(ContributionRefund.id == refund.id)
                    .values(
                        owner_approved_by=alternate_grant.user_id,
                        owner_approval_assignment_id=alternate_grant.id,
                    )
                )
                session.execute(text("SET CONSTRAINTS collective_custody_refund IMMEDIATE"))
        with pytest.raises(DBAPIError, match="Collective refund approval audit does not match"):
            with session.begin_nested():
                session.execute(
                    update(ContributionRefund)
                    .where(ContributionRefund.id == refund.id)
                    .values(amount_minor=2_999)
                )
                session.execute(text("SET CONSTRAINTS collective_custody_refund IMMEDIATE"))
        assert reconcile_contribution_cycle(session, cycle_id=cycle) == 3_000
    posted = setup.client.post(f"{base}/branch_custodian", headers=_key(branch))
    assert posted.status_code == 200 and posted.json()["state"] == "posted", posted.text
    with Session(pg_engine) as session, session.begin():
        refund = session.scalars(select(ContributionRefund)).one()
        assert refund.owner_approval_audit_id == original_audit_id
        assert refund.branch_approval_audit_id not in {None, original_audit_id}
        assert reconcile_contribution_cycle(session, cycle_id=cycle) == 0


@pytest.mark.postgres
def test_collective_refund_queue_recovers_stale_grant_but_old_key_cannot_reapprove(
    setup: Setup, pg_engine: Engine
) -> None:
    old_key = token_urlsafe(24)
    member, cycle, base, branch = _funded_refund_request(setup, pg_engine, owner_key=old_key)
    old_headers = {**member.reviewer, "Idempotency-Key": old_key}
    replayed = setup.client.post(f"{base}/owner_admin", headers=old_headers)
    assert replayed.status_code == 200 and replayed.json()["state"] == "approved", replayed.text
    queue_path = "/api/v1/admin/grow/contribution-releases"
    owner_scope = {"organization_id": str(setup.group_id), "limit": 1}
    already_reviewed = setup.client.get(queue_path, params=owner_scope, headers=member.reviewer)
    assert already_reviewed.status_code == 200 and already_reviewed.json()["items"] == []
    branch_scope = {"organization_id": str(setup.branch_id), "limit": 1}
    before_regrant = setup.client.get(queue_path, params=branch_scope, headers=branch)
    assert before_regrant.status_code == 200, before_regrant.text
    assert before_regrant.json()["items"][0]["owner_approved"] is True
    with Session(pg_engine) as session, session.begin():
        original = session.scalars(
            select(AdminAssignment).where(AdminAssignment.user_id == member.reviewer_id)
        ).one()
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        original.revoked_at = now
        original.state = "revoked"
        session.flush()
        replacement = AdminAssignment(
            user_id=member.reviewer_id,
            role="group_leader",
            organization_id=setup.group_id,
            scope_kind="group",
            state="active",
            starts_at=now,
        )
        session.add(replacement)
        session.flush()
        token_hash = sha256(member.reviewer["Authorization"].partition(" ")[2].encode()).hexdigest()
        signed_in = session.scalars(
            select(IdentitySession).where(IdentitySession.token_digest == token_hash)
        ).one()
        signed_in.assignment_id = replacement.id
        replacement_id = replacement.id

    reappeared = setup.client.get(queue_path, params=owner_scope, headers=member.reviewer)
    assert reappeared.status_code == 200, reappeared.text
    [pending] = reappeared.json()["items"]
    assert pending["cycle_id"] == str(cycle) and pending["owner_approved"] is False
    branch_pending = setup.client.get(queue_path, params=branch_scope, headers=branch)
    assert branch_pending.status_code == 200, branch_pending.text
    assert branch_pending.json()["items"][0]["owner_approved"] is False
    stale_key = setup.client.post(f"{base}/owner_admin", headers=old_headers)
    assert stale_key.status_code == 409, stale_key.text
    assert stale_key.json()["error"]["code"] == "idempotency_payload_conflict"
    with Session(pg_engine) as session:
        assert (
            session.scalars(select(ContributionRefund)).one().owner_approval_assignment_id
            != replacement_id
        )

    fresh_headers = _key(member.reviewer)
    new_approval = setup.client.post(f"{base}/owner_admin", headers=fresh_headers)
    assert new_approval.status_code == 200 and new_approval.json()["state"] == "approved"
    posted = setup.client.post(f"{base}/branch_custodian", headers=_key(branch))
    assert posted.status_code == 200 and posted.json()["state"] == "posted", posted.text
    original_effect = setup.client.post(f"{base}/owner_admin", headers=fresh_headers)
    assert original_effect.status_code == 200 and original_effect.json() == new_approval.json()
    with Session(pg_engine) as session, session.begin():
        assert reconcile_contribution_cycle(session, cycle_id=cycle) == 0
        new_record = session.scalars(select(ContributionRefund)).one()
        assert new_record.owner_approval_assignment_id == replacement_id


@pytest.mark.postgres
@pytest.mark.parametrize("expire", ["active_session", "prior_assignment"])
def test_collective_refund_never_posts_after_authority_expires_during_ledger_wait(
    setup: Setup, pg_engine: Engine, expire: str
) -> None:
    member, cycle, base, branch = _funded_refund_request(setup, pg_engine)
    with Session(pg_engine) as session, session.begin():
        wallet = session.get(FinanceWallet, member.wallet_id)
        assert wallet is not None
        wallet_account_id = wallet.ledger_account_id
        expires = session.execute(select(func.clock_timestamp())).scalar_one() + timedelta(
            seconds=3
        )
        if expire == "active_session":
            token_hash = sha256(branch["Authorization"].partition(" ")[2].encode()).hexdigest()
            row = session.scalars(
                select(IdentitySession).where(IdentitySession.token_digest == token_hash)
            ).one()
            row.expires_at = expires
        else:
            assignment = session.scalars(
                select(AdminAssignment).where(AdminAssignment.user_id == member.reviewer_id)
            ).one()
            assignment.expires_at = expires
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            blocked_account = blocker.scalar(
                select(FinanceAccount)
                .where(FinanceAccount.id == wallet_account_id)
                .with_for_update()
            )
            assert blocked_account is not None
            response = executor.submit(
                setup.client.post, f"{base}/branch_custodian", headers=_key(branch)
            )
            _wait_for_workers(blocker, count=1, fragment="uvse_finance_account")
            blocker.execute(text("SELECT pg_sleep(3.1)"))
        denied = response.result(timeout=8)
    assert denied.status_code == (401 if expire == "active_session" else 409), denied.text
    with Session(pg_engine) as session, session.begin():
        refund = session.scalars(select(ContributionRefund)).one()
        assert refund.state == "approved" and refund.branch_approved_by is None
        assert refund.journal_batch_id is None
        assert reconcile_contribution_cycle(session, cycle_id=cycle) == 3_000


@pytest.mark.postgres
def test_old_collective_refund_holds_when_current_labels_disagree_with_original_debit(
    setup: Setup, pg_engine: Engine
) -> None:
    member = _member(setup, pg_engine, kind="group")
    different = _member(setup, pg_engine, kind="cbo")
    goal = UUID(_propose(setup, member, "Community power tools"))
    cycle, _ = _record_legacy_pool_payment(
        pg_engine, setup, goal_id=goal, member=member, headers=_key(member.client)
    )
    with Session(pg_engine) as session, session.begin():
        allocation = session.scalars(select(ContributionPaymentAllocation)).one()
        command = session.get(ContributionPaymentCommand, allocation.payment_command_id)
        assert command is not None
        # The old labels agree with each other, but the proved funding journal still
        # debits the real payer's wallet. No pending refund may use the changed labels.
        allocation.payer_identity_id = command.payer_identity_id = different.identity_id
        allocation.source_wallet_id = command.source_wallet_id = different.wallet_id
    response = setup.client.post(
        f"/api/v1/admin/grow/contribution-cycles/{cycle}/refunds", headers=_key(member.reviewer)
    )
    assert response.status_code == 409, response.text
    assert (
        response.json()["error"]["code"] == "finance_collective_refund_original_payment_unverified"
    )
    with Session(pg_engine) as session, session.begin():
        assert session.scalar(select(ContributionRefund.id)) is None
        assert reconcile_contribution_cycle(session, cycle_id=cycle) == 3_000
