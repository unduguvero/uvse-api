"""Real PostgreSQL proof for exact, revocable MGR owner-wallet mandates."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from hmac import digest
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_finance_fixed_deposits import _publish_kyc_requirement
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
)
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.api.journeys.finance_merry_go_round_collection import router
from uvse_api.api.journeys.finance_merry_go_round_collection_worker import (
    dispatch_wallet_collection_jobs,
)
from uvse_api.core.config import Settings
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs import service as contribution_posting
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionEscrowAccount,
    ContributionParticipation,
    ContributionPaymentAllocation,
    ContributionPaymentCommand,
    ContributionProgram,
    MerryGoRoundObligationAllocation,
)
from uvse_api.domains.finance.contribution_programs.service import (
    ensure_branch_escrow,
    post_contribution_payment,
)
from uvse_api.domains.finance.ledger.service import JournalLine
from uvse_api.domains.finance.merry_go_round.collection import (
    AUTHORIZED,
    COLLECTION_JOB,
    CollectionUnavailable,
    authorize_mandate,
    database_clock,
    mandate_quote,
    revoke_mandate,
    window_opens,
)
from uvse_api.domains.finance.merry_go_round.collection_models import MerryGoRoundWalletMandate
from uvse_api.domains.finance.merry_go_round.models import MerryGoRoundRecipient, MerryGoRoundRound
from uvse_api.domains.finance.policies.debit_limits import lock_debit_limit_policy_publication
from uvse_api.domains.finance.policies.models import FinanceDebitLimitPolicy
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.contracts import MembershipSnapshot
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.jobs.models import DurableJob

_ASSIGNMENT = 10_003
_SETTINGS = Settings(environment="test")
_Member = tuple[dict[str, str], UUID, UUID]


def _members(setup: Setup, engine: Engine) -> list[_Member]:
    return [
        _seed_contribution_client_member(
            setup, engine, email=f"wallet-collection-{index}@example.com", group_id=setup.group_id
        )
        for index in range(2)
    ]


def _turn(
    setup: Setup,
    engine: Engine,
    members: list[_Member],
    *,
    until_due: timedelta = timedelta(hours=1),
    starts_ago: timedelta = timedelta(days=1),
) -> UUID:
    with Session(engine) as session, session.begin():
        authority = SqlOrganizationAuthority(session)
        now = database_clock(session)
        escrow = ensure_branch_escrow(
            session, authority=authority, branch_organization_id=setup.branch_id
        )
        program = ContributionProgram(
            owner_type="organization",
            owner_organization_id=setup.group_id,
            scope_organization_id=setup.group_id,
            initiator_identity_id=members[0][1],
            program_type="merry_go_round",
            funding_mode="rotation",
            title="Synthetic wallet collection",
            beneficiary_type="member",
            beneficiary_identity_id=members[0][1],
            recurrence="weekly",
            proposed_target_minor=2 * _ASSIGNMENT,
            proposed_due_at=now + until_due,
            state="proposed",
            approved_by=members[0][1],
            approved_at=now,
        )
        session.add(program)
        session.flush()
        cycle = ContributionCycle(
            program_id=program.id,
            cycle_number=1,
            program_version=1,
            target_minor=2 * _ASSIGNMENT,
            state="active",
            escrow_account_id=escrow.id,
            starts_at=now - starts_ago,
            due_at=now + until_due,
        )
        session.add(cycle)
        session.flush()
        roster = []
        for position, (_, identity_id, membership_id) in enumerate(members, 1):
            participation = ContributionParticipation(
                program_id=program.id,
                target_type="member",
                identity_id=identity_id,
                state="approved",
                assigned_minor=_ASSIGNMENT,
                approved_by=members[0][1],
                approved_at=now,
            )
            recipient = MerryGoRoundRecipient(
                program_id=program.id,
                position=position,
                membership_id=membership_id,
                identity_id=identity_id,
                approved_by=members[0][1],
                approved_at=now,
            )
            roster.append(recipient)
            session.add_all((participation, recipient))
            session.flush()
            session.add(
                ContributionCycleParticipation(
                    cycle_id=cycle.id,
                    participation_id=participation.id,
                    assigned_minor=_ASSIGNMENT,
                    state="enrolled",
                )
            )
        session.flush()
        program.state = "active"
        first_turn = MerryGoRoundRound(
            program_id=program.id,
            cycle_id=cycle.id,
            round_number=1,
            recipient_id=roster[0].id,
            state="collecting",
        )
        session.add(first_turn)
        session.flush()
        append_audit(
            session,
            actor_type="user",
            actor_id=members[0][1],
            action="finance.contribution.merry_go_round_approved",
            resource_type="finance_merry_go_round_round",
            resource_id=first_turn.id,
            scope_id=setup.group_id,
            request_id=uuid4(),
            outcome="success",
        )
        return cycle.id


def _scope(session: Session, member: _Member) -> MembershipSnapshot:
    current = SqlOrganizationAuthority(session).membership(
        member[2], member[1], now=database_clock(session), lock=True
    )
    assert current is not None
    return current


def _consent(engine: Engine, member: _Member, cycle_id: UUID, cap: int = _ASSIGNMENT) -> UUID:
    with Session(engine) as session, session.begin():
        quote = mandate_quote(
            session,
            cycle_id=cycle_id,
            membership=_scope(session, member),
            maximum_minor=cap,
            security_version=1,
            lock=True,
        )
        mandate = authorize_mandate(
            session,
            quote=quote,
            consent_digest=quote.digest,
            reauthorize=lambda: _scope(session, member),
            request_id=uuid4(),
        )
        return mandate.id


def _row(session: Session, obligation_id: UUID) -> MerryGoRoundWalletMandate:
    mandate = session.get(MerryGoRoundWalletMandate, obligation_id)
    assert mandate is not None
    return mandate


def _dispatch(engine: Engine, *, limit: int = 25) -> int:
    return dispatch_wallet_collection_jobs(engine, _SETTINGS, limit=limit)


def _balance(session: Session, wallet_id: UUID) -> FinanceWalletBalance:
    result = session.get(FinanceWalletBalance, wallet_id)
    assert result is not None
    return result


def _payment(session: Session, mandate: MerryGoRoundWalletMandate) -> ContributionPaymentAllocation:
    assert mandate.allocation_id is not None
    allocation = session.get(ContributionPaymentAllocation, mandate.allocation_id)
    assert allocation is not None
    return allocation


def _publish_cap(session: Session, cap: int) -> UUID:
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.test.debit_limit",
        resource_type="test",
        request_id=uuid4(),
        outcome="success",
    )
    policy = FinanceDebitLimitPolicy(
        version=1,
        time_zone="Africa/Nairobi",
        member_transaction_minor=cap,
        member_daily_minor=cap,
        member_monthly_minor=cap,
        organization_transaction_minor=cap,
        organization_daily_minor=cap,
        organization_monthly_minor=cap,
        created_audit_id=audit.id,
    )
    session.add(policy)
    session.flush()
    policy.published_at = database_clock(session)
    policy.published_audit_id = audit.id
    return policy.id


def _step_up(engine: Engine, member: _Member) -> None:
    _add_recent_totp_proof(engine, member[0])
    with Session(engine) as session, session.begin():
        encoded = digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + member[1].bytes + b"\0" + b"123456", "sha256"
        ).hex()
        session.add(
            WalletPin(
                user_id=member[1],
                password_hash=hash_password(encoded),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )


def test_predeadline_window_uses_six_hours_or_actual_start() -> None:
    due = datetime(2026, 12, 15, 17, tzinfo=UTC)
    assert window_opens(due - timedelta(days=1), due) == due - timedelta(hours=6)
    assert window_opens(due - timedelta(hours=6), due) == due - timedelta(hours=6)
    assert window_opens(due - timedelta(minutes=15), due) == due - timedelta(minutes=15)


@pytest.mark.postgres
def test_owner_requires_exact_quote_step_up_pin_and_can_revoke(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    app = setup.client.app
    assert isinstance(app, FastAPI)
    if not any(getattr(route, "name", None) == "accept_wallet_mandate" for route in app.routes):
        app.include_router(router, prefix="/api/v1")
    owner, other = _members(setup, pg_engine)
    cycle_id = _turn(setup, pg_engine, [owner, other], starts_ago=timedelta(minutes=1))
    with Session(pg_engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=owner[1], amount_minor=15_300
        )
        clock = database_clock(session)
        _publish_kyc_requirement(
            session, setup, published_at=clock - timedelta(days=1), notice_effective_at=clock
        )
    eligibility = setup.client.get("/api/v1/client/finance/eligibility", headers=owner[0])
    assert eligibility.status_code == 200 and eligibility.json()["restricted"] is True
    path = f"/api/v1/client/grow/merry-go-round/cycles/{cycle_id}/wallet-collection"
    quote = setup.client.post(f"{path}/quote", headers=owner[0], json={"maximum_minor": "1000"})
    assert quote.status_code == 200, quote.text
    offered = quote.json()
    assert offered["source"] == "personal_wallet" and offered["currency"] == "KES"
    assert offered["frequency"] == "one_installment" and offered["opens_at"] == offered["starts_at"]
    assert offered["source_wallet_id"] == str(wallet_id) and offered["assigned_minor"] == str(
        _ASSIGNMENT
    )
    body = {
        "maximum_minor": "1000",
        "consent_digest": offered["consent_digest"],
        "wallet_pin": "123456",
    }
    assert setup.client.put(path, headers=owner[0], json=body).status_code == 403
    _step_up(pg_engine, owner)
    bad_pin = setup.client.put(path, headers=owner[0], json={**body, "wallet_pin": "000000"})
    assert bad_pin.status_code == 422
    stale = setup.client.put(path, headers=owner[0], json={**body, "maximum_minor": "1001"})
    assert stale.status_code == 409
    accepted = setup.client.put(path, headers=owner[0], json=body)
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()["state"] == "authorized"
    assert setup.client.put(path, headers=owner[0], json=body).json() == accepted.json()
    assert setup.client.get(path, headers=other[0]).status_code == 404
    assert setup.client.delete(path, headers=other[0]).status_code == 404
    revoked = setup.client.delete(path, headers=owner[0])
    assert revoked.status_code == 200 and revoked.json()["state"] == "revoked"
    assert _dispatch(pg_engine) == 1 and _dispatch(pg_engine) == 0
    with Session(pg_engine) as session:
        assert _balance(session, wallet_id).posted_minor == 15_300
        assert session.scalar(select(func.count()).select_from(ContributionPaymentAllocation)) == 0
        job = session.scalars(select(DurableJob).where(DurableJob.job_type == COLLECTION_JOB)).one()
        assert job.status == "completed" and job.attempts == 1


@pytest.mark.postgres
def test_concurrent_jobs_preserve_held_funds_and_split_only_full_assignment(
    setup: Setup,
    pg_engine: Engine,
) -> None:
    owner, other = _members(setup, pg_engine)
    cycle_id = _turn(setup, pg_engine, [owner, other])
    with Session(pg_engine) as session, session.begin():
        first = _fund_synthetic_personal_wallet(session, identity_id=owner[1], amount_minor=6003)
        second = _fund_synthetic_personal_wallet(session, identity_id=other[1], amount_minor=20_000)
        _balance(session, first).held_minor = 1000
    first_mandate = _consent(pg_engine, owner, cycle_id)
    second_mandate = _consent(pg_engine, other, cycle_id)
    with Session(pg_engine) as session, session.begin():
        manual = post_contribution_payment(
            session,
            payer_identity_id=other[1],
            source_wallet_id=second,
            participation_id=_row(session, second_mandate).participation_id,
            cycle_id=cycle_id,
            amount_minor=501,
            idempotency_key=uuid4(),
            request_id=uuid4(),
            authority=SqlOrganizationAuthority(session),
        )
        command = session.get(ContributionPaymentCommand, manual.payment_command_id)
        assert command is not None
        audit = session.get(AuditRecord, command.audit_record_id)
        assert audit is not None and audit.actor_type == "user" and audit.actor_id == other[1]
    assert _dispatch(pg_engine, limit=1) == 1
    with Session(pg_engine) as session:
        assert _row(session, min(first_mandate, second_mandate)).state == "collected"
        assert _row(session, max(first_mandate, second_mandate)).state == "authorized"
    with ThreadPoolExecutor(max_workers=2) as executor:
        processed = list(executor.map(lambda _: _dispatch(pg_engine), range(2)))
    assert sum(processed) == 1 and _dispatch(pg_engine) == 0
    with Session(pg_engine) as session:
        partial = _row(session, first_mandate)
        complete = _row(session, second_mandate)
        assert partial.state == complete.state == "collected"
        assert _payment(session, partial).amount_minor == 5003
        payment = _payment(session, complete)
        assert payment.amount_minor == _ASSIGNMENT - 501
        assert _balance(session, first).posted_minor == _balance(session, first).held_minor == 1000
        assert _balance(session, second).posted_minor == 20_000 - _ASSIGNMENT
        split = session.scalars(select(MerryGoRoundObligationAllocation)).one()
        assert split.member_identity_id == other[1]
        assert (split.share_capital_minor, split.cbo_savings_minor, split.cycle_pot_minor) == (
            5001,
            2501,
            2501,
        )
        command = session.get(ContributionPaymentCommand, payment.payment_command_id)
        assert command is not None
        audit = session.get(AuditRecord, command.audit_record_id)
        assert audit is not None and audit.actor_type == "system" and audit.actor_id is None
        assert audit.details["purpose"] == "merry_go_round_wallet_collection"
        notices = session.scalars(
            select(NotificationInboxItem).where(NotificationInboxItem.resource_id == cycle_id)
        ).all()
        assert {notice.recipient_id for notice in notices} == {owner[1], other[1]}
        assert all(notice.audience == "client" for notice in notices)
    with Session(pg_engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=owner[1], amount_minor=10_000)
    assert _dispatch(pg_engine) == 0
    with pytest.raises(IntegrityError, match="wallet payment evidence is immutable"):
        with Session(pg_engine) as session, session.begin():
            command_id = _payment(session, _row(session, first_mandate)).payment_command_id
            original = session.get(ContributionPaymentCommand, command_id)
            assert original is not None
            original.amount_minor -= 1
    with pytest.raises(IntegrityError, match="wallet allocation evidence is immutable"):
        with Session(pg_engine) as session, session.begin():
            _payment(session, _row(session, first_mandate)).amount_minor -= 1
    with Session(pg_engine) as session, session.begin():
        # The ordinary cancellation path still records an accumulating refund.
        _payment(session, _row(session, first_mandate)).refunded_minor = 1


@pytest.mark.postgres
def test_earliest_deadline_uses_current_policy_capacity_and_counts_auto_debit(
    setup: Setup,
    pg_engine: Engine,
) -> None:
    owner, other = _members(setup, pg_engine)
    early = _turn(
        setup,
        pg_engine,
        [owner, other],
        until_due=timedelta(hours=1),
        starts_ago=timedelta(minutes=2),
    )
    late = _turn(
        setup,
        pg_engine,
        [owner, other],
        until_due=timedelta(hours=2),
        starts_ago=timedelta(minutes=30),
    )
    with Session(pg_engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=owner[1], amount_minor=10_000
        )
        policy_id = _publish_cap(session, 6001)
    late_id = _consent(pg_engine, owner, late, 4000)
    early_id = _consent(pg_engine, owner, early, 4000)
    assert _dispatch(pg_engine, limit=1) == 1
    with Session(pg_engine) as session:
        assert _payment(session, _row(session, early_id)).amount_minor == 4000
        assert _row(session, late_id).state == "authorized"
    assert _dispatch(pg_engine) == 1
    with Session(pg_engine) as session:
        later = _row(session, late_id)
        assert later.debit_limit_policy_id == policy_id
        assert _payment(session, later).amount_minor == 2001
        assert _balance(session, wallet_id).posted_minor == 3999


@pytest.mark.postgres
def test_future_window_and_revised_deadline_do_not_use_older_consent(
    setup: Setup,
    pg_engine: Engine,
) -> None:
    owner, other = _members(setup, pg_engine)
    early = _turn(setup, pg_engine, [owner, other])
    future = _turn(setup, pg_engine, [owner, other], until_due=timedelta(hours=6, seconds=30))
    with Session(pg_engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=owner[1], amount_minor=25_000
        )
    early_id = _consent(pg_engine, owner, early)
    future_id = _consent(pg_engine, owner, future)
    with Session(pg_engine) as session, session.begin():
        cycle = session.get(ContributionCycle, early)
        assert cycle is not None
        cycle.due_at += timedelta(minutes=5)
    assert _dispatch(pg_engine) == 1
    with Session(pg_engine) as session:
        assert _row(session, early_id).reason_code == "terms_changed"
        assert _row(session, future_id).state == "authorized"
        assert _balance(session, wallet_id).posted_minor == 25_000


def _wait_for_backend_lock(engine: Engine, blocker_pid: int) -> int:
    limit = monotonic() + 5
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as observer:
        while monotonic() < limit:
            blocked = observer.scalar(
                text(
                    "SELECT pid FROM pg_stat_activity WHERE :pid = ANY(pg_blocking_pids(pid)) LIMIT 1"
                ),
                {"pid": blocker_pid},
            )
            if isinstance(blocked, int):
                return blocked
            sleep(0.02)
    pytest.fail("collection never waited behind the transaction barrier")


@pytest.mark.postgres
@pytest.mark.parametrize("effect", ["enqueue", "receipt"])
def test_deadline_after_the_trailing_database_wait_rolls_back_the_effects(
    setup: Setup, pg_engine: Engine, effect: str
) -> None:
    owner, other = _members(setup, pg_engine)
    cycle_id = _turn(setup, pg_engine, [owner, other], until_due=timedelta(seconds=4))
    with Session(pg_engine) as session, session.begin():
        balance_wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=owner[1], amount_minor=20_000
        )
        due_at = session.scalars(
            select(ContributionCycle.due_at).where(ContributionCycle.id == cycle_id)
        ).one()
    mandate_id = _consent(pg_engine, owner, cycle_id) if effect == "receipt" else None
    table = "uvse_durable_job" if effect == "enqueue" else "uvse_notification_inbox"
    lock_key = 438_170_199
    with Session(pg_engine) as session, session.begin():
        session.execute(
            text(f"""
            CREATE FUNCTION uvse_test_mgr_wallet_effect_wait() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                PERFORM pg_advisory_xact_lock({lock_key});
                RETURN NEW;
            END;
            $$
        """)
        )
        session.execute(
            text(f"""
            CREATE TRIGGER uvse_test_mgr_wallet_effect_wait BEFORE INSERT ON {table}
            FOR EACH ROW EXECUTE FUNCTION uvse_test_mgr_wallet_effect_wait()
        """)
        )
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            blocker.execute(select(func.pg_advisory_xact_lock(lock_key)))
            if effect == "enqueue":
                pending_effect = executor.submit(_consent, pg_engine, owner, cycle_id)
            else:
                pending_effect = executor.submit(_dispatch, pg_engine)
            _wait_for_backend_lock(pg_engine, pid)
            delay = (due_at - datetime.now(UTC)).total_seconds()
            if delay > 0:
                sleep(delay + 0.05)
        if effect == "enqueue":
            with pytest.raises(CollectionUnavailable, match="mandate_window_closed"):
                pending_effect.result(timeout=10)
        else:
            assert pending_effect.result(timeout=10) == 1
    with Session(pg_engine) as session:
        assert _balance(session, balance_wallet_id).posted_minor == 20_000
        assert session.scalar(select(func.count()).select_from(ContributionPaymentAllocation)) == 0
        assert session.scalar(select(func.count()).select_from(NotificationInboxItem)) == 0
        if mandate_id is None:
            assert session.scalar(select(func.count()).select_from(MerryGoRoundWalletMandate)) == 0
            assert session.scalar(select(func.count()).select_from(DurableJob)) == 0
            assert (
                session.scalar(select(AuditRecord.id).where(AuditRecord.action == AUTHORIZED))
                is None
            )
        else:
            assert _row(session, mandate_id).reason_code == "window_closed"


@pytest.mark.postgres
def test_committed_revocation_wins_against_a_waiting_job(setup: Setup, pg_engine: Engine) -> None:
    owner, other = _members(setup, pg_engine)
    cycle_id = _turn(setup, pg_engine, [owner, other])
    with Session(pg_engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=owner[1], amount_minor=10_000
        )
    obligation_id = _consent(pg_engine, owner, cycle_id)
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            assert blocker.get(Identity, owner[1], with_for_update={"read": True}) is not None
            worker = executor.submit(_dispatch, pg_engine)
            _wait_for_backend_lock(pg_engine, pid)
            revoke_mandate(
                blocker,
                cycle_id=cycle_id,
                reauthorize=lambda: _scope(blocker, owner),
                request_id=uuid4(),
            )
        assert worker.result(timeout=10) == 1
    with Session(pg_engine) as session:
        assert _row(session, obligation_id).state == "revoked"
        assert _balance(session, wallet_id).posted_minor == 10_000


@pytest.mark.postgres
@pytest.mark.parametrize("change", ["expires", "transfers", "deadline"])
def test_collection_rechecks_after_real_lock_wait(
    setup: Setup,
    pg_engine: Engine,
    change: str,
) -> None:
    owner, other = _members(setup, pg_engine)
    cycle_id = _turn(
        setup,
        pg_engine,
        [owner, other],
        until_due=timedelta(seconds=4) if change == "deadline" else timedelta(hours=1),
    )
    with Session(pg_engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=owner[1], amount_minor=14_000
        )
    mandate_id = _consent(pg_engine, owner, cycle_id)
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            blocker_pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            if change == "transfers":
                destination = Organization(
                    kind="group",
                    name="Other synthetic Group",
                    parent_id=setup.cbo_id,
                    parent_kind="cbo",
                )
                blocker.add(destination)
                blocker.flush()
                membership = blocker.get(Membership, owner[2], with_for_update=True)
                assert membership is not None
                membership.group_id = destination.id
                blocker.flush()
                expires_at = None
            else:
                balance = blocker.get(FinanceWalletBalance, wallet_id, with_for_update=True)
                assert balance is not None
                if change == "expires":
                    membership = blocker.get(Membership, owner[2])
                    assert membership is not None
                    membership.expires_at = database_clock(blocker) + timedelta(seconds=2)
                    expires_at = membership.expires_at
                    # A separate committed fixture establishes a time-bound scope before the wait.
                    blocker.expire(membership)
                    with Session(pg_engine) as editor, editor.begin():
                        selected = editor.get(Membership, owner[2])
                        assert selected is not None
                        selected.expires_at = expires_at
                else:
                    expires_at = _row(blocker, mandate_id).due_at
            worker = executor.submit(_dispatch, pg_engine)
            _wait_for_backend_lock(pg_engine, blocker_pid)
            if expires_at is not None:
                delay = (expires_at - datetime.now(UTC)).total_seconds()
                if delay > 0:
                    sleep(delay + 0.05)
        assert worker.result(timeout=10) == 1
    with Session(pg_engine) as session:
        assert _row(session, mandate_id).state == "skipped"
        assert _row(session, mandate_id).reason_code == (
            "window_closed" if change == "deadline" else "scope_changed"
        )
        assert _balance(session, wallet_id).posted_minor == 14_000


@pytest.mark.postgres
def test_database_disallows_changed_consent_or_auto_payment_without_fenced_resolution(
    setup: Setup,
    pg_engine: Engine,
) -> None:
    owner, other = _members(setup, pg_engine)
    cycle_id = _turn(setup, pg_engine, [owner, other])
    with Session(pg_engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=owner[1], amount_minor=20_000
        )
    mandate_id = _consent(pg_engine, owner, cycle_id)
    with pytest.raises(IntegrityError, match="history is immutable"):
        with Session(pg_engine) as session, session.begin():
            _row(session, mandate_id).maximum_minor = 1
    with pytest.raises(IntegrityError, match="lacks consumed authorization"):
        with Session(pg_engine) as session, session.begin():
            row = _row(session, mandate_id)
            post_contribution_payment(
                session,
                payer_identity_id=owner[1],
                source_wallet_id=wallet_id,
                participation_id=row.participation_id,
                cycle_id=cycle_id,
                amount_minor=None,
                idempotency_key=row.id,
                request_id=uuid4(),
                authority=SqlOrganizationAuthority(session),
                collect_from_mandate=lambda _: 1000,
            )
    with Session(pg_engine) as session, session.begin():
        assert _balance(session, wallet_id).posted_minor == 20_000
        revoked = revoke_mandate(
            session,
            cycle_id=cycle_id,
            reauthorize=lambda: _scope(session, owner),
            request_id=uuid4(),
        )
        assert revoked.state == "revoked"
    assert _dispatch(pg_engine) == 1


@pytest.mark.postgres
def test_manual_admission_and_worker_share_wallet_limit_without_lock_inversion(
    setup: Setup,
    pg_engine: Engine,
) -> None:
    owner, other = _members(setup, pg_engine)
    cycle_id = _turn(setup, pg_engine, [owner, other])
    with Session(pg_engine) as session, session.begin():
        wallet = _fund_synthetic_personal_wallet(session, identity_id=owner[1], amount_minor=20_000)
        _publish_cap(session, 6000)
    mandate_id = _consent(pg_engine, owner, cycle_id)
    with Session(pg_engine) as session:
        participation_id = _row(session, mandate_id).participation_id
    path = f"/api/v1/client/grow/contribution-cycles/{cycle_id}/payments"
    body = {"amount_minor": "4000", "participation_id": str(participation_id)}
    headers = {**owner[0], "Idempotency-Key": token_urlsafe(24)}
    with ThreadPoolExecutor(max_workers=2) as executor, Session(pg_engine) as publication:
        with publication.begin():
            blocker_pid = publication.execute(select(func.pg_backend_pid())).scalar_one()
            lock_debit_limit_policy_publication(publication)
            manual = executor.submit(setup.client.post, path, headers=headers, json=body)
            manual_pid = _wait_for_backend_lock(pg_engine, blocker_pid)
            worker = executor.submit(_dispatch, pg_engine)
            _wait_for_backend_lock(pg_engine, manual_pid)
        manual_result = manual.result(timeout=10)
        assert manual_result.status_code == 201, manual_result.text
        assert worker.result(timeout=10) == 1
    assert setup.client.post(path, headers=headers, json=body).status_code == 201
    denied = setup.client.post(
        path,
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={**body, "amount_minor": "1"},
    )
    assert (
        denied.status_code == 409
        and denied.json()["error"]["code"] == "finance_debit_daily_limit_exceeded"
    )
    with Session(pg_engine) as session:
        assert _payment(session, _row(session, mandate_id)).amount_minor == 2000
        assert _balance(session, wallet).posted_minor == 14_000
        assert session.scalar(select(func.count()).select_from(ContributionPaymentCommand)) == 2


@pytest.mark.postgres
def test_backed_off_earlier_mandate_keeps_same_wallet_priority(
    setup: Setup,
    pg_engine: Engine,
) -> None:
    owner, other = _members(setup, pg_engine)
    early = _turn(setup, pg_engine, [owner, other])
    late = _turn(setup, pg_engine, [owner, other], until_due=timedelta(hours=2))
    with Session(pg_engine) as session, session.begin():
        _fund_synthetic_personal_wallet(session, identity_id=owner[1], amount_minor=9000)
        _fund_synthetic_personal_wallet(session, identity_id=other[1], amount_minor=9000)
    early_id = _consent(pg_engine, owner, early, 6000)
    late_id = _consent(pg_engine, owner, late, 6000)
    other_id = _consent(pg_engine, other, late, 6000)
    with Session(pg_engine) as session, session.begin():
        retrying = session.scalars(
            select(DurableJob).where(DurableJob.subject_id == early_id)
        ).one()
        retrying.next_attempt_at = database_clock(session) + timedelta(minutes=10)
    assert _dispatch(pg_engine) == 1
    with Session(pg_engine) as session, session.begin():
        assert _row(session, early_id).state == _row(session, late_id).state == "authorized"
        assert _payment(session, _row(session, other_id)).amount_minor == 6000
        retrying = session.scalars(
            select(DurableJob).where(DurableJob.subject_id == early_id)
        ).one()
        retrying.next_attempt_at = database_clock(session)
    assert _dispatch(pg_engine) == 2
    with Session(pg_engine) as session:
        assert _payment(session, _row(session, early_id)).amount_minor == 6000
        assert _payment(session, _row(session, late_id)).amount_minor == 3000


@pytest.mark.postgres
def test_restricted_member_cannot_authorize_or_collect_post_effective_installment(
    setup: Setup,
    pg_engine: Engine,
) -> None:
    app = setup.client.app
    assert isinstance(app, FastAPI)
    if not any(getattr(route, "name", None) == "accept_wallet_mandate" for route in app.routes):
        app.include_router(router, prefix="/api/v1")
    owner, other = _members(setup, pg_engine)
    cycle_id = _turn(setup, pg_engine, [owner, other])
    with Session(pg_engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=owner[1], amount_minor=14_000
        )
    mandate_id = _consent(pg_engine, owner, cycle_id)
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            assert blocker.get(FinanceWalletBalance, wallet_id, with_for_update=True) is not None
            worker = executor.submit(_dispatch, pg_engine)
            _wait_for_backend_lock(pg_engine, pid)
            with Session(pg_engine) as editor, editor.begin():
                cycle = editor.get(ContributionCycle, cycle_id)
                assert cycle is not None
                effective = cycle.created_at - timedelta(seconds=1)
                _publish_kyc_requirement(
                    editor,
                    setup,
                    published_at=effective - timedelta(days=1),
                    notice_effective_at=effective,
                )
        assert worker.result(timeout=10) == 1
    path = f"/api/v1/client/grow/merry-go-round/cycles/{cycle_id}/wallet-collection/quote"
    quote = setup.client.post(path, headers=owner[0], json={"maximum_minor": "1000"})
    assert quote.status_code == 403 and quote.json()["error"]["code"] == "finance_member_restricted"
    with Session(pg_engine) as session:
        assert _row(session, mandate_id).reason_code == "member_restricted"
        assert _balance(session, wallet_id).posted_minor == 14_000


@pytest.mark.postgres
def test_assignment_insert_wait_cannot_backdate_admission_past_restriction(
    setup: Setup,
    pg_engine: Engine,
) -> None:
    app = setup.client.app
    assert isinstance(app, FastAPI)
    if not any(getattr(route, "name", None) == "accept_wallet_mandate" for route in app.routes):
        app.include_router(router, prefix="/api/v1")
    owner, other = _members(setup, pg_engine)
    lock_key = 438_170_201
    with Session(pg_engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=owner[1], amount_minor=15_000
        )
        session.execute(
            text(f"""
            CREATE FUNCTION uvse_test_wait_before_mgr_assignment() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                PERFORM pg_advisory_xact_lock({lock_key});
                RETURN NEW;
            END;
            $$
        """)
        )
        session.execute(
            text("""
            CREATE TRIGGER uvse_test_wait_before_mgr_assignment BEFORE INSERT
            ON uvse_finance_contribution_cycle_participation FOR EACH ROW
            EXECUTE FUNCTION uvse_test_wait_before_mgr_assignment()
        """)
        )
        clock = database_clock(session)
        effective = clock + timedelta(seconds=4)
        _publish_kyc_requirement(
            session, setup, published_at=clock - timedelta(minutes=1), notice_effective_at=effective
        )
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            blocker.execute(select(func.pg_advisory_xact_lock(lock_key)))
            assignment = executor.submit(_turn, setup, pg_engine, [owner, other])
            _wait_for_backend_lock(pg_engine, pid)
            delay = (effective - datetime.now(UTC)).total_seconds()
            if delay > 0:
                sleep(delay + 0.05)
        cycle_id = assignment.result(timeout=10)
    with Session(pg_engine) as session:
        enrollments = session.scalars(
            select(ContributionCycleParticipation).where(
                ContributionCycleParticipation.cycle_id == cycle_id
            )
        ).all()
        assert len(enrollments) == 2
        for enrollment in enrollments:
            assert enrollment.created_at < effective
            assert enrollment.mgr_admitted_at is not None and enrollment.mgr_admitted_at > effective
            assert enrollment.mgr_admission_audit_id is not None
        owner_enrollment = next(
            row for row in enrollments if row.mgr_admission_membership_id == owner[2]
        )
    quote_path = f"/api/v1/client/grow/merry-go-round/cycles/{cycle_id}/wallet-collection/quote"
    quoted = setup.client.post(quote_path, headers=owner[0], json={"maximum_minor": "1000"})
    assert (
        quoted.status_code == 403 and quoted.json()["error"]["code"] == "finance_member_restricted"
    )
    paid = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{cycle_id}/payments",
        headers={**owner[0], "Idempotency-Key": token_urlsafe(24)},
        json={"amount_minor": "1000", "participation_id": str(owner_enrollment.participation_id)},
    )
    assert paid.status_code == 403 and paid.json()["error"]["code"] == "finance_member_restricted"
    with pytest.raises(IntegrityError, match="MGR installment admission is immutable"):
        with Session(pg_engine) as session, session.begin():
            stored = session.get(ContributionCycleParticipation, owner_enrollment.id)
            assert stored is not None
            stored.mgr_admitted_at = effective - timedelta(seconds=1)
    with Session(pg_engine) as session:
        assert _balance(session, wallet_id).posted_minor == 15_000


@pytest.mark.postgres
def test_database_rejects_collection_funded_into_another_branch_escrow(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    owner, other = _members(setup, pg_engine)
    cycle_id = _turn(setup, pg_engine, [owner, other])
    with Session(pg_engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=owner[1], amount_minor=15_000
        )
        branch = Organization(
            kind="branch",
            name="Other synthetic escrow branch",
            parent_id=setup.foundation_id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        escrow = ensure_branch_escrow(
            session, authority=SqlOrganizationAuthority(session), branch_organization_id=branch.id
        )
        another_escrow = escrow.id
        wrong_account = escrow.ledger_account_id
        cycle = session.get(ContributionCycle, cycle_id)
        assert cycle is not None and cycle.escrow_account_id is not None
        assert session.get(ContributionEscrowAccount, cycle.escrow_account_id) is not None
        correct_escrow = cycle.escrow_account_id
        cycle.escrow_account_id = another_escrow
        owner_participation = (
            session.scalars(
                select(ContributionParticipation).where(
                    ContributionParticipation.program_id == cycle.program_id,
                    ContributionParticipation.identity_id == owner[1],
                )
            )
            .one()
            .id
        )
    denied = setup.client.post(
        f"/api/v1/client/grow/contribution-cycles/{cycle_id}/payments",
        headers={**owner[0], "Idempotency-Key": token_urlsafe(24)},
        json={"amount_minor": "1000", "participation_id": str(owner_participation)},
    )
    assert denied.status_code == 404
    with Session(pg_engine) as session, session.begin():
        cycle = session.get(ContributionCycle, cycle_id)
        assert cycle is not None
        cycle.escrow_account_id = correct_escrow
    mandate_id = _consent(pg_engine, owner, cycle_id, 1000)
    original_journal = contribution_posting.post_journal

    def write_wrong_escrow(
        session: Session,
        *,
        source_type: str,
        source_id: UUID,
        audit_record_id: UUID,
        lines: tuple[JournalLine, ...],
        posted_at: datetime | None = None,
    ) -> UUID:
        assert source_type == "finance.contribution.payment"
        return original_journal(
            session,
            source_type=source_type,
            source_id=source_id,
            audit_record_id=audit_record_id,
            lines=(lines[0], JournalLine(wrong_account, "credit", lines[1].amount_minor)),
            posted_at=posted_at,
        )

    monkeypatch.setattr(contribution_posting, "post_journal", write_wrong_escrow)
    with Session(pg_engine) as session, session.begin():
        session.execute(
            text(f"""
            CREATE FUNCTION uvse_test_redirect_mgr_escrow() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                NEW.escrow_account_id := '{another_escrow}'::uuid;
                RETURN NEW;
            END;
            $$
        """)
        )
        session.execute(
            text("""
            CREATE TRIGGER uvse_test_redirect_mgr_escrow BEFORE INSERT
            ON uvse_finance_contribution_payment_allocation FOR EACH ROW
            EXECUTE FUNCTION uvse_test_redirect_mgr_escrow()
        """)
        )
    with pytest.raises(IntegrityError, match="lacks its exact posted payment"):
        _dispatch(pg_engine)
    with Session(pg_engine) as session:
        assert _row(session, mandate_id).state == "authorized"
        assert _balance(session, wallet_id).posted_minor == 15_000


@pytest.mark.postgres
def test_worker_denies_staging_and_production_connections_outside_sandbox(
    pg_engine: Engine,
) -> None:
    for environment in ("staging", "production"):
        with pytest.raises(ValueError, match="sandbox_unavailable"):
            dispatch_wallet_collection_jobs(pg_engine, Settings(environment=environment))
