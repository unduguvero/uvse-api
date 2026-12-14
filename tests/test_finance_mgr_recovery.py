"""Private recovery notice availability and own-wallet authority without financial writes."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hmac import digest
from queue import Queue
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from alembic.script import ScriptDirectory
from conftest import migration_config
from fastapi import FastAPI
from sqlalchemy import Engine, delete, func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_group_penalty_policy import _program, _turn, _wait_for_lock
from test_finance_group_penalty_waivers import GroupFixture, Member, _key
from test_finance_group_penalty_waivers import group_waiver as group_waiver
from test_signup_http import Setup, _fund_synthetic_personal_wallet
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys.finance_group_penalties import run_group_penalty_assessments
from uvse_api.api.journeys.finance_mgr_recovery import router
from uvse_api.api.journeys.finance_mgr_recovery_notice_worker import (
    observe_recovery_notice,
    publish_recovery_notice,
    run_mgr_recovery_notices,
)
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.contribution_programs.models import (
    ContributionCycle,
    ContributionCycleParticipation,
    ContributionEscrowAccount,
    ContributionParticipation,
    ContributionProgram,
)
from uvse_api.domains.finance.contribution_programs.service import (
    ensure_branch_escrow,
    post_contribution_payment,
)
from uvse_api.domains.finance.holds.service import create_hold
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalBatch
from uvse_api.domains.finance.merry_go_round import recovery
from uvse_api.domains.finance.merry_go_round.recovery_models import (
    MerryGoRoundRecoveryMandate,
    MerryGoRoundRecoveryNotice,
    MerryGoRoundRecoveryVisibility,
)
from uvse_api.domains.finance.policies.debit_limits import lock_wallet_debit_admission
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.notifications.contracts import MGR_RECOVERY_NOTICE_KIND
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.contracts import MembershipSnapshot
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


@dataclass(frozen=True, slots=True)
class RecoveryFixture:
    actor: Member
    other: Member
    obligation_id: UUID
    wallet_id: UUID
    program_id: UUID
    cycle_id: UUID
    journal_count: int

    @property
    def path(self) -> str:
        return f"/api/v1/client/grow/merry-go-round/obligations/{self.obligation_id}/recovery"


@pytest.fixture
def recovery_case(setup: Setup, group_waiver: GroupFixture, pg_engine: Engine) -> RecoveryFixture:
    app = setup.client.app
    assert isinstance(app, FastAPI)
    if (
        "/api/v1/client/grow/merry-go-round/obligations/{obligation_id}/recovery"
        not in app.openapi()["paths"]
    ):
        app.include_router(router, prefix="/api/v1")
    actor = group_waiver.replacement_two
    with Session(pg_engine) as session, session.begin():
        program_id = _program(session, group_waiver).id
        first = _turn(session, group_waiver, program_id, rotation=1, position=1)
        cycle = session.get(ContributionCycle, first.cycle_id)
        assert cycle is not None
        cycle.escrow_account_id = ensure_branch_escrow(
            session,
            authority=SqlOrganizationAuthority(session),
            branch_organization_id=setup.branch_id,
        ).id
        obligation_id = session.scalars(
            select(ContributionCycleParticipation.id)
            .join(
                ContributionParticipation,
                ContributionParticipation.id == ContributionCycleParticipation.participation_id,
            )
            .where(
                ContributionCycleParticipation.cycle_id == first.cycle_id,
                ContributionParticipation.identity_id == actor[1],
            )
        ).one()
        pin_digest = digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + actor[1].bytes + b"\0" + b"123456", "sha256"
        ).hex()
        session.add(
            WalletPin(
                user_id=actor[1],
                password_hash=hash_password(pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=actor[1], amount_minor=25_000
        )
        journal_count = session.execute(
            select(func.count()).select_from(FinanceJournalBatch)
        ).scalar_one()
    assert run_group_penalty_assessments(pg_engine, limit=10) == 2
    return RecoveryFixture(
        actor,
        group_waiver.replacement_one,
        obligation_id,
        wallet_id,
        program_id,
        first.cycle_id,
        journal_count,
    )


def _inbox_ids(setup: Setup, actor: Member) -> set[str]:
    response = setup.client.get("/api/v1/client/notifications", headers=actor[0])
    assert response.status_code == 200, response.text
    return {
        item["id"]
        for item in response.json()["items"]
        if item["notice_kind"] == MGR_RECOVERY_NOTICE_KIND
    }


def _authorize(setup: Setup, case: RecoveryFixture) -> tuple[UUID, str, datetime]:
    body = {
        "maximum_minor": 12_345,
        "expires_at": (datetime.now(UTC) + timedelta(days=3)).isoformat(),
    }
    quote = setup.client.post(f"{case.path}/quote", json=body, headers=case.actor[0])
    assert quote.status_code == 200, quote.text
    disclosure = quote.json()
    assert disclosure["outstanding_minor"] == "50000" and disclosure["source"] == "own_wallet"
    assert disclosure["wallet_id"] == str(case.wallet_id)
    request = {
        **body,
        "wallet_pin": "123456",
        "terms_digest": disclosure["terms_digest"],
        "accept_terms": True,
    }
    denied = setup.client.post(
        f"{case.path}/mandate", json={**request, "accept_terms": 1}, headers=_key(case.actor)
    )
    assert denied.status_code == 422, denied.text
    changed = setup.client.post(
        f"{case.path}/mandate", json={**request, "maximum_minor": 12_346}, headers=_key(case.actor)
    )
    assert changed.status_code == 409, changed.text
    headers = _key(case.actor)
    authorized = setup.client.post(f"{case.path}/mandate", json=request, headers=headers)
    assert authorized.status_code == 201, authorized.text
    assert (
        setup.client.post(f"{case.path}/mandate", json=request, headers=headers).json()
        == authorized.json()
    )
    return (
        UUID(authorized.json()["mandate_id"]),
        str(disclosure["terms_digest"]),
        datetime.fromisoformat(disclosure["eligible_at"]),
    )


def _membership(session: Session, actor: Member) -> MembershipSnapshot:
    snapshot = SqlOrganizationAuthority(session).membership(
        actor[2], actor[1], now=recovery.recovery_clock(session)
    )
    assert snapshot is not None
    return snapshot


@pytest.mark.postgres
def test_recovery_notice_is_private_and_observed_only_after_its_publication_commits(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
) -> None:
    case = recovery_case
    with Session(pg_engine) as session, session.begin():
        assert publish_recovery_notice(session, case.obligation_id)
        notice = session.get(MerryGoRoundRecoveryNotice, case.obligation_id)
        assert notice is not None
        inbox_id = notice.inbox_id
        assert not observe_recovery_notice(session, case.obligation_id)
        with pytest.raises(DBAPIError, match="committed transaction"), session.begin_nested():
            session.add(MerryGoRoundRecoveryVisibility(obligation_id=case.obligation_id))
            session.flush()
        assert _inbox_ids(setup, case.actor) == set()
    assert _inbox_ids(setup, case.actor) == {str(inbox_id)}
    assert _inbox_ids(setup, case.other) == set()
    exact_notice = f"/api/v1/client/grow/merry-go-round/recovery-notices/{inbox_id}"
    resolved = setup.client.get(exact_notice, headers=case.actor[0])
    assert resolved.status_code == 200 and resolved.headers["cache-control"] == "no-store"
    assert resolved.json()["obligation_id"] == str(case.obligation_id)
    assert resolved.json()["cycle_id"] == str(case.cycle_id)
    assert setup.client.get(exact_notice, headers=case.other[0]).status_code == 404
    assert setup.client.get(case.path, headers=case.other[0]).status_code == 404
    quote = setup.client.post(
        f"{case.path}/quote",
        headers=case.actor[0],
        json={
            "maximum_minor": 5000,
            "expires_at": (datetime.now(UTC) + timedelta(days=2)).isoformat(),
        },
    )
    assert (
        quote.status_code == 409 and quote.json()["error"]["code"] == "mgr_recovery_notice_pending"
    )
    with ThreadPoolExecutor(max_workers=2) as executor:
        runs = list(
            executor.map(
                lambda _: run_mgr_recovery_notices(pg_engine, environment="test"), range(2)
            )
        )
    assert (sum(run[0] for run in runs), sum(run[1] for run in runs)) == (1, 2)
    assert run_mgr_recovery_notices(pg_engine, environment="test") == (0, 0)
    with Session(pg_engine) as session, session.begin():
        observation = session.get(MerryGoRoundRecoveryVisibility, case.obligation_id)
        inbox = session.get(NotificationInboxItem, inbox_id)
        assert (
            observation is not None
            and inbox is not None
            and observation.observed_at >= inbox.created_at
        )
        observed = observation.observed_at
        assert not observe_recovery_notice(session, case.obligation_id)
        original = session.get(MerryGoRoundRecoveryVisibility, case.obligation_id)
        assert original is not None and original.observed_at == observed
        session.execute(
            update(Membership)
            .where(Membership.id == case.actor[2])
            .values(expires_at=func.clock_timestamp())
        )
    assert _inbox_ids(setup, case.actor) == set()
    assert setup.client.get(exact_notice, headers=case.actor[0]).status_code in {403, 404}
    assert (
        setup.client.post(
            f"/api/v1/client/notifications/{inbox_id}/read", headers=case.actor[0]
        ).status_code
        == 404
    )
    assert setup.client.get(case.path, headers=case.actor[0]).status_code in {403, 404}
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == case.journal_count
        )


@pytest.mark.postgres
def test_recovery_mandate_enforces_window_caps_zero_funds_and_revocation(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
) -> None:
    case = recovery_case
    assert run_mgr_recovery_notices(pg_engine, environment="test") == (2, 2)
    mandate_id, terms_digest, eligible = _authorize(setup, case)
    with Session(pg_engine) as session, session.begin():
        membership = _membership(session, case.actor)
        authority = SqlOrganizationAuthority(session)
        published = session.get(MerryGoRoundRecoveryVisibility, case.obligation_id)
        assert published is not None and eligible - published.observed_at == timedelta(hours=24)
        assert (
            recovery.recovery_attempt_eligibility(
                session,
                authority=authority,
                membership=membership,
                mandate_id=mandate_id,
                environment="test",
                now=eligible - timedelta(microseconds=1),
            )
            is None
        )
        at_window = recovery.recovery_attempt_eligibility(
            session,
            authority=authority,
            membership=membership,
            mandate_id=mandate_id,
            environment="test",
            now=eligible,
        )
        assert (
            at_window is not None
            and at_window.eligible_minor == 12_345
            and at_window.zero_funds_reason is None
        )
    with Session(pg_engine) as session, session.begin():
        create_hold(
            session,
            wallet_id=case.wallet_id,
            source_type="test:recovery:held",
            source_id=uuid4(),
            amount_minor=25_000,
        )
        empty = recovery.recovery_attempt_eligibility(
            session,
            authority=SqlOrganizationAuthority(session),
            membership=_membership(session, case.actor),
            mandate_id=mandate_id,
            environment="test",
            now=eligible,
        )
        assert (
            empty is not None
            and empty.eligible_minor == 0
            and empty.zero_funds_reason == "no_available_funds"
        )
        assert empty.outstanding_minor == 50_000
    endpoint = f"{case.path}/mandates/{mandate_id}/revoke"
    headers = _key(case.actor)
    body = {"terms_digest": terms_digest, "wallet_pin": "123456"}
    revoked = setup.client.post(endpoint, json=body, headers=headers)
    assert revoked.status_code == 200, revoked.text
    assert revoked.json()["revoked_at"] is not None
    assert setup.client.post(endpoint, json=body, headers=headers).json() == revoked.json()
    with Session(pg_engine) as session, session.begin():
        assert (
            recovery.recovery_attempt_eligibility(
                session,
                authority=SqlOrganizationAuthority(session),
                membership=_membership(session, case.actor),
                mandate_id=mandate_id,
                environment="test",
                now=eligible,
            )
            is None
        )
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == case.journal_count
        )
        balance = session.get(FinanceWalletBalance, case.wallet_id)
        assert balance is not None and balance.posted_minor == 25_000
        mandate = session.get(MerryGoRoundRecoveryMandate, mandate_id)
        assert mandate is not None and mandate.revocation_audit_id is not None
        audit = session.get(AuditRecord, mandate.revocation_audit_id)
        assert audit is not None and audit.actor_id == case.actor[1]


@pytest.mark.postgres
@pytest.mark.parametrize("change", ["due", "membership", "scope_revision", "amount"])
def test_recovery_rechecks_current_authority_and_terms_after_program_lock_wait(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    change: str,
) -> None:
    case = recovery_case
    run_mgr_recovery_notices(pg_engine, environment="test")
    mandate_id, _, eligible = _authorize(setup, case)
    waiting: Queue[int] = Queue()

    def attempt() -> recovery.RecoveryAttemptEligibility | None:
        with Session(pg_engine) as session, session.begin():
            membership = _membership(session, case.actor)
            waiting.put(session.execute(select(func.pg_backend_pid())).scalar_one())
            return recovery.recovery_attempt_eligibility(
                session,
                authority=SqlOrganizationAuthority(session),
                membership=membership,
                mandate_id=mandate_id,
                environment="test",
                now=eligible,
            )

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as session, session.begin():
            session.execute(
                select(ContributionProgram.id)
                .where(ContributionProgram.id == case.program_id)
                .with_for_update()
            ).scalar_one()
            pid = session.execute(select(func.pg_backend_pid())).scalar_one()
            queued = executor.submit(attempt)
            waiting.get(timeout=8)
            _wait_for_lock(session, pid)
            if change == "membership":
                session.execute(
                    update(Membership)
                    .where(Membership.id == case.actor[2])
                    .values(expires_at=func.clock_timestamp())
                )
            elif change == "scope_revision":
                session.execute(
                    update(Membership)
                    .where(Membership.id == case.actor[2])
                    .values(version=Membership.version + 1)
                )
            elif change == "due":
                cycle = session.get(ContributionCycle, case.cycle_id)
                assert cycle is not None
                cycle.due_at += timedelta(minutes=1)
            else:
                cycle = session.get(ContributionCycle, case.cycle_id)
                obligation = session.get(ContributionCycleParticipation, case.obligation_id)
                assert cycle is not None and obligation is not None
                original_due = cycle.due_at
                # Use the existing synthetic payment command without adding a post-deadline debit path.
                cycle.due_at = recovery.recovery_clock(session) + timedelta(hours=1)
                session.flush()
                post_contribution_payment(
                    session,
                    payer_identity_id=case.actor[1],
                    source_wallet_id=case.wallet_id,
                    participation_id=obligation.participation_id,
                    cycle_id=case.cycle_id,
                    amount_minor=100,
                    idempotency_key=uuid4(),
                    request_id=uuid4(),
                    authority=SqlOrganizationAuthority(session),
                )
                cycle.due_at = original_due
        assert queued.result(timeout=10) is None
    with Session(pg_engine) as session:
        assert session.scalar(
            select(func.count()).select_from(FinanceJournalBatch)
        ) == case.journal_count + int(change == "amount")


@pytest.mark.postgres
def test_recovery_migration_refuses_to_remove_committed_private_notice_evidence(
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
) -> None:
    config = migration_config()
    revision = ScriptDirectory.from_config(config).get_revision("0115_mgr_recovery_notice_mandate")
    assert revision is not None and isinstance(revision.down_revision, str)
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, revision.down_revision)
        command.upgrade(config, "head")
    assert run_mgr_recovery_notices(pg_engine, environment="test") == (2, 2)
    with (
        pytest.raises(RuntimeError, match="history must be retained"),
        pg_engine.begin() as connection,
    ):
        config.attributes["connection"] = connection
        command.downgrade(config, revision.down_revision)
    with Session(pg_engine) as session:
        assert session.get(MerryGoRoundRecoveryVisibility, recovery_case.obligation_id) is not None


@pytest.mark.postgres
def test_recovery_mandate_rechecks_recent_mfa_after_the_wallet_admission_wait(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
) -> None:
    case = recovery_case
    run_mgr_recovery_notices(pg_engine, environment="test")
    terms = {
        "maximum_minor": 2000,
        "expires_at": (datetime.now(UTC) + timedelta(days=3)).isoformat(),
    }
    quote = setup.client.post(f"{case.path}/quote", json=terms, headers=case.actor[0])
    assert quote.status_code == 200, quote.text
    with Session(pg_engine) as session, session.begin():
        expiry = recovery.recovery_clock(session) + timedelta(seconds=4)
        session.execute(
            update(MfaSessionProof)
            .where(MfaSessionProof.user_id == case.actor[1])
            .values(verified_at=expiry - timedelta(minutes=5))
        )
    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as session, session.begin():
            lock_wallet_debit_admission(session, case.wallet_id)
            blocking_pid = session.execute(select(func.pg_backend_pid())).scalar_one()
            pending = executor.submit(
                setup.client.post,
                f"{case.path}/mandate",
                headers=_key(case.actor),
                json={
                    **terms,
                    "accept_terms": True,
                    "wallet_pin": "123456",
                    "terms_digest": quote.json()["terms_digest"],
                },
            )
            _wait_for_lock(session, blocking_pid, locktype="advisory")
            assert recovery.recovery_clock(session) < expiry
            deadline = monotonic() + 6
            while recovery.recovery_clock(session) < expiry:
                assert monotonic() < deadline
                sleep(0.02)
        rejected = pending.result(timeout=10)
    assert (
        rejected.status_code == 403
        and rejected.json()["error"]["code"] == "mfa_recent_proof_required"
    )
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(MerryGoRoundRecoveryMandate)) == 0
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == case.journal_count
        )


@pytest.mark.postgres
@pytest.mark.parametrize("wait_for_wallet", [False, True])
def test_recovery_rejects_a_closed_personal_ledger_after_a_wallet_wait(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    wait_for_wallet: bool,
) -> None:
    case = recovery_case
    run_mgr_recovery_notices(pg_engine, environment="test")
    mandate_id, _, eligible = _authorize(setup, case)
    with Session(pg_engine) as session, session.begin():
        wallet = session.get(FinanceWallet, case.wallet_id)
        assert wallet is not None
        account_id = wallet.ledger_account_id
        wallet.state = "frozen"
    with Session(pg_engine) as session, session.begin():
        frozen = recovery.recovery_attempt_eligibility(
            session,
            authority=SqlOrganizationAuthority(session),
            membership=_membership(session, case.actor),
            mandate_id=mandate_id,
            environment="test",
            now=eligible,
        )
        assert (
            frozen is not None
            and frozen.eligible_minor == 0
            and frozen.zero_funds_reason == "wallet_frozen"
        )

    def attempt() -> recovery.RecoveryAttemptEligibility | None:
        with Session(pg_engine) as session, session.begin():
            return recovery.recovery_attempt_eligibility(
                session,
                authority=SqlOrganizationAuthority(session),
                membership=_membership(session, case.actor),
                mandate_id=mandate_id,
                environment="test",
                now=eligible,
            )

    close = update(FinanceAccount).where(FinanceAccount.id == account_id).values(state="closed")
    if wait_for_wallet:
        with ThreadPoolExecutor(max_workers=1) as executor:
            with Session(pg_engine) as session, session.begin():
                lock_wallet_debit_admission(session, case.wallet_id)
                blocker = session.execute(select(func.pg_backend_pid())).scalar_one()
                waiting = executor.submit(attempt)
                _wait_for_lock(session, blocker, locktype="advisory")
                session.execute(close)
            assert waiting.result(timeout=10) is None
    else:
        with Session(pg_engine) as session, session.begin():
            session.execute(close)
        assert attempt() is None
    with Session(pg_engine) as session:
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == case.journal_count
        )


@pytest.mark.postgres
@pytest.mark.parametrize("escrow_change", ["wrong_branch", "frozen", "closed", "closed_ledger"])
def test_recovery_rejects_unusable_exact_branch_escrow(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    escrow_change: str,
) -> None:
    case = recovery_case
    run_mgr_recovery_notices(pg_engine, environment="test")
    mandate_id, _, eligible = _authorize(setup, case)
    with Session(pg_engine) as session, session.begin():
        cycle = session.get(ContributionCycle, case.cycle_id)
        assert cycle is not None and cycle.escrow_account_id is not None
        escrow = session.get(ContributionEscrowAccount, cycle.escrow_account_id)
        assert escrow is not None
        if escrow_change == "wrong_branch":
            other = Organization(
                kind="branch",
                name="Unrelated synthetic Branch",
                parent_id=setup.foundation_id,
                parent_kind="foundation",
            )
            session.add(other)
            session.flush()
            cycle.escrow_account_id = ensure_branch_escrow(
                session,
                authority=SqlOrganizationAuthority(session),
                branch_organization_id=other.id,
            ).id
        elif escrow_change == "closed_ledger":
            session.execute(
                update(FinanceAccount)
                .where(FinanceAccount.id == escrow.ledger_account_id)
                .values(state="closed")
            )
        else:
            escrow.state = escrow_change
    with Session(pg_engine) as session, session.begin():
        assert (
            recovery.recovery_attempt_eligibility(
                session,
                authority=SqlOrganizationAuthority(session),
                membership=_membership(session, case.actor),
                mandate_id=mandate_id,
                environment="test",
                now=eligible,
            )
            is None
        )
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == case.journal_count
        )


@pytest.mark.postgres
def test_recovery_rejects_reassignment_to_an_equivalent_cycle(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    group_waiver: GroupFixture,
) -> None:
    case = recovery_case
    run_mgr_recovery_notices(pg_engine, environment="test")
    mandate_id, _, eligible = _authorize(setup, case)
    with Session(pg_engine) as session, session.begin():
        old = session.get(ContributionCycle, case.cycle_id)
        assignment = session.get(ContributionCycleParticipation, case.obligation_id)
        assert old is not None and assignment is not None
        replacement = _turn(session, group_waiver, case.program_id, rotation=1, position=2)
        equivalent = session.get(ContributionCycle, replacement.cycle_id)
        assert equivalent is not None
        equivalent.due_at = old.due_at
        equivalent.escrow_account_id = old.escrow_account_id
        session.execute(
            delete(ContributionCycleParticipation).where(
                ContributionCycleParticipation.cycle_id == equivalent.id,
                ContributionCycleParticipation.participation_id == assignment.participation_id,
            )
        )
        assignment.cycle_id = equivalent.id
        session.flush()
        rebound = recovery.read_recovery_obligation(session, case.obligation_id)
        assert (
            rebound is not None
            and rebound.cycle_id == equivalent.id
            and rebound.outstanding_minor == 50_000
        )
    with Session(pg_engine) as session, session.begin():
        assert (
            recovery.recovery_attempt_eligibility(
                session,
                authority=SqlOrganizationAuthority(session),
                membership=_membership(session, case.actor),
                mandate_id=mandate_id,
                environment="test",
                now=eligible,
            )
            is None
        )
        assert (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch))
            == case.journal_count
        )


@pytest.mark.postgres
@pytest.mark.parametrize("observed", [False, True])
def test_recovery_inbox_routing_and_copy_are_immutable_and_drift_is_rejected(
    setup: Setup,
    pg_engine: Engine,
    recovery_case: RecoveryFixture,
    observed: bool,
) -> None:
    case = recovery_case
    authorized: tuple[UUID, str, datetime] | None = None
    if observed:
        run_mgr_recovery_notices(pg_engine, environment="test")
        authorized = _authorize(setup, case)
    else:
        with Session(pg_engine) as session, session.begin():
            assert publish_recovery_notice(session, case.obligation_id)
    with Session(pg_engine) as session:
        notice = session.get(MerryGoRoundRecoveryNotice, case.obligation_id)
        assert notice is not None
        inbox_id = notice.inbox_id
    # Ordinary inbox actions may still update their own read/archive fields.
    assert (
        setup.client.post(
            f"/api/v1/client/notifications/{inbox_id}/read", headers=case.actor[0]
        ).status_code
        == 200
    )
    assert (
        setup.client.post(
            f"/api/v1/client/notifications/{inbox_id}/archive", headers=case.actor[0]
        ).status_code
        == 200
    )
    with Session(pg_engine) as session, session.begin():
        for changed in (
            {"title": "Replacement copy"},
            {"recipient_id": case.other[1]},
            {"resource_id": uuid4()},
            {"created_at": func.clock_timestamp()},
        ):
            with (
                pytest.raises(DBAPIError, match="inbox evidence is immutable"),
                session.begin_nested(),
            ):
                session.execute(
                    update(NotificationInboxItem)
                    .where(NotificationInboxItem.id == inbox_id)
                    .values(**changed)
                )
        # Introduce a corrupted historical fixture, then restore the normal database guard.
        session.execute(
            text(
                "ALTER TABLE uvse_notification_inbox DISABLE TRIGGER trg_mgr_recovery_inbox_immutable"
            )
        )
        session.execute(
            update(NotificationInboxItem)
            .where(NotificationInboxItem.id == inbox_id)
            .values(resource_id=uuid4())
        )
        session.execute(
            text(
                "ALTER TABLE uvse_notification_inbox ENABLE TRIGGER trg_mgr_recovery_inbox_immutable"
            )
        )
    with Session(pg_engine) as session, session.begin():
        if authorized is not None:
            mandate_id, _, eligible = authorized
            assert (
                recovery.recovery_attempt_eligibility(
                    session,
                    authority=SqlOrganizationAuthority(session),
                    membership=_membership(session, case.actor),
                    mandate_id=mandate_id,
                    environment="test",
                    now=eligible,
                )
                is None
            )
        else:
            assert not observe_recovery_notice(session, case.obligation_id)
            with (
                pytest.raises(DBAPIError, match="available from a committed transaction"),
                session.begin_nested(),
            ):
                session.add(MerryGoRoundRecoveryVisibility(obligation_id=case.obligation_id))
                session.flush()
    assert (
        setup.client.get(
            f"/api/v1/client/grow/merry-go-round/recovery-notices/{inbox_id}", headers=case.actor[0]
        ).status_code
        == 404
    )
