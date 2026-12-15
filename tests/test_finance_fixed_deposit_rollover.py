"""Sandbox fixed-deposit renewal and the original-wallet safety path."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta, timezone
from hashlib import sha256
from hmac import digest
from queue import Queue
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from conftest import migration_config
from sqlalchemy import Engine, func, inspect, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_fixed_deposits import _publish_kyc_requirement
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
    kyc_reviewer,
)
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import application, finance_fixed_deposit_worker, finance_requests
from uvse_api.api.journeys.community import SqlMemberIdentityEligibility
from uvse_api.api.journeys.finance_fixed_deposit_worker import dispatch_fixed_deposit_maturities
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import JournalLine, post_journal
from uvse_api.domains.finance.savings import fixed_deposit_rollover, fixed_deposits
from uvse_api.domains.finance.savings.fixed_deposit_models import (
    FinanceFixedDeposit,
    FinanceFixedDepositRollover,
)
from uvse_api.domains.finance.savings.fixed_deposit_policy import (
    FixedDepositRolloverOffer,
    quote_sandbox_fixed_deposit,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.mfa.models import MfaSessionProof
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.models import Membership, Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.jobs.models import DurableJob
from uvse_api.infrastructure.jobs.service import JobLease
from uvse_api.infrastructure.outbox.models import OutboxEvent

_PATH = "/api/v1/client/finance/fixed-deposits"


@dataclass(frozen=True)
class MemberDeposit:
    token: dict[str, str]
    identity_id: UUID
    membership_id: UUID
    wallet_id: UUID
    deposit_id: UUID

    @property
    def path(self) -> str:
        return f"{_PATH}/{self.deposit_id}/rollover"


def _opened_deposit(setup: Setup, pg_engine: Engine) -> MemberDeposit:
    headers, owner, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="fixed-deposit-renewal@example.test"
    )
    with Session(pg_engine) as session, session.begin():
        pin_digest = digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + owner.bytes + b"\0" + b"123456", "sha256"
        ).hex()
        session.add(
            WalletPin(
                user_id=owner,
                password_hash=hash_password(pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=owner, amount_minor=150_000
        )
    _add_recent_totp_proof(pg_engine, headers)
    opened = setup.client.post(
        f"{_PATH}/funding",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "principal_minor": 100_000,
            "terms_digest": quote_sandbox_fixed_deposit(100_000).terms_digest,
            "wallet_pin": "123456",
        },
    )
    assert opened.status_code == 201, opened.text
    return MemberDeposit(
        headers, owner, membership_id, wallet_id, UUID(opened.json()["deposit_id"])
    )


def _offer(setup: Setup, deposit: MemberDeposit) -> dict[str, str | bool]:
    response = setup.client.get(deposit.path, headers=deposit.token)
    assert response.status_code == 200, response.text
    preview = response.json()
    assert preview["state"] == "available"
    assert preview["next_terms"]["principal_minor"] == "100493"
    assert preview["next_terms"]["maturity_amount_minor"] == "100989"
    return {
        "offer_digest": preview["offer_digest"],
        "accept_terms": True,
        "wallet_pin": "123456",
    }


def _key(deposit: MemberDeposit) -> dict[str, str]:
    return {**deposit.token, "Idempotency-Key": token_urlsafe(24)}


def test_rollover_digest_binds_term_expiry_and_every_disclosed_next_term() -> None:
    quote = quote_sandbox_fixed_deposit(100_493)
    now = datetime.now(UTC)
    offer = FixedDepositRolloverOffer(uuid4(), now, quote)
    assert (
        replace(offer, expires_at=now.astimezone(timezone(timedelta(hours=3)))).digest
        == offer.digest
    )
    assert replace(offer, deposit_id=uuid4()).digest != offer.digest
    assert replace(offer, expires_at=now + timedelta(microseconds=1)).digest != offer.digest
    assert replace(offer, quote=replace(quote, policy_version=2)).digest != offer.digest


@pytest.mark.postgres
def test_member_can_revoke_original_rollover_after_a_governed_move(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    deposit = _opened_deposit(setup, pg_engine)
    body = _offer(setup, deposit)
    approved = setup.client.post(f"{deposit.path}/authorize", headers=_key(deposit), json=body)
    assert approved.status_code == 200, approved.text
    with Session(pg_engine) as session, session.begin():
        cbo = Organization(
            kind="cbo",
            parent_id=setup.branch_id,
            parent_kind="branch",
            name="Synthetic destination",
        )
        session.add(cbo)
        session.flush()
        cbo_id = cbo.id
    left, _ = kyc_reviewer(pg_engine, role="cbo_admin", organization_id=setup.cbo_id, kind="cbo")
    right, _ = kyc_reviewer(pg_engine, role="cbo_admin", organization_id=cbo_id, kind="cbo")
    _add_recent_totp_proof(pg_engine, left)
    _add_recent_totp_proof(pg_engine, right)
    opened = setup.client.post(
        "/api/v1/client/community/membership-transfers",
        headers=_key(deposit),
        json={
            "destination_cbo_id": str(cbo_id),
            "expected_source_version": 1,
            "confirm_existing_ownership": True,
        },
    )
    assert opened.status_code == 201, opened.text
    case = opened.json()
    path = f"/api/v1/admin/community/membership-transfers/{case['transfer_id']}/review"
    decision = {"terms_sha256": case["terms_sha256"], "decision": "approved"}
    assert setup.client.post(path, headers=left, json=decision).status_code == 200
    moved = setup.client.post(path, headers=right, json=decision)
    assert moved.status_code == 200 and moved.json()["state"] == "approved", moved.text

    token = token_urlsafe(32)
    with Session(pg_engine) as session, session.begin():
        prior = session.scalars(
            select(IdentitySession).where(IdentitySession.user_id == deposit.identity_id)
        ).one()
        proof = session.get_one(MfaSessionProof, prior.id)
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        session_id = uuid4()
        session.add(
            IdentitySession(
                id=session_id,
                user_id=deposit.identity_id,
                audience="client",
                purpose="business",
                membership_id=UUID(moved.json()["destination_membership_id"]),
                security_version=prior.security_version,
                token_digest=sha256(token.encode()).hexdigest(),
                created_at=now,
                expires_at=prior.expires_at,
            )
        )
        session.flush()
        session.add(
            MfaSessionProof(
                session_id=session_id,
                user_id=deposit.identity_id,
                factor_id=proof.factor_id,
                factor_revision=proof.factor_revision,
                security_version=prior.security_version,
                audience="client",
                method="totp",
                verified_at=now,
            )
        )
    viewed = replace(deposit, token={"Authorization": f"Bearer {token}"})
    assert setup.client.get(deposit.path, headers=viewed.token).json() == approved.json()
    disallowed = setup.client.post(f"{deposit.path}/authorize", headers=_key(viewed), json=body)
    assert disallowed.status_code == 404, disallowed.text
    revoke_body = {"offer_digest": body["offer_digest"], "wallet_pin": "123456"}
    revoked = setup.client.post(f"{deposit.path}/revoke", headers=_key(viewed), json=revoke_body)
    assert revoked.status_code == 200 and revoked.json()["state"] == "revoked", revoked.text
    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, deposit.wallet_id).posted_minor == 50_000
        assert session.get_one(FinanceFixedDeposit, deposit.deposit_id).matured_at is None


@pytest.mark.postgres
def test_disabling_new_fixed_deposit_interest_preserves_existing_maturity(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    deposit = _opened_deposit(setup, pg_engine)
    consent = setup.client.post(
        f"{deposit.path}/authorize", headers=_key(deposit), json=_offer(setup, deposit)
    )
    assert consent.status_code == 200, consent.text
    disabled = application.get_settings().model_copy(
        update={"finance_sandbox_fixed_deposit_interest_enabled": False}
    )
    monkeypatch.setattr(application, "get_settings", lambda: disabled)
    monkeypatch.setattr(finance_requests, "get_settings", lambda: disabled)
    quote = setup.client.post(
        f"{_PATH}/quotes", headers=deposit.token, json={"principal_minor": 100_000}
    )
    assert quote.status_code == 503, quote.text
    assert quote.json()["error"]["code"] == "finance_fixed_deposit_interest_unavailable"
    funded = setup.client.post(
        f"{_PATH}/funding",
        headers=_key(deposit),
        json={
            "principal_minor": 100_000,
            "terms_digest": quote_sandbox_fixed_deposit(100_000).terms_digest,
            "wallet_pin": "123456",
        },
    )
    assert funded.status_code == 503, funded.text
    assert setup.client.get(deposit.path, headers=deposit.token).json() == consent.json()
    with Session(pg_engine) as session:
        due = session.get_one(FinanceFixedDeposit, deposit.deposit_id).matures_at
    assert (
        dispatch_fixed_deposit_maturities(
            pg_engine, environment="test", now=due, allow_renewal=False
        )
        == 1
    )
    with Session(pg_engine) as session:
        original = session.get_one(FinanceFixedDeposit, deposit.deposit_id)
        rollover = session.get_one(FinanceFixedDepositRollover, deposit.deposit_id)
        assert original.maturity_journal_id is not None
        assert rollover.outcome == "wallet" and rollover.renewed_deposit_id is None
        assert session.get_one(FinanceWalletBalance, deposit.wallet_id).posted_minor == 150_493


@pytest.mark.postgres
def test_explicit_rollover_preserves_original_wallet_and_creates_one_new_term(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    deposit = _opened_deposit(setup, pg_engine)
    stranger, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="other-fixed-deposit-renewal@example.test"
    )
    body = _offer(setup, deposit)
    assert setup.client.get(deposit.path, headers=stranger).status_code == 404
    assert setup.client.get(deposit.path, headers=setup.admin_headers).status_code == 401
    for invalid in (False, 1, "true"):
        denied = setup.client.post(
            f"{deposit.path}/authorize",
            headers=_key(deposit),
            json={**body, "accept_terms": invalid},
        )
        assert denied.status_code == 422, denied.text
    changed = setup.client.post(
        f"{deposit.path}/authorize",
        headers=_key(deposit),
        json={**body, "offer_digest": "0" * 64},
    )
    assert changed.status_code == 409, changed.text
    headers = _key(deposit)
    consent = setup.client.post(f"{deposit.path}/authorize", headers=headers, json=body)
    assert consent.status_code == 200, consent.text
    assert consent.json()["state"] == "authorized"
    assert (
        setup.client.post(f"{deposit.path}/authorize", headers=headers, json=body).json()
        == consent.json()
    )

    with (
        pytest.raises(RuntimeError, match="rollover evidence must be retained"),
        pg_engine.begin() as connection,
    ):
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0104_grow_eligibility_rules")

    with Session(pg_engine) as session, session.begin():
        source = session.get(FinanceFixedDeposit, deposit.deposit_id)
        assert source is not None
        due = source.matures_at
        wallet = session.get(FinanceWallet, deposit.wallet_id)
        assert wallet is not None
        wallet.state = "frozen"
        with pytest.raises(DBAPIError, match="Fixed-deposit rollover evidence is immutable"):
            with session.begin_nested():
                session.execute(
                    update(FinanceFixedDepositRollover)
                    .where(FinanceFixedDepositRollover.deposit_id == deposit.deposit_id)
                    .values(principal_minor=1)
                )
    assert dispatch_fixed_deposit_maturities(pg_engine, environment="test", now=due) == 1
    with Session(pg_engine) as session, session.begin():
        wallet = session.get(FinanceWallet, deposit.wallet_id)
        assert wallet is not None
        wallet.state = "active"
        source = session.get(FinanceFixedDeposit, deposit.deposit_id)
        assert source is not None and source.maturity_journal_id is None
        pending = session.get(FinanceFixedDepositRollover, deposit.deposit_id)
        assert pending is not None and pending.outcome is None
        job = session.scalars(
            select(DurableJob).where(DurableJob.subject_id == deposit.deposit_id)
        ).one()
        assert job.last_error_code == "dependency_unavailable"
        retry_at = job.next_attempt_at

    def dispatch(_: int) -> int:
        return dispatch_fixed_deposit_maturities(pg_engine, environment="test", now=retry_at)

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(dispatch, range(2))) == [0, 1]
    assert dispatch(0) == 0
    result = setup.client.get(deposit.path, headers=deposit.token)
    assert result.status_code == 200, result.text
    assert result.json()["state"] == "rolled_over"
    assert result.json()["offer_digest"] == body["offer_digest"]
    child_id = UUID(result.json()["renewed_deposit_id"])
    with Session(pg_engine) as session:
        source = session.get(FinanceFixedDeposit, deposit.deposit_id)
        child = session.get(FinanceFixedDeposit, child_id)
        assert source is not None and source.maturity_journal_id is not None and child is not None
        assert child.owner_identity_id == source.owner_identity_id
        assert child.source_wallet_id == source.source_wallet_id
        assert child.funding_journal_id == source.maturity_journal_id
        assert child.principal_minor == 100_493 and child.interest_minor == 496
        assert child.funded_at == retry_at and child.matures_at == retry_at + timedelta(days=90)
        next_due = child.matures_at
        wallet = session.get(FinanceWallet, deposit.wallet_id)
        balance = session.get(FinanceWalletBalance, deposit.wallet_id)
        assert wallet is not None and balance is not None and balance.posted_minor == 50_000
        lines = session.scalars(
            select(FinanceJournalEntry).where(
                FinanceJournalEntry.journal_batch_id == child.funding_journal_id
            )
        ).all()
        assert len(lines) == 3
        assert wallet.ledger_account_id not in {line.account_id for line in lines}
        assert {(line.direction, line.amount_minor) for line in lines} == {
            ("credit", 100_493),
            ("debit", 100_000),
            ("debit", 493),
        }
        assert session.scalar(select(func.count()).select_from(FinanceFixedDeposit)) == 2
        audit_actions = set(
            session.scalars(
                select(AuditRecord.action)
                .join(OutboxEvent, OutboxEvent.audit_record_id == AuditRecord.id)
                .where(AuditRecord.resource_id == source.id, OutboxEvent.resource_id == source.id)
            )
        )
        assert audit_actions == {
            "finance.savings.fixed_deposit_rollover_authorized",
            "finance.savings.fixed_deposit_rollover_applied",
        }
    assert dispatch_fixed_deposit_maturities(pg_engine, environment="test", now=next_due) == 1
    assert dispatch_fixed_deposit_maturities(pg_engine, environment="test", now=next_due) == 0
    with Session(pg_engine) as session:
        balance = session.get(FinanceWalletBalance, deposit.wallet_id)
        assert balance is not None and balance.posted_minor == 150_989
        assert session.scalar(select(func.count()).select_from(FinanceFixedDeposit)) == 2

    with (
        pytest.raises(RuntimeError, match="maturity inbox history prevents downgrade"),
        pg_engine.begin() as connection,
    ):
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0104_grow_eligibility_rules")
    with Session(pg_engine) as session:
        retained = session.get(FinanceFixedDepositRollover, deposit.deposit_id)
        assert retained is not None and retained.renewed_deposit_id == child_id


@pytest.mark.postgres
def test_empty_rollover_migration_restores_original_fixed_deposit_guard(pg_engine: Engine) -> None:
    with pg_engine.begin() as connection:
        config = migration_config()
        config.attributes["connection"] = connection
        command.downgrade(config, "0104_grow_eligibility_rules")
        assert not inspect(connection).has_table("uvse_finance_fixed_deposit_rollover")
        assert inspect(connection).has_table("uvse_finance_fixed_deposit")
        guard = connection.execute(
            text("SELECT pg_get_functiondef('uvse_fixed_deposit_guard()'::regprocedure)")
        ).scalar_one()
        assert "uvse_fixed_deposit_ledger_destination" not in guard
        command.upgrade(config, "head")
        assert inspect(connection).has_table("uvse_finance_fixed_deposit_rollover")


@pytest.mark.postgres
def test_populated_upgrade_preserves_legacy_term_and_original_wallet_destination(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0104_grow_eligibility_rules")
    deposit = _opened_deposit(setup, pg_engine)
    with Session(pg_engine) as session:
        legacy = session.get(FinanceFixedDeposit, deposit.deposit_id)
        assert legacy is not None
        due = legacy.matures_at
        funding_journal = legacy.funding_journal_id
        terms_digest = legacy.terms_digest
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")

    _, other_owner, _ = _seed_contribution_client_member(
        setup, pg_engine, email="wrong-maturity-wallet@example.test"
    )
    with Session(pg_engine) as session, session.begin():
        upgraded = session.get(FinanceFixedDeposit, deposit.deposit_id)
        assert upgraded is not None
        assert (upgraded.matures_at, upgraded.funding_journal_id, upgraded.terms_digest) == (
            due,
            funding_journal,
            terms_digest,
        )
        assert upgraded.source_wallet_id == deposit.wallet_id
        assert session.get(FinanceFixedDepositRollover, deposit.deposit_id) is None
        other_wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=other_owner, amount_minor=100
        )
        other_wallet = session.get(FinanceWallet, other_wallet_id)
        assert other_wallet is not None
        other_account_id = other_wallet.ledger_account_id

    def direct_maturity_to_wrong_wallet(
        session: Session,
        *,
        source_type: str,
        source_id: UUID,
        audit_record_id: UUID,
        lines: tuple[JournalLine, ...],
        posted_at: datetime | None = None,
    ) -> UUID:
        return post_journal(
            session,
            source_type=source_type,
            source_id=source_id,
            audit_record_id=audit_record_id,
            lines=tuple(
                replace(line, account_id=other_account_id) if line.direction == "credit" else line
                for line in lines
            ),
            posted_at=posted_at,
        )

    with monkeypatch.context() as broken_settlement:
        broken_settlement.setattr(fixed_deposits, "post_journal", direct_maturity_to_wrong_wallet)
        with (
            pytest.raises(DBAPIError, match="maturity must credit the original wallet"),
            Session(pg_engine) as session,
            session.begin(),
        ):
            fixed_deposits.settle_fixed_deposit_maturity(
                session,
                identity_eligibility=SqlMemberIdentityEligibility(session),
                organizations=SqlOrganizationAuthority(session),
                deposit_id=deposit.deposit_id,
                now=due,
                environment="test",
                request_id=uuid4(),
            )

    assert dispatch_fixed_deposit_maturities(pg_engine, environment="test", now=due) == 1
    assert dispatch_fixed_deposit_maturities(pg_engine, environment="test", now=due) == 0
    with Session(pg_engine) as session:
        balance = session.get(FinanceWalletBalance, deposit.wallet_id)
        other_balance = session.get(FinanceWalletBalance, other_wallet_id)
        assert balance is not None and balance.posted_minor == 150_493
        assert other_balance is not None and other_balance.posted_minor == 100
        assert session.scalar(select(func.count()).select_from(FinanceFixedDeposit)) == 1
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(
                    FinanceJournalBatch.source_id == deposit.deposit_id,
                    FinanceJournalBatch.source_type == fixed_deposits.FIXED_DEPOSIT_MATURITY_SOURCE,
                )
            )
            == 1
        )


@pytest.mark.postgres
@pytest.mark.parametrize(
    "case", ["revoked", "terms_changed", "eligibility_restricted", "scope_changed"]
)
def test_unavailable_rollover_credits_original_wallet_without_a_child(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    deposit = _opened_deposit(setup, pg_engine)
    body = _offer(setup, deposit)
    consent = setup.client.post(f"{deposit.path}/authorize", headers=_key(deposit), json=body)
    assert consent.status_code == 200, consent.text
    with Session(pg_engine) as session, session.begin():
        source = session.get(FinanceFixedDeposit, deposit.deposit_id)
        assert source is not None
        due = source.matures_at
        if case == "eligibility_restricted":
            now = session.execute(select(func.clock_timestamp())).scalar_one()
            _publish_kyc_requirement(
                session,
                setup,
                published_at=now - timedelta(days=2),
                notice_effective_at=now - timedelta(days=1),
            )
        elif case == "scope_changed":
            membership = session.get(Membership, deposit.membership_id)
            assert membership is not None
            membership.expires_at = due - timedelta(seconds=1)
    if case == "revoked":
        revoke_body = {"offer_digest": body["offer_digest"], "wallet_pin": "123456"}
        headers = _key(deposit)
        revoked = setup.client.post(f"{deposit.path}/revoke", headers=headers, json=revoke_body)
        assert revoked.status_code == 200, revoked.text
        assert revoked.json()["state"] == "revoked"
        assert (
            setup.client.post(f"{deposit.path}/revoke", headers=headers, json=revoke_body).json()
            == revoked.json()
        )
    elif case == "terms_changed":
        original = fixed_deposit_rollover.quote_sandbox_fixed_deposit
        monkeypatch.setattr(
            fixed_deposit_rollover,
            "quote_sandbox_fixed_deposit",
            lambda amount: replace(original(amount), policy_version=2),
        )
    assert dispatch_fixed_deposit_maturities(pg_engine, environment="test", now=due) == 1
    assert dispatch_fixed_deposit_maturities(pg_engine, environment="test", now=due) == 0
    with Session(pg_engine) as session:
        rollover = session.get(FinanceFixedDepositRollover, deposit.deposit_id)
        assert rollover is not None and rollover.renewed_deposit_id is None
        assert rollover.outcome == ("revoked" if case == "revoked" else "wallet")
        assert rollover.reason == (None if case == "revoked" else case)
        balance = session.get(FinanceWalletBalance, deposit.wallet_id)
        assert balance is not None and balance.posted_minor == 150_493
        assert session.scalar(select(func.count()).select_from(FinanceFixedDeposit)) == 1


@pytest.fixture
def maturity_worker_backend(monkeypatch: pytest.MonkeyPatch) -> Queue[int]:
    backend: Queue[int] = Queue()
    original = finance_fixed_deposit_worker._settle_job

    def monitor(
        session: Session,
        lease: JobLease,
        *,
        now: datetime | None,
        environment: str,
        allow_renewal: bool,
    ) -> tuple[str, UUID]:
        backend.put(session.execute(select(func.pg_backend_pid())).scalar_one())
        return original(
            session, lease, now=now, environment=environment, allow_renewal=allow_renewal
        )

    monkeypatch.setattr(finance_fixed_deposit_worker, "_settle_job", monitor)
    return backend


def _wait_for_worker_lock(session: Session, backend: Queue[int]) -> None:
    pid = backend.get(timeout=5)
    deadline = monotonic() + 3
    while monotonic() < deadline:
        if session.scalar(
            text("SELECT pg_backend_pid() = ANY(pg_blocking_pids(:worker))"),
            {"worker": pid},
        ):
            return
        sleep(0.02)
    pytest.fail("maturity did not wait for the PostgreSQL lock")


@pytest.mark.postgres
def test_rollover_worker_observes_revocation_committed_under_term_lock(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    maturity_worker_backend: Queue[int],
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    deposit = _opened_deposit(setup, pg_engine)
    body = _offer(setup, deposit)
    consent = setup.client.post(f"{deposit.path}/authorize", headers=_key(deposit), json=body)
    assert consent.status_code == 200, consent.text
    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as session, session.begin():
            session.execute(
                select(Identity.id).where(Identity.id == deposit.identity_id).with_for_update()
            )
            term = session.scalar(
                select(FinanceFixedDeposit)
                .where(FinanceFixedDeposit.id == deposit.deposit_id)
                .with_for_update()
            )
            assert term is not None
            future = executor.submit(
                dispatch_fixed_deposit_maturities,
                pg_engine,
                environment="test",
                now=term.matures_at,
            )
            _wait_for_worker_lock(session, maturity_worker_backend)
            fixed_deposit_rollover.revoke_rollover(
                session, deposit=term, offer_digest=str(body["offer_digest"]), request_id=uuid4()
            )
        assert future.result(timeout=10) == 1
    with Session(pg_engine) as session:
        balance = session.get(FinanceWalletBalance, deposit.wallet_id)
        assert balance is not None and balance.posted_minor == 150_493
        assert session.scalar(select(func.count()).select_from(FinanceFixedDeposit)) == 1


@pytest.mark.postgres
def test_rollover_rechecks_eligibility_after_waiting_for_a_ledger_account(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    maturity_worker_backend: Queue[int],
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    deposit = _opened_deposit(setup, pg_engine)
    body = _offer(setup, deposit)
    consent = setup.client.post(f"{deposit.path}/authorize", headers=_key(deposit), json=body)
    assert consent.status_code == 200, consent.text

    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as session, session.begin():
            term = session.get(FinanceFixedDeposit, deposit.deposit_id)
            assert term is not None
            session.execute(
                select(FinanceAccount.id)
                .where(FinanceAccount.id == term.liability_account_id)
                .with_for_update()
            ).scalar_one()
            future = executor.submit(
                dispatch_fixed_deposit_maturities,
                pg_engine,
                environment="test",
                now=term.matures_at,
            )
            _wait_for_worker_lock(session, maturity_worker_backend)
            published_at: datetime = session.execute(select(func.clock_timestamp())).scalar_one()
            _publish_kyc_requirement(
                session,
                setup,
                published_at=published_at,
                notice_effective_at=published_at + timedelta(days=1),
            )
        assert future.result(timeout=10) == 1
    with Session(pg_engine) as session:
        balance = session.get(FinanceWalletBalance, deposit.wallet_id)
        rollover = session.get(FinanceFixedDepositRollover, deposit.deposit_id)
        assert balance is not None and balance.posted_minor == 150_493
        assert rollover is not None and rollover.outcome == "wallet"
        assert rollover.reason == "eligibility_restricted"
        assert session.scalar(select(func.count()).select_from(FinanceFixedDeposit)) == 1
