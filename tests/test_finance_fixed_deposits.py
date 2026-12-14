"""Pinned fixed-deposit terms and safe sandbox maturity."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from hmac import digest
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
)
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.api.journeys.community import SqlMemberIdentityEligibility
from uvse_api.api.journeys.finance_fixed_deposit_worker import dispatch_fixed_deposit_maturities
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.policies.debit_limits import (
    lock_member_wallet_for_movement,
    lock_wallet_debit_admission,
)
from uvse_api.domains.finance.policies.models import FinanceEligibilityPolicy
from uvse_api.domains.finance.savings.fixed_deposit_models import FinanceFixedDeposit
from uvse_api.domains.finance.savings.fixed_deposit_policy import quote_sandbox_fixed_deposit
from uvse_api.domains.finance.savings.fixed_deposits import (
    fund_fixed_deposit,
    settle_fixed_deposit_maturity,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.notifications.inbox.service import NotificationInboxService
from uvse_api.domains.organizations.models import Membership
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.jobs.models import DurableJob


def test_sandbox_fixed_deposit_quote_uses_exact_actual_days_interest_and_limits() -> None:
    quote = quote_sandbox_fixed_deposit(100_000)
    assert quote.policy_version == 1
    assert quote.principal_minor == 100_000
    assert quote.term_days == 90 and quote.annual_rate_basis_points == 200
    assert quote.interest_minor == 493 and quote.maturity_amount_minor == 100_493
    assert quote.early_withdrawal_allowed is False
    assert quote.maturity_destination == "source_wallet"
    assert quote.terms_digest == quote_sandbox_fixed_deposit(100_000).terms_digest
    assert quote.terms_digest != quote_sandbox_fixed_deposit(100_001).terms_digest

    assert quote_sandbox_fixed_deposit(100_070).interest_minor == 493
    assert quote_sandbox_fixed_deposit(100_071).interest_minor == 494
    for amount in (99_999, -1, 0, True, MAX_MINOR_UNITS):
        with pytest.raises(ValueError, match="finance_fixed_deposit_principal_invalid"):
            quote_sandbox_fixed_deposit(amount)


@pytest.mark.postgres
def test_fixed_deposit_preserves_locked_terms_and_settles_the_original_wallet_once(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, owner, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="fixed-deposit-owner@example.test"
    )
    with Session(pg_engine) as session, session.begin():
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=owner, amount_minor=125_000
        )

    quote = quote_sandbox_fixed_deposit(100_000)
    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        membership = SqlOrganizationAuthority(session).membership(membership_id, owner, now=now)
        assert membership is not None
        wallet = lock_member_wallet_for_movement(session, owner)
        with pytest.raises(ValueError, match="finance_fixed_deposit_terms_changed"):
            fund_fixed_deposit(
                session,
                membership=membership,
                wallet=wallet,
                principal_minor=100_000,
                reviewed_terms_digest="0" * 64,
                environment="test",
                request_id=uuid4(),
            )
        deposit = fund_fixed_deposit(
            session,
            membership=membership,
            wallet=wallet,
            principal_minor=100_000,
            reviewed_terms_digest=quote.terms_digest,
            environment="test",
            request_id=uuid4(),
        )
        deposit_id = deposit.id
        due = deposit.matures_at.astimezone(UTC)
        assert due - deposit.funded_at.astimezone(UTC) == timedelta(days=90)
        assert deposit.terms_digest == quote.terms_digest and deposit.interest_minor == 493

    assert (
        dispatch_fixed_deposit_maturities(
            pg_engine, environment="test", now=due - timedelta(microseconds=1)
        )
        == 0
    )
    with Session(pg_engine) as session, session.begin():
        with pytest.raises(DBAPIError, match="Only one recorded maturity"):
            with session.begin_nested():
                session.execute(
                    update(FinanceFixedDeposit)
                    .where(FinanceFixedDeposit.id == deposit_id)
                    .values(interest_minor=999_999),
                )
        assert (
            settle_fixed_deposit_maturity(
                session,
                identity_eligibility=SqlMemberIdentityEligibility(session),
                organizations=SqlOrganizationAuthority(session),
                deposit_id=deposit_id,
                now=due - timedelta(microseconds=1),
                environment="test",
                request_id=uuid4(),
            )
            is None
        )
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and balance.posted_minor == 25_000
        wallet = session.get(FinanceWallet, wallet_id)
        assert wallet is not None
        wallet.state = "frozen"

    assert dispatch_fixed_deposit_maturities(pg_engine, environment="test", now=due) == 1
    with Session(pg_engine) as session, session.begin():
        term = session.get(FinanceFixedDeposit, deposit_id)
        assert term is not None and term.matured_at is None
        job = session.scalars(select(DurableJob).where(DurableJob.subject_id == deposit_id)).one()
        assert job.status == "pending" and job.last_error_code == "dependency_unavailable"
        assert job.scheduled_at == due and job.next_attempt_at > due
        retry_at = job.next_attempt_at
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 2
        wallet = session.get(FinanceWallet, wallet_id)
        assert wallet is not None
        wallet.state = "active"

    notice_query = select(NotificationInboxItem).where(
        NotificationInboxItem.resource_id == deposit_id,
        NotificationInboxItem.notice_kind == "finance.savings.fixed_deposit_matured",
    )

    def unavailable_inbox(*args: object, **kwargs: object) -> UUID:
        raise RuntimeError("synthetic inbox failure")

    with monkeypatch.context() as patch:
        patch.setattr(NotificationInboxService, "enqueue", unavailable_inbox)
        assert dispatch_fixed_deposit_maturities(pg_engine, environment="test", now=retry_at) == 1
    with Session(pg_engine) as session:
        term = session.get(FinanceFixedDeposit, deposit_id)
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert term is not None and term.maturity_journal_id is None
        assert balance is not None and balance.posted_minor == 25_000
        assert session.scalar(notice_query) is None
        job = session.scalars(select(DurableJob).where(DurableJob.subject_id == deposit_id)).one()
        assert job.status == "pending" and job.last_error_code == "handler_failed"
        retry_at = job.next_attempt_at

    def retry_maturity(_: int) -> int:
        return dispatch_fixed_deposit_maturities(pg_engine, environment="test", now=retry_at)

    with ThreadPoolExecutor(max_workers=2) as executor:
        assert sorted(executor.map(retry_maturity, range(2))) == [0, 1]
    assert dispatch_fixed_deposit_maturities(pg_engine, environment="test", now=retry_at) == 0
    with Session(pg_engine) as session, session.begin():
        maturity = session.get(FinanceFixedDeposit, deposit_id)
        assert maturity is not None and maturity.maturity_journal_id is not None
        assert maturity.matured_at == retry_at
        notice = session.scalars(notice_query).one()
        journal = session.get(FinanceJournalBatch, maturity.maturity_journal_id)
        assert journal is not None and notice.audit_record_id == journal.audit_record_id
        assert notice.recipient_id == owner and notice.audience == "client"
        assert (
            settle_fixed_deposit_maturity(
                session,
                identity_eligibility=SqlMemberIdentityEligibility(session),
                organizations=SqlOrganizationAuthority(session),
                deposit_id=deposit_id,
                now=due + timedelta(days=1),
                environment="test",
                request_id=uuid4(),
            )
            is None
        )
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 3
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and balance.posted_minor == 125_493 and balance.held_minor == 0


@pytest.mark.postgres
def test_fixed_deposit_client_quotes_and_funds_exact_terms_for_the_owner(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    member, owner, _ = _seed_contribution_client_member(
        setup, pg_engine, email="fixed-deposit-funding@example.test"
    )
    other, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="fixed-deposit-other@example.test"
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
        _fund_synthetic_personal_wallet(session, identity_id=owner, amount_minor=150_000)
    path = "/api/v1/client/finance/fixed-deposits"
    assert setup.client.get(path, headers=member).json() == {"items": [], "next_before": None}
    quote_response = setup.client.post(
        f"{path}/quotes", headers=member, json={"principal_minor": 100_000}
    )
    assert quote_response.status_code == 200, quote_response.text
    quote = quote_response.json()
    assert quote["maturity_amount_minor"] == "100493" and quote["term_days"] == 90
    headers = {**member, "Idempotency-Key": token_urlsafe(24)}
    body = {
        "principal_minor": 100_000,
        "terms_digest": quote["terms_digest"],
        "wallet_pin": "123456",
    }
    without_mfa = setup.client.post(f"{path}/funding", headers=headers, json=body)
    assert without_mfa.status_code == 403
    _add_recent_totp_proof(pg_engine, member)
    changed = setup.client.post(
        f"{path}/funding", headers=headers, json={**body, "principal_minor": 100_001}
    )
    assert (
        changed.status_code == 409
        and changed.json()["error"]["code"] == "finance_fixed_deposit_terms_changed"
    )
    funded = setup.client.post(f"{path}/funding", headers=headers, json=body)
    assert funded.status_code == 201, funded.text
    receipt = funded.json()
    assert receipt["state"] == "funded" and receipt["maturity_journal_id"] is None
    assert setup.client.post(f"{path}/funding", headers=headers, json=body).json() == receipt
    assert setup.client.get(path, headers=member).json()["items"] == [receipt]
    assert setup.client.get(path, headers=other).json() == {"items": [], "next_before": None}
    assert (
        setup.client.get(path, headers=other, params={"before": receipt["deposit_id"]}).status_code
        == 404
    )
    production = application.get_settings().model_copy(update={"environment": "production"})
    monkeypatch.setattr(application, "get_settings", lambda: production)
    assert (
        setup.client.get(path, headers=member).json()["error"]["code"]
        == "finance_fixed_deposit_sandbox_unavailable"
    )


@pytest.mark.postgres
@pytest.mark.parametrize(
    ("movement", "lock_row", "expire_membership"),
    [
        ("fixed-deposit", True, False),
        ("savings-fund", False, False),
        ("savings-withdraw", True, False),
        ("share-purchase", False, False),
        ("share-purchase", False, True),
    ],
)
def test_wallet_movements_revalidate_after_a_postgresql_wallet_lock_wait(
    setup: Setup,
    pg_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
    movement: str,
    lock_row: bool,
    expire_membership: bool,
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    headers, owner, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="wallet-wait-test@example.test"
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
            session, identity_id=owner, amount_minor=300_000
        )
    _add_recent_totp_proof(pg_engine, headers)
    headers = {**headers, "Idempotency-Key": token_urlsafe(24)}
    finance = "/api/v1/client/finance"
    operations: dict[str, tuple[str, dict[str, str | int]]] = {
        "fixed-deposit": (
            f"{finance}/fixed-deposits/funding",
            {
                "principal_minor": 100_000,
                "terms_digest": quote_sandbox_fixed_deposit(100_000).terms_digest,
            },
        ),
        "savings-fund": (f"{finance}/personal-savings/funding", {"amount_minor": 20_000}),
        "savings-withdraw": (f"{finance}/personal-savings/withdrawals", {"amount_minor": 2_000}),
        "share-purchase": (f"{finance}/share-capital/purchases", {"units": 1}),
    }
    if movement == "savings-withdraw":
        funded = setup.client.post(
            f"{finance}/personal-savings/funding",
            headers={**headers, "Idempotency-Key": token_urlsafe(24)},
            json={"amount_minor": 20_000, "wallet_pin": "123456"},
        )
        assert funded.status_code == 201, funded.text

    expiry: datetime | None = None
    with Session(pg_engine) as session, session.begin():
        before = session.execute(select(func.count()).select_from(FinanceJournalBatch)).scalar_one()
        if expire_membership:
            now = session.scalar(select(func.clock_timestamp()))
            assert now is not None
            expiry = now + timedelta(seconds=3)
            membership = session.get(Membership, membership_id)
            assert membership is not None
            membership.expires_at = expiry

    path, body = operations[movement]
    with ThreadPoolExecutor(max_workers=1) as executor:
        with Session(pg_engine) as blocker, blocker.begin():
            if lock_row:
                assert blocker.get(FinanceWallet, wallet_id, with_for_update=True) is not None
            else:
                lock_wallet_debit_admission(blocker, wallet_id)
            blocker_pid = blocker.execute(select(func.pg_backend_pid())).scalar_one()
            future = executor.submit(
                setup.client.post, path, headers=headers, json={**body, "wallet_pin": "123456"}
            )
            with pg_engine.connect().execution_options(isolation_level="AUTOCOMMIT") as observer:
                deadline = monotonic() + 8
                while not observer.scalar(
                    text(
                        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity "
                        "WHERE datname = current_database() "
                        "AND :blocker = ANY(pg_blocking_pids(pid)))"
                    ),
                    {"blocker": blocker_pid},
                ):
                    assert not future.done() and monotonic() < deadline, "wallet wait not observed"
                    sleep(0.02)
                if expiry is None:
                    with Session(pg_engine) as policy_session, policy_session.begin():
                        published_at = policy_session.execute(
                            select(func.clock_timestamp())
                        ).scalar_one()
                        effective_at = published_at + timedelta(milliseconds=40)
                        _publish_kyc_requirement(
                            policy_session,
                            setup,
                            published_at=published_at,
                            notice_effective_at=effective_at,
                        )
                else:
                    observed = observer.scalar(select(func.clock_timestamp()))
                    assert observed is not None and observed < expiry
                    effective_at = expiry
                while True:
                    observed = observer.scalar(select(func.clock_timestamp()))
                    assert observed is not None
                    if observed >= effective_at:
                        break
                    assert monotonic() < deadline
                    sleep(0.02)
        denied = future.result(timeout=10)
    assert denied.status_code == 403, denied.text
    if not expire_membership:
        assert denied.json()["error"]["code"] == "finance_member_restricted"
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == before


def _publish_kyc_requirement(
    session: Session,
    setup: Setup,
    *,
    published_at: datetime,
    notice_effective_at: datetime,
) -> None:
    administrator = session.scalars(
        select(Identity).where(Identity.email == "admin@example.com")
    ).one()
    policy_id = uuid4()
    audit_ids = []
    for action in ("draft.created", "published"):
        audit = append_audit(
            session,
            actor_type="user",
            actor_id=administrator.id,
            action=f"finance.eligibility_policy.{action}",
            resource_type="finance_eligibility_policy",
            resource_id=policy_id,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
        )
        audit_ids.append(audit.id)
    session.add(
        FinanceEligibilityPolicy(
            id=policy_id,
            branch_organization_id=setup.branch_id,
            version=1,
            state="published",
            kyc_required=True,
            grace_period_seconds=0,
            notice_effective_at=notice_effective_at,
            effective_at=notice_effective_at,
            published_at=published_at,
            created_by=administrator.id,
            created_audit_record_id=audit_ids[0],
            published_audit_record_id=audit_ids[1],
        )
    )


@pytest.mark.postgres
def test_savings_receipts_replay_after_eligibility_changes_and_maturity_still_credits_wallet(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    headers, owner, _ = _seed_contribution_client_member(
        setup, pg_engine, email="savings-restriction@example.test"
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
            session, identity_id=owner, amount_minor=300_000
        )
    _add_recent_totp_proof(pg_engine, headers)
    deposits = "/api/v1/client/finance/fixed-deposits"
    savings = "/api/v1/client/finance/personal-savings"
    quote = setup.client.post(
        f"{deposits}/quotes", headers=headers, json={"principal_minor": 100_000}
    )
    assert quote.status_code == 200, quote.text
    operations = (
        (
            f"{deposits}/funding",
            {
                "principal_minor": 100_000,
                "terms_digest": quote.json()["terms_digest"],
                "wallet_pin": "123456",
            },
        ),
        (f"{savings}/funding", {"amount_minor": 25_000, "wallet_pin": "123456"}),
        (f"{savings}/withdrawals", {"amount_minor": 5_000, "wallet_pin": "123456"}),
        ("/api/v1/client/finance/share-capital/purchases", {"units": 1, "wallet_pin": "123456"}),
    )
    completed = []
    for path, body in operations:
        request_headers = {**headers, "Idempotency-Key": token_urlsafe(24)}
        response = setup.client.post(path, headers=request_headers, json=body)
        assert response.status_code == 201, response.text
        completed.append((path, body, request_headers, response.json()))

    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        _publish_kyc_requirement(
            session,
            setup,
            published_at=now - timedelta(days=2),
            notice_effective_at=now - timedelta(days=1),
        )
        term = session.scalars(select(FinanceFixedDeposit)).one()
        due = term.matures_at

    for path, body, request_headers, receipt in completed:
        denied = setup.client.post(
            path, headers={**headers, "Idempotency-Key": token_urlsafe(24)}, json=body
        )
        assert denied.status_code == 403, denied.text
        assert denied.json()["error"]["code"] == "finance_member_restricted"
        replay = setup.client.post(path, headers=request_headers, json=body)
        assert replay.status_code == 201, replay.text
        assert replay.json() == receipt

    with Session(pg_engine) as session, session.begin():
        wallet = session.get(FinanceWallet, wallet_id)
        assert wallet is not None
        wallet.state = "frozen"
    for path, body, request_headers, receipt in completed:
        replay = setup.client.post(path, headers=request_headers, json=body)
        assert replay.status_code == 201, replay.text
        assert replay.json() == receipt
        denied = setup.client.post(
            path, headers={**headers, "Idempotency-Key": token_urlsafe(24)}, json=body
        )
        assert denied.status_code == 409, denied.text
        assert denied.json()["error"]["code"] == "finance_wallet_unavailable"
    with Session(pg_engine) as session, session.begin():
        wallet = session.get(FinanceWallet, wallet_id)
        assert wallet is not None
        wallet.state = "active"

    assert dispatch_fixed_deposit_maturities(pg_engine, environment="test", now=due) == 1
    assert dispatch_fixed_deposit_maturities(pg_engine, environment="test", now=due) == 0
    eligibility = setup.client.get("/api/v1/client/finance/eligibility", headers=headers)
    assert eligibility.status_code == 200, eligibility.text
    assert eligibility.json()["blockers"] == ["kyc"]
    with Session(pg_engine) as session:
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and balance.posted_minor == 230_493 and balance.held_minor == 0
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 6
