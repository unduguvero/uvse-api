"""Welfare wallet funding conserves principal and keeps evidence and receipts private."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from hashlib import sha256
from hmac import digest
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_collective_goal_plans import _wait_for_workers
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
)
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests, finance_welfare_contributions
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.policies.debit_limits import lock_debit_limit_policy_publication
from uvse_api.domains.finance.policies.models import (
    FinanceDebitLimitPolicy,
    FinanceEligibilityPolicy,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.welfare.funding_models import (
    WELFARE_FUNDING_SOURCE,
    WelfareContribution,
)
from uvse_api.domains.finance.welfare.models import WelfareFund
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.models import Membership

pytestmark = pytest.mark.usefixtures("welfare_pin_settings")


@pytest.fixture
def welfare_pin_settings(setup: Setup, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)


def prepare_welfare_payer(
    setup: Setup, engine: Engine, *, amount_minor: int
) -> tuple[dict[str, str], UUID]:
    headers, owner, _ = _seed_contribution_client_member(
        setup, engine, email=f"welfare-payer-{uuid4()}@example.test", group_id=setup.group_id
    )
    with Session(engine) as session, session.begin():
        pin = digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + owner.bytes + b"\0" + b"123456", "sha256"
        ).hex()
        session.add(
            WalletPin(
                user_id=owner,
                password_hash=hash_password(pin),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet = _fund_synthetic_personal_wallet(
            session, identity_id=owner, amount_minor=amount_minor
        )
    _add_recent_totp_proof(engine, headers)
    return headers, wallet


def record_synthetic_welfare_contribution(
    setup: Setup, engine: Engine, fund_id: UUID, amount: int
) -> dict[str, str]:
    headers, _ = prepare_welfare_payer(setup, engine, amount_minor=amount)
    fund_path = f"/api/v1/client/finance/welfare-funds/{fund_id}"
    disclosure = setup.client.get(fund_path, headers=headers)
    assert disclosure.status_code == 200, disclosure.text
    posted = setup.client.post(
        f"{fund_path}/contributions",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "wallet_pin": "123456",
            "amount_minor": amount,
            "disclosure_sha256": disclosure.json()["disclosure_sha256"],
        },
    )
    assert posted.status_code == 201, posted.text
    result: dict[str, str] = posted.json()
    return result


@pytest.mark.postgres
def test_welfare_wallet_contribution_uses_exact_disclosure_and_preserves_own_receipt(
    setup: Setup, pg_engine: Engine
) -> None:
    from test_finance_welfare_uses import _admin, _open

    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    admin_fund, fund_id, _, beneficiary = _open(
        setup, pg_engine, leader, target=1000, partial=True, residual=True
    )
    headers, wallet_id = prepare_welfare_payer(setup, pg_engine, amount_minor=1000)
    outside, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="welfare-external@example.test"
    )
    read_url = f"/api/v1/client/finance/welfare-funds/{fund_id}"
    assert setup.client.get(read_url, headers=outside).status_code == 404
    disclosed = setup.client.get(read_url, headers=headers)
    assert disclosed.status_code == 200, disclosed.text
    assert disclosed.headers["cache-control"] == "no-store"
    assert str(beneficiary) not in disclosed.text
    assert disclosed.json()["approval_roles"] == ["cbo_admin", "branch_admin"]
    assert disclosed.json()["residual_disposition"] == "pay_verified_beneficiary"
    contribute = f"{read_url}/contributions"
    body = {"wallet_pin": "123456", "amount_minor": 600, "disclosure_sha256": "0" * 64}
    key = {**headers, "Idempotency-Key": token_urlsafe(24)}
    assert setup.client.post(contribute, headers=key, json=body).status_code == 409
    body["disclosure_sha256"] = disclosed.json()["disclosure_sha256"]
    bad_pin = setup.client.post(contribute, headers=key, json={**body, "wallet_pin": "000000"})
    assert bad_pin.status_code == 422
    posted = setup.client.post(contribute, headers=key, json=body)
    assert posted.status_code == 201, posted.text
    receipt = posted.json()
    assert receipt["amount_minor"] == "600"
    assert setup.client.post(contribute, headers=key, json=body).json() == receipt
    assert (
        setup.client.post(contribute, headers=key, json={**body, "amount_minor": 601}).status_code
        == 409
    )
    receipt_path = f"{contribute}/{receipt['contribution_id']}"
    assert setup.client.get(receipt_path, headers=headers).json() == receipt
    assert setup.client.get(receipt_path, headers=outside).status_code == 404
    attempts = setup.client.post(
        contribute,
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json=body,
    )
    assert attempts.status_code == 409, attempts.text
    assert setup.client.get(admin_fund, headers=leader).json()["restricted_balance_minor"] == "600"
    with Session(pg_engine) as session:
        wallet = session.get_one(FinanceWallet, wallet_id)
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert balance.posted_minor == 400
        record = session.get_one(WelfareContribution, UUID(receipt["contribution_id"]))
        fund = session.get_one(WelfareFund, fund_id)
        assert set(
            session.execute(
                select(
                    FinanceJournalEntry.account_id,
                    FinanceJournalEntry.direction,
                    FinanceJournalEntry.amount_minor,
                ).where(FinanceJournalEntry.journal_batch_id == record.journal_batch_id)
            )
        ) == {(wallet.ledger_account_id, "debit", 600), (fund.ledger_account_id, "credit", 600)}
        assert session.scalar(select(func.count()).select_from(WelfareContribution)) == 1

    with Session(pg_engine) as session, session.begin():
        now = session.execute(select(func.clock_timestamp())).scalar_one()
        policy_audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.debit_policy",
            resource_type="finance_debit_limit_policy",
            request_id=uuid4(),
            outcome="success",
        )
        session.add(
            FinanceDebitLimitPolicy(
                version=1,
                time_zone="Africa/Nairobi",
                member_transaction_minor=700,
                member_daily_minor=700,
                member_monthly_minor=1400,
                organization_transaction_minor=700,
                organization_daily_minor=700,
                organization_monthly_minor=1400,
                created_audit_id=policy_audit.id,
                published_audit_id=policy_audit.id,
                created_at=now,
                published_at=now,
            )
        )
    blocked = setup.client.post(
        "/api/v1/client/finance/personal-savings/funding",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={"wallet_pin": "123456", "amount_minor": 200},
    )
    assert blocked.status_code == 409, blocked.text
    assert blocked.json()["error"]["code"] == "finance_debit_daily_limit_exceeded"


@pytest.mark.postgres
def test_welfare_custody_rejects_an_unattributed_credit(setup: Setup, pg_engine: Engine) -> None:
    from test_finance_welfare_uses import _admin, _open

    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    _, fund_id, _, _ = _open(setup, pg_engine, leader, target=1000)
    with (
        pytest.raises(DBAPIError, match="Welfare custody credit requires an own-wallet receipt"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        fund = session.get_one(WelfareFund, fund_id)
        source = ensure_account(
            session,
            code="test:welfare:unattributed",
            name="Synthetic unattributed credit",
            account_type="asset",
            normal_side="debit",
        )
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.welfare_custody",
            resource_type="finance_welfare_fund",
            resource_id=fund_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.welfare.custody",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(
                JournalLine(source, "debit", 1000),
                JournalLine(fund.ledger_account_id, "credit", 1000),
            ),
        )


@pytest.mark.postgres
def test_welfare_contribution_rejects_a_noncanonical_wallet_liability(
    setup: Setup, pg_engine: Engine
) -> None:
    from test_finance_welfare_uses import _admin, _open

    leader, _ = _admin(pg_engine, "group_leader", setup.group_id, "group")
    admin_fund, fund_id, _, _ = _open(setup, pg_engine, leader, target=1000)
    headers, wallet_id = prepare_welfare_payer(setup, pg_engine, amount_minor=1000)
    with Session(pg_engine) as session, session.begin():
        wallet = session.get_one(FinanceWallet, wallet_id)
        wallet.ledger_account_id = ensure_account(
            session,
            code="test:welfare:unrelated-liability",
            name="Synthetic unrelated liability",
            account_type="liability",
            normal_side="credit",
        )
    fund_path = f"/api/v1/client/finance/welfare-funds/{fund_id}"
    disclosure = setup.client.get(fund_path, headers=headers)
    requested = setup.client.post(
        f"{fund_path}/contributions",
        headers={**headers, "Idempotency-Key": token_urlsafe(24)},
        json={
            "wallet_pin": "123456",
            "amount_minor": 600,
            "disclosure_sha256": disclosure.json()["disclosure_sha256"],
        },
    )
    assert requested.status_code == 409, requested.text
    assert requested.json()["error"]["code"] == "finance_welfare_custody_reconciliation_required"
    assert setup.client.get(admin_fund, headers=leader).json()["restricted_balance_minor"] == "0"


def _open_welfare_funding(
    setup: Setup, engine: Engine
) -> tuple[UUID, UUID, dict[str, str], str, dict[str, str | int]]:
    from test_finance_welfare_uses import _admin, _open

    leader, _ = _admin(engine, "group_leader", setup.group_id, "group")
    _, fund_id, _, _ = _open(setup, engine, leader, target=1000)
    headers, wallet_id = prepare_welfare_payer(setup, engine, amount_minor=1000)
    path = f"/api/v1/client/finance/welfare-funds/{fund_id}"
    disclosure = setup.client.get(path, headers=headers)
    assert disclosure.status_code == 200, disclosure.text
    body = {
        "wallet_pin": "123456",
        "amount_minor": 200,
        "disclosure_sha256": str(disclosure.json()["disclosure_sha256"]),
    }
    return fund_id, wallet_id, headers, f"{path}/contributions", body


@pytest.mark.postgres
def test_welfare_journal_rejects_balanced_extra_legs_and_orphan_typed_batches(
    setup: Setup, pg_engine: Engine
) -> None:
    fund_id, wallet_id, headers, path, body = _open_welfare_funding(setup, pg_engine)
    posted = setup.client.post(
        path, headers={**headers, "Idempotency-Key": token_urlsafe(24)}, json=body
    )
    assert posted.status_code == 201, posted.text
    with Session(pg_engine) as session, session.begin():
        receipt = session.get_one(WelfareContribution, UUID(posted.json()["contribution_id"]))
        payer = session.get_one(FinanceWallet, wallet_id)
        fund = session.get_one(WelfareFund, fund_id)
        unrelated = ensure_account(
            session,
            code="test:welfare:extra-legs",
            name="Synthetic extra legs",
            account_type="liability",
            normal_side="credit",
        )
        for credit_account in (fund.ledger_account_id, unrelated):
            with pytest.raises(DBAPIError, match="exactly its two journal entries"):
                with session.begin_nested():
                    session.add_all(
                        [
                            FinanceJournalEntry(
                                journal_batch_id=receipt.journal_batch_id,
                                line_number=3,
                                account_id=payer.ledger_account_id,
                                direction="debit",
                                amount_minor=receipt.amount_minor,
                            ),
                            FinanceJournalEntry(
                                journal_batch_id=receipt.journal_batch_id,
                                line_number=4,
                                account_id=credit_account,
                                direction="credit",
                                amount_minor=receipt.amount_minor,
                            ),
                        ]
                    )
                    session.flush()
                    session.execute(text("SET CONSTRAINTS uvse_welfare_credit_receipt IMMEDIATE"))
        with pytest.raises(DBAPIError, match="exactly its two journal entries"):
            with session.begin_nested():
                source_id = uuid4()
                audit = append_audit(
                    session,
                    actor_type="system",
                    action="finance.test.welfare_orphan_batch",
                    resource_type="finance_welfare_contribution",
                    resource_id=source_id,
                    request_id=uuid4(),
                    outcome="success",
                )
                session.add(
                    FinanceJournalBatch(
                        source_type=WELFARE_FUNDING_SOURCE,
                        source_id=source_id,
                        state="posted",
                        audit_record_id=audit.id,
                        fingerprint="f" * 64,
                    )
                )
                session.flush()
                session.execute(text("SET CONSTRAINTS uvse_welfare_credit_batch IMMEDIATE"))
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalEntry)
                .where(FinanceJournalEntry.journal_batch_id == receipt.journal_batch_id)
            )
            == 2
        )
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 800


@pytest.mark.postgres
def test_noncanonical_welfare_destination_is_denied_by_service_and_database(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    fund_id, wallet_id, headers, path, body = _open_welfare_funding(setup, pg_engine)
    headers = {**headers, "Idempotency-Key": token_urlsafe(24)}
    with Session(pg_engine) as session, session.begin():
        account_id = session.get_one(WelfareFund, fund_id).ledger_account_id
        custody = session.get_one(FinanceAccount, account_id)
        canonical = custody.code
        custody.code = "test:welfare:noncanonical-destination"
    denied = setup.client.post(path, headers=headers, json=body)
    assert denied.status_code == 409, denied.text
    assert denied.json()["error"]["code"] == "finance_welfare_custody_reconciliation_required"
    with monkeypatch.context() as patch:
        patch.setattr(finance_welfare_contributions, "_lock_contribution_accounts", lambda *_: 0)
        database_denied = setup.client.post(path, headers=headers, json=body)
    assert database_denied.status_code == 503, database_denied.text
    with Session(pg_engine) as session, session.begin():
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 1000
        assert session.scalar(select(WelfareContribution.id)) is None
        session.get_one(FinanceAccount, account_id).code = canonical
    accepted = setup.client.post(path, headers=headers, json=body)
    assert accepted.status_code == 201, accepted.text


def _publish_member_requirements(session: Session, setup: Setup) -> None:
    actor_id = session.scalars(
        select(Identity.id).where(Identity.email == "admin@example.com")
    ).one()
    policy_id = uuid4()
    now = session.execute(select(func.clock_timestamp())).scalar_one()
    audits = [
        append_audit(
            session,
            actor_type="user",
            actor_id=actor_id,
            action=f"finance.eligibility_policy.{action}",
            resource_type="finance_eligibility_policy",
            resource_id=policy_id,
            scope_id=setup.branch_id,
            request_id=uuid4(),
            outcome="success",
        ).id
        for action in ("draft.created", "published")
    ]
    session.add(
        FinanceEligibilityPolicy(
            id=policy_id,
            branch_organization_id=setup.branch_id,
            version=1,
            state="published",
            kyc_required=True,
            activation_fee_required=True,
            grace_period_seconds=0,
            notice_effective_at=now,
            effective_at=now,
            published_at=now,
            created_by=actor_id,
            created_audit_record_id=audits[0],
            published_audit_record_id=audits[1],
        )
    )


@pytest.mark.postgres
@pytest.mark.parametrize(
    ("wait_at", "require_eligibility"),
    [("debit_policy", False), ("debit_policy", True), ("ledger", True)],
)
def test_welfare_funding_refreshes_admission_after_policy_and_ledger_waits(
    setup: Setup, pg_engine: Engine, wait_at: str, require_eligibility: bool
) -> None:
    _, wallet_id, headers, path, body = _open_welfare_funding(setup, pg_engine)
    original_key = {**headers, "Idempotency-Key": token_urlsafe(24)}
    original = setup.client.post(path, headers=original_key, json=body)
    assert original.status_code == 201, original.text
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            if wait_at == "debit_policy":
                lock_debit_limit_policy_publication(blocker)
                fragment = "pg_advisory_xact_lock_shared"
            else:
                blocker.get_one(FinanceWalletBalance, wallet_id, with_for_update=True)
                fragment = "uvse_finance_wallet_balance"
            submitted = executor.submit(
                setup.client.post,
                path,
                headers={**headers, "Idempotency-Key": token_urlsafe(24)},
                json=body,
            )
            _wait_for_workers(blocker, count=1, fragment=fragment)
            if require_eligibility:
                _publish_member_requirements(blocker, setup)
                blocker.flush()
            released_at = blocker.execute(select(func.clock_timestamp())).scalar_one()
        result = submitted.result(timeout=10)
    if require_eligibility:
        assert result.status_code == 403, result.text
        assert result.json()["error"]["code"] == "finance_member_restricted"
        assert result.json()["error"]["blockers"] == ["kyc", "activation_fee"]
        replayed = setup.client.post(path, headers=original_key, json=body)
        assert replayed.status_code == 201 and replayed.json() == original.json(), replayed.text
        with Session(pg_engine) as session:
            assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 800
            assert session.scalar(select(func.count()).select_from(WelfareContribution)) == 1
    else:
        assert result.status_code == 201, result.text
        assert datetime.fromisoformat(result.json()["posted_at"]) >= released_at


@pytest.mark.postgres
def test_private_welfare_receipt_allows_ended_membership_but_rechecks_session_after_wait(
    setup: Setup, pg_engine: Engine
) -> None:
    _, _, headers, path, body = _open_welfare_funding(setup, pg_engine)
    posted = setup.client.post(
        path, headers={**headers, "Idempotency-Key": token_urlsafe(24)}, json=body
    )
    assert posted.status_code == 201, posted.text
    path = f"{path}/{posted.json()['contribution_id']}"
    token_digest = sha256(headers["Authorization"].partition(" ")[2].encode()).hexdigest()
    with Session(pg_engine) as session, session.begin():
        identity_session = session.scalars(
            select(IdentitySession).where(IdentitySession.token_digest == token_digest)
        ).one()
        session_id = identity_session.id
        membership = session.get_one(Membership, identity_session.membership_id)
        membership.expires_at = session.execute(select(func.clock_timestamp())).scalar_one()
    retained = setup.client.get(path, headers=headers)
    assert retained.status_code == 200 and retained.json() == posted.json(), retained.text
    with Session(pg_engine) as session, session.begin():
        identity_session = session.get_one(IdentitySession, session_id)
        identity_session.expires_at = session.execute(
            select(func.clock_timestamp())
        ).scalar_one() + timedelta(seconds=3)
    with ThreadPoolExecutor(max_workers=1) as executor, Session(pg_engine) as blocker:
        with blocker.begin():
            blocker.execute(
                text("LOCK TABLE uvse_finance_welfare_contribution IN ACCESS EXCLUSIVE MODE")
            )
            submitted = executor.submit(setup.client.get, path, headers=headers)
            _wait_for_workers(blocker, count=1, fragment="uvse_finance_welfare_contribution")
            blocker.execute(text("SELECT pg_sleep(3.1)"))
        denied = submitted.result(timeout=10)
    assert denied.status_code == 401, denied.text
