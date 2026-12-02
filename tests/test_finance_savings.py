"""Owner-scoped savings accounts remain backed by the financial ledger."""

import hmac
from concurrent.futures import ThreadPoolExecutor
from secrets import token_urlsafe
from threading import Barrier
from uuid import UUID, uuid4

import pytest
from conftest import migrate, migration_config
from sqlalchemy import Engine, func, inspect, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
)
from test_signup_http import setup as setup

from alembic import command
from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.audit.records.service import append_audit
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalBatch
from uvse_api.domains.finance.policies.models import FinanceDebitLimitPolicy
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.identities.service import create_identity
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.models import Organization
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


@pytest.mark.postgres
def test_personal_savings_account_is_owner_scoped_and_ledger_backed(pg_engine: Engine) -> None:
    from uvse_api.domains.finance.savings.service import ensure_personal_savings_account

    with Session(pg_engine) as session, session.begin():
        identity = create_identity(
            session, email=f"personal-savings-{uuid4()}@example.com", request_id=uuid4()
        )
        first = ensure_personal_savings_account(session, owner_identity_id=identity.id)
        second = ensure_personal_savings_account(session, owner_identity_id=identity.id)
        ledger_account = session.get(FinanceAccount, first.ledger_account_id)

        assert first.id == second.id
        assert first.owner_type == "identity"
        assert first.owner_identity_id == identity.id
        assert first.owner_organization_id is None
        assert first.purpose == "personal_savings"
        assert ledger_account is not None
        assert ledger_account.account_type == "liability"
        assert ledger_account.normal_side == "credit"
        assert not hasattr(first, "balance_minor")


@pytest.mark.postgres
def test_organization_savings_accounts_follow_owner_kind(pg_engine: Engine) -> None:
    from uvse_api.domains.finance.savings.service import ensure_organization_savings_account

    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name=f"Savings Kinds {uuid4()}")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name=f"Savings Kinds Branch {uuid4()}",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo = Organization(
            kind="cbo",
            name=f"Savings Kinds CBO {uuid4()}",
            parent_id=branch.id,
            parent_kind="branch",
        )
        session.add(cbo)
        session.flush()
        group = Organization(
            kind="group",
            name=f"Savings Kinds Group {uuid4()}",
            parent_id=cbo.id,
            parent_kind="cbo",
        )
        session.add(group)
        session.flush()
        authority = SqlOrganizationAuthority(session)
        owned_accounts = [
            (
                scope.id,
                purpose,
                ensure_organization_savings_account(
                    session,
                    authority=authority,
                    organization_id=scope.id,
                ),
            )
            for scope, purpose in (
                (group, "group_savings"),
                (cbo, "cbo_savings"),
                (branch, "branch_reserve"),
                (foundation, "foundation_reserve"),
            )
        ]

        assert all(
            account.owner_organization_id == owner_id for owner_id, _, account in owned_accounts
        )
        assert all(account.purpose == purpose for _, purpose, account in owned_accounts)
        assert len({account.ledger_account_id for _, _, account in owned_accounts}) == 4
        assert all(
            (ledger := session.get(FinanceAccount, account.ledger_account_id)) is not None
            and ledger.account_type == "liability"
            and ledger.normal_side == "credit"
            for _, _, account in owned_accounts
        )
        from uvse_api.domains.finance.ledger.service import ensure_account

        mismatched_ledger_account_id = ensure_account(
            session,
            code=f"finance:test:savings:purpose-mismatch:{uuid4()}",
            name="Invalid purpose mapping test account",
            account_type="liability",
            normal_side="credit",
        )
        with pytest.raises(DBAPIError, match="owner_purpose"):
            with session.begin_nested():
                session.add(
                    FinanceSavingsAccount(
                        owner_type="organization",
                        owner_organization_id=group.id,
                        owner_organization_kind="group",
                        purpose="cbo_savings",
                        ledger_account_id=mismatched_ledger_account_id,
                    )
                )
                session.flush()


@pytest.mark.postgres
def test_cbo_savings_account_is_idempotent_and_ledger_backed(pg_engine: Engine) -> None:
    from uvse_api.domains.finance.savings.service import ensure_cbo_savings_account

    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name=f"Savings Foundation {uuid4()}")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name=f"Savings Branch {uuid4()}",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo = Organization(
            kind="cbo",
            name=f"Savings CBO {uuid4()}",
            parent_id=branch.id,
            parent_kind="branch",
        )
        session.add(cbo)
        session.flush()

        authority = SqlOrganizationAuthority(session)
        first = ensure_cbo_savings_account(
            session,
            authority=authority,
            cbo_organization_id=cbo.id,
        )
        second = ensure_cbo_savings_account(
            session,
            authority=authority,
            cbo_organization_id=cbo.id,
        )
        ledger_account = session.get(FinanceAccount, first.ledger_account_id)

        assert first.id == second.id
        assert first.owner_type == "organization"
        assert first.owner_organization_id == cbo.id
        assert first.owner_organization_kind == "cbo"
        assert first.purpose == "cbo_savings"
        assert first.state == "active"
        assert ledger_account is not None
        assert ledger_account.account_type == "liability"
        assert ledger_account.normal_side == "credit"
        assert not hasattr(first, "balance_minor")
        assert (
            session.scalar(
                select(FinanceSavingsAccount.id).where(
                    FinanceSavingsAccount.owner_organization_id == cbo.id,
                    FinanceSavingsAccount.purpose == "cbo_savings",
                )
            )
            == first.id
        )


@pytest.mark.postgres
def test_cbo_savings_account_rejects_non_cbo_owner(pg_engine: Engine) -> None:
    from uvse_api.domains.finance.savings.service import ensure_cbo_savings_account

    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name=f"Savings Guard {uuid4()}")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name=f"Savings Guard Branch {uuid4()}",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        with pytest.raises(ValueError, match="finance_savings_cbo_owner_required"):
            ensure_cbo_savings_account(
                session,
                authority=SqlOrganizationAuthority(session),
                cbo_organization_id=branch.id,
            )


@pytest.mark.postgres
def test_concurrent_cbo_savings_account_provisioning_is_idempotent(pg_engine: Engine) -> None:
    from uvse_api.domains.finance.savings.service import ensure_cbo_savings_account

    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name=f"Concurrent Savings {uuid4()}")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name=f"Concurrent Savings Branch {uuid4()}",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo = Organization(
            kind="cbo",
            name=f"Concurrent Savings CBO {uuid4()}",
            parent_id=branch.id,
            parent_kind="branch",
        )
        session.add(cbo)
        session.flush()
        cbo_id = cbo.id

    barrier = Barrier(2)

    def ensure_once() -> tuple[UUID, UUID]:
        with Session(pg_engine) as session, session.begin():
            authority = SqlOrganizationAuthority(session)
            barrier.wait(timeout=5)
            account = ensure_cbo_savings_account(
                session,
                authority=authority,
                cbo_organization_id=cbo_id,
            )
            return account.id, account.ledger_account_id

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _index: ensure_once(), range(2)))
    assert results[0] == results[1]
    with Session(pg_engine) as session:
        count = session.scalar(
            select(FinanceSavingsAccount.id).where(
                FinanceSavingsAccount.owner_organization_id == cbo_id,
                FinanceSavingsAccount.purpose == "cbo_savings",
            )
        )
        assert count == results[0][0]


@pytest.mark.postgres
def test_migration_backfills_legacy_cbo_savings_accounts(pg_engine: Engine) -> None:
    config = migration_config()
    with pg_engine.begin() as connection:
        config.attributes["connection"] = connection
        command.downgrade(config, "0071_mgr_pending_cycle_rotation")
    assert not inspect(pg_engine).has_table("uvse_finance_savings_account")

    with Session(pg_engine) as session, session.begin():
        foundation = Organization(kind="foundation", name=f"Legacy Savings Foundation {uuid4()}")
        session.add(foundation)
        session.flush()
        branch = Organization(
            kind="branch",
            name=f"Legacy Savings Branch {uuid4()}",
            parent_id=foundation.id,
            parent_kind="foundation",
        )
        session.add(branch)
        session.flush()
        cbo_id = uuid4()
        cbo = Organization(
            id=cbo_id,
            kind="cbo",
            name=f"Legacy Savings CBO {uuid4()}",
            parent_id=branch.id,
            parent_kind="branch",
        )
        account = FinanceAccount(
            code=f"finance:mgr:savings:{cbo_id}",
            name="CBO MGR savings",
            account_type="liability",
            normal_side="credit",
        )
        session.add_all([cbo, account])
        session.flush()
        account_id = account.id
        assert (
            session.scalar(
                text(
                    "SELECT count(*) FROM uvse_finance_account AS account "
                    "JOIN uvse_organization AS organization "
                    "ON account.code = 'finance:mgr:savings:' || organization.id::text "
                    "WHERE organization.id = :cbo_id"
                ),
                {"cbo_id": cbo_id},
            )
            == 1
        )

    migrate(pg_engine)
    with Session(pg_engine) as session:
        mapping = session.scalar(
            select(FinanceSavingsAccount).where(
                FinanceSavingsAccount.owner_organization_id == cbo_id,
                FinanceSavingsAccount.purpose == "cbo_savings",
            )
        )
        assert mapping is not None
        assert mapping.owner_organization_kind == "cbo"
        assert mapping.ledger_account_id == account_id


@pytest.mark.postgres
def test_personal_savings_funding_is_audited_scoped_and_counts_toward_wallet_limits(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    member, member_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="savings-owner@example.test"
    )
    other, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="savings-other@example.test"
    )
    route = "/api/v1/client/finance/personal-savings"
    with Session(pg_engine) as session, session.begin():
        pin_digest = hmac.digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + member_id.bytes + b"\0" + b"123456", "sha256"
        ).hex()
        session.add(
            WalletPin(
                user_id=member_id,
                password_hash=hash_password(pin_digest),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet_id = _fund_synthetic_personal_wallet(
            session, identity_id=member_id, amount_minor=100_000
        )

    empty = setup.client.get(route, headers=member)
    assert empty.status_code == 200, empty.text
    assert empty.json() == {
        "state": "not_opened",
        "currency": "KES",
        "principal_minor": "0",
        "items": [],
        "next_before": None,
    }
    key = token_urlsafe(24)
    headers = {**member, "Idempotency-Key": key}
    body = {"amount_minor": 25_000, "wallet_pin": "123456"}
    no_proof = setup.client.post(f"{route}/funding", headers=headers, json=body)
    assert no_proof.status_code == 403
    assert no_proof.json()["error"]["code"] == "mfa_recent_proof_required"
    _add_recent_totp_proof(pg_engine, member)
    bad_pin = setup.client.post(
        f"{route}/funding", headers=headers, json={**body, "wallet_pin": "111111"}
    )
    assert bad_pin.status_code == 422 and bad_pin.json()["error"]["code"] == "wallet_pin_invalid"
    funded = setup.client.post(f"{route}/funding", headers=headers, json=body)
    assert funded.status_code == 201, funded.text
    receipt = funded.json()
    assert receipt["amount_minor"] == "25000"
    assert receipt["principal_minor"] == "25000"
    replay = setup.client.post(f"{route}/funding", headers=headers, json=body)
    assert replay.status_code == 201 and replay.json() == receipt
    changed = setup.client.post(
        f"{route}/funding", headers=headers, json={**body, "amount_minor": 1}
    )
    assert (
        changed.status_code == 409
        and changed.json()["error"]["code"] == "idempotency_payload_conflict"
    )

    statement = setup.client.get(route, headers=member)
    assert statement.status_code == 200, statement.text
    assert statement.json()["items"][0]["journal_batch_id"] == receipt["journal_batch_id"]
    assert statement.json()["items"][0]["movement"] == "funding"
    assert statement.json()["principal_minor"] == "25000"
    assert setup.client.get(route, headers=other).json() == empty.json()
    foreign_cursor = setup.client.get(
        route, params={"before": receipt["journal_batch_id"]}, headers=other
    )
    assert foreign_cursor.status_code == 404

    with Session(pg_engine) as session, session.begin():
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and balance.posted_minor == 75_000 and balance.held_minor == 0
        journal = session.get(FinanceJournalBatch, UUID(receipt["journal_batch_id"]))
        assert journal is not None and journal.source_type == "finance.savings.personal.funding"
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 2
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        created = append_audit(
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
                member_transaction_minor=30_000,
                member_daily_minor=30_000,
                member_monthly_minor=60_000,
                organization_transaction_minor=30_000,
                organization_daily_minor=30_000,
                organization_monthly_minor=60_000,
                created_audit_id=created.id,
                published_audit_id=created.id,
                created_at=now,
                published_at=now,
            )
        )

    over_daily = setup.client.post(
        f"{route}/funding",
        headers={**member, "Idempotency-Key": token_urlsafe(24)},
        json={**body, "amount_minor": 6_000},
    )
    assert over_daily.status_code == 409
    assert over_daily.json()["error"]["code"] == "finance_debit_daily_limit_exceeded"

    withdrawal = f"{route}/withdrawals"
    withdrawal_body = {"amount_minor": 10_000, "wallet_pin": "123456"}
    withdrawal_headers = {**member, "Idempotency-Key": token_urlsafe(24)}
    returned = setup.client.post(withdrawal, headers=withdrawal_headers, json=withdrawal_body)
    assert returned.status_code == 201, returned.text
    assert returned.json()["movement"] == "withdrawal"
    assert returned.json()["principal_minor"] == "15000"
    same_return = setup.client.post(withdrawal, headers=withdrawal_headers, json=withdrawal_body)
    assert same_return.status_code == 201 and same_return.json() == returned.json()

    def overlapping_return(_: int) -> tuple[int, str | None]:
        response = setup.client.post(
            withdrawal,
            headers={**member, "Idempotency-Key": token_urlsafe(24)},
            json=withdrawal_body,
        )
        return response.status_code, response.json().get("error", {}).get("code")

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = dict(executor.map(overlapping_return, range(2)))
    assert results == {201: None, 409: "finance_savings_insufficient_available_principal"}

    movement_page = setup.client.get(route, params={"limit": 2}, headers=member).json()
    assert movement_page["principal_minor"] == "5000"
    assert {item["movement"] for item in movement_page["items"]} == {"withdrawal"}
    older_page = setup.client.get(
        route,
        params={"before": movement_page["next_before"]},
        headers=member,
    )
    assert [item["movement"] for item in older_page.json()["items"]] == ["funding"]
    assert older_page.json()["next_before"] is None
    with Session(pg_engine) as session:
        balance = session.get(FinanceWalletBalance, wallet_id)
        assert balance is not None and balance.posted_minor == 95_000 and balance.held_minor == 0
        assert session.scalar(select(func.count()).select_from(FinanceJournalBatch)) == 4

    production = application.get_settings().model_copy(update={"environment": "production"})
    monkeypatch.setattr(application, "get_settings", lambda: production)
    fenced = setup.client.get(route, headers=member)
    assert fenced.status_code == 503
    assert fenced.json()["error"]["code"] == "finance_personal_savings_sandbox_unavailable"
