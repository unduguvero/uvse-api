"""Members can fund their own organization's savings and keep private receipts."""

from hmac import digest
from secrets import token_urlsafe
from uuid import UUID

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_signup_http import (
    Setup,
    _fund_synthetic_personal_wallet,
    _seed_contribution_client_member,
    kyc_reviewer,
)
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.finance.savings.organization_funding_models import (
    OrganizationSavingsMemberContribution,
)
from uvse_api.domains.finance.savings.service import ensure_organization_savings_account
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.organizations.service import SqlOrganizationAuthority


@pytest.mark.postgres
@pytest.mark.parametrize("kind", ["group", "cbo"])
def test_member_funds_exact_group_or_legacy_cbo_liability_and_retains_private_receipt(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    org = setup.group_id if kind == "group" else setup.cbo_id
    actor, payer, _ = _seed_contribution_client_member(
        setup, pg_engine, email="collective-savings-payer@example.test", group_id=setup.group_id
    )
    peer, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="collective-savings-unselected-group@example.test"
    )
    owner_role = "group_leader" if kind == "group" else "cbo_admin"
    owner, _ = kyc_reviewer(pg_engine, role=owner_role, organization_id=org, kind=kind)
    with Session(pg_engine) as session, session.begin():
        pin = digest(
            b"p" * 64, b"uvse.wallet-pin.v1\0" + payer.bytes + b"\0" + b"123456", "sha256"
        ).hex()
        session.add(
            WalletPin(
                user_id=payer,
                password_hash=hash_password(pin),
                pepper_version="v1",
                revision=1,
                failed_attempts=0,
            )
        )
        wallet_id = _fund_synthetic_personal_wallet(session, identity_id=payer, amount_minor=1000)
        former_cbo_account: UUID | None = None
        if kind == "cbo":
            former = ensure_organization_savings_account(
                session, authority=SqlOrganizationAuthority(session), organization_id=org
            )
            former_cbo_account = former.id
    _add_recent_totp_proof(pg_engine, actor)
    root = f"/api/v1/client/finance/organization-savings/{org}"
    query = setup.client.get(f"{root}/member-funding", headers=actor)
    assert query.status_code == 200, query.text
    terms = query.json()
    assert terms["owner"] == "organization"
    assert "posted_minor" not in terms
    if kind == "group":
        assert setup.client.get(f"{root}/member-funding", headers=peer).status_code == 404
    command_path = f"{root}/member-contributions"
    body = {
        "amount_minor": 600,
        "wallet_pin": "123456",
        "accepts_organization_ownership": True,
        "disclosure_sha256": terms["disclosure_sha256"],
    }
    key = {**actor, "Idempotency-Key": token_urlsafe(24)}
    assert (
        setup.client.post(
            command_path, headers=key, json={**body, "accepts_organization_ownership": False}
        ).status_code
        == 422
    )
    assert (
        setup.client.post(
            command_path, headers=key, json={**body, "disclosure_sha256": "a" * 64}
        ).status_code
        == 409
    )
    response = setup.client.post(command_path, headers=key, json=body)
    assert response.status_code == 201, response.text
    receipt = response.json()
    assert receipt["amount_minor"] == "600"
    assert receipt["owner"] == "organization"
    assert setup.client.post(command_path, headers=key, json=body).json() == receipt
    receipt_path = f"{command_path}/{receipt['contribution_id']}"
    assert setup.client.get(receipt_path, headers=actor).json() == receipt
    assert setup.client.get(receipt_path, headers=peer).status_code == 404
    assert setup.client.get(receipt_path, headers=owner).status_code == 401
    statement = setup.client.get(
        f"/api/v1/admin/finance/organizations/{org}/savings", headers=owner
    )
    assert statement.status_code == 200, statement.text
    assert statement.json()["posted_minor"] == "600"
    assert str(payer) not in statement.text
    with Session(pg_engine) as session:
        row = session.get_one(
            OrganizationSavingsMemberContribution, UUID(receipt["contribution_id"])
        )
        account = session.get_one(FinanceSavingsAccount, row.savings_account_id)
        liability = session.get_one(FinanceAccount, account.ledger_account_id)
        wallet = session.get_one(FinanceWallet, wallet_id)
        assert session.get_one(FinanceWalletBalance, wallet.id).posted_minor == 400
        assert session.scalar(select(func.count()).select_from(FinanceSavingsAccount)) == 1
        if kind == "cbo":
            assert account.id == former_cbo_account
            assert liability.code == f"finance:mgr:savings:{org}"
        else:
            assert liability.code == f"finance:savings:group_savings:{org}"
        assert set(
            session.execute(
                select(
                    FinanceJournalEntry.account_id,
                    FinanceJournalEntry.direction,
                    FinanceJournalEntry.amount_minor,
                ).where(FinanceJournalEntry.journal_batch_id == row.journal_batch_id)
            )
        ) == {(wallet.ledger_account_id, "debit", 600), (liability.id, "credit", 600)}
        destination = liability.id

    with (
        pytest.raises(
            DBAPIError, match="Collective savings funding journal requires its exact two entries"
        ),
        Session(pg_engine) as session,
        session.begin(),
    ):
        session.execute(
            text("""
            INSERT INTO uvse_finance_journal_entry
                (id, journal_batch_id, line_number, account_id, direction, amount_minor, currency)
            SELECT gen_random_uuid(), journal_batch_id, line_number + 2, account_id, direction, amount_minor, currency
            FROM uvse_finance_journal_entry WHERE journal_batch_id = :journal
        """),
            {"journal": UUID(receipt["journal_batch_id"])},
        )
    with (
        pytest.raises(
            DBAPIError, match="Collective savings cannot be mapped to a spendable wallet"
        ),
        Session(pg_engine) as session,
        session.begin(),
    ):
        session.get_one(FinanceWallet, wallet_id).ledger_account_id = destination
