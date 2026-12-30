"""Members can fund their own organization's savings and keep private receipts."""

from hmac import digest
from secrets import token_urlsafe
from uuid import UUID, uuid4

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
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceAccount, FinanceJournalEntry
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.money import MAX_MINOR_UNITS
from uvse_api.domains.finance.savings.models import FinanceSavingsAccount
from uvse_api.domains.finance.savings.organization_funding_models import (
    OrganizationSavingsMemberContribution,
)
from uvse_api.domains.finance.savings.service import ensure_organization_savings_account
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.credentials.passwords import hash_password
from uvse_api.domains.iam.wallet_pin.models import WalletPin
from uvse_api.domains.notifications.inbox.models import NotificationInboxItem
from uvse_api.domains.organizations.models import Membership
from uvse_api.domains.organizations.service import SqlOrganizationAuthority
from uvse_api.infrastructure.outbox.models import OutboxEvent


def _historical_credit(session: Session, destination: UUID, amount_minor: int) -> None:
    cash = ensure_account(
        session,
        code="test:collective-savings:cash",
        name="Synthetic collective savings cash",
        account_type="asset",
        normal_side="debit",
    )
    reference = uuid4()
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.test.collective.savings",
        resource_type="finance_savings_account",
        request_id=reference,
        outcome="success",
    )
    post_journal(
        session,
        source_type="test.collective.savings",
        source_id=reference,
        audit_record_id=audit.id,
        lines=(
            JournalLine(cash, "debit", amount_minor),
            JournalLine(destination, "credit", amount_minor),
        ),
    )


@pytest.mark.postgres
@pytest.mark.parametrize("kind", ["group", "cbo"])
def test_member_funds_exact_group_or_legacy_cbo_liability_and_retains_private_receipt(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    org = setup.group_id if kind == "group" else setup.cbo_id
    actor, payer, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="collective-savings-payer@example.test", group_id=setup.group_id
    )
    peer, _, _ = _seed_contribution_client_member(
        setup, pg_engine, email="collective-savings-unselected-group@example.test"
    )
    owner_role = "group_leader" if kind == "group" else "cbo_admin"
    owner, _ = kyc_reviewer(pg_engine, role=owner_role, organization_id=org, kind=kind)
    original_minor = 250 if kind == "cbo" else 0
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
            _historical_credit(session, former.ledger_account_id, original_minor)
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
    for invalid in (False, 1, 1.0):
        revised = {**body, "accepts_organization_ownership": invalid}
        assert setup.client.post(command_path, headers=key, json=revised).status_code == 422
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
    assert statement.json()["posted_minor"] == str(original_minor + 600)
    assert str(payer) not in statement.text
    with Session(pg_engine) as session:
        row = session.get_one(
            OrganizationSavingsMemberContribution, UUID(receipt["contribution_id"])
        )
        notice = session.scalars(
            select(NotificationInboxItem).where(NotificationInboxItem.resource_id == row.id)
        ).one()
        assert (notice.recipient_id, notice.audience, notice.notice_kind) == (
            payer,
            "client",
            "finance.transfer.posted",
        )
        assert notice.audit_record_id == row.audit_id and notice.organization_id == org
        outbox = session.scalars(select(OutboxEvent).where(OutboxEvent.resource_id == row.id)).one()
        assert outbox.audit_record_id == row.audit_id
        assert outbox.event_type == "finance.savings.organization.member_funded"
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

    with Session(pg_engine) as session, session.begin():
        _historical_credit(session, destination, MAX_MINOR_UNITS - 800 - original_minor)
    overflow = setup.client.post(
        command_path,
        headers={**actor, "Idempotency-Key": token_urlsafe(24)},
        json={**body, "amount_minor": 201},
    )
    assert overflow.status_code == 409, overflow.text
    assert overflow.json()["error"]["code"] == "finance_organization_savings_limit_exceeded"
    after = setup.client.get(f"/api/v1/admin/finance/organizations/{org}/savings", headers=owner)
    assert after.status_code == 200, after.text
    assert after.json()["posted_minor"] == str(MAX_MINOR_UNITS - 200)
    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 400

    second = setup.client.post(
        command_path,
        headers={**actor, "Idempotency-Key": token_urlsafe(24)},
        json={**body, "amount_minor": 50},
    )
    assert second.status_code == 201, second.text
    second_receipt = second.json()
    history = setup.client.get(command_path, headers=actor, params={"limit": 1})
    assert history.status_code == 200, history.text
    assert history.headers["cache-control"] == "no-store"
    cursor = {"before": second_receipt["contribution_id"]}
    assert history.json() == {"items": [second_receipt], "next_before": cursor["before"]}
    older = setup.client.get(command_path, headers=actor, params={**cursor, "limit": 1})
    assert older.status_code == 200, older.text
    assert older.json() == {"items": [receipt], "next_before": None}
    assert setup.client.get(command_path, headers=peer).json() == {
        "items": [],
        "next_before": None,
    }
    wrong_payer = setup.client.get(command_path, headers=peer, params=cursor)
    assert wrong_payer.status_code == 422, wrong_payer.text
    assert wrong_payer.headers["cache-control"] == "no-store"
    assert (
        wrong_payer.json()["error"]["code"]
        == "finance_collective_savings_contribution_cursor_invalid"
    )
    other_org = setup.cbo_id if kind == "group" else setup.group_id
    wrong_org = setup.client.get(
        f"/api/v1/client/finance/organization-savings/{other_org}/member-contributions",
        headers=actor,
        params=cursor,
    )
    assert wrong_org.status_code == 422, wrong_org.text
    assert setup.client.get(command_path, headers=owner).status_code == 401
    assert setup.client.get(command_path, headers=actor, params={"limit": 51}).status_code == 422

    if kind == "group":
        with Session(pg_engine) as session, session.begin():
            membership = session.get_one(Membership, membership_id)
            membership.group_id = None
            membership.group_parent_id = None
        assert setup.client.get(f"{root}/member-funding", headers=actor).status_code == 404
        retained = setup.client.get(command_path, headers=actor)
        assert retained.status_code == 200, retained.text
        assert retained.json() == {"items": [second_receipt, receipt], "next_before": None}
        assert setup.client.get(receipt_path, headers=actor).json() == receipt
