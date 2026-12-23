"""A closing welfare fund retains its dedicated liability without a wallet movement."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from secrets import token_urlsafe
from time import monotonic, sleep
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_welfare_contributions import record_synthetic_welfare_contribution
from test_finance_welfare_contributions import welfare_pin_settings as welfare_pin_settings
from test_finance_welfare_funds import proposal_with_evidence
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.finance.ledger.models import FinanceAccount
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.welfare.custody import close_expired_welfare_funds
from uvse_api.domains.finance.welfare.models import WelfareFund

pytestmark = pytest.mark.usefixtures("welfare_pin_settings")


@pytest.mark.postgres
def test_welfare_deadline_seals_fund_and_preserves_ring_fenced_balance(
    setup: Setup, pg_engine: Engine
) -> None:
    leader, _ = kyc_reviewer(
        pg_engine, role="group_leader", organization_id=setup.group_id, kind="group"
    )
    _add_recent_totp_proof(pg_engine, leader)
    _, beneficiary_id, membership_id = _seed_contribution_client_member(
        setup, pg_engine, email="welfare-custody-recipient@example.test", group_id=setup.group_id
    )
    with Session(pg_engine) as session:
        deadline = session.execute(select(func.clock_timestamp())).scalar_one() + timedelta(
            seconds=30
        )
    base = f"/api/v1/admin/finance/groups/{setup.group_id}/welfare-fund-proposals"
    proposed = setup.client.post(
        base,
        headers={**leader, "Idempotency-Key": token_urlsafe(24)},
        json=proposal_with_evidence(
            setup,
            base,
            leader,
            {
                "beneficiary_id": str(beneficiary_id),
                "beneficiary_membership_id": str(membership_id),
                "purpose": "disaster",
                "target_minor": "100000",
                "closes_at": deadline.isoformat(),
                "allow_partial_before_target": True,
            },
        ),
    )
    assert proposed.status_code == 201, proposed.text
    proposal_id = UUID(proposed.json()["proposal_id"])
    fund_path = f"{base}/{proposal_id}/fund"
    opened = setup.client.put(fund_path, headers=leader)
    assert opened.status_code == 200, opened.text
    assert opened.json()["state"] == "open"
    assert opened.json()["restricted_balance_minor"] == "0"
    assert setup.client.put(fund_path, headers=leader).json() == opened.json()
    assert close_expired_welfare_funds(pg_engine, environment="test") == 0

    def post_fixture(session: Session, restoring: bool = False) -> None:
        fund = session.get_one(WelfareFund, proposal_id)
        liability = session.get_one(FinanceAccount, fund.ledger_account_id)
        assert liability.normal_side == "credit" and liability.account_type == "liability"
        source = ensure_account(
            session,
            code="test:welfare:fixture-cash",
            name="Synthetic welfare cash",
            account_type="asset",
            normal_side="debit",
        )
        debit, credit = (liability.id, source) if restoring else (source, liability.id)
        audit = append_audit(
            session,
            actor_type="system",
            action="finance.test.welfare_custody",
            resource_type="finance_welfare_fund",
            resource_id=proposal_id,
            request_id=uuid4(),
            outcome="success",
        )
        post_journal(
            session,
            source_type="test.welfare.custody",
            source_id=uuid4(),
            audit_record_id=audit.id,
            lines=(JournalLine(debit, "debit", 25000), JournalLine(credit, "credit", 25000)),
        )

    record_synthetic_welfare_contribution(setup, pg_engine, proposal_id, 25000)
    assert setup.client.get(fund_path, headers=leader).json()["restricted_balance_minor"] == "25000"
    with (
        pytest.raises(DBAPIError, match="Welfare custody requires a governed settlement"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        post_fixture(session, restoring=True)
    with pg_engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        timeout = monotonic() + 35
        while connection.scalar(select(func.clock_timestamp())) < deadline:
            assert monotonic() < timeout
            sleep(0.05)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(close_expired_welfare_funds, pg_engine, environment="test")
        second = pool.submit(close_expired_welfare_funds, pg_engine, environment="test")
        assert sorted((first.result(timeout=10), second.result(timeout=10))) == [0, 1]
    closed = setup.client.get(fund_path, headers=leader)
    assert closed.status_code == 200, closed.text
    assert closed.json()["state"] == "closed"
    assert closed.json()["residual_handling"] == "case_specific_hold"
    assert closed.json()["restricted_balance_minor"] == "25000"
    assert setup.client.put(fund_path, headers=leader).json() == closed.json()
    with (
        pytest.raises(DBAPIError, match="Welfare custody requires a governed settlement"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        post_fixture(session)
    with pg_engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_journal_batch")) == 2
        assert connection.scalar(text("SELECT count(*) FROM uvse_finance_hold")) == 0
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM uvse_audit_record WHERE action='finance.welfare.fund.closed'"
                )
            )
            == 1
        )
