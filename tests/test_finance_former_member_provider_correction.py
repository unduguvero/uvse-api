"""A later verified correction credits the original wallet after synthetic exit."""

from dataclasses import replace
from uuid import UUID

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_finance_duplicate_withdrawal_corrections import _PATH, _derive
from test_finance_duplicate_withdrawal_corrections import duplicate_history as duplicate_history
from test_finance_former_member_disputes import _former_login
from test_finance_former_member_receipts import _completion_fixture, _credentials, _reviewed_exit
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_member_exit import ExitActors
from test_finance_member_exit import actors as actors
from test_finance_provider_corrections import _key
from test_finance_provider_corrections import correction_sandbox as correction_sandbox
from test_finance_provider_payout_costs import (
    configured_sandbox_payout as configured_sandbox_payout,
)
from test_finance_provider_statement_authority import _second_operator
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.api.journeys import finance_former_member_receipts
from uvse_api.api.journeys.finance_provider_correction_evidence import DUPLICATE_POSTING_SOURCE
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.reconciliation.service import wallet_balance_mismatches
from uvse_api.domains.finance.requests.models import FinanceRequest
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.organizations.models import Membership


@pytest.mark.postgres
@pytest.mark.usefixtures("correction_sandbox")
@pytest.mark.parametrize("duplicate_history", [4_000], indirect=True)
def test_verified_prior_withdrawal_correction_is_private_after_exit(
    setup: Setup,
    pg_engine: Engine,
    duplicate_history: tuple[UUID, UUID, dict[str, str]],
    actors: ExitActors,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wallet_id, withdrawal_id, old_member_session = duplicate_history
    with Session(pg_engine) as session:
        payment = session.get_one(FinanceRequest, withdrawal_id)
        member_id = payment.requester_id
        membership = session.scalars(
            select(Membership).where(Membership.user_id == member_id)
        ).one()
        exiting = replace(
            actors,
            member=old_member_session,
            member_id=member_id,
            membership_id=membership.id,
        )
        wallet = session.get_one(FinanceWallet, wallet_id)
        account_id = wallet.ledger_account_id
        original_batch = session.get_one(FinanceJournalBatch, payment.journal_batch_id)
        original_id, original_fingerprint = original_batch.id, original_batch.fingerprint
        assert session.get_one(FinanceWalletBalance, wallet_id).posted_minor == 0

    case_id = _reviewed_exit(setup, pg_engine, exiting, member_has_recent_proof=True)
    # This fixture represents an exit that completed before the discrepancy was discovered.
    email = "former-provider-correction@example.com"
    secret = _credentials(setup, pg_engine, exiting.member_id, email=email)
    with Session(pg_engine) as session, session.begin():
        session.add(_completion_fixture(session, exiting, case_id, wallet_id))
    assert (
        setup.client.get(
            "/api/v1/client/finance/exit-requests", headers=old_member_session
        ).status_code
        == 401
    )

    monkeypatch.setattr(finance_former_member_receipts, "is_local_sandbox", lambda _: True)
    restricted = _former_login(setup, pg_engine, email=email, secret=secret)
    receipts_url = "/api/v1/client/former-member/receipts"
    before = setup.client.get(receipts_url, headers=restricted)
    assert before.status_code == 200, before.text
    assert all(item["operation"] != DUPLICATE_POSTING_SOURCE for item in before.json()["items"])

    _add_recent_totp_proof(pg_engine, setup.admin_headers)
    ready = _derive(setup, withdrawal_id, _key(setup.admin_headers))
    assert ready.status_code == 200, ready.text
    correction = ready.json()
    assert correction["state"] == "ready"
    action_url = f"{_PATH}/{correction['correction_id']}/actions"
    proposal = {
        "action": "propose",
        "terms_sha256": correction["terms_sha256"],
        "expected_version": 1,
    }
    proposed = setup.client.post(action_url, headers=_key(setup.admin_headers), json=proposal)
    assert proposed.status_code == 200 and proposed.json()["state"] == "proposed", proposed.text
    approval = {**proposal, "action": "approve", "expected_version": 2}
    assert (
        setup.client.post(action_url, headers=_key(setup.admin_headers), json=approval).status_code
        == 403
    )
    assert setup.client.post(action_url, headers=_key(restricted), json=approval).status_code == 401

    approving_admin = _second_operator(pg_engine)
    _add_recent_totp_proof(pg_engine, approving_admin)
    approving_headers = _key(approving_admin)
    applied = setup.client.post(action_url, headers=approving_headers, json=approval)
    assert applied.status_code == 200 and applied.json()["state"] == "applied", applied.text
    replay = setup.client.post(action_url, headers=approving_headers, json=approval)
    assert replay.status_code == 200 and replay.json() == applied.json()

    journal_id = UUID(applied.json()["journal_batch_id"])
    with Session(pg_engine) as session:
        assert session.get_one(Identity, exiting.member_id).status == "closed"
        assert session.get_one(FinanceWallet, wallet_id).ledger_account_id == account_id
        balance = session.get_one(FinanceWalletBalance, wallet_id)
        assert (balance.posted_minor, balance.held_minor) == (102_000, 0)
        assert session.get_one(FinanceJournalBatch, original_id).fingerprint == original_fingerprint
        journal = session.get_one(FinanceJournalBatch, journal_id)
        assert (journal.source_type, journal.source_id) == (DUPLICATE_POSTING_SOURCE, original_id)
        credit = session.scalars(
            select(FinanceJournalEntry).where(
                FinanceJournalEntry.journal_batch_id == journal_id,
                FinanceJournalEntry.direction == "credit",
            )
        ).one()
        assert (credit.account_id, credit.amount_minor) == (account_id, 102_000)
        credit_id = str(credit.id)
        assert wallet_balance_mismatches(session) == ()

    history = setup.client.get(receipts_url, headers=restricted)
    assert history.status_code == 200, history.text
    [receipt] = [
        item for item in history.json()["items"] if item["operation"] == DUPLICATE_POSTING_SOURCE
    ]
    assert (receipt["entry_id"], receipt["direction"], receipt["amount_minor"]) == (
        credit_id,
        "credit",
        "102000",
    )
    assert setup.client.get(receipts_url, headers=actors.outsider_member).status_code == 401
