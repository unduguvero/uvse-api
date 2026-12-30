"""A valid post-exit transfer claim can use the existing independent settlement."""

from dataclasses import replace
from uuid import UUID

import pytest
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session
from test_finance_former_member_disputes import _former_login, _retire_fixture_funds
from test_finance_former_member_receipts import _completion_fixture, _credentials, _reviewed_exit
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_member_exit import ExitActors
from test_finance_member_exit import actors as actors
from test_finance_transfer_dispute_review import _post_transfer
from test_finance_welfare_uses import _admin
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_former_member_receipts, finance_requests
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.requests.dispute_settlement_models import DISPUTE_SETTLEMENT_SOURCE
from uvse_api.domains.finance.requests.transfer_posting_models import FinanceMemberTransferPosting
from uvse_api.domains.finance.wallets.models import FinanceWalletBalance
from uvse_api.domains.iam.identities.models import Identity


@pytest.mark.postgres
def test_exact_claim_can_credit_original_former_member_wallet(
    setup: Setup,
    pg_engine: Engine,
    actors: ExitActors,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    monkeypatch.setattr(finance_former_member_receipts, "is_local_sandbox", lambda _: True)
    transfer = _post_transfer(setup, pg_engine, cross_branch=False)
    with Session(pg_engine) as session, session.begin():
        original = session.scalars(
            select(FinanceMemberTransferPosting).where(
                FinanceMemberTransferPosting.transfer_id == transfer.id
            )
        ).one()
        exiting = replace(
            actors,
            member=transfer.sender,
            member_id=original.sender_id,
            membership_id=original.sender_membership_id,
        )
        source_ledger, destination_ledger = (
            original.source_ledger_id,
            original.destination_ledger_id,
        )
        original_id = original.original_batch_id
        fingerprint = session.get_one(FinanceJournalBatch, original_id).fingerprint
        _retire_fixture_funds(session, transfer.source_wallet)

    case_id = _reviewed_exit(setup, pg_engine, exiting, member_has_recent_proof=True)
    email = "former-transfer-settlement@example.com"
    secret = _credentials(setup, pg_engine, exiting.member_id, email=email)
    with Session(pg_engine) as session, session.begin():
        session.add(_completion_fixture(session, exiting, case_id, transfer.source_wallet))

    former = _former_login(setup, pg_engine, email=email, secret=secret)
    receipts_url = "/api/v1/client/former-member/receipts"
    receipts = setup.client.get(receipts_url, headers=former)
    assert receipts.status_code == 200, receipts.text
    [transfer_debit] = [
        receipt
        for receipt in receipts.json()["items"]
        if receipt["operation"] == "finance.transfer" and receipt["direction"] == "debit"
    ]
    intake_url = f"{receipts_url}/{transfer_debit['entry_id']}/transfer-dispute"
    opened = setup.client.post(intake_url, headers=former, json={"reason": "incorrect_recipient"})
    assert opened.status_code == 201, opened.text
    dispute_id = opened.json()["dispute_id"]
    archive = f"/api/v1/client/former-member/transfer-disputes/{dispute_id}"
    admin = f"/api/v1/admin/finance/transfer-disputes/{dispute_id}"
    reviewer, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    visible = setup.client.get(f"{admin}/review", headers=reviewer)
    assert visible.status_code == 200, visible.text
    reviewed = setup.client.post(
        f"{admin}/review",
        headers=reviewer,
        json={
            "decision": "approved",
            "provenance_sha256": visible.json()["provenance_sha256"],
            "amount_minor": "150",
        },
    )
    assert reviewed.status_code == 200, reviewed.text
    terms = {"terms_sha256": reviewed.json()["terms_sha256"]}
    waiting_for_consent = setup.client.post(f"{admin}/settlement", headers=reviewer, json=terms)
    assert waiting_for_consent.status_code == 404, waiting_for_consent.text
    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, transfer.source_wallet).posted_minor == 0

    _add_recent_totp_proof(pg_engine, transfer.recipient)
    consent_url = f"/api/v1/client/finance/transfer-disputes/{dispute_id}/recipient-consent"
    consent = setup.client.post(
        consent_url,
        headers=transfer.recipient,
        json={
            **terms,
            "decision": "authorized",
            "amount_minor": "150",
            "expires_at": reviewed.json()["expires_at"],
            "wallet_pin": "123456",
        },
    )
    assert consent.status_code == 200, consent.text
    assert setup.client.post(f"{admin}/settlement", headers=former, json=terms).status_code == 401
    settled = setup.client.post(f"{admin}/settlement", headers=reviewer, json=terms)
    assert settled.status_code == 200, settled.text
    same_receipt = setup.client.post(f"{admin}/settlement", headers=reviewer, json=terms)
    assert same_receipt.status_code == 200 and same_receipt.json() == settled.json()
    status = setup.client.get(archive, headers=former)
    assert status.status_code == 200 and status.json()["state"] == "settled", status.text
    history = setup.client.get(receipts_url, headers=former)
    assert history.status_code == 200, history.text
    [credit] = [
        receipt
        for receipt in history.json()["items"]
        if receipt["operation"] == DISPUTE_SETTLEMENT_SOURCE
    ]
    assert (credit["direction"], credit["amount_minor"]) == ("credit", "150")

    journal_id = UUID(settled.json()["journal_batch_id"])
    with Session(pg_engine) as session:
        assert session.get_one(Identity, exiting.member_id).status == "closed"
        assert session.get_one(FinanceWalletBalance, transfer.source_wallet).posted_minor == 150
        assert session.get_one(FinanceWalletBalance, transfer.destination_wallet).posted_minor == 0
        assert session.get_one(FinanceJournalBatch, original_id).fingerprint == fingerprint
        journal = session.get_one(FinanceJournalBatch, journal_id)
        assert (journal.source_type, journal.source_id) == (
            DISPUTE_SETTLEMENT_SOURCE,
            UUID(dispute_id),
        )
        entries = session.scalars(
            select(FinanceJournalEntry).where(FinanceJournalEntry.journal_batch_id == journal_id)
        ).all()
        assert {(entry.account_id, entry.direction, entry.amount_minor) for entry in entries} == {
            (source_ledger, "credit", 150),
            (destination_ledger, "debit", 150),
        }
