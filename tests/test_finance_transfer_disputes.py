"""The normal member route preserves the disputed transfer and isolates its receipt."""

from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_welfare_contributions import prepare_welfare_payer
from test_signup_http import Setup, _seed_contribution_client_member
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch
from uvse_api.domains.finance.requests.dispute_models import FinanceTransferDispute
from uvse_api.domains.finance.requests.transfer_posting_models import FinanceMemberTransferPosting
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.profiles.models import Profile


@pytest.mark.postgres
@pytest.mark.parametrize("split", [False, True])
def test_sender_disputes_one_exact_posted_wallet_leg(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch, split: bool
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    sender, source_wallet = prepare_welfare_payer(setup, pg_engine, amount_minor=500)
    recipient, recipient_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="dispute-recipient@example.com", group_id=setup.group_id
    )
    other, other_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="dispute-other@example.com", group_id=setup.group_id
    )
    with Session(pg_engine) as session, session.begin():
        sender_id = session.get_one(FinanceWallet, source_wallet).identity_id
        assert sender_id is not None
        session.get_one(Identity, sender_id).email = "dispute-sender@example.com"
        recipient_wallet = ensure_personal_wallet(session, identity_id=recipient_id).id
        other_wallet = ensure_personal_wallet(session, identity_id=other_id).id
        session.add_all(
            [
                Profile(
                    user_id=recipient_id,
                    first_name="Recipient",
                    last_name="Member",
                    phone="+254711111111",
                    revision=1,
                ),
                Profile(
                    user_id=other_id,
                    first_name="Other",
                    last_name="Member",
                    phone="+254722222222",
                    revision=1,
                ),
            ]
        )
    destination = {"destination_wallet_id": str(recipient_wallet)}
    amount = 225 if split else 150
    allocation = (
        {
            "allocations": [
                {**destination, "amount_minor": 150},
                {"destination_wallet_id": str(other_wallet), "amount_minor": 75},
            ]
        }
        if split
        else destination
    )
    requests = "/api/v1/client/finance/requests"
    quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**sender, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(source_wallet),
            "amount_minor": str(amount),
            **allocation,
        },
    )
    assert quote.status_code == 201, quote.text
    transfer = setup.client.post(
        requests,
        headers={**sender, "Idempotency-Key": token_urlsafe(24)},
        json={"quote_id": quote.json()["quote_id"], "wallet_pin": "123456"},
    )
    assert transfer.status_code == 201 and transfer.json()["state"] == "posted", transfer.text
    receipt = transfer.json()
    with Session(pg_engine) as session:
        posting = session.scalars(
            select(FinanceMemberTransferPosting).where(
                FinanceMemberTransferPosting.transfer_id == UUID(receipt["request_id"])
            )
        ).all()
        expected_legs = {recipient_wallet: (recipient_id, 150)}
        if split:
            expected_legs[other_wallet] = (other_id, 75)
        assert {
            leg.destination_wallet_id: (leg.recipient_id, leg.amount_minor) for leg in posting
        } == expected_legs
        assert all(
            str(leg.original_batch_id) == receipt["journal_batch_id"]
            and leg.journal_entry_count == len(expected_legs) + 1
            for leg in posting
        )
    path = f"{requests}/{receipt['request_id']}/disputes"
    dispute = {**destination, "reason": "incorrect_recipient"}
    assert setup.client.post(path, headers=recipient, json=dispute).status_code == 404
    assert setup.client.post(path, headers=other, json=dispute).status_code == 404
    assert (
        setup.client.post(
            path, headers=sender, json={**dispute, "destination_wallet_id": str(uuid4())}
        ).status_code
        == 404
    )
    assert (
        setup.client.post(
            path, headers=sender, json={**dispute, "evidence_sha256": "a" * 64}
        ).status_code
        == 422
    )
    evidence_id = uuid4()
    dispute.update(evidence_id=str(evidence_id), evidence_sha256="a" * 64)
    opened = setup.client.post(path, headers=sender, json=dispute)
    assert opened.status_code == 201, opened.text
    view = opened.json()
    assert view["amount_minor"] == "150"
    assert view["state"] == "submitted"
    assert view["transfer_id"] == receipt["request_id"]
    assert view["original_batch_id"] == receipt["journal_batch_id"]
    assert "evidence_id" not in view and "evidence_sha256" not in view
    replay = setup.client.post(path, headers=sender, json=dispute)
    assert replay.status_code == 200 and replay.json() == view
    assert (
        setup.client.post(path, headers=sender, json={**dispute, "reason": "other"}).status_code
        == 409
    )
    private = f"/api/v1/client/finance/transfer-disputes/{view['dispute_id']}"
    assert setup.client.get(private, headers=sender).json() == view
    assert setup.client.get(private, headers=recipient).status_code == 404
    assert setup.client.get(private, headers=setup.admin_headers).status_code == 401
    with Session(pg_engine) as session:
        row = session.get_one(FinanceTransferDispute, UUID(view["dispute_id"]))
        audit = session.get_one(AuditRecord, row.opened_audit_id)
        assert row.evidence_id == evidence_id and row.evidence_sha256 == "a" * 64
        assert audit.details == {"purpose": "incorrect_recipient"}
        assert session.scalar(select(func.count()).select_from(FinanceTransferDispute)) == 1
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(FinanceJournalBatch.source_type == "finance.transfer")
            )
            == 1
        )
        assert session.get_one(FinanceWalletBalance, source_wallet).posted_minor == 500 - amount
        assert session.get_one(FinanceWalletBalance, recipient_wallet).posted_minor == 150
    with pytest.raises(DBAPIError, match="Transfer dispute intake is immutable"):
        with pg_engine.begin() as connection:
            connection.execute(
                text("UPDATE uvse_finance_transfer_dispute SET reason = 'other' WHERE id = :id"),
                {"id": UUID(view["dispute_id"])},
            )
