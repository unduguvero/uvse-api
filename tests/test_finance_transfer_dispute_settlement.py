"""Independent dispute settlement preserves the original journal and existing holds."""

from secrets import token_urlsafe
from uuid import UUID, uuid4

import pytest
from sqlalchemy import Engine, func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session
from test_finance_lending_api import _add_recent_totp_proof
from test_finance_welfare_contributions import prepare_welfare_payer
from test_signup_http import Setup, _seed_contribution_client_member, kyc_reviewer
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_requests
from uvse_api.domains.finance.holds.service import create_hold, release_hold
from uvse_api.domains.finance.ledger.models import FinanceJournalBatch, FinanceJournalEntry
from uvse_api.domains.finance.requests.dispute_settlement_models import (
    DISPUTE_SETTLEMENT_SOURCE,
    FinanceTransferDisputeSettlement,
)
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.persons.models import IdentityPersonBinding, VerifiedPerson
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.organizations.models import AdminAssignment


@pytest.mark.postgres
def test_transfer_dispute_posts_one_compensation_only_with_recipient_consent_and_available_funds(
    setup: Setup, pg_engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    sender, source_wallet = prepare_welfare_payer(setup, pg_engine, amount_minor=500)
    recipient, destination_wallet = prepare_welfare_payer(setup, pg_engine, amount_minor=100)
    reviewer, reviewer_assignment = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    alternative, _ = kyc_reviewer(
        pg_engine, role="branch_admin", organization_id=setup.branch_id, kind="branch"
    )
    for operator in (reviewer, alternative):
        _add_recent_totp_proof(pg_engine, operator)
    with Session(pg_engine) as session, session.begin():
        sender_id = session.get_one(FinanceWallet, source_wallet).identity_id
        recipient_id = session.get_one(FinanceWallet, destination_wallet).identity_id
        assert sender_id is not None and recipient_id is not None
        session.get_one(Identity, sender_id).email = "dispute-payment-sender@example.com"
        session.get_one(Identity, recipient_id).email = "dispute-payment-recipient@example.com"
        session.add(
            Profile(
                user_id=recipient_id,
                first_name="Recipient",
                last_name="Member",
                phone="+254711111111",
                revision=1,
            )
        )
    client_finance = "/api/v1/client/finance"
    quote = setup.client.post(
        f"{client_finance}/quotes",
        headers={**sender, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "amount_minor": "150",
            "source_wallet_id": str(source_wallet),
            "destination_wallet_id": str(destination_wallet),
        },
    )
    assert quote.status_code == 201, quote.text
    transfer = setup.client.post(
        f"{client_finance}/requests",
        headers={**sender, "Idempotency-Key": token_urlsafe(24)},
        json={"quote_id": quote.json()["quote_id"], "wallet_pin": "123456"},
    )
    assert transfer.status_code == 201 and transfer.json()["state"] == "posted", transfer.text
    original = transfer.json()
    case = setup.client.post(
        f"{client_finance}/requests/{original['request_id']}/disputes",
        headers=sender,
        json={"destination_wallet_id": str(destination_wallet), "reason": "incorrect_recipient"},
    )
    assert case.status_code == 201, case.text
    dispute_id = case.json()["dispute_id"]
    admin = f"/api/v1/admin/finance/transfer-disputes/{dispute_id}"
    client = f"{client_finance}/transfer-disputes/{dispute_id}"
    seen = setup.client.get(f"{admin}/review", headers=reviewer)
    assert seen.status_code == 200 and seen.json()["review_scope_kind"] == "branch", seen.text
    approved = setup.client.post(
        f"{admin}/review",
        headers=reviewer,
        json={
            "decision": "approved",
            "provenance_sha256": seen.json()["provenance_sha256"],
            "amount_minor": "150",
        },
    )
    assert approved.status_code == 200, approved.text
    terms = approved.json()
    settle = {"terms_sha256": terms["terms_sha256"]}
    assert (
        setup.client.post(f"{admin}/settlement", headers=reviewer, json=settle).status_code == 404
    )
    with Session(pg_engine) as session, session.begin():
        create_hold(
            session,
            wallet_id=destination_wallet,
            source_type="test.dispute.existing",
            source_id=uuid4(),
            amount_minor=50,
        )
        blocked_by = create_hold(
            session,
            wallet_id=destination_wallet,
            source_type="test.dispute.additional",
            source_id=uuid4(),
            amount_minor=75,
        ).id
    authorized = setup.client.post(
        f"{client}/recipient-consent",
        headers=recipient,
        json={
            **settle,
            "decision": "authorized",
            "amount_minor": "150",
            "expires_at": terms["expires_at"],
            "wallet_pin": "123456",
        },
    )
    assert authorized.status_code == 200, authorized.text
    assert (
        setup.client.post(f"{admin}/settlement", headers=alternative, json=settle).status_code
        == 404
    )
    insufficient = setup.client.post(f"{admin}/settlement", headers=reviewer, json=settle)
    assert insufficient.status_code == 409, insufficient.text
    assert (
        insufficient.json()["error"]["code"]
        == "finance_transfer_dispute_unencumbered_funds_required"
    )
    with Session(pg_engine) as session, session.begin():
        assert session.get(FinanceTransferDisputeSettlement, UUID(dispute_id)) is None
        assert release_hold(session, hold_id=blocked_by)
    paid = setup.client.post(f"{admin}/settlement", headers=reviewer, json=settle)
    assert paid.status_code == 200, paid.text
    receipt = paid.json()
    assert receipt["state"] == "compensated" and receipt["amount_minor"] == "150"
    assert setup.client.post(f"{admin}/settlement", headers=reviewer, json=settle).json() == receipt
    assert setup.client.get(f"{client}/settlement", headers=sender).json() == receipt
    assert setup.client.get(f"{client}/settlement", headers=recipient).json() == receipt
    assert setup.client.get(f"{client}/settlement", headers=reviewer).status_code == 401
    general_audit = setup.client.get(
        "/api/v1/admin/audit", headers=reviewer, params={"organization_id": str(setup.branch_id)}
    )
    assert general_audit.status_code == 200, general_audit.text
    assert all(
        event["resource_type"] != "finance_transfer_dispute"
        for event in general_audit.json()["events"]
    )
    assert (
        setup.client.post(
            f"{client}/recipient-consent/revoke",
            headers=recipient,
            json={
                **settle,
                "amount_minor": "150",
                "expires_at": terms["expires_at"],
                "wallet_pin": "123456",
            },
        ).status_code
        == 409
    )
    with Session(pg_engine) as session:
        assert session.get_one(FinanceWalletBalance, source_wallet).posted_minor == 500
        balance = session.get_one(FinanceWalletBalance, destination_wallet)
        assert (balance.posted_minor, balance.held_minor) == (100, 50)
        assert (
            session.get_one(FinanceJournalBatch, UUID(original["journal_batch_id"])).source_type
            == "finance.transfer"
        )
        settlement = session.get_one(FinanceTransferDisputeSettlement, UUID(dispute_id))
        assert settlement.journal_batch_id == UUID(receipt["journal_batch_id"])
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceJournalBatch)
                .where(FinanceJournalBatch.source_type == DISPUTE_SETTLEMENT_SOURCE)
            )
            == 1
        )
        entries = session.scalars(
            select(FinanceJournalEntry).where(
                FinanceJournalEntry.journal_batch_id == settlement.journal_batch_id
            )
        ).all()
        assert [
            (entry.direction, entry.amount_minor)
            for entry in sorted(entries, key=lambda entry: entry.direction)
        ] == [("credit", 150), ("debit", 150)]
    with pytest.raises(DBAPIError, match="requires the exact compensating journal"):
        with pg_engine.begin() as connection:
            connection.execute(
                text("""
                    INSERT INTO uvse_finance_journal_entry
                        (id, journal_batch_id, line_number, account_id, direction, amount_minor, currency)
                    SELECT gen_random_uuid(), journal_batch_id, line_number + 2, account_id, direction, amount_minor, currency
                    FROM uvse_finance_journal_entry WHERE journal_batch_id = :journal
                """),
                {"journal": UUID(receipt["journal_batch_id"])},
            )

    replacement, replacement_id, _ = _seed_contribution_client_member(
        setup, pg_engine, email="dispute-posted-wallet-replacement@example.test"
    )
    with Session(pg_engine) as session, session.begin():
        # Synthetic historical drift after settlement. Current wallet ownership carries
        # no authority to read the already posted private compensation receipt.
        session.get_one(FinanceWallet, destination_wallet).identity_id = replacement_id
        for table, trigger, stamp in (
            ("review", "finance_transfer_dispute_review_proof", "reviewed_at"),
            ("consent", "finance_transfer_dispute_consent_proof", "authorized_at"),
        ):
            session.execute(
                text(f"ALTER TABLE uvse_finance_transfer_dispute_{table} DISABLE TRIGGER {trigger}")
            )
            session.execute(
                text(f"""
                UPDATE uvse_finance_transfer_dispute_{table}
                SET {stamp} = clock_timestamp() - interval '2 hours',
                    expires_at = clock_timestamp() - interval '1 hour'
                WHERE dispute_id = :dispute
            """),
                {"dispute": UUID(dispute_id)},
            )
            session.execute(
                text(f"ALTER TABLE uvse_finance_transfer_dispute_{table} ENABLE TRIGGER {trigger}")
            )
    assert setup.client.get(f"{client}/settlement", headers=recipient).json() == receipt
    assert setup.client.get(f"{client}/settlement", headers=replacement).status_code == 404
    assert setup.client.post(f"{admin}/settlement", headers=reviewer, json=settle).json() == receipt

    assert reviewer_assignment is not None
    with Session(pg_engine) as session, session.begin():
        person = VerifiedPerson(verification_method="manual_photo_id")
        session.add(person)
        session.flush()
        actor_id = session.get_one(AdminAssignment, reviewer_assignment).user_id
        session.add_all(
            [
                IdentityPersonBinding(identity_id=actor_id, person_id=person.id),
                IdentityPersonBinding(identity_id=recipient_id, person_id=person.id),
            ]
        )
    denied_replay = setup.client.post(f"{admin}/settlement", headers=reviewer, json=settle)
    assert denied_replay.status_code == 404, denied_replay.text
    assert setup.client.get(f"{client}/settlement", headers=recipient).json() == receipt
