"""Private prior dispute receipts for an exited member's original wallet."""

from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from secrets import token_urlsafe
from uuid import UUID, uuid4

import pyotp
import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from test_finance_former_member_receipts import (
    _EMAIL,
    _LOGIN,
    _PASSWORD,
    _RECEIPTS,
    _completion_fixture,
    _credentials,
    _reviewed_exit,
)
from test_finance_member_exit import ExitActors
from test_finance_member_exit import actors as actors
from test_finance_transfer_dispute_review import _open, _post_transfer, _send_transfer
from test_finance_welfare_uses import _admin
from test_signup_http import Setup
from test_signup_http import setup as setup

from uvse_api.api.journeys import application, finance_former_member_receipts, finance_requests
from uvse_api.domains.audit.contracts import append_audit
from uvse_api.domains.audit.records.models import AuditRecord
from uvse_api.domains.finance.holds.models import FinanceHold
from uvse_api.domains.finance.ledger.models import (
    FinanceAccount,
    FinanceJournalBatch,
    FinanceJournalEntry,
)
from uvse_api.domains.finance.ledger.service import JournalLine, ensure_account, post_journal
from uvse_api.domains.finance.member_exit.models import MemberExitCompletion
from uvse_api.domains.finance.requests.dispute_models import (
    FinanceTransferDispute,
    FinanceTransferDisputeConsent,
    FinanceTransferDisputeReview,
)
from uvse_api.domains.finance.requests.dispute_settlement_models import (
    FinanceTransferDisputeSettlement,
)
from uvse_api.domains.finance.requests.models import FinanceRequest
from uvse_api.domains.finance.requests.transfer_posting_models import FinanceMemberTransferPosting
from uvse_api.domains.finance.wallets.models import FinanceWallet, FinanceWalletBalance
from uvse_api.domains.finance.wallets.service import ensure_personal_wallet
from uvse_api.domains.iam.identities.models import Identity
from uvse_api.domains.iam.profiles.models import Profile
from uvse_api.domains.iam.sessions.models import IdentitySession
from uvse_api.infrastructure.outbox.models import OutboxEvent

_PATH = "/api/v1/client/former-member/transfer-disputes"


def _former_login(
    setup: Setup, engine: Engine, *, email: str, secret: str, next_totp_step: bool = False
) -> dict[str, str]:
    started = setup.client.post(
        _LOGIN, json={"email": email, "password": _PASSWORD, "audience": "client"}
    )
    assert started.status_code == 200, started.text
    with Session(engine) as session:
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
    current = setup.client.post(
        f"{_LOGIN}/totp",
        json={
            "audience": "client",
            "challenge_token": started.json()["challenge_token"],
            "code": pyotp.TOTP(secret).at(now + timedelta(seconds=30 if next_totp_step else 0)),
        },
    )
    assert current.status_code == 200, current.text
    return {"Authorization": f"Bearer {current.json()['access_token']}"}


def _retire_fixture_funds(session: Session, wallet_id: UUID) -> None:
    wallet = session.get_one(FinanceWallet, wallet_id)
    balance = session.get_one(FinanceWalletBalance, wallet_id)
    cash = ensure_account(
        session,
        code="finance:test:contribution-closeout:cash",
        name="Contribution closeout test cash",
        account_type="asset",
        normal_side="debit",
    )
    audit = append_audit(
        session,
        actor_type="system",
        action="finance.test.wallet_settled",
        resource_type="finance_wallet",
        resource_id=wallet_id,
        request_id=uuid4(),
        outcome="success",
    )
    post_journal(
        session,
        source_type="finance.test.wallet_settled",
        source_id=uuid4(),
        audit_record_id=audit.id,
        lines=(
            JournalLine(wallet.ledger_account_id, "debit", balance.posted_minor),
            JournalLine(cash, "credit", balance.posted_minor),
        ),
    )


def _snapshot(engine: Engine) -> tuple[int, ...]:
    with Session(engine) as session:
        return tuple(
            session.execute(select(func.count()).select_from(model)).scalar_one()
            for model in (
                FinanceJournalBatch,
                FinanceTransferDispute,
                FinanceTransferDisputeReview,
                FinanceTransferDisputeConsent,
                FinanceTransferDisputeSettlement,
                OutboxEvent,
            )
        )


@pytest.mark.postgres
@pytest.mark.parametrize("cross_branch", [False, True])
def test_former_member_can_read_only_own_dispute_filed_before_exit(
    setup: Setup,
    pg_engine: Engine,
    actors: ExitActors,
    monkeypatch: pytest.MonkeyPatch,
    cross_branch: bool,
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    transfer = _post_transfer(setup, pg_engine, cross_branch=cross_branch)
    late_transfer = _send_transfer(
        setup, transfer.sender, transfer.source_wallet, transfer.destination_wallet
    )
    dispute_id = _open(setup, transfer)
    legacy_url = f"/api/v1/client/finance/transfer-disputes/{dispute_id}/review"
    original = setup.client.get(legacy_url, headers=transfer.sender)
    assert original.status_code == 200, original.text
    review_scope = original.json()
    reviewer, _ = (
        _admin(pg_engine, "foundation_admin", setup.foundation_id, "foundation")
        if cross_branch
        else _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    )
    review = setup.client.post(
        f"/api/v1/admin/finance/transfer-disputes/{dispute_id}/review",
        headers=reviewer,
        json={
            "decision": "declined",
            "amount_minor": "150",
            "provenance_sha256": review_scope["provenance_sha256"],
        },
    )
    assert review.status_code == 200, review.text
    assert review.json()["state"] == "review_declined"

    with Session(pg_engine) as session, session.begin():
        proof = session.scalars(
            select(FinanceMemberTransferPosting).where(
                FinanceMemberTransferPosting.transfer_id == transfer.id
            )
        ).one()
        sender = replace(
            actors,
            member=transfer.sender,
            member_id=proof.sender_id,
            membership_id=proof.sender_membership_id,
        )
        _retire_fixture_funds(session, transfer.source_wallet)
    case_id = _reviewed_exit(setup, pg_engine, sender, member_has_recent_proof=True)
    outsider_case_id = _reviewed_exit(setup, pg_engine, actors, reviewer_has_recent_proof=True)
    sender_email = "former-member-dispute-sender@example.com"
    secret = _credentials(setup, pg_engine, sender.member_id, email=sender_email)
    outsider_secret = _credentials(setup, pg_engine, actors.member_id)
    archive = f"{_PATH}/{dispute_id}"
    assert setup.client.get(archive, headers=transfer.sender).status_code == 404
    monkeypatch.setattr(finance_former_member_receipts, "is_local_sandbox", lambda _: True)
    assert setup.client.get(archive, headers=transfer.sender).status_code == 401

    with Session(pg_engine) as session, session.begin():
        session.add(_completion_fixture(session, sender, case_id, transfer.source_wallet))
        session.add(_completion_fixture(session, actors, outsider_case_id, None))
    headers = _former_login(setup, pg_engine, email=sender_email, secret=secret)
    outsider = _former_login(setup, pg_engine, email=_EMAIL, secret=outsider_secret)
    late_dispute = uuid4()
    with Session(pg_engine) as session, session.begin():
        late_proof = session.scalars(
            select(FinanceMemberTransferPosting).where(
                FinanceMemberTransferPosting.transfer_id == late_transfer
            )
        ).one()
        late_audit = append_audit(
            session,
            actor_type="user",
            actor_id=sender.member_id,
            action="finance.transfer.dispute_opened",
            resource_type="finance_transfer_dispute",
            resource_id=late_dispute,
            request_id=uuid4(),
            outcome="success",
            details={"purpose": "incorrect_amount"},
        )
        session.add(
            FinanceTransferDispute(
                id=late_dispute,
                transfer_id=late_transfer,
                original_batch_id=late_proof.original_batch_id,
                destination_wallet_id=late_proof.destination_wallet_id,
                opened_by=sender.member_id,
                amount_minor=late_proof.amount_minor,
                reason="incorrect_amount",
                opened_at=session.execute(select(func.clock_timestamp())).scalar_one(),
                opened_audit_id=late_audit.id,
            )
        )

    before = _snapshot(pg_engine)
    received = setup.client.get(archive, headers=headers)
    assert received.status_code == 200, received.text
    assert received.headers["Cache-Control"] == "no-store"
    assert received.json() == {
        "dispute_id": str(dispute_id),
        "amount_minor": "150",
        "currency": "KES",
        "opened_at": original.json()["opened_at"],
        "state": "closed",
    }
    for denied in (
        setup.client.get(archive, headers=outsider),
        setup.client.get(f"{_PATH}/{late_dispute}", headers=headers),
        setup.client.get(f"{_PATH}/{uuid4()}", headers=headers),
        setup.client.post(
            f"/api/v1/client/former-member/requests/{late_transfer}/disputes",
            headers=headers,
            json={
                "destination_wallet_id": str(transfer.destination_wallet),
                "reason": "incorrect_amount",
            },
        ),
    ):
        assert denied.status_code == 404, denied.text
        assert denied.json()["error"]["code"] == "former_member_unavailable"
    assert setup.client.get(legacy_url, headers=headers).status_code == 401
    assert setup.client.post(archive, headers=headers).status_code == 405

    with Session(pg_engine) as session, session.begin():
        audits = session.scalars(
            select(AuditRecord).where(
                AuditRecord.action == "finance.member_exit.transfer_dispute_read"
            )
        ).all()
        assert len(audits) == 1
        assert (audits[0].actor_id, audits[0].resource_id, audits[0].scope_id) == (
            sender.member_id,
            dispute_id,
            None,
        )
        assert audits[0].details == {"state": "closed"}

    with (
        pytest.raises(IntegrityError, match="Retained wallet custody is immutable"),
        Session(pg_engine) as session,
        session.begin(),
    ):
        wallet = session.get_one(FinanceWallet, transfer.source_wallet)
        wallet.ledger_account_id = ensure_account(
            session,
            code="finance:test:former-dispute:unrelated-ledger",
            name="Unrelated test wallet ledger",
            account_type="liability",
            normal_side="credit",
        )
    with Session(pg_engine) as session, session.begin():
        wallet = session.get_one(FinanceWallet, transfer.source_wallet)
        # A damaged legacy account must still fail application provenance checks.
        session.get_one(FinanceAccount, wallet.ledger_account_id).normal_side = "debit"
    wrong_ledger = setup.client.get(archive, headers=headers)
    assert wrong_ledger.status_code == 404, wrong_ledger.text
    assert wrong_ledger.json()["error"]["code"] == "former_member_unavailable"
    assert _snapshot(pg_engine) == before
    assert (
        setup.client.post("/api/v1/auth/former-member/logout", headers=headers).status_code == 204
    )
    assert setup.client.get(archive, headers=headers).status_code == 401


def _money_snapshot(engine: Engine) -> tuple[object, ...]:
    with Session(engine) as session:
        return (
            session.scalar(select(func.count()).select_from(FinanceJournalBatch)),
            session.scalar(select(func.count()).select_from(FinanceJournalEntry)),
            session.scalar(select(func.count()).select_from(FinanceHold)),
            session.scalar(select(func.count()).select_from(FinanceTransferDisputeSettlement)),
            session.execute(
                select(
                    FinanceWalletBalance.wallet_id,
                    FinanceWalletBalance.posted_minor,
                    FinanceWalletBalance.held_minor,
                ).order_by(FinanceWalletBalance.wallet_id)
            ).all(),
        )


def _receipt_claim_path(entry_id: UUID) -> str:
    return f"{_RECEIPTS}/{entry_id}/transfer-dispute"


def _debit_receipt_entry(session: Session, transfer_id: UUID) -> UUID:
    return session.scalars(
        select(FinanceJournalEntry.id)
        .join(
            FinanceRequest, FinanceRequest.journal_batch_id == FinanceJournalEntry.journal_batch_id
        )
        .where(FinanceRequest.id == transfer_id, FinanceJournalEntry.direction == "debit")
    ).one()


@pytest.mark.postgres
@pytest.mark.parametrize("cross_branch", [False, True])
def test_former_member_files_exact_pre_exit_transfer_dispute_without_moving_money(
    setup: Setup,
    pg_engine: Engine,
    actors: ExitActors,
    monkeypatch: pytest.MonkeyPatch,
    cross_branch: bool,
) -> None:
    monkeypatch.setattr(finance_requests, "get_settings", application.get_settings)
    transfer = _post_transfer(setup, pg_engine, cross_branch=cross_branch)
    second_transfer_id = _send_transfer(
        setup, transfer.sender, transfer.source_wallet, transfer.destination_wallet
    )
    with Session(pg_engine) as session, session.begin():
        outsider_wallet = ensure_personal_wallet(session, identity_id=actors.member_id).id
        session.get_one(Identity, actors.member_id).email = _EMAIL
        session.add(
            Profile(
                user_id=actors.member_id,
                first_name="Synthetic",
                last_name="Other Member",
                phone="+254711111113",
                revision=1,
            )
        )
    quote = setup.client.post(
        "/api/v1/client/finance/quotes",
        headers={**transfer.sender, "Idempotency-Key": token_urlsafe(24)},
        json={
            "operation": "internal_transfer",
            "source_wallet_id": str(transfer.source_wallet),
            "amount_minor": "100",
            "allocations": [
                {"destination_wallet_id": str(transfer.destination_wallet), "amount_minor": 75},
                {"destination_wallet_id": str(outsider_wallet), "amount_minor": 25},
            ],
        },
    )
    assert quote.status_code == 201, quote.text
    split = setup.client.post(
        "/api/v1/client/finance/requests",
        headers={**transfer.sender, "Idempotency-Key": token_urlsafe(24)},
        json={"quote_id": quote.json()["quote_id"], "wallet_pin": "123456"},
    )
    assert split.status_code == 201 and split.json()["state"] == "posted", split.text
    split_transfer_id = UUID(split.json()["request_id"])
    intake = f"/api/v1/client/former-member/requests/{transfer.id}/disputes"
    body = {"destination_wallet_id": str(transfer.destination_wallet), "reason": "incorrect_amount"}
    receipt_body = {"reason": "incorrect_amount"}

    assert setup.client.post(intake, headers=transfer.sender, json=body).status_code == 404
    monkeypatch.setattr(finance_former_member_receipts, "is_local_sandbox", lambda _: True)
    assert setup.client.post(intake, headers=transfer.sender, json=body).status_code == 401

    with Session(pg_engine) as session, session.begin():
        posting = session.scalars(
            select(FinanceMemberTransferPosting).where(
                FinanceMemberTransferPosting.transfer_id == transfer.id
            )
        ).one()
        sender = replace(
            actors,
            member=transfer.sender,
            member_id=posting.sender_id,
            membership_id=posting.sender_membership_id,
        )
        batch_id = posting.original_batch_id
        entry_id = _debit_receipt_entry(session, transfer.id)
        second_entry_id = _debit_receipt_entry(session, second_transfer_id)
        split_entry_id = _debit_receipt_entry(session, split_transfer_id)
        assert (
            session.scalar(
                select(func.count())
                .select_from(FinanceMemberTransferPosting)
                .where(FinanceMemberTransferPosting.transfer_id == split_transfer_id)
            )
            == 2
        )
        own_credit_id = session.scalars(
            select(FinanceJournalEntry.id).where(
                FinanceJournalEntry.account_id == posting.source_ledger_id,
                FinanceJournalEntry.direction == "credit",
            )
        ).one()
        _retire_fixture_funds(session, transfer.source_wallet)
        _retire_fixture_funds(session, outsider_wallet)
    exit_case_id = _reviewed_exit(setup, pg_engine, sender, member_has_recent_proof=True)
    outsider_case_id = _reviewed_exit(setup, pg_engine, actors, reviewer_has_recent_proof=True)
    email = "former-transfer-claim-sender@example.com"
    sender_secret = _credentials(setup, pg_engine, sender.member_id, email=email)
    outsider_secret = _credentials(setup, pg_engine, actors.member_id)
    with Session(pg_engine) as session, session.begin():
        session.add(_completion_fixture(session, sender, exit_case_id, transfer.source_wallet))
        session.add(_completion_fixture(session, actors, outsider_case_id, outsider_wallet))
    headers = _former_login(setup, pg_engine, email=email, secret=sender_secret)
    outsider = _former_login(setup, pg_engine, email=_EMAIL, secret=outsider_secret)
    before = _money_snapshot(pg_engine)
    history = setup.client.get(_RECEIPTS, headers=headers)
    assert history.status_code == 200, history.text
    assert any(
        item["entry_id"] == str(entry_id) and item["direction"] == "debit"
        for item in history.json()["items"]
    )
    receipt_intake = _receipt_claim_path(entry_id)

    for path, auth, terms in (
        (intake, outsider, body),
        (intake, headers, {**body, "destination_wallet_id": str(uuid4())}),
        (f"/api/v1/client/former-member/requests/{uuid4()}/disputes", headers, body),
        (receipt_intake, outsider, receipt_body),
        (_receipt_claim_path(own_credit_id), headers, receipt_body),
        (_receipt_claim_path(split_entry_id), headers, receipt_body),
        (_receipt_claim_path(uuid4()), headers, receipt_body),
    ):
        denied = setup.client.post(path, headers=auth, json=terms)
        assert denied.status_code == 404, denied.text
        assert denied.json()["error"]["code"] == "former_member_unavailable"
    assert (
        setup.client.post(
            intake,
            headers=headers,
            json={**body, "amount_minor": "1"},
        ).status_code
        == 422
    )
    assert (
        setup.client.post(
            receipt_intake,
            headers=headers,
            json={**receipt_body, "recipient": str(actors.member_id)},
        ).status_code
        == 422
    )

    with Session(pg_engine) as session, session.begin():
        session.execute(
            select(FinanceRequest.id)
            .where(FinanceRequest.id == transfer.id)
            .with_for_update(key_share=True)
        ).one()
        busy = setup.client.post(intake, headers=headers, json=body)
        assert busy.status_code == 409, busy.text
        assert busy.headers["Retry-After"] == "1"
        assert busy.json()["error"]["code"] == "finance_transfer_dispute_busy"

    opened = setup.client.post(
        intake if cross_branch else receipt_intake,
        headers=headers,
        json=body if cross_branch else receipt_body,
    )
    assert opened.status_code == 201, opened.text
    assert opened.headers["Cache-Control"] == "no-store"
    dispute_id = opened.json()["dispute_id"]
    receipt = {
        "dispute_id": dispute_id,
        "amount_minor": "150",
        "currency": "KES",
        "opened_at": opened.json()["opened_at"],
        "state": "submitted",
    }
    assert opened.json() == receipt
    replayed = setup.client.post(intake, headers=headers, json=body)
    assert replayed.status_code == 200 and replayed.json() == receipt
    receipt_replay = setup.client.post(receipt_intake, headers=headers, json=receipt_body)
    assert receipt_replay.status_code == 200 and receipt_replay.json() == receipt
    conflict = setup.client.post(intake, headers=headers, json={**body, "reason": "other"})
    assert conflict.status_code == 409, conflict.text
    assert conflict.json()["error"]["code"] == "finance_transfer_dispute_already_open"
    assert setup.client.get(f"{_PATH}/{dispute_id}", headers=outsider).status_code == 404
    seen = setup.client.get(f"{_PATH}/{dispute_id}", headers=headers)
    assert seen.status_code == 200 and seen.json() == {**receipt, "state": "pending"}

    branch, _ = _admin(pg_engine, "branch_admin", setup.branch_id, "branch")
    foundation, _ = _admin(pg_engine, "foundation_admin", setup.foundation_id, "foundation")
    intended, other = (foundation, branch) if cross_branch else (branch, foundation)
    admin = "/api/v1/admin/finance/transfer-disputes"
    listing = setup.client.get(admin, headers=intended)
    assert listing.status_code == 200, listing.text
    assert [item["dispute_id"] for item in listing.json()["items"]] == [dispute_id]
    other_listing = setup.client.get(admin, headers=other)
    assert other_listing.status_code == 200 and other_listing.json()["items"] == []
    view = setup.client.get(f"{admin}/{dispute_id}/review", headers=intended)
    assert view.status_code == 200, view.text
    assert view.json()["state"] == "pending_review"

    digest = sha256(headers["Authorization"].removeprefix("Bearer ").encode()).hexdigest()
    with Session(pg_engine) as session, session.begin():
        row = session.get_one(FinanceTransferDispute, UUID(dispute_id))
        login = session.scalars(
            select(IdentitySession).where(IdentitySession.token_digest == digest)
        ).one()
        assert row.original_batch_id == batch_id
        assert row.amount_minor == 150
        assert row.destination_wallet_id == transfer.destination_wallet
        audit = session.get_one(AuditRecord, row.opened_audit_id)
        assert (audit.actor_id, audit.resource_id, audit.scope_id) == (
            sender.member_id,
            row.id,
            None,
        )
        assert audit.details == {
            "purpose": "incorrect_amount",
            "exit_case_id": str(exit_case_id),
            "former_member_session_id": str(login.id),
        }
        assert session.scalar(select(func.count()).select_from(FinanceTransferDispute)) == 1

    assert (
        setup.client.post("/api/v1/auth/former-member/logout", headers=headers).status_code == 204
    )
    assert setup.client.get(f"{_PATH}/{dispute_id}", headers=headers).status_code == 401
    fresh = _former_login(setup, pg_engine, email=email, secret=sender_secret, next_totp_step=True)
    assert fresh != headers
    archived = setup.client.get(f"{_PATH}/{dispute_id}", headers=fresh)
    assert archived.status_code == 200 and archived.json() == {**receipt, "state": "pending"}

    fresh_digest = sha256(fresh["Authorization"].removeprefix("Bearer ").encode()).hexdigest()
    with Session(pg_engine) as session, session.begin():
        # Expire a short-lived credential while a subsequent claim is still inside its transaction.
        fresh_login = session.scalars(
            select(IdentitySession).where(IdentitySession.token_digest == fresh_digest)
        ).one()
        now = session.scalar(select(func.clock_timestamp()))
        assert now is not None
        expiry = now + timedelta(seconds=3)
        fresh_login.expires_at = expiry

    original_private_dispute = finance_former_member_receipts._private_dispute

    def evaluate_after_expiry(
        session: Session, completion: MemberExitCompletion, dispute_id: UUID
    ) -> finance_former_member_receipts._PrivateDispute:
        result = original_private_dispute(session, completion, dispute_id)
        session.execute(select(func.pg_sleep_until(expiry)))
        return result

    monkeypatch.setattr(finance_former_member_receipts, "_private_dispute", evaluate_after_expiry)
    late = setup.client.post(_receipt_claim_path(second_entry_id), headers=fresh, json=receipt_body)
    assert late.status_code == 401, late.text
    with Session(pg_engine) as session:
        assert session.scalar(select(func.count()).select_from(FinanceTransferDispute)) == 1
        assert (
            session.scalar(
                select(func.count())
                .select_from(AuditRecord)
                .where(AuditRecord.action == "finance.transfer.dispute_opened")
            )
            == 1
        )
    assert _money_snapshot(pg_engine) == before
